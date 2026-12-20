"""Local, single-operator authentication for the opt-in workspace API."""

import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.datastructures import MutableHeaders


def valid_workspace_origin(headers, origin, *, required=False):
    """Allow originless native clients only on routes that support them."""
    sites = headers.getlist("sec-fetch-site")
    origins = headers.getlist("origin")
    return (sites in ([], ["same-origin"], ["none"])
            and (origins == [origin] or (not required and not origins)))


def workspace_guard(guard, origin, *, required=False):
    from fastapi import HTTPException

    def authorize(request):
        cookie_authenticated = (
            getattr(request.state, "workspace_session_authenticated", False)
            is True
        )
        if not cookie_authenticated:
            guard(request)
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not valid_workspace_origin(
                request.headers, origin, required=required or "sec-fetch-site" in request.headers):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
    return authorize


def runtime_cleanup_token(payload):
    """Use the same strict body format for beacons and authenticated POSTs."""
    if (
        type(payload) is dict
        and payload.keys() <= {"token", "shutdown_server"}
        and type(payload.get("shutdown_server", False)) is bool
    ):
        return payload.get("token")
    return None


class WorkspaceAuthentication:
    """Protect the API, not merely the visibility of the browser controls."""

    def __init__(self, app, *, port, token, session_manager):
        self.app = app
        self.host = f"127.0.0.1:{port}"
        self.origin = "http://" + self.host
        self.token = token
        self.session_manager = session_manager

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"]
            session_value = None
            cookie_allowed = False
            login_request = (
                path == "/api/v1/supervisor/auth/login"
                and scope["method"] == "POST"
            )
            protected = (path == "/ready" or path.startswith("/api/")) and path not in (
                "/api/v1/workspace/capability",
                "/api/v1/connected/capability",
                "/api/v1/supervisor/client-disconnect",
            )
            if protected and not login_request:
                request = Request(scope)
                headers = request.headers
                values = (
                    headers.getlist("x-sg-operator-token")
                    + headers.getlist("x-sg-connected-token")
                )
                state_changing = scope["method"] not in {"GET", "HEAD", "OPTIONS"}
                header_allowed = (
                    len(values) == 1
                    and values[0].isascii()
                    and hmac.compare_digest(values[0], self.token)
                    and headers.getlist("host") == [self.host]
                    and valid_workspace_origin(
                        headers,
                        self.origin,
                        required=state_changing and "sec-fetch-site" in headers,
                    )
                )
                session_value = request.cookies.get(self.session_manager.cookie_name)
                session_authenticated = self.session_manager.is_authenticated(
                    session_value
                )
                cookie_allowed = (
                    session_authenticated
                    and headers.getlist("host") == [self.host]
                    and valid_workspace_origin(
                        headers, self.origin, required=state_changing
                    )
                )
                allowed = header_allowed or cookie_allowed
                if cookie_allowed:
                    scope.setdefault("state", {})[
                        "workspace_session_authenticated"
                    ] = True
                downstream_receive = receive
                cleanup_request = (
                    path == "/api/v1/runtime/cleanup"
                    and scope["method"] == "POST"
                )
                if not allowed and cleanup_request:
                    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    request_body = bytearray()
                    more_body = True
                    while content_type == "application/json" and more_body:
                        message = await receive()
                        if message["type"] != "http.request":
                            break
                        chunk = message.get("body", b"")
                        if len(request_body) + len(chunk) > 4096:
                            break
                        request_body.extend(chunk)
                        more_body = message.get("more_body", False)
                    try:
                        payload = json.loads(request_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        payload = None
                    body_token = runtime_cleanup_token(payload)
                    body_allowed = (
                        type(body_token) is str
                        and body_token.isascii()
                        and hmac.compare_digest(body_token, self.token)
                        and headers.getlist("host") == [self.host]
                        and valid_workspace_origin(headers, self.origin, required=True)
                        and more_body is False
                        and len(request_body) <= 4096
                    )
                    if body_allowed:
                        replayed = False

                        async def replay_body():
                            nonlocal replayed
                            if not replayed:
                                replayed = True
                                return {
                                    "type": "http.request",
                                    "body": bytes(request_body),
                                    "more_body": False,
                                }
                            return await receive()

                        downstream_receive = replay_body
                    allowed = allowed or body_allowed
                if not allowed:
                    expired_session = (
                        session_value is not None and not session_authenticated
                    )
                    response = JSONResponse(
                        {"detail": {"code": (
                            "WORKSPACE_SESSION_EXPIRED"
                            if expired_session else "WORKSPACE_ACCESS_DENIED"
                        )}},
                        status_code=401 if expired_session else 403,
                        headers={"Cache-Control": "no-store"},
                    )
                    await response(scope, receive, send)
                    return
                receive = downstream_receive
            if protected:
                async def send_private(message):
                    if message["type"] == "http.response.start":
                        headers = MutableHeaders(scope=message)
                        headers["Cache-Control"] = "no-store"
                        if (
                            not login_request
                            and path != "/api/v1/supervisor/auth/logout"
                            and cookie_allowed
                        ):
                            headers.append(
                                "set-cookie",
                                f"{self.session_manager.cookie_name}={session_value}; "
                                f"Max-Age={self.session_manager.ttl_seconds}; "
                                "Path=/; HttpOnly; SameSite=strict",
                            )
                    await send(message)

                await self.app(scope, receive, send_private)
                return
        await self.app(scope, receive, send)


class WorkspaceSessionManager:
    """Issue sliding loopback sessions that disappear with this server instance."""

    cookie_name = "sg_workspace_session"

    def __init__(self, ttl_seconds=None):
        configured = os.getenv("SENTINELGATE_SESSION_TTL_SECONDS", "1800")
        try:
            self.ttl_seconds = int(configured if ttl_seconds is None else ttl_seconds)
        except (TypeError, ValueError):
            raise ValueError("SENTINELGATE_SESSION_TTL_SECONDS must be a positive integer") from None
        if not 1 <= self.ttl_seconds <= 86400:
            raise ValueError("SENTINELGATE_SESSION_TTL_SECONDS must be between 1 and 86400")
        self._sessions = {}
        self._lock = threading.Lock()

    def issue(self):
        value = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[value] = time.time() + self.ttl_seconds
        return value

    def is_authenticated(self, value):
        if type(value) is not str or len(value) > 256:
            return False
        with self._lock:
            expiry = self._sessions.get(value)
            if expiry is None:
                return False
            now = time.time()
            if expiry <= now:
                del self._sessions[value]
                return False
            self._sessions[value] = now + self.ttl_seconds
            return True

    def expires_at(self, value):
        if type(value) is not str or len(value) > 256:
            return None
        with self._lock:
            expiry = self._sessions.get(value)
            if expiry is None or expiry <= time.time():
                return None
            return datetime.fromtimestamp(expiry, timezone.utc).isoformat()

    def revoke(self, value):
        if type(value) is not str:
            return
        with self._lock:
            self._sessions.pop(value, None)


def mount_workspace_login(app, *, port, token):
    app.state.operator_review_enabled = True
    session_manager = WorkspaceSessionManager()
    app.state.workspace_session_manager = session_manager
    app.add_middleware(
        WorkspaceAuthentication,
        port=port,
        token=token,
        session_manager=session_manager,
    )

    @app.get("/api/v1/workspace/capability")
    def capability():
        return JSONResponse({"login_required": True}, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/workspace/session")
    def session():
        return JSONResponse(
            {"authenticated": True},
            headers={"Cache-Control": "no-store"},
        )
