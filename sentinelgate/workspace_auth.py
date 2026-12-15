"""Local, single-operator authentication for the opt-in workspace API."""

import hmac
import json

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

    def __init__(self, app, *, port, token):
        self.app = app
        self.host = f"127.0.0.1:{port}"
        self.origin = "http://" + self.host
        self.token = token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"]
            login_request = (
                path == "/api/v1/supervisor/auth/login"
                and scope["method"] == "POST"
            )
            protected = (path == "/ready" or path.startswith("/api/")) and path not in (
                "/api/v1/workspace/capability", "/api/v1/connected/capability")
            if protected and not login_request:
                headers = Request(scope).headers
                values = (
                    headers.getlist("x-sg-operator-token")
                    + headers.getlist("x-sg-connected-token")
                )
                allowed = (len(values) == 1 and values[0].isascii()
                           and hmac.compare_digest(values[0], self.token)
                           and headers.getlist("host") == [self.host]
                           and valid_workspace_origin(headers, self.origin, required=(
                               scope["method"] not in {"GET", "HEAD", "OPTIONS"}
                               and "sec-fetch-site" in headers)))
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
                    response = JSONResponse({"detail": {"code": "WORKSPACE_ACCESS_DENIED"}},
                                            status_code=403, headers={"Cache-Control": "no-store"})
                    await response(scope, receive, send)
                    return
                receive = downstream_receive
            if protected:
                async def send_private(message):
                    if message["type"] == "http.response.start":
                        MutableHeaders(scope=message)["Cache-Control"] = "no-store"
                    await send(message)

                await self.app(scope, receive, send_private)
                return
        await self.app(scope, receive, send)


def mount_workspace_login(app, *, port, token):
    app.state.operator_review_enabled = True
    app.add_middleware(WorkspaceAuthentication, port=port, token=token)

    @app.get("/api/v1/workspace/capability")
    def capability():
        return JSONResponse({"login_required": True}, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/workspace/session")
    def session():
        return JSONResponse({"authenticated": True}, headers={"Cache-Control": "no-store"})
