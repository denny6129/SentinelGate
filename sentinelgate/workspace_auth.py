"""Local, single-operator authentication for the opt-in workspace API."""

import hmac

from starlette.requests import Request
from starlette.responses import JSONResponse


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
                           and headers.get("origin", self.origin) == self.origin
                           and headers.get("sec-fetch-site", "same-origin") in ("same-origin", "none"))
                if not allowed:
                    response = JSONResponse({"detail": {"code": "WORKSPACE_ACCESS_DENIED"}},
                                            status_code=403, headers={"Cache-Control": "no-store"})
                    await response(scope, receive, send)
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
