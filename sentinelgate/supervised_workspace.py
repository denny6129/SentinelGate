"""Authenticated workbench access to the registered HEAD assessment."""
import secrets
from pathlib import Path

from fastapi import Body, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from reasoning.llm_adapter import build_configured_provider
from sentinelgate.connect import _model_text, _provider_key
from sentinelgate.supervised import Assessment
from sentinelgate.supervisor import SupervisorSession, mount_supervisor_api


def mount_supervisor_dashboard(app, supervisor, *, guard=None):
    """Mount the live supervisor API and dashboard on any FastAPI app."""
    if not isinstance(supervisor, SupervisorSession):
        raise ValueError("Expected a SupervisorSession")

    def local_guard(request):
        if guard is not None:
            guard(request)

    mount_supervisor_api(app, supervisor, local_guard)

    @app.get("/supervisor", response_class=HTMLResponse)
    def supervisor_ui():
        return HTMLResponse(
            (Path(__file__).parent / "assets" / "supervised.html").read_text(
                encoding="utf-8"
            ),
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": (
                    "default-src 'none'; script-src 'unsafe-inline'; "
                    "style-src 'unsafe-inline'; connect-src 'self'; "
                    "base-uri 'none'; frame-ancestors 'none'"
                ),
            },
        )

    return supervisor


def mount_supervised_workspace(app, broker, guard, *, supervisor=None):
    lock = broker.lock
    run = None
    provider = None
    origin = f"http://127.0.0.1:{broker.port}"
    supervisor = supervisor or getattr(broker, "supervisor_session", None)
    if supervisor is None:
        supervisor = SupervisorSession()
    if not isinstance(supervisor, SupervisorSession):
        raise ValueError("Expected a SupervisorSession")
    broker.supervisor_session = supervisor
    mount_supervisor_api(app, supervisor, guard)

    @app.get("/supervisor", response_class=HTMLResponse)
    def supervisor_ui():
        return HTMLResponse(
            (Path(__file__).parent / "assets" / "supervised.html").read_text(
                encoding="utf-8"
            ),
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": (
                    "default-src 'none'; script-src 'unsafe-inline'; "
                    "style-src 'unsafe-inline'; connect-src 'self'; "
                    "base-uri 'none'; frame-ancestors 'none'"
                ),
            },
        )

    def snapshot():
        return JSONResponse({"run": run.state() if run else None,
                             "folder": str(run.folder) if run else None},
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/headers")
    def current(request: Request):
        guard(request)
        with lock:
            return snapshot()

    @app.post("/api/v1/connected/headers")
    def change(request: Request, body: dict = Body(...)):
        nonlocal run, provider
        guard(request)
        if request.headers.get("origin") != origin:
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        with lock:
            if body.get("command") == "start":
                if run and not run.closed:
                    raise HTTPException(409, detail={"code": "ASSESSMENT_ALREADY_OPEN"})
                if set(body) - {"objective"} != {"command", "context_id", "provider_id", "urls"}:
                    raise HTTPException(400, detail={"code": "INVALID_START"})
                options = {}
                if "objective" in body:
                    objective = body["objective"]
                    if (not isinstance(objective, str) or not objective.strip() or len(objective) > 500
                            or broker.token in objective or not all(c.isprintable() or c in "\r\n" for c in objective)):
                        raise HTTPException(400, detail={"code": "INVALID_ASSESSMENT_OBJECTIVE"})
                    options["objective"] = objective
                urls = body["urls"]
                config = broker.providers.get(str(body["provider_id"]))
                profile = broker.profiles().get(str(body["context_id"]))
                if not config or not profile or not profile.authorized:
                    raise HTTPException(400, detail={"code": "SELECT_AUTHORIZED_TARGET_AND_PROVIDER"})
                if type(urls) is not list or not 1 <= len(urls) <= 16 or any(
                        type(url) is not str or broker.token in url for url in urls):
                    raise HTTPException(400, detail={"code": "INVALID_URL_LIST"})
                try:
                    client = build_configured_provider(config, profile=profile,
                              credential=_provider_key(config, broker.env_file))
                    client.max_output_tokens = 2048
                except (ValueError, OSError, RuntimeError):
                    raise HTTPException(400, detail={"code": "CHECK_PROVIDER_CONFIG_AND_CREDENTIAL"}) from None
                try:
                    run = Assessment(profile, {f"check-{i}": u for i, u in enumerate(urls, 1)},
                                     broker.root / ("headers-" + secrets.token_hex(16)),
                                     lambda messages: _model_text(client, messages)[0],
                                     {"provider": config["kind"], "model": config["model"]}, **options)
                except Exception as exc:
                    client.client.close()
                    if isinstance(exc, ValueError):
                        raise HTTPException(400, detail={"code": "CHECK_CANONICAL_HEAD_URLS_AND_SCOPE"}) from None
                    raise
                provider = client
                broker.supervised_target = profile.target_id
            else:
                if not run or set(body) != {"command", "revision", "key"}:
                    raise HTTPException(400, detail={"code": "INVALID_OPERATOR_ACTION"})
                try:
                    run.act(body["command"], body["revision"], body["key"])
                except (ValueError, TypeError):
                    raise HTTPException(409, detail={"code": "INVALID_OR_STALE_ACTION"}) from None
                finally:
                    if run.closed:
                        broker.supervised_target = None
                    if run.closed and provider:
                        provider.client.close()
                        provider = None
            return snapshot()

    def shutdown():
        with lock:
            try:
                if run and not run.closed:
                    run.finish("SERVICE_STOPPED")
            finally:
                if provider:
                    provider.client.close()
    return shutdown
