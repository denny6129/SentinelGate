"""Authenticated workbench access to the registered HEAD assessment."""
import secrets
import re
from pathlib import Path

from fastapi import Body, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from reasoning.llm_adapter import build_configured_provider
from sentinelgate.connect import _model_text, _provider_key
from sentinelgate.supervised import Assessment
from sentinelgate.supervisor import SupervisorSession, mount_supervisor_api


def _browser_provider_config(value):
    """Translate a browser selection into an in-memory trusted provider config."""
    if type(value) is not dict:
        raise ValueError("Invalid provider configuration")
    kind = value.get("kind")
    if kind not in {"ollama", "groq", "openai_compatible"}:
        raise ValueError("Unsupported provider kind")

    fields = {"kind", "model"}
    if kind in {"ollama", "openai_compatible"}:
        fields.add("base_url")
    if kind in {"groq", "openai_compatible"}:
        fields.add("api_key_env")
    fields.add("timeout_seconds")
    if set(value) - fields or not {"kind", "model"} <= set(value):
        raise ValueError("Invalid provider fields")
    model = value["model"]
    if (type(model) is not str or not model.strip() or len(model) > 256
            or any(ord(char) < 32 for char in model)):
        raise ValueError("Invalid model")
    timeout = value.get("timeout_seconds", 15.0 if kind != "ollama" else 30.0)
    if (type(timeout) not in (int, float) or isinstance(timeout, bool)
            or not 0 < timeout <= 120):
        raise ValueError("Invalid provider timeout")

    if kind == "groq":
        api_key_env = value.get("api_key_env", "GROQ_API_KEY")
        if (type(api_key_env) is not str
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env)
                or api_key_env.casefold() in {
                    "sg_workspace_token", "sentinelgate_operator_token"
                }):
            raise ValueError("Invalid API key environment variable")
        return {
            "kind": "groq",
            "model": model.strip(),
            "credential_env": api_key_env,
            "json_mode": True,
        }
    base_url = value.get("base_url")
    if type(base_url) is not str or not base_url.strip() or len(base_url) > 2048:
        raise ValueError("Provider endpoint is required")
    if kind == "ollama":
        return {
            "kind": "ollama",
            "model": model.strip(),
            "base_url": base_url.strip(),
            "timeout_seconds": float(timeout),
            "json_mode": True,
        }
    api_key_env = value.get("api_key_env")
    if api_key_env is not None and (
        type(api_key_env) is not str
        or not api_key_env.strip()
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env)
        or api_key_env.casefold() in {
            "sg_workspace_token", "sentinelgate_operator_token"
        }
    ):
        raise ValueError("Invalid API key environment variable")
    config = {
        "kind": "api",
        "model": model.strip(),
        "base_url": base_url.strip(),
        "timeout_seconds": float(timeout),
        "json_mode": True,
    }
    if api_key_env:
        config["api_key_env"] = api_key_env
    return config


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

    @app.get("/api/v1/connected/headers/setup")
    def setup(request: Request):
        guard(request)
        profiles = []
        for context_id, profile in broker.profiles().items():
            if profile.authorized is True:
                profiles.append({
                    "context_id": context_id,
                    "target_id": profile.target_id,
                    "base_url": profile.base_url,
                    "allowed_origins": sorted(profile.allowed_origins),
                })
        providers = [
            {"provider_id": provider_id, "kind": config["kind"], "model": config["model"]}
            for provider_id, config in broker.providers.items()
        ]
        return JSONResponse({
            "profiles": profiles,
            "providers": providers,
            "provider_kinds": ["ollama", "groq", "openai_compatible"],
            "policy_modes": ["balanced", "double_check_all", "read_only"],
        }, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/headers/queue")
    def queue(request: Request):
        guard(request)
        with lock:
            if run is None:
                return JSONResponse({"pending": None, "state": None},
                                    headers={"Cache-Control": "no-store"})
            state = run.state()
            proposal = None
            if state["selection"] is not None:
                key = state["selection"]
                event = next((
                    item for item in reversed(state["history"])
                    if item.get("event") in {"PROPOSED", "OPERATOR_EDITED"}
                    and item.get("check") == key
                ), {})
                proposal = {
                    "check_id": key,
                    "what": "Review response headers at the selected target URL",
                    "why": event.get("rationale", "The AI selected this registered observation."),
                    "risk": "Read-only HEAD request",
                    "policy_mode": state["policy_mode"],
                    "parameters": {"method": "HEAD", "url": state["catalog"][key]},
                    "editable_checks": [
                        {"check_id": candidate, "url": state["catalog"][candidate]}
                        for candidate in state["pending"]
                    ],
                    "revision": state["revision"],
                }
            return JSONResponse({
                "state": "STOPPED" if state["closed"] else (
                    "PAUSED" if state["paused"] else "RUNNING"
                ),
                "pending": proposal,
                "feedback": run.feedback,
                "history": state["history"],
                "revision": state["revision"],
                "report_available": (run.folder / "report.json").is_file(),
            }, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/headers/report")
    def report(request: Request):
        guard(request)
        with lock:
            if run is None or not run.closed:
                raise HTTPException(409, detail={"code": "REPORT_NOT_READY"})
            report_path = run.folder / "report.json"
            if report_path.is_symlink() or not report_path.is_file():
                raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
            return FileResponse(
                report_path,
                media_type="application/json",
                filename="sentinelgate-wstg-report.json",
                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )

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
                legacy_start = (
                    {"command", "context_id", "provider_id", "urls"}
                    <= set(body)
                    and not set(body) - {
                        "command", "context_id", "provider_id", "urls",
                        "objective", "policy_mode",
                    }
                )
                browser_start = (
                    {"command", "context_id", "provider", "target_url", "policy_mode"}
                    <= set(body)
                    and not set(body) - {
                        "command", "context_id", "provider", "target_url",
                        "objective", "policy_mode",
                    }
                )
                if not legacy_start and not browser_start:
                    raise HTTPException(400, detail={"code": "INVALID_START"})
                options = {}
                if "objective" in body:
                    objective = body["objective"]
                    if (not isinstance(objective, str) or not objective.strip() or len(objective) > 500
                            or broker.token in objective or not all(c.isprintable() or c in "\r\n" for c in objective)):
                        raise HTTPException(400, detail={"code": "INVALID_ASSESSMENT_OBJECTIVE"})
                    options["objective"] = objective
                policy_mode = body.get("policy_mode", "balanced")
                if policy_mode not in {"balanced", "double_check_all", "read_only"}:
                    raise HTTPException(400, detail={"code": "INVALID_POLICY_MODE"})
                profile = broker.profiles().get(str(body["context_id"]))
                if not profile or not profile.authorized:
                    raise HTTPException(400, detail={"code": "SELECT_AUTHORIZED_TARGET_AND_PROVIDER"})
                if browser_start:
                    url = body["target_url"]
                    if type(url) is not str or broker.token in url or not profile.is_url_allowed(url):
                        raise HTTPException(400, detail={"code": "TARGET_URL_OUT_OF_SCOPE"})
                    urls = [url]
                    try:
                        config = _browser_provider_config(body["provider"])
                    except (ValueError, TypeError):
                        raise HTTPException(400, detail={"code": "INVALID_PROVIDER_CONFIGURATION"}) from None
                else:
                    urls = body["urls"]
                    config = broker.providers.get(str(body["provider_id"]))
                if type(urls) is not list or not 1 <= len(urls) <= 16 or any(
                        type(url) is not str or broker.token in url for url in urls):
                    raise HTTPException(400, detail={"code": "INVALID_URL_LIST"})
                credential = None
                try:
                    if config.get("credential_env") or config.get("api_key_env"):
                        credential_config = dict(config)
                        credential_config["credential_env"] = config.get(
                            "credential_env", config.get("api_key_env")
                        )
                        credential = _provider_key(credential_config, broker.env_file)
                    elif config.get("kind") == "openai-compatible":
                        raise ValueError("Provider credential reference is required")
                    client = build_configured_provider(
                        config, profile=profile, credential=credential
                    )
                    client.max_output_tokens = 2048
                except (ValueError, OSError, RuntimeError, TypeError):
                    raise HTTPException(400, detail={"code": "CHECK_PROVIDER_CONFIG_AND_CREDENTIAL"}) from None
                try:
                    run = Assessment(profile, {f"check-{i}": u for i, u in enumerate(urls, 1)},
                                     broker.root / ("headers-" + secrets.token_hex(16)),
                                     lambda messages: _model_text(client, messages)[0],
                                     {"provider": config["kind"], "model": config["model"]},
                                     policy_mode=policy_mode, **options)
                except Exception as exc:
                    client.client.close()
                    if isinstance(exc, ValueError):
                        raise HTTPException(400, detail={"code": "CHECK_CANONICAL_HEAD_URLS_AND_SCOPE"}) from None
                    raise
                provider = client
                broker.supervised_target = profile.target_id
            else:
                if (not run
                        or not {"command", "revision", "key"} <= set(body)
                        or set(body) - {"command", "revision", "key", "reason"}):
                    raise HTTPException(400, detail={"code": "INVALID_OPERATOR_ACTION"})
                try:
                    run.act(
                        body["command"], body["revision"], body["key"],
                        reason=body.get("reason", ""),
                    )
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
