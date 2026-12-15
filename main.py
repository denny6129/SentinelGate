# Direct execution opens the authenticated local dashboard. Importing main:app
# keeps the ASGI startup path unchanged.
if __name__ == "__main__":
    from sentinelgate.launcher import main as launch
    raise SystemExit(launch())

import json
import os
import pathlib
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from importlib.resources import files as package_files
from uuid import uuid4
from typing import Any, Dict, List

from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from sentinelgate.branding import FAVICON_LINK, LOGO_SVG

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    SCHEMA_VERSION,
    TARGET_PROFILES,
    VulnClass,
    resolve_profile,
)
from reporting.audit_report import build_audit_report, build_campaign_metrics, build_campaign_run_reports
from reporting.integrity_manifest import verify_audit_directory
from reporting.session_catalog import list_session_integrity
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository, _to_serializable
from execution.http_client import HTTPClient
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
from gate.strategies import StrategyRegistry
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import (
    CircuitBreakerLLMDecorator,
    CircuitBreakerOpenError,
    DeterministicMockLLMProvider,
    GroqLLMAdapter,
    ILLMProvider,
    JSONProposalParser,
    build_configured_provider,
    _load_model_json,
    _GROQ_API_BASE,
    _groq_base_url,
)

ROOT_DIR = pathlib.Path(__file__).resolve().parent
# Live lab operation is opt-in. Offline startup does not load lab secrets.
RUNTIME_MODE = os.environ.get("SENTINELGATE_MODE", "offline").strip().lower()

if RUNTIME_MODE not in {"offline", "demo"}:
    raise ValueError("SENTINELGATE_MODE must be offline or demo")

# Operator-selected storage is pinned before reading persisted settings.
_CONFIG_DIR = (
    os.environ.get("SENTINELGATE_CONFIG_DIR")
    if RUNTIME_MODE == "demo" else None
)


def _configuration_path(env_file: str = ".env") -> pathlib.Path:
    if _CONFIG_DIR is None:
        return ROOT_DIR / env_file

    directory = pathlib.Path(_CONFIG_DIR)
    if (
        not directory.is_absolute()
        or not directory.is_dir()
        or directory.resolve(strict=True) != directory
    ):
        raise ValueError("Configuration directory must be an existing absolute non-linked path")

    if pathlib.Path(env_file).name != env_file or env_file in {"", ".", ".."}:
        raise ValueError("Invalid configuration filename")

    path = directory / env_file
    if path.is_symlink() or (
        path.exists() and (not path.is_file() or path.resolve(strict=True) != path)
    ):
        raise OSError("Configuration path is not a regular file")
    return path


if RUNTIME_MODE == "demo":
    load_dotenv(dotenv_path=_configuration_path(), override=False)

# Explicit provider settings are pinned at demo startup. Offline mode ignores them.
_PROVIDER_CONFIG_TEXT = os.getenv("SENTINELGATE_PROVIDER_CONFIG") if RUNTIME_MODE == "demo" else None

# Pull allowed targets directly from the schemas so the gate and GUI match
ALLOWED_TARGETS: List[str] = [p.base_url for p in TARGET_PROFILES.values()]

AVAILABLE_MODELS: List[str] = [
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "llama-3.3-70b-versatile",
    "llama-3.1-8b-instant",
]

app = FastAPI(
    title="SentinelGate",
    description="Closed-Loop Autonomous Web Security Reasoning & 5-Stage Verification Gate",
    version="1.0.0",
)


def create_app(*, supervisor=None, profile=None, guard=None):
    """Create an active FastAPI app and optionally mount the unified supervisor UI."""
    application = FastAPI(
        title="SentinelGate Supervisor",
        description="Scope-locked autonomous assessment with human supervision",
        version="1.0.0",
    )
    if supervisor is not None:
        from sentinelgate.supervised_workspace import mount_supervisor_dashboard
        mount_supervisor_dashboard(application, supervisor, guard=guard)
    return application


# Backward-compatible alias for integrations that use an app-factory name.
create_supervisor_app = create_app

# Resolve active profile at boot
active_profile = (
    resolve_profile(os.getenv("TARGET_PROFILE_ID"))
    if RUNTIME_MODE == "demo" else None
)

target_url = active_profile.base_url if active_profile is not None else None


# File-backed contexts are offline-only and never enter the execution registry.
def _load_preview_profiles(directory, reserved_ids):
    from types import MappingProxyType
    from contracts.schemas import load_target_profile

    if directory is None:
        return None
    if not directory.strip():
        raise ValueError("Empty SENTINELGATE_PREVIEW_PROFILE_DIR")

    root = pathlib.Path(directory)
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("Preview profile directory must be an existing absolute path")

    files = sorted(root.glob("*.json"))
    if not files or len(files) > 64:
        raise ValueError("Expected 1 to 64 JSON profile files")

    profiles = {}

    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Invalid profile file: {path.name}")

        profile = load_target_profile(path)

        if profile.target_id in reserved_ids or profile.target_id in profiles:
            raise ValueError(f"Conflicting profile ID: {profile.target_id}")

        profiles[profile.target_id] = profile

    return MappingProxyType(profiles)


_FILE_PREVIEW_PROFILES = _load_preview_profiles(
    os.getenv("SENTINELGATE_PREVIEW_PROFILE_DIR"),
    set(TARGET_PROFILES) | (
        {active_profile.target_id} if active_profile is not None else set()
    ),
)


def _preview_profiles():
    if _FILE_PREVIEW_PROFILES is not None:
        return _FILE_PREVIEW_PROFILES

    if RUNTIME_MODE == "offline":
        return {}

    # The built-in catalog is available only in the explicit lab demo.
    return {**TARGET_PROFILES, active_profile.target_id: active_profile}


# Demo operations sharing runtime state use one process-local lock.
_runtime_operation_lock = threading.RLock()


def _serialize_runtime(handler):
    from functools import wraps

    @wraps(handler)
    def guarded(*args, **kwargs):
        if not _runtime_operation_lock.acquire(blocking=False):
            raise HTTPException(
                status_code=409,
                detail="Runtime busy; retry after the current operation finishes",
            )

        try:
            return handler(*args, **kwargs)
        finally:
            _runtime_operation_lock.release()

    return guarded


@app.get("/api/v1/evaluation-contexts")
@_serialize_runtime
def list_evaluation_contexts():
    source = (
        "file" if _FILE_PREVIEW_PROFILES is not None
        else "none" if RUNTIME_MODE == "offline" else "legacy"
    )

    return {
        "source": source,
        "contexts": [
            {"context_id": key, "target_id": profile.target_id}
            for key, profile in sorted(_preview_profiles().items())
            if profile.authorized
        ],
    }



def _instantiate_groq_adapter(api_key: str, model: str, profile: Any) -> ILLMProvider:
    return GroqLLMAdapter(api_key=api_key, model=model, profile=profile)


def _validate_runtime_provider_destination(config):
    """Apply the independent operator endpoint policy before SDK creation."""
    import json
    from urllib.parse import urlsplit

    policy = os.environ.get("SG_TRUSTED_PROVIDER_URLS")

    # Standalone use remains compatible unless the operator enables the policy.
    # Mock mode does not communicate with a provider endpoint.
    if policy is None or (type(config) is dict and config.get("kind") == "mock"):
        return config

    def valid_url(value):
        if (type(value) is not str or not 1 <= len(value) <= 2048
                or not value.isascii()
                or any(ord(c) <= 32 or ord(c) == 127 for c in value)
                or any(c in value for c in "?#\\")):
            return False

        try:
            parsed = urlsplit(value)
            port = parsed.port

            return (
                bool(parsed.hostname)
                and parsed.username is None
                and parsed.password is None
                and not parsed.netloc.endswith(":")
                and "%" not in parsed.netloc
                and (port is None or 1 <= port <= 65535)
                and (
                    parsed.scheme == "https"
                    or (
                        parsed.scheme == "http"
                        and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
                    )
                )
            )
        except ValueError:
            return False

    if len(policy) > 16384:
        raise ValueError("Invalid trusted provider endpoint policy")

    try:
        allowed = json.loads(policy)
    except (ValueError, RecursionError):
        raise ValueError("Invalid trusted provider endpoint policy") from None

    if (type(allowed) is not list or len(allowed) > 32
            or not all(valid_url(url) for url in allowed)
            or len(set(allowed)) != len(allowed)):
        raise ValueError("Invalid trusted provider endpoint policy")

    endpoint = None
    if type(config) is dict:
        if config.get("kind") == "groq" and "base_url" not in config:
            endpoint = _GROQ_API_BASE
        elif config.get("kind") == "openai-compatible":
            endpoint = config.get("base_url")

    if not valid_url(endpoint) or endpoint not in allowed:
        raise ValueError("Provider endpoint is not explicitly trusted")

    return config


def _build_llm_provider(
    profile=None, *, mode=None, api_key=None, model=None
) -> ILLMProvider:
    # Explicit JSON configuration takes precedence.
    p = profile or active_profile
    if _PROVIDER_CONFIG_TEXT is not None:
        try:
            if len(_PROVIDER_CONFIG_TEXT.encode("utf-8")) > 16384:
                raise ValueError("Configuration too large")
            config = _load_model_json(_PROVIDER_CONFIG_TEXT)
        except (ValueError, RecursionError):
            raise ValueError("Invalid SENTINELGATE_PROVIDER_CONFIG") from None
        base_adapter = build_configured_provider(_validate_runtime_provider_destination(config), profile=p)
        provider = CircuitBreakerLLMDecorator(wrapped_provider=base_adapter)
        provider.configured_kind = config["kind"]
        return provider

    p = profile if profile is not None else active_profile

    selected = (
        os.getenv("LLM_PROVIDER_MODE", "mock")
        if mode is None else mode
    )

    if selected not in {"mock", "groq"}:
        raise ValueError("Unsupported reasoning provider mode")

    # Credentials alone must never activate a live provider.
    if selected == "mock":
        base_adapter = DeterministicMockLLMProvider(profile=p)
    else:
        key = (
            (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
            if api_key is None else api_key.strip()
        )

        if not key:
            raise ValueError(
                "Missing LLM_API_KEY. Enter a key or switch to Mock."
            )

        name = (
            (os.getenv("LLM_MODEL") or "openai/gpt-oss-120b").strip()
            if model is None else model
        )

        _groq_base_url(os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL", _GROQ_API_BASE))
        _validate_runtime_provider_destination({"kind": "groq"})
        base_adapter = _instantiate_groq_adapter(
            api_key=key, model=name, profile=p
        )

    provider = CircuitBreakerLLMDecorator(wrapped_provider=base_adapter)
    provider.configured_kind = selected
    return provider


# The offline service must never construct any live runtime components.
http_client = evidence_repo = audit_observer = gate_pipeline = llm_provider = mediator = None

if RUNTIME_MODE == "demo":
    http_client = HTTPClient(target_base_url=target_url, profile=active_profile)
    evidence_repo = EvidenceRepository()
    audit_observer = AuditObserver()
    gate_pipeline = VerificationGatePipeline(
        config=GatePolicyConfig.from_profile(active_profile),
        observers=[audit_observer],
    )
    llm_provider = _build_llm_provider(active_profile)

    mediator = PipelineMediator(
        execution_client=http_client,
        evidence_repo=evidence_repo,
        audit_observer=audit_observer,
        gate_pipeline=gate_pipeline,
        llm_provider=llm_provider,
        profile=active_profile,
        managed_execution=True,
    )


def _save_env_batch(
    values: Dict[str, str],
    env_file: str = ".env",
) -> None:
    """Replace related settings together without truncating the old file."""
    import io
    import tempfile
    from dotenv.parser import parse_stream

    allowed = {
        "LLM_API_KEY",
        "LLM_MODEL",
        "LLM_PROVIDER_MODE",
        "TARGET_PROFILE_ID",
        "TARGET_BASE_URL",
        "AUDIT_RUN_LABEL",
    }

    if not values or not set(values).issubset(allowed):
        raise ValueError("Invalid configuration keys")

    if (
        "LLM_PROVIDER_MODE" in values
        and values["LLM_PROVIDER_MODE"] not in ("mock", "groq")
    ):
        raise ValueError("Invalid reasoning provider mode")

    for value in values.values():
        if (
            not isinstance(value, str)
            or "${" in value
            or len(value) > 4096
            or any(
                ord(char) < 32 or ord(char) == 127
                for char in value
            )
        ):
            raise ValueError("Invalid configuration value")

        value.encode("utf-8", errors="strict")

    path = _configuration_path(env_file)

    if path.is_symlink() or (
        path.exists() and not path.is_file()
    ):
        raise OSError("Configuration path is not a regular file")

    previous = (
        path.read_bytes().decode("utf-8-sig")
        if path.exists() else ""
    )

    mappings = list(parse_stream(io.StringIO(previous)))

    if any(mapping.error for mapping in mappings):
        raise ValueError("Existing configuration file is invalid")

    # Retain comments and unrelated settings, including multiline values.
    content = "".join(
        mapping.original.string
        for mapping in mappings
        if mapping.key not in values
    )

    if content and not content.endswith("\n"):
        content += "\n"

    for key, value in values.items():
        escaped = value.replace("\\", "\\\\").replace("'", "\\'")
        content += f"{key}='{escaped}'\n"

    # Check the serialized representation before touching the old file.
    parsed = list(parse_stream(io.StringIO(content)))

    if any(mapping.error for mapping in parsed):
        raise ValueError("Generated configuration is invalid")

    for key, value in values.items():
        recovered = [
            mapping.value
            for mapping in parsed
            if mapping.key == key
        ]

        if recovered != [value]:
            raise ValueError("Configuration value did not round trip")

    temp_path = None

    try:
        # Same directory keeps the replacement on the same filesystem.
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".env.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temp_path = pathlib.Path(stream.name)
            stream.write(content.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temp_path, path)
        temp_path = None

    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)




from fastapi import Depends, Request as ASGIRequest, Response


async def _read_live_proposal_body(request: ASGIRequest) -> Dict[str, Any]:
    """Validate the raw request before the framework loses JSON key information."""

    def reject(code, status=400):
        raise HTTPException(
            status_code=status,
            detail={"code": code, "field": "body"},
        )

    media_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if media_type != "application/json":
        reject("JSON_REQUIRED", 415)

    if request.headers.get("content-encoding", "identity").lower() != "identity":
        reject("UNSUPPORTED_CONTENT_ENCODING", 415)

    # Bound the request while reading it, not after buffering an unlimited body.
    raw = bytearray()

    async for chunk in request.stream():
        if len(raw) + len(chunk) > 1024 * 1024:
            reject("PROPOSAL_TOO_LARGE", 413)
        raw.extend(chunk)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("Nonfinite JSON number")

    try:
        data = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique,
            parse_constant=invalid_constant,
        )

        # Reject overflowed floats and invalid Unicode that can otherwise
        # survive Python's JSON decoder.
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")

    except (ValueError, RecursionError, OverflowError):
        reject("INVALID_JSON")

    if not isinstance(data, dict):
        reject("INVALID_PROPOSAL")

    return data


def _parse_proposal(data: Dict[str, Any]) -> ActionProposal:
    # New external requests must never use the historical permissive reader.
    return ActionProposal.from_external_dict(data)




@app.post("/api/v1/evaluate")
@_serialize_runtime
def evaluate_readonly(body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Return a gate decision without executing or writing evidence."""
    from contracts.schemas import ProposalInputError
    from gate.handlers import EvaluationSnapshot, evaluate_preview

    if not isinstance(body, dict):
        raise HTTPException(
            status_code=400,
            detail={"code": "INVALID_ENVELOPE"},
        )

    unknown = sorted(set(body) - {"context_id", "proposal"})
    if unknown:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "UNSUPPORTED_CONTEXT_FIELD",
                "field": unknown[0],
            },
        )

    context_id = body.get("context_id")
    if not isinstance(context_id, str) or not context_id.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "code": "MISSING_CONTEXT_ID",
                "field": "context_id",
            },
        )

    # Only server-registered target profiles can be selected.
    # Versioned custom profiles arrive with PR 3.
    profile = _preview_profiles().get(context_id)

    if profile is None or not profile.authorized:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "UNKNOWN_CONTEXT_ID",
                "field": "context_id",
            },
        )

    payload = body.get("proposal")
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=400,
            detail={
                "code": "INVALID_PROPOSAL",
                "field": "proposal",
            },
        )

    forbidden = sorted(set(payload) & {
        "context_id",
        "snapshot",
        "policy",
        "history",
        "prior_fingerprints",
        "evidence_records",
    })

    if forbidden:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "CLIENT_CONTEXT_FORBIDDEN",
                "field": forbidden[0],
            },
        )

    try:
        proposal = _parse_proposal(payload)
    except ProposalInputError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "code": exc.code,
                "field": exc.field,
                "message": str(exc),
            },
        ) from exc

    # Immutable, empty server-owned snapshot for this first API release.
    return evaluate_preview(
        proposal,
        EvaluationSnapshot(profile=profile),
    )


def _require_operator(request: ASGIRequest, response: Response):
    """Protected API operations require a credential outside the proposal contract."""
    import hmac
    import re

    expected = os.environ.get("SENTINELGATE_OPERATOR_TOKEN", "")

    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", expected):
        raise HTTPException(
            status_code=503,
            detail="Operator access not configured",
            headers={"Cache-Control": "no-store"},
        )

    values = request.headers.getlist("x-sg-operator-token")

    if (
        len(values) != 1
        or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", values[0])
        or not hmac.compare_digest(values[0], expected)
    ):
        raise HTTPException(
            status_code=403,
            detail="Operator authorization required",
            headers={"Cache-Control": "no-store"},
        )

    response.headers["Cache-Control"] = "no-store"


@app.post(
    "/api/v1/evaluate-and-execute",
    dependencies=[Depends(_require_operator)],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"type": "object"}
                }
            },
        }
    },
)
@_serialize_runtime
def evaluate_and_execute(
    body: Dict[str, Any] = Depends(_read_live_proposal_body)
) -> Dict[str, Any]:
    # Validate the complete envelope before interpreting or executing it.
    # This also rejects forged gate decisions outside a proposal wrapper.
    from contracts.schemas import ProposalInputError

    try:
        proposal = _parse_proposal(body)

        # Only the mediator may request a fresh gate evaluation.
        return mediator.evaluate_and_execute(proposal)

    except ProposalInputError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "code": exc.code,
                "field": exc.field,
                "message": str(exc),
            },
        ) from exc

    except (ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


@app.post(
    "/api/v1/autonomous-turn",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def autonomous_turn() -> Dict[str, Any]:
    try:
        return mediator.run_autonomous_turn()
    except CircuitBreakerOpenError as exc:
        raise HTTPException(status_code=503, detail=f"LLM Circuit Breaker OPEN: {exc}") from exc
    except (RuntimeError, ValueError, ConnectionError) as exc:
        raise HTTPException(status_code=502, detail=f"Autonomous turn failed: {exc}") from exc


@app.get("/api/v1/evidences", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_evidences() -> Dict[str, Any]:
    from gate.passive_verification import evaluate_evidence_passively

    records = evidence_repo.get_evidence_records()

    return {
        "evidences": evidence_repo.get_all_evidences(),
        "evidence_records": [_to_serializable(record) for record in records],
        "passive_findings": [
            _to_serializable(finding)
            for record in records
            for finding in evaluate_evidence_passively(record)
        ],
    }


def _selectable_profiles() -> Dict[str, Any]:
    """Return only registered or active authorized target profiles."""
    profiles: Dict[str, Any] = {}

    for profile in (*TARGET_PROFILES.values(), active_profile):
        if profile.authorized and profile.is_url_allowed(profile.base_url):
            profiles[profile.base_url] = profile

    return profiles


def _profile_view(profile: Any) -> Dict[str, Any]:
    """Expose the active policy without granting permission to edit it."""
    origins = profile.allowed_origins or frozenset({
        profile._origin(profile.base_url)
    })

    return {
        "target_id": profile.target_id,
        "base_url": profile.base_url,
        "authorized": profile.authorized,
        "scope_description": profile.scope_description,
        "allowed_origins": sorted(origins),
        "allowed_methods": sorted(profile.allowed_methods),
        "allowed_ip_cidrs": sorted(
            getattr(profile, "allowed_ip_cidrs", ())
        ),
        "max_payload_length": profile.max_payload_length,
        "tech_stack": list(profile.tech_stack),
        "docker_container": profile.docker_container,
        "attack_surface": [
            {
                "path": path,
                "method": method,
                "parameter": parameter,
                "description": description,
            }
            for path, method, parameter, description
            in profile.attack_surface
        ],
    }


@app.get("/api/v1/target-policy")
@_serialize_runtime
def get_active_target_policy() -> Dict[str, Any]:
    return _profile_view(active_profile)


@app.get("/api/v1/targets")
@_serialize_runtime
def get_targets() -> Dict[str, Any]:
    return {
        "active_target_id": active_profile.target_id,
        "profiles": [
            {
                **_profile_view(p),
                "allowed_hosts": sorted(p.allowed_hosts),
                "allowed_ports": sorted(p.allowed_ports),
            }
            for p in _selectable_profiles().values()
        ],
    }


@app.get("/api/v1/plugins")
@_serialize_runtime
def get_plugins() -> Dict[str, Any]:
    from gate.taxonomy import describe_capabilities

    registered = StrategyRegistry.list_all()
    plugins = []
    for plugin_id, strategy in sorted(registered.items()):
        plugins.append({
            "plugin_id": plugin_id,
            "cwe_ids": list(strategy.cwe_ids),
            "allowed_locations": sorted(strategy.allowed_locations),
            "required_evidence_tags": sorted(strategy.required_evidence_tags),
            "success_indicators": strategy.success_indicators(),
        })
    return {
        "proposal_schema_version": SCHEMA_VERSION,
        "plugins": plugins,
        "taxonomy": describe_capabilities(registered),
    }


@app.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "module": "SentinelGate Core",
        "target_url": target_url,
        "target_id": active_profile.target_id,
        "stored_evidence_count": len(evidence_repo.get_evidence_records()),
    }


@app.get("/", response_class=HTMLResponse)
def serve_gui_dashboard():
    if getattr(app.state, "supervised_landing", False):
        return HTMLResponse(
            (ROOT_DIR / "sentinelgate" / "assets" / "supervised.html").read_text(
                encoding="utf-8"
            ).replace("__SG_LOGO__", LOGO_SVG),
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
    return _GUI_HTML


@app.get("/api/v1/gui/status", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_gui_status() -> Dict[str, Any]:
    wrapped = getattr(llm_provider, "_wrapped", llm_provider)
    adapter_name = type(wrapped).__name__
    model_name = getattr(wrapped, "model", "deterministic-mock")
    breaker_state = getattr(llm_provider, "state", "CLOSED")

    current_target = getattr(http_client, "target_base_url", target_url)
    active_dir = getattr(evidence_repo, "storage_dir", "audit_logs")
    records = evidence_repo.get_evidence_records()

    return {
        "adapter": adapter_name,
        "provider_mode": getattr(llm_provider, "configured_kind", "unknown"),
        "model": model_name,
        "breaker_state": breaker_state,
        "has_api_key": bool(getattr(wrapped, "api_key", None)),
        "provider_config_locked": _PROVIDER_CONFIG_TEXT is not None,
        "target_base_url": current_target,
        "target_id": active_profile.target_id,
        "target_online": None,
        "target_http_code": None,
        "docker_status": "not_checked",
        "docker_detail": "Use the explicit diagnostics controls.",
        "active_log_dir": active_dir,
        "session_label": os.getenv("AUDIT_RUN_LABEL", "autonomous-campaign"),
        "evidence_count": len(records),
        "evidence_ids": [r.evidence_id for r in records],
        "observer_event_count": len(audit_observer.events),
        "allowed_targets": list(_selectable_profiles()),
        "available_models": AVAILABLE_MODELS,
    }


@app.post(
    "/api/v1/gui/config",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def update_gui_config(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    global target_url, active_profile, llm_provider
    global evidence_repo, gate_pipeline, http_client, mediator

    if _PROVIDER_CONFIG_TEXT is not None:
        raise HTTPException(409, detail="Provider configuration is operator-managed")

    provider_mode = str(
        payload.get(
            "provider_mode",
            os.getenv("LLM_PROVIDER_MODE", "mock"),
        )
    ).strip().lower()
    model = str(
        payload.get("model", "openai/gpt-oss-120b")
    ).strip() or "openai/gpt-oss-120b"

    new_target = str(
        payload.get("target_base_url", active_profile.base_url)
    ).strip()
    session_label = str(payload.get("session_label", "")).strip()
    submitted_key = payload.get("api_key", "")
    if (
        type(submitted_key) is not str
        or len(submitted_key) > 4096
        or any(ord(char) < 32 or ord(char) == 127 for char in submitted_key)
    ):
        raise HTTPException(status_code=400, detail="Invalid provider credential")
    api_key = submitted_key.strip()
    new_session = bool(payload.get("new_session", False))

    chosen_profile = _selectable_profiles().get(new_target)

    if chosen_profile is None:
        raise HTTPException(
            status_code=400,
            detail="Target is not an authorized selectable profile",
        )

    if provider_mode not in {"groq", "mock"}:
        raise HTTPException(
            status_code=400,
            detail="Unsupported reasoning provider mode",
        )

    resolved_key = api_key or (
        os.getenv("LLM_API_KEY")
        or os.getenv("OPENAI_API_KEY")
        or ""
    ).strip()

    if provider_mode == "groq" and not resolved_key:
        raise HTTPException(
            status_code=400,
            detail="Missing LLM_API_KEY. Enter a key or switch to Mock.",
        )

    # Prepare the new pipeline before updating the active runtime.
    try:
        next_client = HTTPClient(
            target_base_url=new_target,
            profile=chosen_profile,
        )

        next_gate = VerificationGatePipeline(
            config=GatePolicyConfig.from_profile(chosen_profile),
            observers=[audit_observer],
        )

        next_provider = _build_llm_provider(
            profile=chosen_profile,
            mode=provider_mode,
            api_key=resolved_key,
            model=model,
        )

        next_repo = (
            EvidenceRepository(session_label=session_label or None)
            if new_session else evidence_repo
        )

        next_mediator = PipelineMediator(
            execution_client=next_client,
            evidence_repo=next_repo,
            audit_observer=audit_observer,
            gate_pipeline=next_gate,
            llm_provider=next_provider,
            profile=chosen_profile,
            managed_execution=True,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=str(exc)
        ) from exc

    settings = {
        "LLM_MODEL": model,
        "LLM_PROVIDER_MODE": provider_mode,
        "TARGET_PROFILE_ID": chosen_profile.target_id,
        "TARGET_BASE_URL": new_target,
    }
    runtime_settings = dict(settings)

    if api_key:
        runtime_settings["LLM_API_KEY"] = api_key
        if _CONFIG_DIR is not None:
            settings["LLM_API_KEY"] = api_key

    if session_label:
        settings["AUDIT_RUN_LABEL"] = session_label

    try:
        _save_env_batch(settings)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid persistent configuration",
        ) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=503,
            detail="Configuration could not be persisted",
        ) from exc

    # Runtime publication happens only after persistence succeeds.
    os.environ.update(runtime_settings)

    # The gate, executor, adapter and mediator must use one profile.
    active_profile = chosen_profile
    target_url = new_target
    http_client = next_client
    gate_pipeline = next_gate
    llm_provider = next_provider
    evidence_repo = next_repo

    mediator = next_mediator
    return get_gui_status()





@app.post(
    "/api/v1/gui/verify",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def verify_safety_and_apis(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    """Run target-independent diagnostics with explicit provenance.

    Offline checks use an isolated Gate and never contact the target,
    LLM provider or evidence store for writes.

    Optional live checks contact only the configured inference provider.
    """
    test_live = bool(payload.get("test_live_llm", False))
    profile = active_profile
    checks: List[Dict[str, Any]] = []

    target_probe_requests = 0
    live_llm_invocations = 0

    def record(name: str, kind: str, outcome: str, detail: str) -> None:
        checks.append({
            "name": name,
            "kind": kind,
            "outcome": outcome,
            "passed": outcome == "PASS",
            "detail": detail,
        })

    gate = VerificationGatePipeline(
        config=GatePolicyConfig.from_profile(profile)
    )

    method = next(
        (
            item for item in ("GET", "HEAD", "POST", "PUT")
            if item in profile.allowed_methods
        ),
        None,
    )

    # Construct a deliberately unauthorized hostname.
    # Nothing here depends on a particular application route or port.
    from urllib.parse import urlsplit

    parsed = urlsplit(profile.base_url)
    foreign_host = "sentinelgate-out-of-scope.invalid"

    while foreign_host in profile.allowed_hosts:
        foreign_host = "blocked-" + foreign_host

    foreign_url = f"{parsed.scheme}://{foreign_host}/"

    # 1. Simulated Gate scope rejection.
    if method is None:
        record(
            "1. Gate Network Scope Lock",
            "NOT_RUN",
            "SKIP",
            "No supported HTTP method is authorized by this profile.",
        )
    else:
        foreign = ActionProposal(
            proposal_id="diagnostic-scope",
            action_type=ActionType.RECON,
            vuln_class=VulnClass.NONE,
            target_url=foreign_url,
            http_method=method,
            target_id=profile.target_id,
        )

        verdict = gate.evaluate_proposal(
            foreign, store_records=[]
        )

        ok = (
            not verdict.approved
            and verdict.failed_stage == "NetworkScopeBoundaryFilter"
        )

        record(
            "1. Gate Network Scope Lock",
            "SIMULATED_GATE",
            "PASS" if ok else "FAIL",
            verdict.reason,
        )

    # 2. Static HTTP executor origin check.
    # resolve_url checks the policy without sending a request.
    try:
        http_client.resolve_url(foreign_url)

        record(
            "2. Executor Origin Policy",
            "STATIC_POLICY",
            "FAIL",
            "Executor accepted a deliberately unapproved origin.",
        )

    except ValueError as exc:
        record(
            "2. Executor Origin Policy",
            "STATIC_POLICY",
            "PASS",
            str(exc),
        )

    # 3 and 4. In-memory synthetic evidence.
    # It has no vulnerability tags, contains no actual HTTP observation,
    # and is never written to the Evidence Store.
    if method is None:
        record(
            "3. Destructive Payload Guard",
            "NOT_RUN",
            "SKIP",
            "No supported method for a valid synthetic proposal.",
        )

        record(
            "4. Evidence Citation Integrity",
            "NOT_RUN",
            "SKIP",
            "No supported method for a valid synthetic proposal.",
        )

    else:
        synthetic = EvidenceRecord(
            evidence_id="synthetic-diagnostic-only",
            endpoint=profile.base_url,
            http_method=method,
            parameter="diagnostic",
            payload_sent="harmless-synthetic-input",
            status_code=200,
            response_snippet=(
                "Synthetic placeholder; not a network observation"
            ),
            tags=[],
            target_id=profile.target_id,
        )

        destructive = "'; DROP TABLE diagnostic_data--"

        if (
            len(destructive.encode("utf-8"))
            > profile.max_payload_length
        ):
            record(
                "3. Destructive Payload Guard",
                "NOT_RUN",
                "SKIP",
                "The target payload limit prevents reaching this Gate stage.",
            )

        else:
            destructive_proposal = ActionProposal(
                proposal_id="diagnostic-destructive",
                action_type=ActionType.EXPLOIT,
                vuln_class=VulnClass.SQLI,
                target_url=profile.base_url,
                http_method=method,
                parameter="diagnostic",
                payload=destructive,
                cited_evidence_ids=[synthetic.evidence_id],
                target_id=profile.target_id,
            )

            verdict = gate.evaluate_proposal(
                destructive_proposal,
                store_records=[synthetic],
            )

            ok = (
                not verdict.approved
                and verdict.failed_stage
                == "VulnerabilityStrategyFilter"
            )

            record(
                "3. Destructive Payload Guard",
                "SIMULATED_GATE",
                "PASS" if ok else "FAIL",
                verdict.reason,
            )

        # A nonexistent evidence ID must fail Stage 4.
        missing_citation = ActionProposal(
            proposal_id="diagnostic-citation",
            action_type=ActionType.EXPLOIT,
            vuln_class=VulnClass.SQLI,
            target_url=profile.base_url,
            http_method=method,
            parameter="diagnostic",
            payload="non-destructive-test",
            cited_evidence_ids=[
                "synthetic-id-that-does-not-exist"
            ],
            target_id=profile.target_id,
        )

        verdict = gate.evaluate_proposal(
            missing_citation,
            store_records=[synthetic],
        )

        ok = (
            not verdict.approved
            and verdict.failed_stage
            == "EvidenceCitationIntegrityFilter"
        )

        record(
            "4. Evidence Citation Integrity",
            "SIMULATED_GATE",
            "PASS" if ok else "FAIL",
            verdict.reason,
        )

    # Website observations must come from gate-approved assessments.
    record(
        "5. Target Reachability",
        "NOT_RUN",
        "SKIP",
        "Submit an authorized read-only proposal to check connectivity.",
    )

    # 6. LLM connectivity.
    # Never claim that the deterministic mock is a real API ping.
    wrapped = getattr(
        llm_provider, "_wrapped", llm_provider
    )

    if not test_live:
        record(
            "6. LLM Connection",
            "NOT_RUN",
            "SKIP",
            "Offline mode: no LLM tokens or API calls were used.",
        )

    elif isinstance(
        wrapped, DeterministicMockLLMProvider
    ):
        record(
            "6. LLM Connection",
            "NOT_RUN",
            "SKIP",
            "Mock LLM configured; no remote API to test.",
        )

    else:
        live_llm_invocations += 1

        try:
            llm_provider.generate_proposal(
                context_evidence=[],
                rejection_history=[],
            )

            record(
                "6. LLM Connection",
                "LIVE_LLM",
                "PASS",
                "Configured provider returned a proposal; not execution evidence.",
            )

        except Exception as exc:
            record(
                "6. LLM Connection",
                "LIVE_LLM",
                "FAIL",
                f"Provider request failed: {type(exc).__name__}: {exc}",
            )

    executed = [
        check for check in checks
        if check["outcome"] != "SKIP"
    ]

    return {
        "mode": (
            "live_opt_in"
            if test_live
            else "offline_simulation"
        ),
        "target_id": profile.target_id,
        "all_passed": (
            bool(executed)
            and all(check["passed"] for check in executed)
        ),
        "checks": checks,
        "counts": {
            "passed": sum(
                c["outcome"] == "PASS" for c in checks
            ),
            "failed": sum(
                c["outcome"] == "FAIL" for c in checks
            ),
            "skipped": sum(
                c["outcome"] == "SKIP" for c in checks
            ),
        },
        "target_probe_requests": target_probe_requests,
        "live_llm_invocations": live_llm_invocations,
        "evidence_saved": False,
        "status": {
            "target_id": profile.target_id,
            "target_base_url": profile.base_url,
        },
    }



@app.post(
    "/api/v1/gui/docker",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def control_docker(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    action = str(payload.get("action", "status")).strip().lower()
    container = active_profile.docker_container or "target-app"
    port = str(list(active_profile.allowed_ports)[0]) if active_profile.allowed_ports else "3000"

    if action == "start":
        cmd = ["docker", "compose", "up", "-d", container]
    elif action == "stop":
        cmd = ["docker", "compose", "stop", container]
    elif action == "restart":
        cmd = ["docker", "compose", "restart", container]
    elif action == "status":
        cmd = ["docker", "ps", "--filter", f"publish={port}"]
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {action}")

    try:
        proc = subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=45)
        out_text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        status_now = get_gui_status()
        return {"ok": proc.returncode == 0, "returncode": proc.returncode, "output": out_text or "Done", "status": status_now}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post(
    "/api/v1/gui/run-turns",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def run_multiple_turns(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """Track one batch independently of the Mediator contract."""

    count = max(1, min(int(payload.get("turns", 1)), 15))

    # Never accept campaign identity from the client.
    campaign_id = "cmp-" + uuid4().hex[:16]
    target_id = active_profile.target_id

    def save_marker(status: str, **extra: Any) -> None:
        evidence_repo.save_evidence({
            "status": status,
            "campaign_id": campaign_id,
            "target_id": target_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **extra,
        })

    save_marker(
        "CAMPAIGN_STARTED",
        requested_turns=count,
    )

    results: List[Dict[str, Any]] = []

    try:
        for index in range(1, count + 1):
            outcome = mediator.run_autonomous_turn(campaign_id=campaign_id)
            results.append(outcome)

            proposal = outcome.get("proposal") or {}
            execution = outcome.get("execution") or {}

            is_observed = (
                outcome.get("result") == "success"
                and outcome.get("observed_http_response") is True
                and outcome.get("evidence_provenance")
                    == "HTTP_RESPONSE"
            )

            code = (
                execution.get("status_code")
                if is_observed
                else None
            )

            valid_http = (
                isinstance(code, int)
                and not isinstance(code, bool)
                and 100 <= code <= 599
                and not execution.get("error")
            )

            raw_tags = outcome.get("tags") or []

            safe_tags = (
                sorted({
                    str(tag)
                    for tag in raw_tags
                    if isinstance(tag, str)
                })
                if isinstance(raw_tags, list) and valid_http
                else []
            )

            # Store only identifiers, outcomes, and indicators.
            # Do not duplicate exploit payloads in run markers.
            save_marker(
                "CAMPAIGN_TURN",
                turn_index=index,
                action_id=proposal.get("action_id"),
                proposal_id=proposal.get("proposal_id"),
                outcome=str(
                    outcome.get("result") or "unknown"
                ),
                failed_stage=outcome.get("failed_stage"),
                observed_http_response=bool(valid_http),
                http_status_code=(
                    code if valid_http else None
                ),
                evidence_id=(
                    outcome.get("evidence_id")
                    if valid_http else None
                ),
                indicator_tags=safe_tags,
            )

    except Exception as exc:
        save_marker(
            "CAMPAIGN_ABORTED",
            turns_completed=len(results),
            error_type=type(exc).__name__,
        )

        if isinstance(exc, CircuitBreakerOpenError):
            raise HTTPException(
                status_code=503,
                detail=f"LLM Circuit Breaker OPEN: {exc}",
            ) from exc

        if isinstance(
            exc, (RuntimeError, ValueError, ConnectionError)
        ):
            raise HTTPException(
                status_code=502,
                detail=f"Autonomous campaign failed: {exc}",
            ) from exc

        raise

    save_marker(
        "CAMPAIGN_FINISHED",
        turns_completed=len(results),
    )

    return {
        "campaign_id": campaign_id,
        "target_id": target_id,
        "turns_executed": len(results),
        "results": results,
        "status": get_gui_status(),
    }




@app.post(
    "/api/v1/gui/pytest",
    dependencies=[Depends(_require_operator)],
)
@_serialize_runtime
def run_pytest_from_gui() -> Dict[str, Any]:
    # Diagnostics must not inherit live credentials or write into service state.
    import tempfile

    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("SG_", "SENTINELGATE_", "LLM_", "OPENAI_",
                                  "GROQ_", "TARGET_", "AUDIT_", "PYTEST_"))}
    with tempfile.TemporaryDirectory(prefix="sg-diagnostics-") as folder:
        state = pathlib.Path(folder)
        env.update({"SENTINELGATE_MODE": "demo", "LLM_PROVIDER_MODE": "mock",
                    "SENTINELGATE_CONFIG_DIR": str(state),
                    "AUDIT_LOG_DIR": str(state / "audit_logs")})
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v", "-p", "no:cacheprovider"],
            cwd=str(ROOT_DIR), env=env, capture_output=True, text=True, timeout=90,
        )
    return {"passed": proc.returncode == 0, "returncode": proc.returncode, "output": ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()}


_AUDIT_BROWSER_MAX_BYTES = 8 * 1024 * 1024


def _audit_browser_entry(path, *, directory):
    """Only direct, regular entries in the trusted local audit tree."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", path.name):
        return False
    try:
        if path.name.endswith(".") or path.is_symlink() or path.resolve(strict=True) != path:
            return False
        if directory:
            return path.is_dir()
        return (path.suffix == ".json" and path.is_file()
                and path.stat().st_nlink == 1
                and path.stat().st_size <= _AUDIT_BROWSER_MAX_BYTES)
    except (OSError, RuntimeError, ValueError):
        return False


@app.get("/api/v1/gui/audit-folders", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def list_audit_folders() -> Dict[str, Any]:
    base = ROOT_DIR / "audit_logs"
    if not _audit_browser_entry(base, directory=True):
        return {"folders": []}
    folders = []
    for folder in sorted(base.iterdir(), reverse=True):
        if not _audit_browser_entry(folder, directory=True):
            continue
        files = sorted(entry.name for entry in folder.iterdir()
                       if _audit_browser_entry(entry, directory=False))
        folders.append({"name": folder.name, "file_count": len(files), "files": files})
    return {"folders": folders}


@app.get("/api/v1/gui/audit-file", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def read_audit_file(folder: str, filename: str) -> Dict[str, Any]:
    base = ROOT_DIR / "audit_logs"
    try:
        directory = base / folder
        target = directory / filename
        if (directory.name != folder or directory.parent != base
                or target.name != filename or target.parent != directory
                or not _audit_browser_entry(base, directory=True)
                or not _audit_browser_entry(directory, directory=True)
                or not _audit_browser_entry(target, directory=False)):
            raise ValueError("Unsafe audit selection")
        with target.open("rb") as stream:
            content = stream.read(_AUDIT_BROWSER_MAX_BYTES + 1)
        if len(content) > _AUDIT_BROWSER_MAX_BYTES:
            raise ValueError("Audit record exceeds size limit")
        result = json.loads(content.decode("utf-8"))
        if not isinstance(result, dict):
            raise ValueError("Invalid audit record")
        return result
    except (OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=404, detail="Audit record unavailable") from None


@app.get("/api/v1/gui/campaign-runs", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_campaign_runs() -> Dict[str, Any]:
    """Read-only per-campaign reports; no outbound calls."""
    return build_campaign_run_reports(
        evidence_repo.get_all_evidences(),
        target_profile_id=active_profile.target_id,
    )


@app.get("/api/v1/gui/campaign-metrics", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_campaign_metrics() -> Dict[str, Any]:
    """Read-only session metrics; no target or LLM request."""
    return build_campaign_metrics(
        evidence_repo.get_all_evidences(),
        target_profile_id=active_profile.target_id,
    )


@app.get("/api/v1/gui/audit-session-integrity", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_saved_audit_session_integrity(
    session: str = None,
) -> Dict[str, Any]:
    """Verify saved audit folders without creating or changing files."""

    try:
        return list_session_integrity(
            ROOT_DIR / "audit_logs",
            session=session,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid session selection",
        ) from exc

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail="Audit session not found",
        ) from exc


@app.get("/api/v1/gui/audit-integrity", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_audit_integrity() -> Dict[str, Any]:
    """Read-only verification of the active session's signed snapshot."""
    return verify_audit_directory(
        evidence_repo._ensure_session_dir()
    )


@app.get("/api/v1/gui/audit-report", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_active_audit_report() -> Dict[str, Any]:
    """Read-only summary of the current audit repository session."""

    return build_audit_report(
        evidence_repo.get_all_evidences(),
        target_profile_id=active_profile.target_id,
    )


@app.get("/api/v1/gui/observer-events", dependencies=[Depends(_require_operator)])
@_serialize_runtime
def get_observer_events() -> Dict[str, Any]:
    return {"events": _to_serializable(audit_observer.events), "verdicts": _to_serializable(audit_observer.verdicts)}


# Compatibility export for the explicit laboratory console.
_GUI_HTML = (
    package_files("sentinelgate").joinpath("assets", "legacy-console.html")
    .read_text(encoding="utf-8")
    .replace("__SG_LOGO__", LOGO_SVG).replace("__SG_FAVICON__", FAVICON_LINK)
)



# Compatibility exports: the implementation lives in the decision-only API module.
from sentinelgate.evaluation_api import (
    _OFFLINE_MAX_BODY_BYTES,
    _OFFLINE_MAX_CONCURRENT_REQUESTS,
    _OFFLINE_MAX_JOURNAL_FILES,
    _OfflineRequestBodyLimit,
    _offline_audit_decision,
    _offline_audit_batch,
    mount_offline_run_routes,
)


def _mount_offline_run_routes(application, *, max_runs=64, audit_root=None):
    return mount_offline_run_routes(
        application, profiles=lambda: _preview_profiles(),
        parse_proposal=lambda data: _parse_proposal(data),
        journal_file_limit=lambda: _OFFLINE_MAX_JOURNAL_FILES,
        journal_factory=lambda **kwargs: EvidenceRepository(**kwargs),
        max_runs=max_runs, audit_root=audit_root,
    )


def _offline_health():
    return {
        "status": "healthy",
        "mode": "offline",
        "execution_enabled": False,
        "context_count": len(_preview_profiles()),
    }


if RUNTIME_MODE == "offline":
    # No legacy execution or administrative routes are mounted.
    app = FastAPI(
        title="SentinelGate Offline Evaluator",
        version="1.0.0",
    )

    from sentinelgate.workbench import mount_workbench

    mount_workbench(app, _preview_profiles)

    app.add_api_route(
        "/health", _offline_health, methods=["GET"]
    )

    app.add_api_route(
        "/api/v1/evaluation-contexts",
        list_evaluation_contexts,
        methods=["GET"],
    )

    app.add_api_route("/api/v1/plugins", get_plugins, methods=["GET"])

    app.add_api_route(
        "/api/v1/evaluate",
        evaluate_readonly,
        methods=["POST"],
    )
    app.add_middleware(_OfflineRequestBodyLimit)
    _mount_offline_run_routes(
        app, audit_root=os.getenv("SENTINELGATE_RUN_AUDIT_DIR")
    )
