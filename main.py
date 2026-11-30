import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime, timezone
from uuid import uuid4
from typing import Any, Dict, List

from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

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
def serve_gui_dashboard() -> str:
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
    api_key = str(payload.get("api_key", "")).strip()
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

    if api_key:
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
    os.environ.update(settings)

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
    # Nothing here depends on a Juice Shop route or port.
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


_GUI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelGate Control Console</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #151c28;
      --surface-alt: #0f1520;
      --border: #2a3444;
      --border-subtle: #1e2736;
      --text: #f0f6fc;
      --muted: #94a3b8;
      --primary: #2563eb;
      --primary-hover: #3b82f6;
      --code-bg: #070a10;
      --code-text: #e2e8f0;
      --code-inline: #7dd3fc;
      --ok-text: #4ade80;
      --ok-bg: rgba(34, 197, 94, 0.16);
      --ok-border: rgba(34, 197, 94, 0.45);
      --err-text: #f87171;
      --err-bg: rgba(239, 68, 68, 0.16);
      --err-border: rgba(239, 68, 68, 0.45);
      --tooltip-bg: #020617;
      --tooltip-text: #f8fafc;
      --mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    }

    body.light-theme {
      --bg: #eef2f6;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --border: #cbd5e1;
      --border-subtle: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --primary: #1d4ed8;
      --primary-hover: #2563eb;
      --code-bg: #f1f5f9;
      --code-text: #0f172a;
      --code-inline: #0369a1;
      --ok-text: #15803d;
      --ok-bg: rgba(22, 163, 74, 0.12);
      --ok-border: rgba(22, 163, 74, 0.4);
      --err-text: #b91c1c;
      --err-bg: rgba(220, 38, 38, 0.12);
      --err-border: rgba(220, 38, 38, 0.4);
      --tooltip-bg: #0f172a;
      --tooltip-text: #f8fafc;
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 15px;
      line-height: 1.55;
      padding: 24px 32px;
      transition: background 0.15s ease, color 0.15s ease;
    }
    h1, h2, h3, h4 { margin: 0; font-weight: 600; letter-spacing: -0.01em; }
    code { font-family: var(--mono); font-size: 13px; color: var(--code-inline); }

    /* Top Navigation & Status Bar */
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 18px 24px;
      border-radius: 10px;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 16px;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
    }
    .brand-title { font-size: 21px; font-weight: 700; color: var(--text); }
    .subtitle { color: var(--muted); font-size: 13px; margin-top: 5px; font-family: var(--mono); }
    .toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }

    /* Status Badges */
    .badge-wrap { display: inline-flex; align-items: center; gap: 4px; }
    .badge {
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 13px;
      font-weight: 600;
      border: 1px solid var(--border);
      display: inline-flex;
      align-items: center;
      gap: 7px;
      background: var(--surface-alt);
      color: var(--muted);
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--muted); }
    .badge.ok { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
    .badge.ok .dot { background: var(--ok-text); }
    .badge.err { background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }
    .badge.err .dot { background: var(--err-text); }

    /* Main Grid Layout */
    html, body {
      max-width: 100%;
      overflow-x: hidden;
    }
    .layout {
      display: grid;
      grid-template-columns: 440px minmax(0, 1fr);
      gap: 22px;
      align-items: start;
      width: 100%;
    }
    .layout > div, .row-2 > div, .card, .turn-card {
      min-width: 0;
      max-width: 100%;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    @media (max-width: 1220px) { .layout { grid-template-columns: minmax(0, 1fr); } }

    /* Cards & Distinct Colored Section Numbers */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left-width: 5px;
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 20px;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.06);
    }
    .card.c1 { border-left-color: #3b82f6; }
    .card.c2 { border-left-color: #10b981; }
    .card.c3 { border-left-color: #06b6d4; }
    .card.c4 { border-left-color: #8b5cf6; }
    .card.c5 { border-left-color: #f59e0b; }
    .card.c6 { border-left-color: #f43f5e; }
    .card.c7 { border-left-color: #6366f1; }

    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 12px;
      margin-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
      gap: 10px;
      flex-wrap: wrap;
    }
    .card-title-group { display: flex; align-items: center; gap: 10px; }
    .section-num {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: #ffffff;
      padding: 3px 9px;
      border-radius: 6px;
      letter-spacing: 0.03em;
    }
    .section-num.s1 { background: #2563eb; }
    .section-num.s2 { background: #059669; }
    .section-num.s3 { background: #0891b2; }
    .section-num.s4 { background: #7c3aed; }
    .section-num.s5 { background: #d97706; }
    .section-num.s6 { background: #e11d48; }
    .section-num.s7 { background: #4f46e5; }

    .card h3 { font-size: 17px; color: var(--text); }

    /* Form Labels & Inputs */
    .label-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 14px 0 6px;
      font-size: 13.5px;
      color: var(--text);
      font-weight: 600;
    }
    input, select, textarea {
      width: 100%;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      font-size: 14px;
      font-family: var(--sans);
      outline: none;
    }
    input:focus, select:focus, textarea:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.2);
    }
    .row-2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; }

    /* Buttons */
    .btn-row { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; align-items: center; }
    button {
      cursor: pointer;
      padding: 9px 15px;
      border-radius: 6px;
      border: 1px solid rgba(255, 255, 255, 0.12);
      font-weight: 600;
      font-size: 13.5px;
      background: var(--primary);
      color: #ffffff;
      transition: background 0.12s ease, transform 0.08s ease;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    button:hover { background: var(--primary-hover); }
    button.secondary {
      background: var(--surface-alt);
      color: var(--text);
      border-color: var(--border);
    }
    button.secondary:hover { background: var(--border-subtle); }
    button.success { background: #16a34a; color: #ffffff; }
    button.success:hover { background: #15803d; }
    button.danger { background: #dc2626; color: #ffffff; }
    button.danger:hover { background: #b91c1c; }
    button.ghost {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 5px 11px;
      font-size: 12.5px;
    }
    button.ghost:hover { color: var(--text); border-color: var(--text); background: var(--surface-alt); }

    /* (?) Tooltip Badge System */
    .info-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 1px 6px;
      border-radius: 5px;
      background: var(--surface-alt);
      color: var(--primary-hover);
      font-size: 12px;
      font-family: var(--mono);
      font-weight: 700;
      cursor: help;
      position: relative;
      border: 1px solid var(--border);
      user-select: none;
      flex-shrink: 0;
    }
    .info-icon:hover { background: var(--primary); color: #ffffff; border-color: var(--primary); }
    .info-icon:hover::after, .info-icon:focus::after {
      content: attr(data-tip);
      position: absolute;
      bottom: 135%;
      left: 50%;
      transform: translateX(-50%);
      width: 290px;
      background: var(--tooltip-bg);
      color: var(--tooltip-text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 12.5px;
      font-family: var(--sans);
      font-weight: 400;
      line-height: 1.45;
      z-index: 9999;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.55);
      pointer-events: none;
      text-align: left;
    }
    .inline-help {
      display: none;
      font-size: 13px;
      color: var(--muted);
      background: var(--surface-alt);
      border-left: 3px solid var(--primary);
      padding: 8px 12px;
      margin: 6px 0 10px 0;
      border-radius: 0 6px 6px 0;
    }
    body.show-all-help .inline-help { display: block; }

    /* Output Blocks & Turn Cards */
    pre {
      background: var(--code-bg);
      padding: 14px;
      border-radius: 8px;
      overflow-x: auto;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-word;
      max-width: 100%;
      font-size: 13px;
      font-family: var(--mono);
      border: 1px solid var(--border);
      max-height: 440px;
      color: var(--code-text);
      margin: 10px 0 0 0;
    }
    .turn-card {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 12px;
    }
    .filter-pill {
      display: inline-block;
      padding: 4px 9px;
      border-radius: 5px;
      font-size: 12px;
      font-family: var(--mono);
      font-weight: 600;
      margin-right: 6px;
      margin-top: 6px;
      border: 1px solid transparent;
      cursor: help;
    }
    .filter-pill.pass { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
    .filter-pill.fail { background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }

    .check-item {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      padding: 10px 12px;
      border-radius: 6px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      margin-bottom: 8px;
      font-size: 13.5px;
      gap: 12px;
    }
    .folder-box {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .folder-title {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: var(--text);
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border-subtle);
      margin-bottom: 6px;
    }
    .file-item {
      color: var(--primary-hover);
      cursor: pointer;
      font-size: 12.5px;
      font-family: var(--mono);
      padding: 4px 8px;
      border-radius: 5px;
      display: block;
      word-break: break-all;
    }
    .file-item:hover { background: rgba(37, 99, 235, 0.12); text-decoration: underline; }
    .tabs { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }

    /* Toast Notifications & Button Feedback States */
    .toast-container {
      position: fixed;
      top: 20px;
      right: 24px;
      z-index: 9999;
      display: flex;
      flex-direction: column;
      gap: 10px;
      max-width: 420px;
      pointer-events: none;
    }
    .toast-item {
      background-color: #0f172a !important;
      color: #f8fafc !important;
      opacity: 1 !important;
      backdrop-filter: none !important;
      border: 1px solid #334155;
      border-left: 5px solid var(--primary);
      padding: 14px 18px;
      border-radius: 10px;
      box-shadow: 0 14px 32px rgba(0, 0, 0, 0.85);
      font-size: 14px;
      font-weight: 600;
      line-height: 1.45;
      pointer-events: auto;
      animation: toastSlideIn 0.2s ease-out;
    }
    body.light-theme .toast-item {
      background-color: #ffffff !important;
      color: #0f172a !important;
      border: 1px solid #cbd5e1;
      box-shadow: 0 12px 28px rgba(15, 23, 42, 0.22);
    }
    .toast-item.ok { border-left-color: var(--ok-text); }
    .toast-item.err { border-left-color: var(--err-text); }
    .toast-item.warn { border-left-color: #f59e0b; }
    @keyframes toastSlideIn {
      from { opacity: 0; transform: translateY(-10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    button.btn-busy {
      opacity: 0.8;
      cursor: wait !important;
      pointer-events: none;
    }
    button.btn-done {
      background: var(--ok-text) !important;
      border-color: var(--ok-text) !important;
      color: #ffffff !important;
    }
    .action-confirm-box {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      display: none;
      border: 1px solid rgba(16, 185, 129, 0.4);
      background: rgba(16, 185, 129, 0.12);
      color: #34d399;
    }
    body.light-theme .action-confirm-box {
      color: #047857;
      background: rgba(16, 185, 129, 0.15);
    }
  </style>
</head>
<body>

  <!-- TOP STATUS BAR -->
  <div class="topbar">
    <div>
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="brand-title" data-i18n="appTitle">SentinelGate Control Console</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipAppTitle" data-tip="Closed-loop autonomous web security reasoning system protected by a deterministic 5-stage Verification Gate.">?</span>
      </div>
      <div id="statusSubtitle" class="subtitle">Initializing runtime status...</div>
    </div>

    <div class="toolbar">
      <span class="badge-wrap">
        <span id="badgeTarget" class="badge"><span class="dot"></span>Target</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeTarget" data-tip="Indicates whether the target application on localhost:3000 is reachable via HTTP.">?</span>
      </span>

      <span class="badge-wrap">
        <span id="badgeDocker" class="badge"><span class="dot"></span>Docker</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeDocker" data-tip="Live Docker container state detected via 'docker ps' (port 3000 / target-app / juice-shop) and 'docker compose ps'.">?</span>
      </span>

      <span class="badge-wrap">
        <span id="badgeLLM" class="badge"><span class="dot"></span>LLM</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeLLM" data-tip="Shows the active LLM Reasoning Adapter, selected model ID, and Circuit Breaker status (CLOSED = normal operation).">?</span>
      </span>

      <button class="secondary" id="themeBtn" onclick="toggleTheme()" data-i18n="btnTheme">Theme: Dark</button>
      <button class="secondary" id="langBtn" onclick="toggleLanguage()" data-i18n="btnLang">Lingua: IT</button>
      <button class="secondary" onclick="toggleAllHelp()" data-i18n="btnGuide">Show Field Guide</button>
      <button class="secondary" onclick="openSelectedTarget()" data-i18n="btnOpenTarget">Open Target App</button>
      <button class="danger" onclick="clearAllPageOutputs()" data-i18n="btnResetAll">Reset All Panels</button>
    </div>
  </div>

  <div style="margin:12px;padding:12px;border:1px solid var(--border);border-radius:8px;">
    <label for="operatorTokenInput">
      Operator access / Accesso operatore
    </label>
    <input type="password" id="operatorTokenInput"
           autocomplete="off" spellcheck="false"
           placeholder="Enter your operator token" />
    <button class="secondary"
            onclick="document.getElementById('operatorTokenInput').value = ''; window.location.reload()">
      Clear / Cancella
    </button>
    <div style="font-size:12px;margin-top:5px;">
      Required for execution, configuration and sensitive data. Enter the token, then Refresh.
      Richiesto per esecuzione, configurazione e dati sensibili. Inserire il token e aggiornare.
    </div>
  </div>

  <div class="layout">
    <!-- LEFT COLUMN -->
    <div>
      <!-- 01. CONFIGURATION -->
      <div class="card c1">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s1">01</span>
            <h3 data-i18n="sec1Title">Runtime &amp; LLM Configuration</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec1" data-tip="Configure the LLM reasoning adapter, model identifier, API key, target sandbox URL, and session subfolder label.">?</span>
          </div>
          <button class="ghost" onclick="refreshStatus()" data-i18n="btnSync">Sync</button>
        </div>
        <div class="inline-help" data-i18n="helpSec1">
          Controls the Reasoning Layer (ILLMProvider), the Execution Layer (HTTPClient base URL), and the EvidenceRepository session folder name.
        </div>

        <div class="label-row">
          <span data-i18n="lblProviderMode">Reasoning Provider Mode</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipProviderMode" data-tip="Live LLM API calls Groq/OpenAI over HTTPS. Offline Mock Provider generates target-dependent proposals without API tokens; vulnerability coverage depends on the selected profile.">?</span>
        </div>
        <select id="providerMode">
          <option value="groq" data-i18n="optLiveLlm">Live LLM API (Groq / OpenAI-Compatible)</option>
          <option value="mock" selected data-i18n="optMockLlm">Offline Deterministic Mock Provider</option>
          <option value="openai-compatible" disabled>Operator-managed OpenAI-compatible provider</option>
        </select>

        <div class="label-row">
          <span data-i18n="lblModelPreset">Model Preset</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipModelPreset" data-tip="Select a model preset or enter its exact identifier. Availability and usage limits depend on the provider.">?</span>
        </div>
        <select id="modelSelect" onchange="syncCustomModelInput()"></select>

        <div class="label-row">
          <span data-i18n="lblCustomModel">Active Model Identifier</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipCustomModel" data-tip="Exact model string passed to chat.completions.create() and persisted to LLM_MODEL in .env.">?</span>
        </div>
        <input type="text" id="customModelInput" placeholder="openai/gpt-oss-120b" />

        <div class="label-row">
          <span data-i18n="lblApiKey">API Key (.env LLM_API_KEY)</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipApiKey" data-tip="Groq (gsk_...) or OpenAI API key. Leave blank to retain the existing key stored in your local .env file.">?</span>
        </div>
        <input type="password" id="apiKeyInput" data-i18n-placeholder="phApiKey" placeholder="Leave blank to retain existing .env key" />

        <div class="label-row">
          <span data-i18n="lblTargetUrl">Authorized Target Profile (Exact-Origin Lock)</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipTargetUrl" data-tip="The active profile restricts the permitted origins, HTTP methods, and destination IPs.">?</span>
        </div>
        <select id="targetSelect"></select>
        <div class="inline-help" style="margin-top:12px;">
          <strong>Active authorized target policy</strong>
          <pre id="targetPolicyDetails" style="white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 monospace;margin-top:7px;">Loading server policy...</pre>
        </div>

        <div class="label-row">
          <span data-i18n="lblSessionLabel">Audit Session Subfolder Label</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipSessionLabel" data-tip="Custom identifier included in the audit_logs/ subfolder name for the active session.">?</span>
        </div>
        <input type="text" id="sessionLabel" placeholder="e.g. live_gpt_oss_120b" />

        <div class="btn-row">
          <button onclick="saveConfig(false)" data-i18n="btnApplyConfig">Apply Configuration</button>
          <button class="secondary" onclick="saveConfig(true)" data-i18n="btnNewSession">Apply &amp; Start New Session Folder</button>
        </div>
      </div>

      <!-- 02. SAFETY & API VERIFICATION -->
      <div class="card c2">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s2">02</span>
            <h3 data-i18n="sec2Title">Safety, Scope &amp; API Verification</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec2" data-tip="Runs local safety diagnostics and an optional provider check. Website observations require gate approval.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelVerifyBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('verify')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('verifyResults')" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec2">
          Verify Safety &amp; Scope runs locally with zero token usage. Verify All + LLM Ping performs a live dry-run request against the configured LLM API.
        </div>
        <div class="btn-row">
          <button class="success" onclick="runVerification(false)" data-i18n="btnVerifySafe">Verify Safety &amp; Scope</button>
          <button class="secondary" onclick="runVerification(true)" data-i18n="btnVerifyLlm">Verify All + LLM Ping</button>
        </div>
        <div id="verifyResults" style="margin-top:12px;"></div>
      </div>

      <!-- 03. DOCKER TARGET ORCHESTRATION -->
      <div class="card c3">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s3">03</span>
            <h3 data-i18n="sec3Title">Target Container Control (Docker)</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec3" data-tip="Manages the OWASP Juice Shop container on port 3000. Status detection checks both 'docker ps' and 'docker compose ps'.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelDockerBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('docker')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('dockerOutput', true)" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec3">
          Controls the local target-app container (bkimminich/juice-shop) bound to http://localhost:3000.
        </div>
        <div class="btn-row">
          <button class="success" onclick="dockerCmd('start')" data-i18n="btnDockerStart">Start Container</button>
          <button class="secondary" onclick="dockerCmd('restart')" data-i18n="btnDockerRestart">Restart</button>
          <button class="danger" onclick="dockerCmd('stop')" data-i18n="btnDockerStop">Stop</button>
          <button class="secondary" onclick="dockerCmd('status')" data-i18n="btnDockerStatus">Status</button>
        </div>
        <pre id="dockerOutput" style="display:none;"></pre>
      </div>

      <!-- 04. PYTEST VERIFICATION SUITE -->
      <div class="card c4">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s4">04</span>
            <h3 data-i18n="sec4Title">Automated Test Suite (Pytest)</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec4" data-tip="Runs 'py -m pytest -v' across all unit and integration tests locally with zero LLM API token usage.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelPytestBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('pytest')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('pytestOutput', true)" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec4">
          Executes all automated unit and integration tests across the test suite.
        </div>
        <div class="btn-row">
          <button class="secondary" onclick="runPytest()" data-i18n="btnRunPytest">Run Pytest Suite</button>
        </div>
        <pre id="pytestOutput" style="display:none;"></pre>
      </div>
    </div>

    <!-- RIGHT COLUMN -->
    <div>
      <!-- 05. AUTONOMOUS CAMPAIGN RUNNER -->
      <div class="card c5">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s5">05</span>
            <h3 data-i18n="sec5Title">Autonomous Closed-Loop Campaign</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec5" data-tip="Executes sequential closed-loop turns: LLM Proposal Generation -> 5-Stage Verification Gate -> HTTP Execution -> FindingTag Extraction & Evidence Persistence.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelTurnsBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('turns')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('turnsOutput')" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec5">
          5-Stage Verification Gate Pipeline: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.
        </div>
        <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;">
          <span style="font-size:14px;color:var(--text);font-weight:600;" data-i18n="lblTurnsCount">Turns to Execute:</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipTurnsCount" data-tip="Number of sequential closed-loop turns to run (between 1 and 15).">?</span>
          <input type="number" id="turnCount" value="1" min="1" max="15" style="width:85px;" />
          <button onclick="runAutonomousTurns()" data-i18n="btnRunTurns">Run Turn(s)</button>
          <button class="secondary" onclick="document.getElementById('turnCount').value=6;runAutonomousTurns();" data-i18n="btnRun6Turns">Run 6-Turn Campaign</button>
          <button class="success" onclick="document.getElementById('turnCount').value=10;runAutonomousTurns();" data-i18n="btnRun10Turns">Run 10-Turn Campaign</button>
          <button class="secondary" onclick="refreshAll()" data-i18n="btnRefresh">Refresh</button>
        </div>
        <div id="campaignSurfaceInfo" class="inline-help" style="margin-top:10px;">Loading target routes...</div>
        <div id="turnsOutput" style="margin-top:14px;"></div>
      </div>

      <!-- 06. MANUAL PROPOSAL & GATE TESTER -->
      <div class="card c6">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s6">06</span>
            <h3 data-i18n="sec6Title">Manual Proposal &amp; Gate Evaluator</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec6" data-tip="Submit a custom ActionProposal directly to the 5-stage Verification Gate to test specific endpoints, payloads, or rejection rules.">?</span>
          </div>
          <button class="ghost" onclick="resetManualForm()" data-i18n="btnResetForm">Reset Form</button>
        </div>
        <div class="inline-help" data-i18n="helpSec6">
          Use RECON for initial discovery without citations, or EXPLOIT with valid Evidence IDs (e.g. ev-001) to test Stage 4 and Stage 5 precondition checks.
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManActionType">Action Type</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManActionType" data-tip="RECON probes endpoints without requiring prior evidence citations. EXPLOIT requires citing existing EvidenceRecord IDs.">?</span>
            </div>
            <select id="manActionType">
              <option value="RECON" data-i18n="optRecon">RECON (Discovery Probe)</option>
              <option value="EXPLOIT" data-i18n="optExploit">EXPLOIT (Requires Cited Evidence)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManVulnClass">Vulnerability Class</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManVulnClass" data-tip="Selects the CWE strategy checked in Stage 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, or NONE for RECON).">?</span>
            </div>
            <select id="manVulnClass">
              <option value="NONE">NONE (RECON Default)</option>
              <option value="SQLI">SQLI (CWE-89 SQL Injection)</option>
              <option value="XSS">XSS (CWE-79 Cross-Site Scripting)</option>
              <option value="IDOR">IDOR (CWE-639 Broken Object Level Auth)</option>
              <option value="PATH_TRAVERSAL">PATH_TRAVERSAL (CWE-22 Path Traversal)</option>
              <option value="OPEN_REDIRECT">OPEN_REDIRECT (CWE-601 Open Redirect)</option>
            </select>
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManMethod">HTTP Method</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManMethod" data-tip="SyntacticSanityFilter allows GET, POST, PUT, HEAD, OPTIONS. DELETE is rejected at Stage 1.">?</span>
            </div>
            <select id="manMethod">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="DELETE">DELETE (Stage 1 Rejection Test)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManUrl">Target Endpoint URL</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManUrl" data-tip="Choose a route from the active profile or enter a URL. The Gate always enforces scope.">?</span>
            </div>
            <select id="manEndpointPreset" onchange="chooseManualEndpoint()" style="margin-bottom:7px;">
              <option value="">Loading target routes...</option>
            </select>
            <input type="text" id="manUrl" value="" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManParam">Parameter Name</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManParam" data-tip="Query or body parameter name (e.g. 'q' for search, 'to' for redirect, or empty for path endpoints).">?</span>
            </div>
            <input type="text" id="manParam" value="" />
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManPayload">Payload</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManPayload" data-tip="Test string injected into the parameter (e.g. apple' for RECON or ' OR 1=1-- for SQLI).">?</span>
            </div>
            <input type="text" id="manPayload" value="" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManCitations">Cited Evidence IDs (comma-separated)</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManCitations" data-tip="Required for EXPLOIT actions (e.g. ev-001). Leave empty for RECON.">?</span>
            </div>
            <input type="text" id="manCitations" placeholder="e.g. ev-001" />
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManNote">Reasoning Note</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManNote" data-tip="Rationale recorded in the audit log alongside the Gate verdict.">?</span>
            </div>
            <input type="text" id="manNote" value="Manual probe submitted via console" />
          </div>
        </div>

        <div class="btn-row">
          <button onclick="submitManualProposal()" data-i18n="btnEvalManual">Evaluate &amp; Execute Proposal</button>
          <button class="secondary" onclick="clearPanel('turnsOutput')" data-i18n="btnClearResult">Clear Result</button>
        </div>
      </div>

      <!-- 07. AUDIT LOGS & EVIDENCE INSPECTOR -->
      <div class="card c7">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s7">07</span>
            <h3 data-i18n="sec7Title">Audit Logs &amp; Evidence Store Inspector</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec7" data-tip="Browse session subfolders inside audit_logs/, inspect JSON records, or view in-memory EvidenceRecords and AuditObserver telemetry.">?</span>
          </div>
          <button class="ghost" onclick="clearInspector()" data-i18n="btnClearViewer">Clear Viewer</button>
        </div>
        <div class="inline-help" data-i18n="helpSec7">
          Select any session subfolder on the left and click a .json file to inspect its full HTTP response, extracted FindingTags, and Gate traces.
        </div>

        <div class="tabs">
          <button class="secondary" onclick="loadAuditFolders()" data-i18n="btnTabFolders">Refresh Folders</button>
          <button class="secondary" onclick="inspectAuditReport()">Audit Summary</button>
          <button class="secondary" onclick="inspectAuditIntegrity()">Audit Integrity</button>
          <button class="secondary" onclick="inspectSavedSessions()">Session Integrity</button>
          <button class="secondary" onclick="inspectCampaignMetrics()">Campaign Metrics</button>
          <button class="secondary" onclick="inspectCampaignRuns()">Campaign Runs</button>
          <button class="secondary" onclick="inspectMemoryEvidences()" data-i18n="btnTabEvidences">Active Session Evidences</button>
          <button class="secondary" onclick="inspectPassiveFindings()">Passive Findings</button>
          <button class="secondary" onclick="inspectObserverEvents()" data-i18n="btnTabObserver">Observer Telemetry</button>
          <button class="secondary" onclick="inspectHealthJson()" data-i18n="btnTabHealth">Health Status JSON</button>
        </div>

        <div class="row-2" style="grid-template-columns: minmax(0, 1fr) minmax(0, 1.45fr);">
          <div id="foldersList" style="max-height:440px;overflow-y:auto;"></div>
          <div>
            <div id="viewerTitle" style="font-size:13px;color:var(--muted);font-family:var(--mono);margin-bottom:6px;" data-i18n="lblViewerReady">
              Select a JSON file on the left or choose an inspector view above:
            </div>
            <pre id="jsonInspector">{ "status": "Ready. Select a file from audit_logs/ or click an inspector tab above." }</pre>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    function makeElement(tag, text = '', className = '', style = '') {
      const element = document.createElement(tag);
      element.textContent = String(text ?? '');
      if (className) element.className = className;
      if (style) element.style.cssText = style;
      return element;
    }

    function showPanelMessage(panel, text, error = false) {
      panel.replaceChildren(makeElement('div', text, '',
        `font-size:13.5px;color:${error ? 'var(--err-text)' : 'var(--muted)'};`));
    }
    let currentTargetUrl = '';
    let selectedTargetPolicy = null;
    let selectedManualRoutes = [];
    let selectedManualProfileKey = null;
    let currentLang = localStorage.getItem('sg_lang') || 'en';
    let currentTheme = localStorage.getItem('sg_theme') || 'dark';
    const activeControllers = {};

    const I18N = {
      en: {
        appTitle: 'SentinelGate Control Console',
        btnThemeDark: 'Theme: Dark',
        btnThemeLight: 'Theme: Light',
        btnLang: 'Lingua: IT',
        btnGuide: 'Toggle Field Guide',
        btnOpenTarget: 'Open Target App',
        btnResetAll: 'Reset All Panels',
        btnSync: 'Sync',
        btnCancel: 'Cancel',
        btnClear: 'Clear',
        sec1Title: 'Runtime & LLM Configuration',
        helpSec1: 'Controls the Reasoning Layer (ILLMProvider), the Execution Layer (HTTPClient base URL), and the EvidenceRepository session folder name.',
        lblProviderMode: 'Reasoning Provider Mode',
        optLiveLlm: 'Live LLM API (Groq / OpenAI-Compatible)',
        optMockLlm: 'Offline Deterministic Mock Provider',
        lblModelPreset: 'Model Preset',
        lblCustomModel: 'Active Model Identifier',
        lblApiKey: 'API Key (.env LLM_API_KEY)',
        phApiKey: 'Leave blank to retain existing .env key',
        lblTargetUrl: 'Authorized Target Profile (Exact-Origin Lock)',
        lblSessionLabel: 'Audit Session Subfolder Label',
        btnApplyConfig: 'Apply Configuration',
        btnNewSession: 'Apply & Start New Session Folder',
        sec2Title: 'Safety, Scope & API Verification',
        helpSec2: 'Safety & Scope never contacts the website. Verify All optionally calls the configured LLM (tokens may be used). Check website connectivity through a gate-approved assessment.',
        btnVerifySafe: 'Verify Safety & Scope',
        btnVerifyLlm: 'Verify All + LLM Ping',
        sec3Title: 'Target Container Control (Docker)',
        helpSec3: 'Controls the local target-app container (bkimminich/juice-shop) bound to http://localhost:3000.',
        btnDockerStart: 'Start Container',
        btnDockerRestart: 'Restart',
        btnDockerStop: 'Stop',
        btnDockerStatus: 'Status',
        sec4Title: 'Automated Test Suite (Pytest)',
        helpSec4: 'Executes all automated unit and integration tests across the test suite.',
        btnRunPytest: 'Run Pytest Suite',
        sec5Title: 'Autonomous Closed-Loop Campaign',
        helpSec5: '5-Stage Verification Gate Pipeline: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.',
        lblTurnsCount: 'Turns to Execute:',
        btnRunTurns: 'Run Turn(s)',
        btnRun6Turns: 'Run 6-Turn Campaign',
        btnRun10Turns: 'Run 10-Turn Campaign',
        btnRefresh: 'Refresh',
        sec6Title: 'Manual Proposal & Gate Evaluator',
        btnResetForm: 'Reset Form',
        helpSec6: 'Use RECON for initial discovery without citations, or EXPLOIT with valid Evidence IDs (e.g. ev-001) to test Stage 4 and Stage 5 precondition checks.',
        lblManActionType: 'Action Type',
        optRecon: 'RECON (Discovery Probe)',
        optExploit: 'EXPLOIT (Requires Cited Evidence)',
        lblManVulnClass: 'Vulnerability Class',
        lblManMethod: 'HTTP Method',
        lblManUrl: 'Target Endpoint URL',
        lblManParam: 'Parameter Name',
        lblManPayload: 'Payload',
        lblManCitations: 'Cited Evidence IDs (comma-separated)',
        lblManNote: 'Reasoning Note',
        btnEvalManual: 'Evaluate & Execute Proposal',
        btnClearResult: 'Clear Result',
        sec7Title: 'Audit Logs & Evidence Store Inspector',
        btnClearViewer: 'Clear Viewer',
        helpSec7: 'Select any session subfolder on the left and click a .json file to inspect its full HTTP response, extracted FindingTags, and Gate traces.',
        btnTabFolders: 'Refresh Folders',
        btnTabEvidences: 'Active Session Evidences',
        btnTabObserver: 'Observer Telemetry',
        btnTabHealth: 'Health Status JSON',
        lblViewerReady: 'Select a JSON file on the left or choose an inspector view above:',
        tipAppTitle: 'Closed-loop autonomous web security reasoning system protected by a deterministic 5-stage Verification Gate.',
        tipBadgeTarget: 'Indicates whether the target application on localhost:3000 is reachable via HTTP.',
        tipBadgeDocker: 'Live Docker container state detected via docker ps (port 3000 / target-app / juice-shop) and docker compose ps.',
        tipBadgeLLM: 'Shows the active LLM Reasoning Adapter, selected model ID, and Circuit Breaker status (CLOSED = normal operation).',
        tipSec1: 'Configure the LLM reasoning adapter, model identifier, API key, target sandbox URL, and session subfolder label.',
        tipProviderMode: 'Live LLM API calls Groq/OpenAI over HTTPS. Offline Mock Provider generates target-dependent proposals without API tokens; vulnerability coverage depends on the selected profile.',
        tipModelPreset: 'Select a model preset or enter its exact identifier. Availability and usage limits depend on the provider.',
        tipCustomModel: 'Exact model string passed to chat.completions.create() and persisted to LLM_MODEL in .env.',
        tipApiKey: 'Groq (gsk_...) or OpenAI API key. Leave blank to retain the existing key stored in your local .env file.',
        tipTargetUrl: 'The active profile restricts the permitted origins, HTTP methods, and destination IPs.',
        tipSessionLabel: 'Custom identifier included in the audit_logs/ subfolder name for the active session.',
        tipSec2: 'Runs local safety diagnostics and an optional provider check. Website observations require gate approval.',
        tipSec3: 'Manages the OWASP Juice Shop container on port 3000. Status detection checks both docker ps and docker compose ps.',
        tipSec4: 'Runs py -m pytest -v across all unit and integration tests locally with zero LLM API token usage.',
        tipSec5: 'Executes sequential closed-loop turns: LLM Proposal Generation -> 5-Stage Verification Gate -> HTTP Execution -> FindingTag Extraction & Evidence Persistence.',
        tipTurnsCount: 'Number of sequential closed-loop turns to run (between 1 and 15).',
        tipSec6: 'Submit a custom ActionProposal directly to the 5-stage Verification Gate to test specific endpoints, payloads, or rejection rules.',
        tipManActionType: 'RECON probes endpoints without requiring prior evidence citations. EXPLOIT requires citing existing EvidenceRecord IDs.',
        tipManVulnClass: 'Selects the CWE strategy checked in Stage 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, or NONE for RECON).',
        tipManMethod: 'SyntacticSanityFilter allows GET, POST, PUT, HEAD, OPTIONS. DELETE is rejected at Stage 1.',
        tipManUrl: 'Choose a route from the active profile or enter a URL. The Gate always enforces scope.',
        tipManParam: 'Query or body parameter name (e.g. q for search, to for redirect, or empty for path endpoints).',
        tipManPayload: "Test string injected into the parameter (e.g. apple' for RECON or ' OR 1=1-- for SQLI).",
        tipManCitations: 'Required for EXPLOIT actions (e.g. ev-001). Leave empty for RECON.',
        tipManNote: 'Rationale recorded in the audit log alongside the Gate verdict.',
        tipSec7: 'Browse session subfolders inside audit_logs/, inspect JSON records, or view in-memory EvidenceRecords and AuditObserver telemetry.'
      },
      it: {
        appTitle: 'Console di Controllo SentinelGate',
        btnThemeDark: 'Tema: Scuro',
        btnThemeLight: 'Tema: Chiaro',
        btnLang: 'Language: EN',
        btnGuide: 'Mostra Guida Campi',
        btnOpenTarget: 'Apri WebApp Target',
        btnResetAll: 'Pulisci Pannelli',
        btnSync: 'Sincronizza',
        btnCancel: 'Annulla',
        btnClear: 'Pulisci',
        sec1Title: 'Configurazione Runtime & Modello LLM',
        helpSec1: 'Configura il livello di ragionamento (ILLMProvider), il client HTTP verso il target locale e il nome della sottocartella di sessione in audit_logs/.',
        lblProviderMode: 'Modalita Provider di Ragionamento',
        optLiveLlm: 'API LLM Live (Groq / Compatibile OpenAI)',
        optMockLlm: 'Provider Mock Deterministico Offline (Zero Token)',
        lblModelPreset: 'Modello Predefinito',
        lblCustomModel: 'ID Modello Attivo',
        lblApiKey: 'Chiave API (.env LLM_API_KEY)',
        phApiKey: 'Lascia vuoto per mantenere la chiave presente in .env',
        lblTargetUrl: 'Profilo Target Autorizzato (Origine Esatta)',
        lblSessionLabel: 'Etichetta Sottocartella Sessione Audit',
        btnApplyConfig: 'Applica Configurazione',
        btnNewSession: 'Applica e Crea Nuova Cartella Sessione',
        sec2Title: 'Verifica Sicurezza, Scope e API',
        helpSec2: 'Verifica Sicurezza & Scope esegue controlli locali senza contattare il sito. Verifica Tutto + Ping LLM puo contattare il modello. La verifica del sito richiede una proposta approvata.',
        btnVerifySafe: 'Verifica Sicurezza & Scope',
        btnVerifyLlm: 'Verifica Tutto + Ping LLM',
        sec3Title: 'Controllo Container Target (Docker)',
        helpSec3: 'Gestisce il container locale target-app (OWASP Juice Shop) sulla porta 3000.',
        btnDockerStart: 'Avvia Container',
        btnDockerRestart: 'Riavvia',
        btnDockerStop: 'Ferma',
        btnDockerStatus: 'Stato',
        sec4Title: 'Suite di Test Automatizzati (Pytest)',
        helpSec4: 'Esegue tutti i test unitari e di integrazione della suite Pytest.',
        btnRunPytest: 'Esegui Test Pytest',
        sec5Title: 'Campagna Autonoma Closed-Loop',
        helpSec5: 'Pipeline Gate a 5 Stadi: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.',
        lblTurnsCount: 'Turni da Eseguire:',
        btnRunTurns: 'Esegui Turni',
        btnRun6Turns: 'Esegui Campagna (6 Turni)',
        btnRun10Turns: 'Campagna di 10 Turni',
        btnRefresh: 'Aggiorna',
        sec6Title: 'Valutatore Manuale Proposte & Gate',
        btnResetForm: 'Ripristina Campi',
        helpSec6: 'Usa RECON per la scoperta iniziale senza citazioni, oppure EXPLOIT citando ID evidenza validi (es. ev-001) per testare i filtri degli Stadi 4 e 5.',
        lblManActionType: 'Tipo di Azione',
        optRecon: 'RECON (Sonda di Ricognizione)',
        optExploit: 'EXPLOIT (Richiede Evidenze Citate)',
        lblManVulnClass: 'Classe di Vulnerabilita (CWE)',
        lblManMethod: 'Metodo HTTP',
        lblManUrl: 'URL Endpoint Target',
        lblManParam: 'Nome Parametro',
        lblManPayload: 'Payload di Test',
        lblManCitations: 'ID Evidenze Citate (separati da virgola)',
        lblManNote: 'Nota di Ragionamento',
        btnEvalManual: 'Valuta ed Esegui Proposta',
        btnClearResult: 'Pulisci Risultato',
        sec7Title: 'Ispettore Audit Logs & Evidence Store',
        btnClearViewer: 'Pulisci Visore',
        helpSec7: 'Seleziona una sottocartella di sessione a sinistra e clicca su un file .json per ispezionare risposta HTTP, FindingTag estratti e tracce del Gate.',
        btnTabFolders: 'Aggiorna Cartelle',
        btnTabEvidences: 'Evidenze Sessione Attiva',
        btnTabObserver: 'Telemetria AuditObserver',
        btnTabHealth: 'JSON Stato /health',
        lblViewerReady: 'Seleziona un file JSON a sinistra o scegli una vista sopra:',
        tipAppTitle: 'Sistema autonomo closed-loop di sicurezza web protetto da un Verification Gate deterministico a 5 stadi.',
        tipBadgeTarget: 'Indica se la WebApp target su localhost:3000 risponde correttamente via HTTP.',
        tipBadgeDocker: 'Stato del container Docker rilevato tramite docker ps (porta 3000 / target-app / juice-shop) e docker compose ps.',
        tipBadgeLLM: "Mostra l'adattatore LLM attivo, il modello selezionato e lo stato del Circuit Breaker (CLOSED = operativo).",
        tipSec1: "Configura l'adattatore LLM, il modello, la chiave API, l'URL target locale e l'etichetta della sottocartella in audit_logs/.",
        tipProviderMode: 'API LLM Live chiama Groq/OpenAI via HTTPS. Il Provider Mock Offline genera proposte in base al profilo attivo senza consumare token; la copertura dipende dal target.',
        tipModelPreset: 'Seleziona un modello preconfigurato o inserisci il suo identificatore. Disponibilita e limiti di utilizzo dipendono dal provider.',
        tipCustomModel: 'Identificativo esatto del modello inviato a chat.completions.create() e salvato in LLM_MODEL nel file .env.',
        tipApiKey: 'Chiave API Groq (gsk_...) o OpenAI. Lascia vuoto per conservare la chiave gia salvata nel file .env locale.',
        tipTargetUrl: 'Il profilo attivo limita origini, metodi HTTP e indirizzi IP di destinazione.',
        tipSessionLabel: 'Etichetta personalizzata inserita nel nome della sottocartella creata dentro audit_logs/.',
        tipSec2: 'Esegue controlli locali e una verifica opzionale del provider. Le richieste al sito richiedono approvazione del Gate.',
        tipSec3: 'Controlla il container OWASP Juice Shop sulla porta 3000 tramite docker compose.',
        tipSec4: 'Esegue py -m pytest -v su tutti i test unitari e di integrazione senza consumare token API.',
        tipSec5: 'Esegue turni autonomi completi: Ragionamento LLM -> Gate a 5 Stadi -> Esecuzione HTTP -> Estrazione FindingTag e salvataggio JSON.',
        tipTurnsCount: 'Numero di turni autonomi consecutivi da eseguire (da 1 a 15).',
        tipSec6: 'Invia manualmente una ActionProposal al Gate a 5 stadi per testare specifici URL, payload o regole di blocco.',
        tipManActionType: 'RECON esplora gli endpoint senza richiedere citazioni. EXPLOIT richiede la citazione di ID EvidenceRecord esistenti.',
        tipManVulnClass: 'Seleziona la strategia CWE verificata nello Stadio 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, o NONE per RECON).',
        tipManMethod: 'SyntacticSanityFilter accetta GET, POST, PUT, HEAD, OPTIONS. Il metodo DELETE viene bloccato allo Stadio 1.',
        tipManUrl: 'Seleziona una rotta del profilo attivo o inserisci un URL. Il gate verifica lo scope.',
        tipManParam: 'Nome del parametro query o body (es. q per la ricerca, to per il redirect, o vuoto per endpoint su path).',
        tipManPayload: "Stringa di test iniettata nel parametro (es. apple' per RECON oppure ' OR 1=1-- per SQLI).",
        tipManCitations: 'Obbligatorio per azioni EXPLOIT (es. ev-001). Lasciare vuoto per azioni RECON.',
        tipManNote: 'Motivazione registrata nel file di audit insieme al verdetto del Gate.',
        tipSec7: 'Esplora le sottocartelle in audit_logs/, visualizza i file JSON o ispeziona le evidenze in memoria e gli eventi AuditObserver.'
      }
    };

    const FILTER_DESCRIPTIONS = {
      SyntacticSanityFilter: 'Stage 1: Validates HTTP method allowlist (GET/POST/PUT/HEAD/OPTIONS), URL format, and payload size <= 1024B.',
      NetworkScopeBoundaryFilter: 'Stage 2: Enforces strict sandbox network scope (localhost:3000, 127.0.0.1:3000, target-app:3000).',
      DuplicateActionSuppressionFilter: 'Stage 3: Computes canonical SHA-256 request fingerprint to block repeated identical probes.',
      EvidenceCitationIntegrityFilter: 'Stage 4: Requires EXPLOIT proposals to cite valid, non-hallucinated EvidenceRecord IDs in the repository.',
      VulnerabilityStrategyFilter: 'Stage 5: Verifies CWE-specific FindingTag preconditions on the cited endpoint and blocks destructive payloads.'
    };

    function applyThemeAndLanguage() {
      if (currentTheme === 'light') {
        document.body.classList.add('light-theme');
      } else {
        document.body.classList.remove('light-theme');
      }
      const dict = I18N[currentLang] || I18N.en;
      document.querySelectorAll('[data-i18n]').forEach(el => {
        const key = el.getAttribute('data-i18n');
        if (dict[key]) el.innerText = dict[key];
      });
      document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
        const key = el.getAttribute('data-i18n-placeholder');
        if (dict[key]) el.setAttribute('placeholder', dict[key]);
      });
      document.querySelectorAll('[data-i18n-tip]').forEach(el => {
        const key = el.getAttribute('data-i18n-tip');
        if (dict[key]) el.setAttribute('data-tip', dict[key]);
      });
      const themeBtn = document.getElementById('themeBtn');
      if (themeBtn) {
        themeBtn.innerText = currentTheme === 'light' ? dict.btnThemeLight : dict.btnThemeDark;
      }
    }

    function toggleTheme() {
      currentTheme = currentTheme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('sg_theme', currentTheme);
      applyThemeAndLanguage();
    }

    function toggleLanguage() {
      currentLang = currentLang === 'en' ? 'it' : 'en';
      localStorage.setItem('sg_lang', currentLang);
      applyThemeAndLanguage();
      refreshStatus();
    }

    function startRequestController(key, cancelBtnId) {
      if (activeControllers[key]) {
        activeControllers[key].abort();
      }
      const ctrl = new AbortController();
      activeControllers[key] = ctrl;
      if (cancelBtnId) {
        const btn = document.getElementById(cancelBtnId);
        if (btn) btn.style.display = 'inline-flex';
      }
      return ctrl.signal;
    }

    function finishRequestController(key, cancelBtnId) {
      delete activeControllers[key];
      if (cancelBtnId) {
        const btn = document.getElementById(cancelBtnId);
        if (btn) btn.style.display = 'none';
      }
    }

    function cancelActiveRequest(key) {
      if (activeControllers[key]) {
        activeControllers[key].abort();
        delete activeControllers[key];
      }
    }

    function toggleAllHelp() {
      document.body.classList.toggle('show-all-help');
    }

    function clearPanel(elementId, hideElement = false) {
      const el = document.getElementById(elementId);
      if (!el) return;
      el.replaceChildren();
      if (hideElement) el.style.display = 'none';
    }

    function clearInspector() {
      const dict = I18N[currentLang] || I18N.en;
      document.getElementById('viewerTitle').innerText = dict.lblViewerReady;
      document.getElementById('jsonInspector').innerText = '{ "status": "Ready" }';
    }

    function applyManualTargetPolicy(policy) {
      const identity = `${policy.target_id}|${policy.base_url}`;

      const methods = Array.isArray(policy.allowed_methods)
        ? policy.allowed_methods.map(method =>
            String(method).toUpperCase()
          )
        : [];

      const allowedMethods = [...new Set(methods)];

      const surface = Array.isArray(policy.attack_surface)
        ? policy.attack_surface
        : [];

      selectedTargetPolicy = policy;

      selectedManualRoutes = surface.filter(route =>
        route &&
        typeof route.path === 'string' &&
        route.path.startsWith('/') &&
        !route.path.startsWith('//') &&
        !route.path.includes('?') &&
        !route.path.includes('#') &&
        !route.path.includes(String.fromCharCode(92)) &&
        !route.path.split('/').includes('..') &&
        allowedMethods.includes(
          String(route.method || '').toUpperCase()
        )
      );

      const info =
        document.getElementById('campaignSurfaceInfo');

      info.textContent = selectedManualRoutes.length
        ? `Active target: ${policy.target_id}. ${selectedManualRoutes.length} declared route(s). Campaign proposals still require Gate approval.`
        : `Active target: ${policy.target_id}. No declared routes; use in-scope reconnaissance. Gate approval is required.`;

      // Preserve user edits during ordinary status refreshes.
      if (selectedManualProfileKey === identity) return;

      selectedManualProfileKey = identity;

      const methodSelect =
        document.getElementById('manMethod');

      methodSelect.replaceChildren();

      for (const method of allowedMethods) {
        const option = document.createElement('option');
        option.value = method;
        option.textContent = method;
        methodSelect.appendChild(option);
      }

      const preset =
        document.getElementById('manEndpointPreset');

      preset.replaceChildren();

      const root = document.createElement('option');
      root.value = 'root';
      root.textContent = 'Target root / custom URL';
      preset.appendChild(root);

      selectedManualRoutes.forEach((route, index) => {
        const option = document.createElement('option');
        option.value = String(index);

        option.textContent =
          `${route.method} ${route.path} ? ${route.description || 'Declared route'}`;

        preset.appendChild(option);
      });

      resetManualForm();
    }

    function chooseManualEndpoint() {
      if (!selectedTargetPolicy) return;

      const selection =
        document.getElementById('manEndpointPreset').value;

      const route = selection === 'root'
        ? null
        : selectedManualRoutes[Number(selection)];

      const base = String(
        selectedTargetPolicy.base_url || ''
      ).replace(/[/]+$/, '');

      const method =
        document.getElementById('manMethod');

      if (route) {
        document.getElementById('manUrl').value =
          base + route.path;

        const routeMethod =
          String(route.method).toUpperCase();

        if (
          Array.from(method.options).some(
            option => option.value === routeMethod
          )
        ) {
          method.value = routeMethod;
        }

        document.getElementById('manParam').value =
          route.parameter || '';

      } else {
        document.getElementById('manUrl').value =
          base + '/';

        document.getElementById('manParam').value = '';
      }

      // No automatic exploit payload.
      document.getElementById('manPayload').value = '';
    }

    function resetManualForm() {
      document.getElementById('manActionType').value = 'RECON';
      document.getElementById('manVulnClass').value = 'NONE';
      if (selectedTargetPolicy) {
        const preset =
          document.getElementById('manEndpointPreset');

        preset.value =
          selectedManualRoutes.length ? '0' : 'root';

        chooseManualEndpoint();

      } else {
        document.getElementById('manUrl').value = '';
        document.getElementById('manParam').value = '';
        document.getElementById('manPayload').value = '';
      }
      document.getElementById('manCitations').value = '';
      document.getElementById('manNote').value = 'Manual probe submitted via console';
      clearPanel('turnsOutput');
    }

    function clearAllPageOutputs() {
      Object.keys(activeControllers).forEach(k => cancelActiveRequest(k));
      clearPanel('verifyResults');
      clearPanel('dockerOutput', true);
      clearPanel('pytestOutput', true);
      clearPanel('turnsOutput');
      clearInspector();
    }

    function openSelectedTarget() {
      if (!selectedTargetPolicy) return;

      const policy = selectedTargetPolicy;

      const localOrigin = policy.docker_container
        ? (policy.allowed_origins || []).find(origin => {
            try {
              return ['localhost', '127.0.0.1'].includes(
                new URL(origin).hostname
              );
            } catch (error) {
              return false;
            }
          })
        : null;

      const url = localOrigin || policy.base_url;

      if (url) {
        window.open(
          url, '_blank', 'noopener,noreferrer'
        );
      }
    }

    function syncCustomModelInput() {
      const sel = document.getElementById('modelSelect');
      if (sel.value) {
        document.getElementById('customModelInput').value = sel.value;
      }
    }

    async function refreshTargetPolicy() {
      const panel = document.getElementById('targetPolicyDetails');

      try {
        const response = await fetch('/api/v1/target-policy');
        if (!response.ok) throw new Error(`HTTP ${response.status}`);

        const policy = await response.json();
        applyManualTargetPolicy(policy);
        const routes = (policy.attack_surface || []).map(item =>
          `  ${item.method} ${item.path} ${item.parameter ? '(' + item.parameter + ')' : ''}`
        );

        panel.textContent = [
          `Profile: ${policy.target_id}`,
          `Authorized: ${policy.authorized ? 'YES' : 'NO'}`,
          `Base URL: ${policy.base_url}`,
          `Scope: ${policy.scope_description || 'Not specified'}`,
          `Exact origins: ${(policy.allowed_origins || []).join(', ') || 'none'}`,
          `HTTP methods: ${(policy.allowed_methods || []).join(', ') || 'none'}`,
          `Profile CIDRs: ${(policy.allowed_ip_cidrs || []).join(', ') || 'Global IPs only'}`,
          `Maximum payload: ${policy.max_payload_length} bytes`,
          `Known routes:\\n${routes.join('\\n') || '  None declared'}`
        ].join('\\n');

      } catch (error) {
        panel.textContent =
          `Unable to load active target policy: ${error.message}`;
      }
    }

    function setStatusBadge(badge, text) {
      const dot = document.createElement('span');
      dot.className = 'dot';
      badge.replaceChildren(dot, document.createTextNode(text));
    }

    async function refreshStatus() {
      const res = await operatorFetch('/api/v1/gui/status');
      if (!res.ok) throw new Error(`Operator status unavailable (HTTP ${res.status})`);
      const s = await res.json();
      currentTargetUrl = s.target_base_url;

      const folderLabel = currentLang === 'it' ? 'Cartella Attiva' : 'Active Folder';
      const evLabel = currentLang === 'it' ? 'Evidenze' : 'Evidences';
      const eventsLabel = currentLang === 'it' ? 'Eventi Audit' : 'Audit Events';

      document.getElementById('statusSubtitle').innerText =
        `${folderLabel}: ${s.active_log_dir}  |  ${evLabel}: ${s.evidence_count} (${(s.evidence_ids || []).join(', ') || 'none'})  |  ${eventsLabel}: ${s.observer_event_count}`;

      const bTarget = document.getElementById('badgeTarget');
      const unchecked = currentLang === 'it' ? 'NON VERIFICATO' : 'NOT CHECKED';
      setStatusBadge(bTarget, `Target: ${s.target_base_url} (${unchecked})`);
      bTarget.className = 'badge';

      const bDocker = document.getElementById('badgeDocker');
      setStatusBadge(bDocker, `Docker: ${unchecked}`);
      bDocker.title = currentLang === 'it' ? 'Usa i controlli di diagnostica.' : s.docker_detail;
      bDocker.className = 'badge';

      const bLLM = document.getElementById('badgeLLM');
      setStatusBadge(bLLM, `${s.adapter} [${s.model}] (${s.breaker_state})`);
      bLLM.className = 'badge ' + (s.breaker_state === 'CLOSED' ? 'ok' : 'err');

      const modelSel = document.getElementById('modelSelect');
      if (!modelSel.options.length) {
        s.available_models.forEach(m => {
          const opt = document.createElement('option');
          opt.value = m; opt.text = m;
          modelSel.appendChild(opt);
        });
      }
      if (s.available_models.includes(s.model)) {
        modelSel.value = s.model;
      }
      document.getElementById('customModelInput').value = s.model;
      document.getElementById('providerMode').value = s.provider_mode;
      const locked = s.provider_config_locked === true;
      for (const id of ['providerMode', 'modelSelect', 'customModelInput', 'apiKeyInput', 'targetSelect', 'sessionLabel']) {
        document.getElementById(id).disabled = locked;
      }
      for (const button of document.querySelectorAll('[data-i18n="btnApplyConfig"], [data-i18n="btnNewSession"]')) {
        button.disabled = locked;
        button.title = locked ? 'Provider configuration is operator-managed' : '';
      }

      const targetSel = document.getElementById('targetSelect');
      const permitted = s.allowed_targets || [];

      if (
        Array.from(targetSel.options).map(o => o.value).join('|')
        !== permitted.join('|')
      ) {
        targetSel.replaceChildren();

        permitted.forEach(t => {
          const option = document.createElement('option');
          option.value = t;
          option.text = t;
          targetSel.appendChild(option);
        });
      }

      targetSel.value = s.target_base_url;
      document.getElementById('sessionLabel').value = s.session_label;
      await refreshTargetPolicy();
    }

    async function operatorFetch(path, options = {}) {
      const destination = new URL(path, window.location.origin);

      if (destination.origin !== window.location.origin) {
        throw new Error('Invalid administrative destination');
      }

      const token = document.getElementById('operatorTokenInput').value.trim();

      if (!token) {
        throw new Error(
          currentLang === 'it'
            ? 'Inserisci il token operatore.'
            : 'Enter the operator token first.'
        );
      }

      const headers = new Headers(options.headers || {});
      headers.set('X-SG-Operator-Token', token);

      return fetch(destination.href, {
        ...options,
        headers,
        redirect: 'error',
        credentials: 'same-origin',
        cache: 'no-store'
      });
    }

    async function saveConfig(newSession) {
      const payload = {
        provider_mode: document.getElementById('providerMode').value,
        model: document.getElementById('customModelInput').value.trim() || document.getElementById('modelSelect').value,
        api_key: document.getElementById('apiKeyInput').value.trim(),
        target_base_url: document.getElementById('targetSelect').value,
        session_label: document.getElementById('sessionLabel').value.trim(),
        new_session: newSession
      };
      const res = await operatorFetch('/api/v1/gui/config', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || JSON.stringify(data));
      }
      document.getElementById('apiKeyInput').value = '';
      if (newSession) {
        clearPanel('turnsOutput');
      }
      await refreshAll();
    }

    async function runVerification(testLiveLlm) {
      const box = document.getElementById('verifyResults');
      const signal = startRequestController('verify', 'cancelVerifyBtn');
      showPanelMessage(box, 'Running diagnostic checks...');
      try {
        const res = await operatorFetch('/api/v1/gui/verify', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({test_live_llm: testLiveLlm}),
          signal
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || JSON.stringify(data));
        }
        const kindNames = {
          SIMULATED_GATE: 'SIMULATED GATE ? no HTTP request',
          STATIC_POLICY: 'STATIC POLICY ? no HTTP request',
          LIVE_HTTP: 'LIVE HTTP ? observed response',
          LIVE_LLM: 'LIVE LLM ? provider call',
          NOT_RUN: 'NOT RUN'
        };

        box.replaceChildren(...data.checks.map(c => {
          const outcome = c.outcome || (c.passed ? 'PASS' : 'FAIL');
          const badgeClass = outcome === 'SKIP' ? '' : (c.passed ? 'ok' : 'err');
          const item = makeElement('div', '', 'check-item');
          const details = makeElement('div');
          details.append(
            makeElement('strong', c.name),
            makeElement('div', kindNames[c.kind] || c.kind || 'UNKNOWN', '',
              'font-size:11px;margin-top:3px;color:var(--muted);'),
            makeElement('div', c.detail, '', 'color:var(--muted);margin-top:3px;')
          );
          item.append(details, makeElement('span', outcome, 'badge ' + badgeClass));
          return item;
        }));

        // Offline diagnostics must not trigger a live status probe.
        if (testLiveLlm) await refreshStatus();
      } catch (err) {
        if (err.name === 'AbortError') {
          showPanelMessage(box, 'Verification cancelled.');
        } else {
          showPanelMessage(box, 'Error: ' + err.message, true);
          throw err;
        }
      } finally {
        finishRequestController('verify', 'cancelVerifyBtn');
      }
    }

    async function dockerCmd(action) {
      const pre = document.getElementById('dockerOutput');
      const signal = startRequestController('docker', 'cancelDockerBtn');
      pre.style.display = 'block';
      pre.innerText = `Running Docker action '${action}'...`;
      try {
        const res = await operatorFetch('/api/v1/gui/docker', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({action}),
          signal
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || JSON.stringify(data));
        }
        pre.innerText = data.output || data.detail || 'Completed.';
        await refreshStatus();
      } catch (err) {
        pre.innerText = err.name === 'AbortError' ? 'Docker command cancelled.' : `Error: ${err.message}`;
        if (err.name !== 'AbortError') throw err;
      } finally {
        finishRequestController('docker', 'cancelDockerBtn');
      }
    }

    async function runPytest() {
      const pre = document.getElementById('pytestOutput');
      const signal = startRequestController('pytest', 'cancelPytestBtn');
      pre.style.display = 'block';
      pre.innerText = 'Running pytest suite...';
      try {
        const res = await operatorFetch('/api/v1/gui/pytest', {method: 'POST', signal});
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || 'Administrative request rejected');
        }
        pre.innerText = data.output;
      } catch (err) {
        pre.innerText = err.name === 'AbortError' ? 'Pytest execution cancelled.' : `Error: ${err.message}`;
      } finally {
        finishRequestController('pytest', 'cancelPytestBtn');
      }
    }

    function renderTurnCards(results) {
      const container = document.getElementById('turnsOutput');
      container.replaceChildren(...results.map((r, idx) => {
        const p = r.proposal || {};
        const v = r.verdict || {};
        const failedTransport = r.result === 'execution_failed';
        const card = makeElement('div', '', 'turn-card');
        const header = makeElement('div', '', '', 'display:flex;justify-content:space-between;align-items:center;');
        header.append(
          makeElement('strong', `Turn ${idx + 1}: ${p.proposal_id || 'proposal'} [${p.action_type || ''} / ${p.vuln_class || ''}]`, '', 'font-size:14.5px;'),
          makeElement('span', failedTransport ? 'TRANSPORT FAILED' : (v.approved ? 'GATE APPROVED' : 'GATE REJECTED'),
            'badge ' + (failedTransport ? 'err' : (v.approved ? 'ok' : 'err')))
        );
        const details = makeElement('div', '', '', 'font-size:13.5px;margin-top:8px;');
        details.append(
          makeElement('code', `${p.http_method || 'GET'} ${p.target_url || ''}`),
          ' | param: ', makeElement('code', p.parameter || '-'),
          ' | payload: ', makeElement('code', typeof p.payload === 'object' ? JSON.stringify(p.payload) : (p.payload || '-')),
          ' | citations: ', makeElement('code', (p.cited_evidence_ids || []).join(', ') || 'none')
        );
        const traces = makeElement('div', '', '', 'margin-top:8px;');
        for (const t of v.filter_traces || []) {
          const pill = makeElement('span', `${t.filter_name}: ${t.passed ? 'PASS' : 'FAIL'} (${t.duration_ms}ms)`,
            'filter-pill ' + (t.passed ? 'pass' : 'fail'));
          pill.title = `${FILTER_DESCRIPTIONS[t.filter_name] || t.detail || ''} -- ${t.detail}`;
          traces.append(pill);
        }
        const execution = r.execution || {};
        const execLine = failedTransport
          ? `EXECUTION FAILED | No HTTP response observed | No citable evidence | ${r.reason || ''}`
          : r.result === 'success'
            ? `HTTP OBSERVED | HTTP ${execution.status_code} (${execution.response_length}B, ${execution.duration_ms}ms) | Evidence: ${r.evidence_id || ''} | Tags: ${(r.tags || []).join(', ') || 'none'}`
            : `GATE REJECTED | Failed Stage: ${r.failed_stage || ''} -- ${r.reason || ''}`;
        card.append(header, details,
          makeElement('div', p.reasoning_note, '', 'font-size:13px;color:var(--muted);margin-top:6px;'),
          traces, makeElement('div', execLine, '',
            `font-size:13px;margin-top:10px;font-family:var(--mono);font-weight:600;color:${r.result === 'success' ? 'var(--ok-text)' : 'var(--err-text)'};`));
        return card;
      }));
    }

    async function runAutonomousTurns() {
      const turns = parseInt(document.getElementById('turnCount').value || '1', 10);
      const out = document.getElementById('turnsOutput');
      const signal = startRequestController('turns', 'cancelTurnsBtn');
      showPanelMessage(out, `Executing ${turns} autonomous turn(s)...`);
      try {
        const res = await operatorFetch('/api/v1/gui/run-turns', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({turns}),
          signal
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || JSON.stringify(data));
        }
        renderTurnCards(data.results || []);

        if (data.campaign_id) {
          const info = document.createElement('div');

          info.style.cssText =
            'color:var(--muted);font-size:12px;margin:8px 0;';

          info.textContent =
            `Campaign ID: ${data.campaign_id} ? inspect ?Campaign Runs? for its metrics.`;

          out.prepend(info);
        }
        if (data.results && data.results.length) {
          document.getElementById('viewerTitle').innerText = 'Latest Turn Full JSON Response:';
          document.getElementById('jsonInspector').innerText = JSON.stringify(data.results[data.results.length - 1], null, 2);
        }
        await refreshAll();
      } catch (err) {
        showPanelMessage(out, err.name === 'AbortError'
          ? 'Autonomous run cancelled.' : 'Error: ' + err.message,
          err.name !== 'AbortError');
        if (err.name !== 'AbortError') throw err;
      } finally {
        finishRequestController('turns', 'cancelTurnsBtn');
      }
    }

    async function submitManualProposal() {
      const citesRaw = document.getElementById('manCitations').value.trim();
      const cites = citesRaw ? citesRaw.split(',').map(s => s.trim()).filter(Boolean) : [];
      const payload = {
        proposal_id: 'manual-' + Math.floor(Date.now() / 1000),
        action_type: document.getElementById('manActionType').value,
        vuln_class: document.getElementById('manVulnClass').value,
        http_method: document.getElementById('manMethod').value,
        target_url: document.getElementById('manUrl').value.trim(),
        parameter: document.getElementById('manParam').value.trim(),
        payload: document.getElementById('manPayload').value,
        cited_evidence_ids: cites,
        reasoning_note: document.getElementById('manNote').value.trim()
      };
      const res = await operatorFetch('/api/v1/evaluate-and-execute', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || JSON.stringify(data));
      }
      renderTurnCards([data]);
      document.getElementById('viewerTitle').innerText = 'Manual Proposal Evaluation JSON:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
      await refreshAll();
    }

    async function loadAuditFolders() {
      const box = document.getElementById('foldersList');
      box.replaceChildren();
      const res = await operatorFetch('/api/v1/gui/audit-folders');
      if (!res.ok) throw new Error(`Audit folders unavailable (HTTP ${res.status})`);
      const data = await res.json();
      if (!data.folders || !data.folders.length) {
        showPanelMessage(box, 'No subfolders in audit_logs/.');
        return;
      }
      box.replaceChildren(...data.folders.map(f => {
        const folder = makeElement('div', '', 'folder-box');
        const title = makeElement('div', f.name + ' ', 'folder-title');
        title.append(makeElement('span', `(${f.file_count})`, '', 'color:var(--muted);font-weight:400;'));
        const files = makeElement('div');
        for (const file of f.files) {
          const button = makeElement('button', file, 'file-item');
          button.type = 'button';
          button.addEventListener('click', async () => {
            try { await viewAuditFile(f.name, file); }
            catch (err) {
              document.getElementById('jsonInspector').textContent = 'Audit file unavailable.';
            }
          });
          files.append(button);
        }
        folder.append(title, files);
        return folder;
      }));
    }

    async function viewAuditFile(folder, filename) {
      const res = await operatorFetch(`/api/v1/gui/audit-file?folder=${encodeURIComponent(folder)}&filename=${encodeURIComponent(filename)}`);
      if (!res.ok) throw new Error('Audit record unavailable');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = `audit_logs/${folder}/${filename}`;
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectCampaignRuns() {
      const viewer = document.getElementById('jsonInspector');
      const heading = document.getElementById('viewerTitle');

      heading.innerText =
        'Individual Campaign Runs ? read-only';

      try {
        const response = await operatorFetch(
          '/api/v1/gui/campaign-runs'
        );

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        viewer.innerText = JSON.stringify(
          await response.json(), null, 2
        );

      } catch (error) {
        viewer.innerText =
          `Campaign runs unavailable: ${String(error.message || error)}`;
      }
    }

    async function inspectCampaignMetrics() {
      const viewer = document.getElementById('jsonInspector');
      const heading = document.getElementById('viewerTitle');

      heading.innerText =
        'Campaign Metrics ? session aggregate (read-only)';

      try {
        const response = await operatorFetch(
          '/api/v1/gui/campaign-metrics'
        );

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        viewer.innerText = JSON.stringify(
          await response.json(), null, 2
        );

      } catch (error) {
        viewer.innerText =
          `Campaign metrics unavailable: ${String(error.message || error)}`;
      }
    }

    async function inspectSavedSessions() {
      const viewer = document.getElementById('jsonInspector');
      const heading = document.getElementById('viewerTitle');

      heading.innerText =
        'Saved Audit Sessions ? signature verification';

      try {
        const response = await operatorFetch(
          '/api/v1/gui/audit-session-integrity'
        );

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        viewer.innerText = JSON.stringify(
          await response.json(), null, 2
        );

      } catch (error) {
        viewer.innerText =
          `Saved session verification unavailable: ${String(error.message || error)}`;
      }
    }

    async function inspectAuditIntegrity() {
      const viewer = document.getElementById('jsonInspector');
      const heading = document.getElementById('viewerTitle');

      heading.innerText =
        'Audit Integrity ? signed snapshot verification';

      try {
        const response = await operatorFetch(
          '/api/v1/gui/audit-integrity'
        );

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        viewer.innerText = JSON.stringify(
          await response.json(), null, 2
        );

      } catch (error) {
        viewer.innerText =
          `Integrity check unavailable: ${String(error.message || error)}`;
      }
    }

    async function inspectAuditReport() {
      const res = await operatorFetch('/api/v1/gui/audit-report');

      if (!res.ok) {
        document.getElementById('viewerTitle').innerText =
          'Audit Summary ? error';

        document.getElementById('jsonInspector').innerText =
          `Could not load audit summary (HTTP ${res.status})`;

        return;
      }

      const report = await res.json();

      document.getElementById('viewerTitle').innerText =
        'Audit Summary ? active session (read-only)';

      document.getElementById('jsonInspector').innerText =
        JSON.stringify(report, null, 2);
    }

    function formatPassiveFindings(data) {
      if (!data || !Array.isArray(data.passive_findings)) {
        throw new Error('Passive findings are unavailable');
      }

      const rows = data.passive_findings;
      const counts = {
        observed: 0, not_observed: 0,
        inconclusive: 0, not_applicable: 0
      };
      const fields = ['check_id', 'weakness_id', 'target_id', 'evidence_id', 'reason'];

      for (const row of rows) {
        if (!row || typeof row.outcome !== 'string'
            || !Object.prototype.hasOwnProperty.call(counts, row.outcome)
            || !fields.every(key => typeof row[key] === 'string' && row[key].length > 0)
            || !Number.isInteger(row.version) || row.version < 1) {
          throw new Error('Invalid passive findings response');
        }
        counts[row.outcome] += 1;
      }

      const lines = [
        'Snapshot: active session at request time',
        'Passive indicators only; not proof of exploitability or execution approval.',
        '',
        `Checks: ${rows.length} | Observed: ${counts.observed} | Not observed: ${counts.not_observed}`,
        `Inconclusive: ${counts.inconclusive} | Not applicable: ${counts.not_applicable}`,
        ''
      ];

      if (!rows.length) {
        lines.push('No passive findings available in this session.');
      }

      // Bound the rendered report without changing the total check counts.
      const limit = 200;

      for (const row of rows.slice(0, limit)) {
        lines.push(
          `${row.outcome.toUpperCase()} | ${row.check_id} | ${row.weakness_id}`,
          `  Reason: ${row.reason}`,
          `  Target: ${row.target_id} | Evidence: ${row.evidence_id} | Policy v${row.version}`,
          ''
        );
      }

      if (rows.length > limit) {
        lines.push(`Showing first ${limit} of ${rows.length} checks. Use Active Session Evidences for the complete response.`);
      }

      return lines.join(String.fromCharCode(10));
    }

    async function inspectPassiveFindings() {
      const title = document.getElementById('viewerTitle');
      const viewer = document.getElementById('jsonInspector');

      title.textContent = 'Passive Findings (read-only)';
      viewer.textContent = 'Loading passive findings...';

      try {
        const res = await operatorFetch('/api/v1/evidences', {cache: 'no-store'});
        if (!res.ok) throw new Error('Evidence request failed');

        const report = formatPassiveFindings(await res.json());

        title.textContent = 'Passive Findings (read-only)';
        viewer.textContent = report;
      } catch (err) {
        title.textContent = 'Passive Findings (read-only)';
        viewer.textContent = 'Could not load passive findings. Refresh this view or check application status.';
      }
    }

    async function inspectMemoryEvidences() {
      const res = await operatorFetch('/api/v1/evidences');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'GET /api/v1/evidences (Active Session Store):';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectObserverEvents() {
      const res = await operatorFetch('/api/v1/gui/observer-events');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'AuditObserver Live Telemetry Events:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectHealthJson() {
      const res = await fetch('/health');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'GET /health Response:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function refreshAll() {
      applyThemeAndLanguage();
      if (!document.getElementById('operatorTokenInput').value.trim()) {
        document.getElementById('statusSubtitle').textContent = 'Enter the operator token and select Refresh.';
        return;
      }
      try {
        await refreshStatus();
      } catch (err) {
        document.getElementById('statusSubtitle').innerText = 'Status error: ' + err.message;
      }
      try {
        await loadAuditFolders();
      } catch (err) {
        console.error(err);
      }
    }

    refreshAll();

    // === Visual Confirmation Toast & Button Feedback System ===
    function ensureToastContainer() {
      let c = document.getElementById('toastContainer');
      if (!c) {
        c = document.createElement('div');
        c.id = 'toastContainer';
        c.className = 'toast-container';
        document.body.appendChild(c);
      }
      return c;
    }

    function showToast(msg, type = 'ok', durationMs = 3400) {
      const container = ensureToastContainer();
      const el = document.createElement('div');
      el.className = 'toast-item ' + type;
      el.innerText = msg;
      container.appendChild(el);
      setTimeout(() => {
        el.style.opacity = '0';
        el.style.transition = 'opacity 0.25s ease';
        setTimeout(() => el.remove(), 260);
      }, durationMs);
    }

    function showInlineConfirm(targetId, msg) {
      let box = document.getElementById(targetId);
      if (!box) return;
      const now = new Date().toLocaleTimeString();
      box.style.display = 'block';
      box.innerText = '[' + now + '] ' + msg;
    }

    let _lastClickedBtn = null;
    document.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (btn) _lastClickedBtn = btn;
    }, true);

    function wrapAsyncWithFeedback(fnName, getStartMsg, getDoneMsg, inlineBoxId = null) {
      const origFn = window[fnName];
      if (typeof origFn !== 'function') return;
      window[fnName] = async function(...args) {
        const btn = _lastClickedBtn;
        const origText = btn ? btn.innerText : '';
        if (btn) {
          btn.classList.add('btn-busy');
          btn.innerText = currentLang === 'it' ? 'In corso...' : 'Working...';
        }
        const startMsg = getStartMsg(...args);
        if (startMsg) showToast(startMsg, 'warn', 2200);
        try {
          const res = await origFn.apply(this, args);
          const doneMsg = getDoneMsg(...args);
          if (doneMsg) {
            showToast(doneMsg, 'ok', 3800);
            if (inlineBoxId) showInlineConfirm(inlineBoxId, doneMsg);
          }
          if (btn) {
            btn.classList.remove('btn-busy');
            btn.classList.add('btn-done');
            btn.innerText = currentLang === 'it' ? 'Completato' : 'Applied';
            setTimeout(() => {
              btn.classList.remove('btn-done');
              btn.innerText = origText;
            }, 1500);
          }
          return res;
        } catch (err) {
          if (btn) {
            btn.classList.remove('btn-busy');
            btn.innerText = origText;
          }
          showToast('[ERROR] ' + (err.message || err), 'err', 4500);
          throw err;
        }
      };
    }

    window.addEventListener('DOMContentLoaded', () => {
      const applyBtn = document.querySelector('[data-i18n="btnApplyConfig"]');
      if (applyBtn && !document.getElementById('sec1ConfirmBox')) {
        const box = document.createElement('div');
        box.id = 'sec1ConfirmBox';
        box.className = 'action-confirm-box';
        applyBtn.parentElement.appendChild(box);
      }

      wrapAsyncWithFeedback(
        'saveConfig',
        () => currentLang === 'it' ? '[INFO] Applicazione configurazione...' : '[INFO] Applying configuration...',
        (newSession) => {
          const mode = document.getElementById('providerMode').value;
          const model = document.getElementById('customModelInput').value || document.getElementById('modelSelect').value;
          const suffix = newSession ? ' (New session folder active)' : '';
          return currentLang === 'it'
            ? '[OK] Configurazione applicata: ' + mode.toUpperCase() + ' (' + model + ')'
            : '[OK] Settings applied: ' + mode.toUpperCase() + ' (' + model + ')' + suffix;
        },
        'sec1ConfirmBox'
      );

      wrapAsyncWithFeedback(
        'runVerification',
        () => currentLang === 'it' ? '[INFO] Verifica di sicurezza e scope in corso...' : '[INFO] Running safety and scope verification...',
        () => currentLang === 'it' ? '[OK] Verifica di sicurezza completata.' : '[OK] Safety and scope verification completed.'
      );

      wrapAsyncWithFeedback(
        'dockerCmd',
        (action) => currentLang === 'it' ? '[INFO] Docker: comando ' + action + ' in corso...' : '[INFO] Docker: executing ' + action + ' on target-app...',
        (action) => currentLang === 'it' ? '[OK] Comando Docker ' + action + ' completato.' : '[OK] Docker ' + action + ' command completed.'
      );

      wrapAsyncWithFeedback(
        'runAutonomousTurns',
        () => {
          const n = document.getElementById('turnCount').value || 1;
          return currentLang === 'it' ? '[INFO] Avvio campagna autonoma (' + n + ' turni)...' : '[INFO] Running autonomous campaign (' + n + ' turn(s))...';
        },
        () => {
          const n = document.getElementById('turnCount').value || 1;
          return currentLang === 'it' ? '[OK] Campagna completata (' + n + ' turni eseguiti).' : '[OK] Campaign completed (' + n + ' turn(s) executed).';
        }
      );

      wrapAsyncWithFeedback(
        'submitManualProposal',
        () => currentLang === 'it' ? '[INFO] Valutazione proposta tramite il Gate a 5 stadi...' : '[INFO] Evaluating proposal through 5-stage Gate...',
        () => currentLang === 'it' ? '[OK] Proposta manuale valutata.' : '[OK] Manual proposal evaluated.'
      );

      wrapAsyncWithFeedback(
        'clearAllPageOutputs',
        () => currentLang === 'it' ? '[INFO] Ripristino di tutti i pannelli in corso...' : '[INFO] Resetting all panels...',
        () => currentLang === 'it' ? '[OK] Tutti i pannelli sono stati azzerati.' : '[OK] All panels have been reset.',
        'sec1ConfirmBox'
      );

      wrapAsyncWithFeedback(
        'refreshAll',
        () => null,
        () => currentLang === 'it' ? '[OK] Stato runtime sincronizzato.' : '[OK] Runtime status synchronized.'
      );
    });
  </script>
</body>
</html>
"""



_OFFLINE_MAX_BODY_BYTES = 8 * 1024 * 1024
_OFFLINE_MAX_CONCURRENT_REQUESTS = 16


class _OfflineRequestBodyLimit:
    """Bound HTTP request bytes before FastAPI decodes JSON or calls a route."""

    def __init__(self, app, *, max_bytes=_OFFLINE_MAX_BODY_BYTES,
                 max_concurrent=_OFFLINE_MAX_CONCURRENT_REQUESTS):
        if type(max_concurrent) is not int or max_concurrent <= 0:
            raise ValueError("max_concurrent must be a positive integer")
        self._slots = threading.BoundedSemaphore(max_concurrent)
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if not self._slots.acquire(blocking=False):
            from fastapi.responses import JSONResponse
            response = JSONResponse({"detail": {"code": "REQUEST_CAPACITY_REACHED"}},
                                    status_code=503, headers={"Retry-After": "1"})
            await response(scope, receive, send)
            return
        try:
            await self._serve_http(scope, receive, send)
        finally:
            self._slots.release()

    async def _serve_http(self, scope, receive, send):
        from fastapi.responses import JSONResponse

        async def reject(status, code):
            response = JSONResponse({"detail": {"code": code}}, status_code=status)
            await response(scope, receive, send)

        lengths = [value for name, value in scope.get("headers", ())
                   if name.lower() == b"content-length"]
        declared = None
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                await reject(400, "INVALID_CONTENT_LENGTH")
                return
            digits = lengths[0].lstrip(b"0") or b"0"
            if len(digits) > len(str(self.max_bytes)) or int(digits) > self.max_bytes:
                await reject(413, "REQUEST_BODY_TOO_LARGE")
                return
            declared = int(digits)

        # Count actual chunks even when Content-Length is absent or incorrect.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(chunk) > self.max_bytes - len(body):
                await reject(413, "REQUEST_BODY_TOO_LARGE")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if declared is not None and declared != len(body):
            await reject(400, "INVALID_CONTENT_LENGTH")
            return

        async def buffered_receive():
            if body is not None:
                return consume_body()
            return await receive()

        def consume_body():
            nonlocal body
            data = bytes(body)
            body = None
            return {"type": "http.request", "body": data, "more_body": False}

        await self.app(scope, buffered_receive, send)


_OFFLINE_MAX_JOURNAL_FILES = 4096


def _offline_audit_decision(result):
    # Persist decision identity and stage outcomes, not proposal-controlled text.
    keys = ("run_id", "target_id", "schema_version", "decision", "approved",
            "rule_code", "failed_stage", "policy_digest", "context_digest", "proposal_digest")
    return {**{key: result[key] for key in keys if key in result},
            "trace": [{"stage": step["stage"], "passed": step["passed"]}
                      for step in result["trace"]]}

def _offline_audit_batch(result):
    rows = []
    for row in result["rows"]:
        decision = row["decision_result"]
        rows.append({"row": row["row"], "status": row["status"], "error": row["error"],
                     "decision_result": _offline_audit_decision(decision) if decision is not None else None})
    return {**{key: result[key] for key in ("run", "counts", "identity", "provenance")},
            "rows": rows}

def _mount_offline_run_routes(application, *, max_runs=64, audit_root=None):
    """Bounded local registry of decision-only runs."""
    from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
    from contracts.schemas import ProposalInputError

    if audit_root is not None:
        audit_root = pathlib.Path(audit_root)
        if not audit_root.is_absolute() or not audit_root.is_dir():
            raise ValueError("Run audit root must be an existing absolute directory")
        audit_root = audit_root.resolve(strict=True)

    runs = {}
    lock = threading.RLock()
    root = "/api/v1/runs"

    def persist(journal, run, status, **fields):
        if journal is None:
            return
        from evidence_store.repository import AuditSizeLimitError
        from reporting.session_catalog import OFFLINE_EVENT_MAX_BYTES, OFFLINE_JOURNAL_MAX_BYTES
        from reporting.integrity_manifest import MANIFEST_NAME

        # All callers hold the run registry lock. Count committed files on disk,
        # including after restoration, and reserve one event and its bytes for closure.
        reserve = 0 if status == "RUN_CLOSED" else OFFLINE_EVENT_MAX_BYTES
        file_limit = _OFFLINE_MAX_JOURNAL_FILES - (status != "RUN_CLOSED")
        available = OFFLINE_JOURNAL_MAX_BYTES - reserve
        count = 0
        try:
            if available <= 0 or file_limit <= 0:
                raise AuditSizeLimitError("Journal budget exhausted")
            with os.scandir(journal.storage_dir) as entries:
                for entry in entries:
                    if not (entry.name.endswith(".json") or entry.name == MANIFEST_NAME):
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        raise OSError("Unsafe journal entry")
                    size = entry.stat(follow_symlinks=False).st_size
                    available -= size
                    count += 1
                    if size > OFFLINE_EVENT_MAX_BYTES or available <= 0 or count >= file_limit:
                        raise AuditSizeLimitError("Journal budget exhausted")
            journal.save_evidence({
                "status": status, "mode": "offline", "run_id": run.run_id,
                "target_id": run.describe()["target_id"],
                "observed_http_response": False, **fields,
            }, max_serialized_bytes=min(available, OFFLINE_EVENT_MAX_BYTES))
        except AuditSizeLimitError as exc:
            raise HTTPException(507, detail={"code": "RUN_JOURNAL_LIMIT_REACHED"}) from exc
        except OSError as exc:
            raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc

    def field(body, name, kind):
        if not isinstance(body, dict) or set(body) != {name}:
            raise HTTPException(400, detail={"code": "INVALID_RUN_ENVELOPE"})
        value = body[name]
        if not isinstance(value, kind) or (kind is str and not value.strip()):
            raise HTTPException(400, detail={"code": "INVALID_" + name.upper()})
        return value

    def lookup(run_id, remove=False):
        with lock:
            entry = runs.get(run_id)
            if entry is None:
                raise HTTPException(404, detail={"code": "UNKNOWN_RUN_ID"})
            if remove:
                run, journal = entry
                persist(journal, run, "RUN_CLOSED")
                del runs[run_id]
            return entry

    def selected_profile(body):
        context_id = field(body, "context_id", str)
        profile = _preview_profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})

        return profile

    def check_capacity():
        if len(runs) >= max_runs:
            raise HTTPException(409, detail={"code": "RUN_LIMIT_REACHED"})

    @application.get("/ready")
    def readiness():
        from fastapi.responses import JSONResponse
        from tempfile import TemporaryDirectory

        if audit_root is None:
            return {"status": "ready", "audit_persistence": "DISABLED"}
        # Exercise creation, write, flush, publication and cleanup on the
        # actual filesystem without producing journal events.
        with lock:
            try:
                if audit_root.resolve(strict=True) != audit_root or not audit_root.is_dir():
                    raise OSError("Unsafe audit root")
                with TemporaryDirectory(prefix=".sg-readiness-", dir=audit_root) as directory:
                    staged = pathlib.Path(directory) / "staged"
                    with staged.open("xb") as stream:
                        stream.write(b"sentinelgate-readiness")
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(staged, staged.with_name("published"))
            except (OSError, RuntimeError):
                return JSONResponse({"status": "not_ready", "audit_persistence": "UNAVAILABLE"},
                                    status_code=503)
        return {"status": "ready", "audit_persistence": "AVAILABLE"}

    @application.post(root, status_code=201)
    def create_run(body: Any = Body(...)):
        import re
        from reporting.session_catalog import read_offline_run_report

        request_id = None
        if isinstance(body, dict) and "request_id" in body:
            if set(body) != {"context_id", "request_id"}:
                raise HTTPException(400, detail={"code": "INVALID_RUN_ENVELOPE"})
            request_id = body["request_id"]
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                raise HTTPException(400, detail={"code": "INVALID_REQUEST_ID"})
            if audit_root is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            body = {"context_id": body["context_id"]}
        context_id = field(body, "context_id", str)
        with lock:
            if request_id is not None:
                existing = runs.get(request_id)
                if existing is not None:
                    metadata = existing[0].describe()
                    if metadata["target_id"] != context_id:
                        raise HTTPException(409, detail={"code": "REQUEST_ID_CONFLICT"})
                    return metadata
                folder = audit_root / request_id
                if folder.exists() or folder.is_symlink():
                    try:
                        report = read_offline_run_report(audit_root, request_id)
                    except (OSError, ValueError, RecursionError) as exc:
                        raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc
                    if report["target_id"] != context_id:
                        raise HTTPException(409, detail={"code": "REQUEST_ID_CONFLICT"})
                    if report["closed"]:
                        code = "RUN_ALREADY_CLOSED"
                    elif report["integrity_state"] != "UNSEALED":
                        code = "RUN_REPORT_ONLY"
                    else:
                        code = "RUN_RESTORE_REQUIRED"
                    raise HTTPException(409, detail={"code": code, "run_id": request_id})
            profile = selected_profile(body)
            check_capacity()
            run = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=request_id)
            journal = None
            if audit_root is not None:
                folder = audit_root / run.run_id
                try:
                    folder.mkdir(exist_ok=False)
                except OSError as exc:
                    raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc
                try:
                    journal = EvidenceRepository(storage_dir=str(folder))
                    persist(journal, run, "RUN_CREATED", metadata=run.describe(),
                            context=run.export_context())
                except (OSError, HTTPException) as exc:
                    # Only remove our newly created folder, and only if empty.
                    # Preserve partial or ambiguous records for operator inspection.
                    try:
                        folder.rmdir()
                    except OSError:
                        pass
                    if isinstance(exc, HTTPException):
                        raise
                    raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc
            runs[run.run_id] = (run, journal)

        return run.describe()

    @application.post(root + "/{run_id}/restore")
    def restore_run(run_id: str, body: Any = Body(...)):
        from reporting.session_catalog import restore_offline_run

        if audit_root is None:
            raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"})

        profile = selected_profile(body)
        with lock:
            if run_id in runs:
                raise HTTPException(409, detail={"code": "RUN_ALREADY_ACTIVE"})
            check_capacity()

            try:
                run = restore_offline_run(audit_root, run_id, profile)
                journal = EvidenceRepository(storage_dir=str(audit_root / run_id))
                if journal.get_evidence_records():
                    raise ValueError("Unexpected citable evidence")
            except FileNotFoundError as exc:
                raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"}) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc

            runs[run_id] = (run, journal)
        return run.describe()

    @application.get(root + "/{run_id}/report")
    def get_run_report(run_id: str):
        from reporting.session_catalog import read_offline_run_report

        if audit_root is None:
            raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"})

        with lock:
            try:
                return read_offline_run_report(audit_root, run_id)
            except FileNotFoundError as exc:
                raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"}) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc

    @application.get(root + "/{run_id}")
    def get_run(run_id: str):
        return lookup(run_id)[0].describe()

    @application.delete(root + "/{run_id}")
    def delete_run(run_id: str):
        lookup(run_id, remove=True)
        return {"run_id": run_id, "deleted": True}

    @application.post(root + "/{run_id}/batch")
    def evaluate_batch(run_id: str, body: Any = Body(...)):
        from reasoning.llm_adapter import evaluate_model_output

        with lock:
            run, journal = lookup(run_id)
            if (not isinstance(body, dict)
                    or set(body) not in ({"text", "format"}, {"text", "format", "model_id"})):
                raise HTTPException(400, detail={"code": "INVALID_BATCH_ENVELOPE"})
            if (not isinstance(body["text"], str)
                    or body["format"] not in ("json", "jsonl")):
                raise HTTPException(400, detail={"code": "INVALID_BATCH_INPUT"})
            try:
                result = evaluate_model_output(
                    run, body["text"], format=body["format"], model_id=body.get("model_id")
                )
            except ValueError as exc:
                raise HTTPException(400, detail={"code": "INVALID_BATCH_INPUT"}) from exc
            except RuntimeError as exc:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_CHANGED"}) from exc

            if journal is not None:
                encoded = json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8")
                if len(encoded) > 512 * 1024:
                    raise HTTPException(413, detail={"code": "BATCH_RESULT_TOO_LARGE"})
                persist(journal, run, "RUN_BATCH", audit_detail="STRUCTURED_V1",
                        batch_result=_offline_audit_batch(result))
            return result

    @application.post(root + "/{run_id}/evaluate")
    def evaluate_run(run_id: str, body: Any = Body(...)):
        with lock:
            run, journal = lookup(run_id)
            try:
                proposal = _parse_proposal(field(body, "proposal", dict))
            except ProposalInputError as exc:
                raise HTTPException(400, detail={
                    "code": exc.code,
                    "field": exc.field,
                    "message": str(exc),
                }) from exc

            try:
                result = run.evaluate(proposal)
            except RuntimeError as exc:
                raise HTTPException(
                    409, detail={"code": "RUN_CONTEXT_CHANGED"}
                ) from exc

            # Bind the direct decision to all normalized proposal fields and pinned inputs.
            result = {**result, "context_digest": run.describe()["context_digest"],
                      "proposal_digest": proposal.integrity_digest()}
            persist(journal, run, "RUN_DECISION", audit_detail="STRUCTURED_V1",
                    decision_result=_offline_audit_decision(result),
                    proposal_fingerprint=proposal.fingerprint())
            return result

    @application.post(root + "/{run_id}/response")
    def evaluate_response_text(run_id: str, body: Any = Body(...)):
        """Normalize external model text using the same contract as the reference client."""
        from reasoning.llm_adapter import normalize_scenario_response

        with lock:
            lookup(run_id)
            if (not isinstance(body, dict) or set(body) != {"text"}
                    or not isinstance(body["text"], str)):
                raise HTTPException(400, detail={"code": "INVALID_RESPONSE_ENVELOPE"})
            result = normalize_scenario_response(body["text"])
            proposal = result.pop("proposal")
            result.update(decision_result=None, execution_authorized=False)
            if proposal is not None:
                result["decision_result"] = evaluate_run(
                    run_id, {"proposal": proposal.to_external_dict()}
                )
                result["status"] = "GATE_DECISION"
            return result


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


if __name__ == "__main__":
    import uvicorn

    if RUNTIME_MODE == "offline":
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=int(os.getenv("GUI_PORT", "8000")),
        )
        raise SystemExit(0)

    gui_port = int(os.getenv("GUI_PORT", "8000"))
    gui_url = f"http://127.0.0.1:{gui_port}"
    print("----------------------------------------------------")
    print(" SentinelGate Control Console Starting")
    print(f" Web Interface URL: {gui_url}")
    print("----------------------------------------------------")

    threading.Timer(1.2, lambda: webbrowser.open(gui_url)).start()
    uvicorn.run(app, host="127.0.0.1", port=gui_port)
