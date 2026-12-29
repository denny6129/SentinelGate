"""Local decision-only workbench. No provider credentials or target execution."""

import base64
import hashlib
import json
from pathlib import Path
from importlib.resources import files as package_files
from tempfile import TemporaryDirectory

from fastapi import Body, HTTPException, Request
from fastapi.responses import HTMLResponse

from contracts.schemas import load_target_profile
from sentinelgate.common import FAVICON_LINK, LOGO_SVG


def describe_profile(profile):
    return {
        "version": 1,
        "target_id": profile.target_id,
        "base_url": profile.base_url,
        "authorized": profile.authorized,
        "allowed_origins": sorted(profile.allowed_origins),
        "allowed_methods": sorted(profile.allowed_methods),
        "allowed_header_names": sorted(profile.allowed_header_names),
        "allowed_ip_cidrs": sorted(profile.allowed_ip_cidrs),
        "max_payload_length": profile.max_payload_length,
        "scope_description": profile.scope_description,
        "tech_stack": list(profile.tech_stack),
    }


def mount_workbench(app, profiles):
    def workspace_root(request: Request):
        if getattr(request.app.state, "supervised_landing", False):
            return serve_supervised_workspace()
        return serve_workbench()

    app.add_api_route("/", workspace_root, methods=["GET"], include_in_schema=False)

    @app.get("/api/v1/evaluation-contexts/{context_id}")
    def context_details(context_id: str):
        profile = profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})
        from gate.handlers import describe_assessment_contract

        try:
            contract = describe_assessment_contract(profile)
        except (ValueError, TypeError):
            raise HTTPException(409, detail={"code": "INVALID_ASSESSMENT_POLICY"}) from None
        # Keep the portable profile serializer unchanged: model runners and
        # profile registration consume that schema directly.
        return {**describe_profile(profile), "assessment_contract": contract}

    @app.post("/api/v1/profiles/validate")
    def validate_profile(body: object = Body(...)):
        # Reuse the authoritative file loader without registering or saving a policy.
        try:
            raw = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(raw) > 65536:
                raise ValueError("Profile too large")
            with TemporaryDirectory(prefix="sg-profile-validation-") as folder:
                path = Path(folder) / "candidate.json"
                path.write_bytes(raw)
                profile = load_target_profile(path)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise HTTPException(400, detail={"code": "INVALID_PROFILE"}) from None
        except OSError:
            raise HTTPException(503, detail={"code": "PROFILE_VALIDATION_UNAVAILABLE"}) from None
        return {"valid": True, "registered": False, "profile": describe_profile(profile)}



_ASSETS = package_files("sentinelgate").joinpath("assets")

STYLE = _ASSETS.joinpath("workbench.css").read_text(encoding="utf-8")

MARKUP = _ASSETS.joinpath("workbench.html").read_text(encoding="utf-8")

SCRIPT = _ASSETS.joinpath("workbench.js").read_text(encoding="utf-8")


def serve_workbench():
    def hash_source(source):
        return base64.b64encode(hashlib.sha256(source.encode("utf-8")).digest()).decode("ascii")

    page = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>SentinelGate | Evaluation workspace</title>" + FAVICON_LINK + "<style>" + STYLE +
            "</style></head><body>" + MARKUP.replace("__SG_LOGO__", LOGO_SVG) + "<script>" + SCRIPT + "</script></body></html>")
    return HTMLResponse(page, headers={
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            "default-src 'none'; connect-src 'self'; img-src data:; "
            f"script-src 'sha256-{hash_source(SCRIPT)}'; style-src 'sha256-{hash_source(STYLE)}'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
    })


def serve_supervised_workspace():
    page = _ASSETS.joinpath("supervised.html").read_text(
        encoding="utf-8"
    ).replace("__SG_LOGO__", LOGO_SVG).replace(
        "__SG_FAVICON__", FAVICON_LINK
    ).replace(
        "__SG_ERROR_EXPLAINERS__",
        json.dumps(serializable_error_explainers(), ensure_ascii=False, sort_keys=True),
    )
    return HTMLResponse(page, headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        ),
    })


# Read-only projection of an explicitly operator-selected, local managed audit
# directory. These files are not authenticated attestations or live executions.
def read_managed_observation_catalog(directory):
    import os
    import re
    import stat
    from datetime import datetime
    from heapq import nlargest

    root = Path(directory)
    if root.is_symlink() or root.resolve() != root or not root.is_dir():
        raise OSError("Managed audit directory unavailable")

    def entries(path):
        # Fail closed on pathological directory sizes. No recursive traversal.
        with os.scandir(path) as iterator:
            for i, entry in enumerate(iterator):
                if i >= 4096:
                    raise OSError("Managed audit directory exceeds scan limit")
                yield entry

    def safe(path, *, folder=False):
        try:
            info = path.lstat()
            return (path.resolve() == path and not path.is_symlink()
                    and (stat.S_ISDIR(info.st_mode) if folder else
                         stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                         and 0 < info.st_size <= 2 * 1024 * 1024))
        except (OSError, RuntimeError, ValueError):
            return False

    def identifier(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) is not None

    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    def project(record):
        if not isinstance(record, dict):
            return None
        status = record.get("status")
        if status not in ("EXECUTED", "REJECTED", "EXECUTION_FAILED"):
            return None
        keys = ("action_id", "proposal_id", "target_id")
        if not all(identifier(record.get(key)) for key in keys):
            return None
        timestamp = record.get("timestamp")
        if not isinstance(timestamp, str) or len(timestamp) > 64:
            return None
        if datetime.fromisoformat(timestamp).utcoffset() is None:
            return None
        result = {key: record[key] for key in keys}
        result.update(status=status, timestamp=timestamp,
                      provenance="LOCAL_MANAGED_AUDIT_UNVERIFIED")
        if status == "EXECUTED":
            execution = record.get("execution_result")
            length = record.get("response_length")
            if (record.get("observed_http_response") is not True
                    or record.get("evidence_provenance") != "HTTP_RESPONSE"
                    or not identifier(record.get("evidence_id"))
                    or record.get("http_method") not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
                    or not isinstance(execution, dict) or execution.get("error") or record.get("error")
                    or type(execution.get("status_code")) is not int
                    or not 100 <= execution["status_code"] <= 599
                    or type(length) is not int or not 0 <= length <= 2**53-1
                    or type(execution.get("response_length")) is not int
                    or execution["response_length"] != length):
                return None
            result.update(evidence_id=record["evidence_id"], http_method=record["http_method"],
                          reported_status_code=execution["status_code"], reported_response_length=length)
        else:
            if ("evidence_id" in record or "execution_result" in record
                    or record.get("observed_http_response", False) is not False
                    or record.get("evidence_provenance", "NONE") != "NONE"
                    or not identifier(record.get("failed_stage"))):
                return None
            result["failed_stage"] = record["failed_stage"]
        binding = record.get("managed_decision_binding")
        if "managed_decision_binding" in record:
            if (not isinstance(binding, dict) or type(binding.get("version")) is not int
                    or binding["version"] != 1 or not digest(binding.get("proposal_digest"))
                    or not digest(binding.get("execution_context_digest"))
                    or binding.get("decision") != ("DENY" if status == "REJECTED" else "ALLOW")):
                return None
            result["managed_decision_binding"] = {key: binding[key] for key in (
                "version", "proposal_digest", "execution_context_digest", "decision")}
        return result

    # Runtime session directories only; exclude the repository's pytest
    # sessions. This is a naming filter, not evidence authenticity verification.
    folders = [Path(entry.path) for entry in entries(root)
               if re.fullmatch(r"\d{8}_\d{6}_(?:live-llm|mock-llm)_.+", entry.name)
               and safe(Path(entry.path), folder=True)]
    recent_folders = nlargest(16, folders, key=lambda p: p.name)
    candidates = []
    for folder in recent_folders:
        for entry in entries(folder):
            if entry.name.startswith("evidence_") and entry.name.endswith(".json"):
                path = Path(entry.path)
                if safe(path):
                    candidates.append(path)
                if len(candidates) > 8192:
                    raise OSError("Managed audit catalog exceeds scan limit")
    recent = nlargest(48, candidates, key=lambda p: (p.name, p.parent.name))
    records, invalid = [], 0
    for path in recent:
        if len(records) >= 24:
            break
        try:
            if not safe(path.parent, folder=True) or not safe(path):
                raise ValueError("Unsafe audit record")
            before = path.stat()
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if (not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode)
                        or opened.st_nlink != 1):
                    raise ValueError("Changed audit record")
                raw = stream.read(2 * 1024 * 1024 + 1)
                after = os.fstat(stream.fileno())
            if (len(raw) > 2 * 1024 * 1024 or opened.st_size != after.st_size
                    or opened.st_mtime_ns != after.st_mtime_ns or not safe(path)):
                raise ValueError("Changed or oversized audit record")
            row = project(json.loads(raw.decode("utf-8")))
            if row is not None:
                records.append(row)
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError, OverflowError):
            invalid += 1
    return {"version": 1, "provenance": "LOCAL_MANAGED_AUDIT_UNVERIFIED",
            "execution_authorized": False, "record_count": len(records),
            "records": records, "invalid_files": invalid,
            "bounded": len(folders) > len(recent_folders) or len(candidates) > len(recent)
                       or len(records) == 24}


def mount_managed_observation_catalog(app, directory):
    """Mount only in the authenticated desktop service, never in the base API."""
    from fastapi.responses import JSONResponse

    app.state.managed_report_directory = directory

    @app.get("/api/v1/workspace/managed-observations")
    def local_managed_observations():
        try:
            value = read_managed_observation_catalog(directory)
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(503, detail={"code": "MANAGED_AUDIT_UNAVAILABLE"}) from None
        return JSONResponse(value, headers={"Cache-Control": "no-store"})



def managed_backend_status():
    """Fixed loopback health probe; no proxy, redirect, credential or target call."""
    from http.client import HTTPConnection, HTTPException as HTTPClientError
    import re

    unavailable = {"status": "UNAVAILABLE", "execution_authorized": False}
    conn = HTTPConnection("127.0.0.1", 8000, timeout=2)
    try:
        conn.request("GET", "/health", headers={"Accept": "application/json", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            return unavailable
        raw = response.read(8193)
        if len(raw) > 8192:
            return unavailable
        value = json.loads(raw)
        if not isinstance(value, dict):
            return unavailable
        target = value.get("target_id")
        if (value.get("status") != "healthy" or value.get("module") != "SentinelGate Core"
                or not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", target)):
            return unavailable
        return {"status": "REPORTED_HEALTHY", "target_id": target, "execution_authorized": False}
    except (OSError, HTTPClientError, ValueError, RecursionError):
        return unavailable
    finally:
        conn.close()


def mount_managed_backend_status(app):
    from fastapi.responses import JSONResponse

    @app.get("/api/v1/workspace/managed-status")
    def local_managed_status():
        return JSONResponse(managed_backend_status(), headers={"Cache-Control": "no-store"})

# --- Merged from sentinelgate/supervisor_presenter.py ---
import re
from types import MappingProxyType

from reasoning.llm_adapter import ContextBudget

API_ERROR_CODES = frozenset({
    "APPROVAL_IN_PROGRESS",
    "ARCHIVE_RECOVERY_REQUIRED",
    "ASSESSMENT_ALREADY_OPEN",
    "ASSESSMENT_BUSY",
    "AUTHORIZATION_REQUIRED",
    "BUDGET_EXHAUSTED",
    "CHECK_CANONICAL_HEAD_URLS_AND_SCOPE",
    "CHECK_PROVIDER_CONFIG_AND_CREDENTIAL",
    "CLIENT_DISCONNECT_REJECTED",
    "CONNECTED_ACCESS_DENIED",
    "CONNECTED_CANCEL_FAILED",
    "CONNECTED_JOB_LIMIT",
    "CONNECTED_JOB_NOT_RUNNING",
    "CONNECTED_RUN_BUSY",
    "CONNECTED_START_FAILED",
    "EVIDENCE_ALREADY_VERIFIED",
    "EVIDENCE_NOT_FOUND",
    "EXECUTED_EVIDENCE_NOT_FOUND",
    "FINISH_ACTIVE_ASSESSMENT_FIRST",
    "INCOMPATIBLE_EVIDENCE",
    "INVALID_ASSESSMENT_OBJECTIVE",
    "INVALID_ASSESSMENT_POLICY",
    "INVALID_CANCEL_REQUEST",
    "INVALID_CLEANUP_ACTION",
    "INVALID_CLIENT_HEARTBEAT",
    "INVALID_CONNECTED_REQUEST",
    "INVALID_CONTROL_REVIEW",
    "INVALID_CREDENTIAL_REMOVAL",
    "INVALID_CREDENTIAL_RETENTION",
    "INVALID_DOCKER_ACTION",
    "INVALID_DRIVER_MODE",
    "INVALID_EVIDENCE_REF",
    "INVALID_FINDING_VERIFICATION",
    "INVALID_GGUF_MODEL",
    "INVALID_LLAMA_SERVER_EXECUTABLE",
    "INVALID_LOCAL_LLM_PATH",
    "INVALID_LOCAL_LLM_REQUEST",
    "INVALID_MAX_STEPS",
    "INVALID_OPERATOR_ACTION",
    "INVALID_OPERATOR_FOCUS",
    "INVALID_OPERATOR_TASK",
    "INVALID_OR_STALE_ACTION",
    "INVALID_POLICY_MODE",
    "INVALID_PROFILE",
    "INVALID_PROVIDER_CONFIGURATION",
    "INVALID_REMEDIATION",
    "INVALID_REPORT_CURSOR",
    "INVALID_REPORT_FINDINGS",
    "INVALID_REPORT_FORMAT",
    "INVALID_REPORT_PAGE",
    "INVALID_REPORT_REQUEST",
    "INVALID_ROUTE_MANIFEST",
    "INVALID_SIGNAL_DISMISSAL",
    "INVALID_STAGE_TRANSITION",
    "INVALID_START",
    "INVALID_SUPERVISOR_CONTINUE",
    "INVALID_SUPERVISOR_PREREQUISITES",
    "INVALID_SUPERVISOR_ROLES",
    "INVALID_SUPERVISOR_START",
    "INVALID_SUPERVISOR_TOOL_MANIFESTS",
    "INVALID_TARGET_URL",
    "INVALID_TASK_BEHAVIOR",
    "INVALID_TASK_CONTEXT",
    "INVALID_TASK_PROMPT",
    "INVALID_TASK_STEPS",
    "INVALID_URL_LIST",
    "LOCAL_LLM_ALREADY_RUNNING",
    "MANAGED_AUDIT_UNAVAILABLE",
    "NOT_AN_ORPHAN_RUN",
    "ORPHAN_CLEANUP_FAILED",
    "PROFILE_FILES_CHANGED",
    "PROFILE_ID_CONFLICT",
    "PROFILE_LIMIT",
    "PROFILE_REGISTRATION_UNAVAILABLE",
    "PROFILE_VALIDATION_UNAVAILABLE",
    "PROVIDER_CONNECTION_REQUIRED",
    "REDACT_MANIFEST_IDENTIFIERS",
    "OUT_OF_SCOPE",
    "REPORT_DELETE_FAILED",
    "REPORT_DELETE_INCOMPLETE",
    "REPORT_HISTORY_UNAVAILABLE",
    "REPORT_NOT_FOUND",
    "REPORT_NOT_FRESH",
    "REPORT_NOT_READY",
    "REPORT_RECOVERY_REQUIRED",
    "REPORT_UNAVAILABLE",
    "REVIEW_NOT_READY",
    "REVIEW_REASON_REQUIRED",
    "REVIEW_REQUIRES_ENDED_SESSION",
    "REVIEW_SAVED_REPORT_UNAVAILABLE",
    "REVISION_NOT_FOUND",
    "SELECT_AUTHORIZED_TARGET_AND_PROVIDER",
    "SENSITIVE_PROVIDER_INPUT",
    "SESSION_ACTIVE",
    "SESSION_ARCHIVED",
    "SESSION_CHANGED",
    "SESSION_START_IN_PROGRESS",
    "SESSION_STEP_LIMIT",
    "SESSION_CLOSED",
    "SIGNAL_ALREADY_PROMOTED",
    "SIGNAL_NOT_FOUND",
    "SIGNED_SOURCE_REVISION_REQUIRED",
    "SNAPSHOT_UNAVAILABLE",
    "STALE_PREVIEW",
    "STALE_REVIEW_REFRESH_SESSION",
    "SUPERVISOR_ALREADY_STARTED",
    "SUPERVISOR_GUARD_REQUIRED",
    "SUPERVISOR_NOT_CONTINUABLE",
    "SUPERVISOR_NOT_PAUSED",
    "SUPERVISOR_NOT_RUNNING",
    "SUPERVISOR_NOT_STARTED",
    "SUPERVISOR_PREREQUISITES_REQUIRED",
    "SUPERVISOR_REPORT_CATALOG_UNAVAILABLE",
    "SUPERVISOR_START_FAILED",
    "SUPERVISOR_STEP_BUDGET_EXHAUSTED",
    "TASK_QUEUE_FULL",
    "TARGET_AUTHORIZATION_REQUIRED",
    "TARGET_REACHABILITY_REQUIRED",
    "TARGET_SCOPE_REGISTRATION_FAILED",
    "TARGET_SCOPE_REJECTED",
    "UNKNOWN_CONTEXT_ID",
    "UNKNOWN_EVIDENCE",
    "UNKNOWN_FINDING",
    "UNKNOWN_PROVIDER_ID",
    "UNKNOWN_WORKSPACE_PROFILE",
    "UNSUPPORTED_VULN_CLASS",
    "WORKSPACE_ACCESS_DENIED",
    "WORKSPACE_SESSION_EXPIRED",
    "WORKSPACE_TOKEN_IN_JOB_INPUT",
})


_EN_IT = {
    "APPROVAL_IN_PROGRESS": {
        "en": {
            "headline": "An approval decision is in progress",
            "action": "Wait for the approval to finish, refresh the session, and retry.",
        },
        "it": {
            "headline": "Una decisione di approvazione è in corso",
            "action": "Attendi il completamento, aggiorna la sessione e riprova.",
        },
    },
    "ARCHIVE_RECOVERY_REQUIRED": {
        "en": {
            "headline": "Deletion is blocked because archive recovery is required",
            "action": (
                "Stop all writers and preserve both the primary and mirror trees, "
                "including hidden files. Do not delete publication or deletion "
                "markers. Inspect the exact run under the recovery procedure in "
                "docs/SESSION-RECOVERY.md."
            ),
        },
        "it": {
            "headline": "L'eliminazione è bloccata: è necessario recuperare l'archivio",
            "action": (
                "Arresta tutti i processi di scrittura e conserva sia l'albero "
                "principale sia la copia, inclusi i file nascosti. Non eliminare i "
                "marcatori di pubblicazione o eliminazione. Controlla la sessione "
                "esatta seguendo docs/SESSION-RECOVERY.md."
            ),
        },
    },
    "BUDGET_EXHAUSTED": {
        "en": {
            "headline": "The assessment step budget is exhausted",
            "action": "Review the incomplete report, then continue explicitly in small step increments if appropriate.",
        },
        "it": {
            "headline": "Il budget dei passaggi è esaurito",
            "action": "Esamina il report incompleto, poi continua esplicitamente con piccoli incrementi se appropriato.",
        },
    },
    "SUPERVISOR_STEP_BUDGET_EXHAUSTED": {
        "en": {
            "headline": "The assessment step budget is exhausted",
            "action": "Review the incomplete report, then continue explicitly in small step increments if appropriate.",
        },
        "it": {
            "headline": "Il budget dei passaggi è esaurito",
            "action": "Esamina il report incompleto, poi continua esplicitamente con piccoli incrementi se appropriato.",
        },
    },
    "SNAPSHOT_UNAVAILABLE": {
        "en": {
            "headline": "The saved report snapshot is unavailable",
            "action": "Stop writers, preserve the saved trees and inspect the archive before retrying the report or deletion.",
        },
        "it": {
            "headline": "L'istantanea del report salvato non è disponibile",
            "action": "Arresta le scritture, conserva gli alberi salvati e controlla l'archivio prima di riprovare report o eliminazione.",
        },
    },
    "REPORT_HISTORY_UNAVAILABLE": {
        "en": {
            "headline": "The saved report history is unavailable",
            "action": "Preserve the archive and its hidden files, then inspect the report history and recovery markers.",
        },
        "it": {
            "headline": "La cronologia del report salvato non è disponibile",
            "action": "Conserva l'archivio e i file nascosti, quindi controlla la cronologia del report e i marcatori di recupero.",
        },
    },
    "REPORT_DELETE_INCOMPLETE": {
        "en": {
            "headline": "Deletion stopped before both archive trees were removed",
            "action": "Do not retry destructively. Preserve both trees and the deletion marker, then follow the recovery procedure.",
        },
        "it": {
            "headline": "L'eliminazione si è fermata prima di rimuovere entrambi gli alberi",
            "action": "Non riprovare in modo distruttivo. Conserva entrambi gli alberi e il marcatore, poi segui la procedura di recupero.",
        },
    },
    "REPORT_DELETE_FAILED": {
        "en": {
            "headline": "The saved report could not be deleted",
            "action": "Check storage access and archive recovery state. Preserve all files and retry only after the archive is consistent.",
        },
        "it": {
            "headline": "Il report salvato non è stato eliminato",
            "action": "Controlla accesso allo storage e stato di recupero. Conserva tutti i file e riprova solo quando l'archivio è coerente.",
        },
    },
    "SESSION_ACTIVE": {
        "en": {
            "headline": "The session is still active",
            "action": "Stop the active writer and wait for the session to become terminal before trying again.",
        },
        "it": {
            "headline": "La sessione è ancora attiva",
            "action": "Arresta il processo attivo e attendi che la sessione sia terminata prima di riprovare.",
        },
    },
    "SESSION_ARCHIVED": {
        "en": {
            "headline": "The signed review is protected from deletion",
            "action": "Keep the archive intact. Archived signed reviews cannot be edited, continued or deleted in the workspace.",
        },
        "it": {
            "headline": "La revisione firmata è protetta dall'eliminazione",
            "action": "Mantieni integro l'archivio. Le revisioni firmate archiviate non possono essere modificate, proseguite o eliminate.",
        },
    },
    "SESSION_CHANGED": {
        "en": {
            "headline": "The session changed during the operation",
            "action": "Refresh the saved runs and review the latest revision before retrying.",
        },
        "it": {
            "headline": "La sessione è cambiata durante l'operazione",
            "action": "Aggiorna le sessioni salvate ed esamina l'ultima revisione prima di riprovare.",
        },
    },
    "REPORT_NOT_FOUND": {
        "en": {
            "headline": "The selected report is not available",
            "action": "Refresh saved runs, then select an existing run. Do not remove archive markers or retained trees.",
        },
        "it": {
            "headline": "Il report selezionato non è disponibile",
            "action": "Aggiorna le sessioni salvate e seleziona una sessione esistente. Non rimuovere marcatori o alberi conservati.",
        },
    },
}


def _default_explainer(code):
    normalized = code.replace("_", " ").lower()
    en = {
        "headline": f"The operation could not be completed: {normalized}",
        "action": "Refresh the workspace, check the relevant configuration or saved-run state, and retry when the condition is resolved.",
    }
    it = {
        "headline": f"L'operazione non è stata completata: {normalized}",
        "action": "Aggiorna il workspace, controlla la configurazione o lo stato della sessione salvata e riprova quando il problema è risolto.",
    }
    return {"en": en, "it": it}


ERROR_EXPLAINERS = MappingProxyType({
    code: MappingProxyType(_EN_IT.get(code, _default_explainer(code)))
    for code in API_ERROR_CODES
})


def serializable_error_explainers():
    return {code: {language: dict(copy) for language, copy in value.items()}
            for code, value in ERROR_EXPLAINERS.items()}


def _redacted_failure_reason(exc):
    error_name = type(exc).__name__
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_name):
        error_name = "unexpected error"
    return f"Assessment stopped because of {error_name}."


_TRUNCATION_CAUSE_KEYS = (
    "evidence_omitted",
    "snippet_truncated",
    "memory_truncated",
    "rejection_history_truncated",
    "operator_guidance_truncated",
    "operator_context_truncated",
    "byte_budget_truncated",
    "prompt_truncated",
)


def _dashboard_context(runner, provider):
    budget = getattr(runner, "context_budget", None)
    if not isinstance(budget, ContextBudget):
        budget = ContextBudget.for_profile("compact_local")
    diagnostics = getattr(runner, "context_diagnostics", None)
    truncated = None
    if isinstance(diagnostics, dict):
        truncated = (
            any(diagnostics.get(key) is True for key in _TRUNCATION_CAUSE_KEYS)
            or getattr(provider, "last_prompt_truncated", False) is True
        )
    adapter = getattr(provider, "_provider", provider)
    capacity = getattr(adapter, "last_capacity", None)
    return {
        **budget.to_dict(),
        "truncated": truncated,
        "configured_capacity": getattr(adapter, "context_capacity", 32768),
        "configured_capacity_is_ceiling": (
            getattr(adapter, "context_capacity", 32768) == 32768
        ),
        "capacity_estimation_method": (
            capacity.get("estimator") if isinstance(capacity, dict)
            else "UTF8_BYTES"
        ),
        "sdk_attempts": getattr(adapter, "transport_attempts", None),
        "confirmed_responses": getattr(adapter, "confirmed_responses", None),
        "provider_diagnostic": getattr(runner, "provider_diagnostic", None),
    }


def _supervised_observation_count(initial_observation, turns):
    evidence_ids = set()
    anonymous_count = 0
    executions = [initial_observation]
    for turn in turns:
        executions.append(turn.get("outcome"))
        feedback = (turn.get("supervisor") or {}).get("feedback") or {}
        executions.append(feedback.get("execution_result"))
    for execution in executions:
        if not isinstance(execution, dict) or execution.get(
            "observed_http_response"
        ) is not True:
            continue
        evidence_id = execution.get("evidence_id")
        if isinstance(evidence_id, str) and evidence_id:
            evidence_ids.add(evidence_id)
        else:
            anonymous_count += 1
    return len(evidence_ids) + anonymous_count
