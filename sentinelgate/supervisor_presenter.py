"""Pure presentation helpers for the supervisor dashboard."""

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
