"""Pure presentation helpers for the supervisor dashboard."""

import re

from reasoning.llm_adapter import ContextBudget


def _redacted_failure_reason(exc):
    error_name = type(exc).__name__
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_name):
        error_name = "unexpected error"
    return f"Assessment stopped because of {error_name}."


def _dashboard_context(runner, provider):
    budget = getattr(runner, "context_budget", None)
    if not isinstance(budget, ContextBudget):
        budget = ContextBudget.for_profile("compact_local")
    diagnostics = getattr(runner, "context_diagnostics", None)
    truncated = None
    if isinstance(diagnostics, dict):
        truncated = (
            any(diagnostics.values())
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
