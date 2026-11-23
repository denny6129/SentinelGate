"""Conservative lifecycle and audit-backed campaign outcomes.

HTTP observations are not confirmed vulnerabilities.
Campaign markers alone cannot establish HTTP evidence.
"""

from typing import Any, Dict, Mapping


def classify_campaign_outcome(
    run: Mapping[str, Any],
) -> Dict[str, str]:
    """Derive an outcome from lifecycle and corroborated audits."""

    lifecycle = run.get("state")
    turns = run.get("recorded_turns")
    audit = run.get("audit_corroboration") or {}

    def result(category, basis, description):
        return {
            "category": category,
            "basis": basis,
            "description": description,
        }

    if lifecycle == "INCONSISTENT":
        return result(
            "INCONSISTENT",
            "UNVERIFIED",
            "Campaign markers have inconsistent metadata.",
        )

    if lifecycle == "ABORTED":
        reasoning = run.get("reasoning_failure")

        if (
            isinstance(reasoning, Mapping)
            and reasoning.get("state") == "CORROBORATED"
        ):
            return result(
                "REASONING_FAILED",
                "AUDIT_CORROBORATED",
                "Campaign aborted after a matching LLM reasoning "
                "failure audit. Earlier HTTP observations, if any, "
                "are reported separately.",
            )

        if turns == 0:
            return result(
                "ABORTED_NO_TURNS",
                "LIFECYCLE_MARKERS_ONLY",
                "Campaign aborted without recorded turns.",
            )

        return result(
            "ABORTED",
            "LIFECYCLE_MARKERS_ONLY",
            "Campaign aborted before normal completion.",
        )

    if lifecycle == "IN_PROGRESS_OR_INTERRUPTED":
        if turns == 0:
            return result(
                "STARTED_NO_TURNS",
                "LIFECYCLE_MARKERS_ONLY",
                "Campaign started without recorded turns.",
            )

        return result(
            "IN_PROGRESS_OR_INTERRUPTED",
            "LIFECYCLE_MARKERS_ONLY",
            "Campaign has turns but no terminal marker.",
        )

    if (
        lifecycle != "COMPLETED"
        or type(turns) is not int
        or turns <= 0
    ):
        return result(
            "INCONSISTENT",
            "UNVERIFIED",
            "Completion metadata is invalid.",
        )

    fields = (
        "matched_rejections",
        "matched_execution_failures",
        "matched_http_observations",
    )

    counts = [audit.get(field) for field in fields]

    valid_counts = all(
        type(value) is int and value >= 0
        for value in counts
    )

    if (
        audit.get("state") != "CORROBORATED"
        or type(audit.get("turns_checked")) is not int
        or audit["turns_checked"] != turns
        or not valid_counts
        or sum(counts) != turns
        or type(audit.get("uncorroborated_turns")) is not int
        or audit["uncorroborated_turns"] != 0
    ):
        return result(
            "UNCORROBORATED",
            "UNVERIFIED",
            "Turn markers lack matching terminal audits.",
        )

    rejected, failed, observed = counts

    if observed:
        return result(
            "HTTP_OBSERVED",
            "AUDIT_CORROBORATED",
            "HTTP responses match persisted Mediator audits; "
            "this does not confirm a vulnerability.",
        )

    if rejected and failed:
        return result(
            "MIXED_REJECTION_AND_EXECUTION_FAILURE",
            "AUDIT_CORROBORATED",
            "Gate rejections and execution failures occurred; "
            "no HTTP observation was corroborated.",
        )

    if failed:
        return result(
            "EXECUTION_FAILED",
            "AUDIT_CORROBORATED",
            "Execution failed without an HTTP observation.",
        )

    if rejected:
        return result(
            "GATE_REJECTED",
            "AUDIT_CORROBORATED",
            "All turns were rejected by the Verification Gate.",
        )

    return result(
        "UNCORROBORATED",
        "UNVERIFIED",
        "No corroborated terminal outcome was found.",
    )


def corroborate_reasoning_failure(
    events,
    run: Mapping[str, Any],
) -> Dict[str, str]:
    """Match exactly one LLM failure to exactly one campaign abort.

    Never infer campaign identity from timestamps or error type alone.
    """
    unverified = {"state": "UNVERIFIED"}

    if run.get("state") != "ABORTED":
        return unverified

    campaign_id = run.get("campaign_id")
    target_id = run.get("target_id")

    if (
        not isinstance(campaign_id, str)
        or not campaign_id
        or not isinstance(target_id, str)
        or not target_id
    ):
        return unverified

    relevant = [
        event for event in events
        if isinstance(event, Mapping)
        and event.get("campaign_id") == campaign_id
    ]

    failures = [
        event for event in relevant
        if event.get("status") == "REASONING_FAILED"
    ]

    aborts = [
        event for event in relevant
        if event.get("status") == "CAMPAIGN_ABORTED"
    ]

    # Duplicates and missing terminal events are ambiguous.
    if len(failures) != 1 or len(aborts) != 1:
        return unverified

    failure = failures[0]
    abort = aborts[0]
    error_type = failure.get("error_type")

    if (
        failure.get("target_id") != target_id
        or abort.get("target_id") != target_id
        or failure.get("stage") != "LLM_REASONING"
        or failure.get("observed_http_response") is not False
        or "execution_result" in failure
        or "evidence_id" in failure
        or not isinstance(error_type, str)
        or not error_type
        or len(error_type) > 128
        or not error_type.isidentifier()
        or abort.get("error_type") != error_type
    ):
        return unverified

    return {
        "state": "CORROBORATED",
        "error_type": error_type,
    }
