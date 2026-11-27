"""Read-only campaign corroboration using Mediator audit events."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from typing import Any, Dict, Iterable


_TERMINAL = {"REJECTED", "EXECUTION_FAILED", "EXECUTED"}

_EXPECTED = {
    "rejected": "REJECTED",
    "execution_failed": "EXECUTION_FAILED",
    "success": "EXECUTED",
}


def event_source_sha256(events, *, default=None) -> str:
    """Hash canonical events in order-independent form, retaining duplicates."""
    canonical = sorted(json.dumps(event, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=False, default=default)
                       for event in events)
    return sha256("\n".join(canonical).encode("utf-8")).hexdigest()


def _identity(event):
    action = event.get("action_id")
    proposal = event.get("proposal_id")

    if not all(
        isinstance(value, str) and value.strip()
        for value in (action, proposal)
    ):
        return None

    return action, proposal


def _is_response(record):
    execution = record.get("execution_result")

    if not isinstance(execution, dict):
        return False

    code = execution.get("status_code")

    return (
        record.get("status") == "EXECUTED"
        and record.get("observed_http_response") is True
        and record.get("evidence_provenance") == "HTTP_RESPONSE"
        and type(code) is int
        and 100 <= code <= 599
        and not execution.get("error")
        and not record.get("error")
    )


def corroborate_campaign_turns(
    events: Iterable[Dict[str, Any]],
    campaign_id: str,
    target_id: str | None,
) -> Dict[str, Any]:
    """Corroborate each turn against a unique persisted terminal audit."""

    records = [
        item for item in events
        if isinstance(item, dict)
    ]

    markers = [
        item for item in records
        if item.get("status") == "CAMPAIGN_TURN"
        and item.get("campaign_id") == campaign_id
    ]

    terminal = defaultdict(list)
    evidence_ids = Counter()
    marker_owners = defaultdict(set)

    for record in records:
        identity = _identity(record)
        status = record.get("status")

        if (
            isinstance(status, str)
            and status in _TERMINAL
            and identity
        ):
            terminal[identity].append(record)

            if status == "EXECUTED":
                evidence_id = record.get("evidence_id")

                if (
                    isinstance(evidence_id, str)
                    and evidence_id.strip()
                ):
                    evidence_ids[evidence_id] += 1

        if (
            status == "CAMPAIGN_TURN"
            and identity
            and isinstance(record.get("campaign_id"), str)
        ):
            marker_owners[identity].add(record["campaign_id"])

    counts = Counter()
    issues = []
    corroborated_ids = set()
    trusted_indicators = Counter()

    ordered_markers = sorted(
        markers,
        key=lambda item: json.dumps(
            item,
            sort_keys=True,
            default=str,
        ),
    )

    for marker in ordered_markers:
        turn_index = marker.get("turn_index")
        identity = _identity(marker)
        reason = None

        if identity is None:
            reason = "MISSING_ACTION_IDENTITY"

        elif len(marker_owners[identity]) != 1:
            reason = "IDENTITY_REUSED_BETWEEN_CAMPAIGNS"

        else:
            candidates = terminal.get(identity, [])

            if len(candidates) == 0:
                reason = "MISSING_TERMINAL_AUDIT"

            elif len(candidates) != 1:
                reason = "DUPLICATE_TERMINAL_AUDIT"

            else:
                audit = candidates[0]
                expected = _EXPECTED.get(marker.get("outcome"))

                if expected is None or audit.get("status") != expected:
                    reason = "OUTCOME_MISMATCH"

                elif (
                    isinstance(target_id, str)
                    and target_id
                    and audit.get("target_id") is not None
                    and audit.get("target_id") != target_id
                ):
                    reason = "TARGET_MISMATCH"

                elif expected == "REJECTED":
                    if (
                        marker.get("failed_stage") is not None
                        and marker.get("failed_stage")
                            != audit.get("failed_stage")
                    ):
                        reason = "GATE_STAGE_MISMATCH"

                    elif marker.get("observed_http_response") is True:
                        reason = "REJECTION_CLAIMS_HTTP"

                    else:
                        counts["rejections"] += 1

                elif expected == "EXECUTION_FAILED":
                    if (
                        audit.get("observed_http_response") is not False
                        or audit.get("evidence_provenance") != "NONE"
                        or bool(marker.get("observed_http_response"))
                    ):
                        reason = "FAILURE_PROVENANCE_MISMATCH"

                    else:
                        counts["execution_failures"] += 1

                else:
                    evidence_id = audit.get("evidence_id")

                    if not _is_response(audit):
                        reason = "INVALID_HTTP_AUDIT_PROVENANCE"

                    elif (
                        marker.get("observed_http_response") is not True
                        or type(marker.get("http_status_code")) is not int
                        or marker["http_status_code"]
                            != audit["execution_result"]["status_code"]
                        or not isinstance(evidence_id, str)
                        or not evidence_id.strip()
                        or marker.get("evidence_id") != evidence_id
                    ):
                        reason = "HTTP_EVIDENCE_MISMATCH"

                    elif evidence_ids[evidence_id] != 1:
                        reason = "DUPLICATE_EVIDENCE_ID"

                    else:
                        counts["http_observations"] += 1
                        corroborated_ids.add(evidence_id)

                        raw_tags = audit.get("tags")

                        if not isinstance(raw_tags, list):
                            raw_tags = []

                        for tag in set(
                            value for value in raw_tags
                            if (
                                isinstance(value, str)
                                and value.strip()
                            )
                        ):
                            trusted_indicators[tag] += 1

        if reason:
            counts["uncorroborated"] += 1

            issues.append({
                "turn_index": (
                    turn_index
                    if type(turn_index) is int
                    else None
                ),
                "code": reason,
            })

    # Hash both campaign markers and associated terminal audit records.
    # This is a fingerprint, not a cryptographic authenticity guarantee.
    linked_identities = {
        _identity(marker)
        for marker in markers
    }

    source_events = [
        item for item in records
        if (
            item.get("campaign_id") == campaign_id
            and isinstance(item.get("status"), str)
            and item["status"].startswith("CAMPAIGN_")
        )
        or (
            isinstance(item.get("status"), str)
            and item["status"] in _TERMINAL
            and _identity(item) in linked_identities
        )
    ]

    fingerprint = event_source_sha256(source_events, default=str)

    if not markers:
        state = "NO_TURNS"
    elif issues:
        state = "UNVERIFIED"
    else:
        state = "CORROBORATED"

    return {
        "state": state,
        "turns_checked": len(markers),
        "matched_rejections": counts["rejections"],
        "matched_execution_failures": counts["execution_failures"],
        "matched_http_observations": counts["http_observations"],
        "uncorroborated_turns": counts["uncorroborated"],
        "corroborated_evidence_ids": sorted(corroborated_ids),
        "corroborated_indicator_tags": dict(
            sorted(trusted_indicators.items())
        ),
        "issues": issues,
        "linked_source_sha256": fingerprint,
        "interpretation": (
            "Corroborated means a campaign marker matches exactly "
            "one stored Mediator terminal audit event. This is not "
            "proof of an authentic HTTP response or a vulnerability."
        ),
    }
