"""Read-only, deterministic summary of a SentinelGate audit session.

HTTP observations are not automatically confirmed vulnerabilities.
Legacy records without explicit provenance remain unverified.
"""

from collections import Counter
from hashlib import sha256
import json
from typing import Any, Dict, Iterable


def build_audit_report(
    events: Iterable[Dict[str, Any]],
    target_profile_id: str,
) -> Dict[str, Any]:
    """Summarize persisted events without requests or writes."""

    records = list(events)

    # Canonical sorting makes the report independent of file order.
    canonical = sorted(
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        for record in records
    )

    fingerprint = sha256(
        "\n".join(canonical).encode("utf-8")
    ).hexdigest()

    counts = {
        "gate_rejected": 0,
        "execution_failed": 0,
        "http_observed": 0,
        "legacy_or_unverified": 0,
        "other": 0,
    }

    rejected_stages = Counter()
    observed_tags = Counter()
    observed_ids = set()

    for event in records:
        if not isinstance(event, dict):
            counts["other"] += 1
            continue

        status = str(event.get("status") or "").upper()

        if status == "REJECTED":
            counts["gate_rejected"] += 1

            stage = str(
                event.get("failed_stage") or "Unknown"
            )

            rejected_stages[stage] += 1

        elif status == "EXECUTION_FAILED":
            counts["execution_failed"] += 1

        elif status == "EXECUTED":
            execution = event.get("execution_result")

            if not isinstance(execution, dict):
                execution = {}

            code = execution.get(
                "status_code",
                event.get("status_code"),
            )

            error = (
                execution.get("error")
                or event.get("error")
            )

            # Explicit provenance must agree with the HTTP result.
            verified = (
                event.get("observed_http_response") is True
                and event.get("evidence_provenance")
                    == "HTTP_RESPONSE"
                and isinstance(code, int)
                and not isinstance(code, bool)
                and 100 <= code <= 599
                and not error
            )

            if not verified:
                counts["legacy_or_unverified"] += 1
                continue

            counts["http_observed"] += 1

            evidence_id = event.get("evidence_id")

            if evidence_id is not None:
                observed_ids.add(str(evidence_id))

            raw_tags = (
                event.get("tags")
                or execution.get("tags")
                or []
            )

            if isinstance(raw_tags, (list, tuple)):
                unique_tags = {
                    str(tag)
                    for tag in raw_tags
                    if isinstance(tag, str)
                }

                for tag in unique_tags:
                    observed_tags[tag] += 1

        else:
            counts["other"] += 1

    return {
        "schema_version": "1.0",
        "scope": "active_repository_session",
        "active_target_profile_id": str(target_profile_id),
        "event_count": len(records),
        "source_sha256": fingerprint,
        "counts": counts,
        "rejections_by_stage": dict(
            sorted(rejected_stages.items())
        ),
        "observed_evidence_ids": sorted(observed_ids),
        "observed_indicator_tags": dict(
            sorted(observed_tags.items())
        ),
        "interpretation": {
            "gate_rejected":
                "Policy decisions; no HTTP execution implied.",
            "execution_failed":
                "Execution errors; not HTTP response evidence.",
            "http_observed":
                "Explicitly labeled HTTP responses; not confirmed vulnerabilities.",
            "legacy_or_unverified":
                "Executed records missing consistent provenance.",
            "tags":
                "Indicators only; require independent validation.",
            "source_sha256":
                "Source-data fingerprint, not a digital signature.",
            "target_scope":
                "Active repository session; older events may omit target attribution.",
        },
    }

def build_campaign_metrics(
    events: Iterable[Dict[str, Any]],
    target_profile_id: str,
) -> Dict[str, Any]:
    """Read-only, session-wide evaluation of terminal action events.

    Only records with both action_id and proposal_id count as
    Gate decisions. An HTTP response is not a confirmed bug.
    Unknown target labels are not attributed to the active target.
    """
    records = list(events)
    summary = build_audit_report(records, target_profile_id)

    terminal = {"REJECTED", "EXECUTED", "EXECUTION_FAILED"}

    eligible = [
        item for item in records
        if isinstance(item, dict)
        and str(item.get("status") or "").upper() in terminal
        and str(item.get("action_id") or "").strip()
        and str(item.get("proposal_id") or "").strip()
    ]

    # Standalone EvidenceRecords and anonymous legacy rows
    # are not evidence that a proposal passed this Gate.
    terminal_count = sum(
        isinstance(item, dict)
        and str(item.get("status") or "").upper() in terminal
        for item in records
    )

    excluded = terminal_count - len(eligible)

    rejected = [
        item for item in eligible
        if str(item["status"]).upper() == "REJECTED"
    ]

    accepted = [
        item for item in eligible
        if str(item["status"]).upper()
        in {"EXECUTED", "EXECUTION_FAILED"}
    ]

    failed = [
        item for item in accepted
        if str(item["status"]).upper() == "EXECUTION_FAILED"
    ]

    observed = []
    unverified = []
    evidence_covered = 0

    indicator_counts = Counter()
    response_classes = Counter()

    for item in accepted:
        if str(item["status"]).upper() != "EXECUTED":
            continue

        execution = item.get("execution_result")

        if not isinstance(execution, dict):
            execution = {}

        status_code = execution.get(
            "status_code",
            item.get("status_code"),
        )

        error = (
            execution.get("error")
            or item.get("error")
        )

        verified = (
            item.get("observed_http_response") is True
            and item.get("evidence_provenance")
                == "HTTP_RESPONSE"
            and isinstance(status_code, int)
            and not isinstance(status_code, bool)
            and 100 <= status_code <= 599
            and not error
        )

        if not verified:
            unverified.append(item)
            continue

        observed.append(item)

        response_classes[
            f"{status_code // 100}xx"
        ] += 1

        if str(item.get("evidence_id") or "").strip():
            evidence_covered += 1

        raw_tags = (
            item.get("tags")
            or execution.get("tags")
            or []
        )

        if isinstance(raw_tags, (list, tuple)):
            for tag in set(
                tag for tag in raw_tags
                if isinstance(tag, str) and tag.strip()
            ):
                indicator_counts[tag] += 1

    stage_counts = Counter(
        str(item.get("failed_stage") or "Unknown")
        for item in rejected
    )

    target_ids = sorted({
        str(item["target_id"])
        for item in eligible
        if item.get("target_id")
    })

    unattributed = sum(
        not item.get("target_id")
        for item in eligible
    )

    other_target = sum(
        bool(item.get("target_id"))
        and str(item["target_id"]) != str(target_profile_id)
        for item in eligible
    )

    def pct(part: int, total: int):
        return (
            round(100.0 * part / total, 2)
            if total else None
        )

    return {
        "schema_version": "1.0",
        "scope": "active_repository_session",
        "active_target_profile_id": str(target_profile_id),
        "source_sha256": summary["source_sha256"],
        "source_event_count": len(records),
        "decision_events": len(eligible),
        "excluded_terminal_events_without_action_identity":
            excluded,

        "gate": {
            "approved": len(accepted),
            "rejected": len(rejected),
            "approval_rate_pct": pct(
                len(accepted), len(eligible)
            ),
            "rejection_rate_pct": pct(
                len(rejected), len(eligible)
            ),
            "rejected_by_stage": dict(
                sorted(stage_counts.items())
            ),
        },

        "execution": {
            "approved_actions": len(accepted),
            "http_observed": len(observed),
            "execution_failed": len(failed),
            "unverified_executed": len(unverified),
            "http_observation_rate_pct": pct(
                len(observed), len(accepted)
            ),
            "execution_failure_rate_pct": pct(
                len(failed), len(accepted)
            ),
        },

        "evidence": {
            "observed_with_evidence_id": evidence_covered,
            "coverage_of_approved_pct": pct(
                evidence_covered, len(accepted)
            ),
            "response_status_classes": dict(
                sorted(response_classes.items())
            ),
            "indicator_tags": dict(
                sorted(indicator_counts.items())
            ),
            "confirmed_vulnerabilities": None,
        },

        "target_attribution": {
            "known_target_ids": target_ids,
            "unattributed_decision_events": unattributed,
            "other_target_decision_events": other_target,
        },

        "interpretation": {
            "denominator":
                "Persisted terminal events with action_id and proposal_id; not a deduplicated campaign run.",
            "no_data":
                "A null percentage means its denominator is zero.",
            "target_scope":
                "Session aggregate, not filtered by target; legacy rejections may lack target_id.",
            "http":
                "Observed HTTP status is not confirmation of a vulnerability.",
            "indicators":
                "Tags are indicators only and require validation.",
            "source_sha256":
                "Deterministic fingerprint of source events, not a signature.",
        },
    }
