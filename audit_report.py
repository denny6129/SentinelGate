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
