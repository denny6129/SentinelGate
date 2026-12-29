"""Read-only, deterministic summary of a SentinelGate audit session.

HTTP observations are not automatically confirmed vulnerabilities.
Legacy records without explicit provenance remain unverified.
"""


from collections import Counter
from evidence_store.repository import EvidenceRepository
from hashlib import sha256
import json
from typing import Any, Dict, Iterable


# Use the same structural validation as the evidence repository.
_AUDIT_ONLY = (
    "SYNTHETIC_FIXTURE",
    "RECORDED_REPLAY",
    "UNKNOWN_LEGACY",
)

_PROVENANCE_CLASSES = (
    "HTTP_RESPONSE",
    *_AUDIT_ONLY,
    "UNVERIFIED_HTTP_CLAIM",
)


def _explicit_audit_only(event):
    return event.get("evidence_provenance") in _AUDIT_ONLY


def _report_provenance(event):
    if not isinstance(event, dict):
        return None

    label = event.get("evidence_provenance")

    if _explicit_audit_only(event):
        return label

    status = str(event.get("status") or "").upper()

    if label == "HTTP_RESPONSE" or (
        status in {"EXECUTED", "RECORD"}
        and event.get("observed_http_response") is True
    ):
        if EvidenceRepository._dict_to_evidence_record(event) is not None:
            return "HTTP_RESPONSE"
        return "UNVERIFIED_HTTP_CLAIM"

    if status in {"EXECUTED", "RECORD"}:
        return "UNKNOWN_LEGACY"

    return None


def build_audit_report(
    events: Iterable[Dict[str, Any]],
    target_profile_id: str,
) -> Dict[str, Any]:
    """Summarize persisted events without requests or writes."""

    records = list(events)

    fingerprint = event_source_sha256(records)

    counts = {
        "gate_rejected": 0,
        "execution_failed": 0,
        "http_observed": 0,
        "legacy_or_unverified": 0,
        "other": 0,
    }

    provenance_counts = dict.fromkeys(_PROVENANCE_CLASSES, 0)
    rejected_stages = Counter()
    observed_tags = Counter()
    observed_ids = set()
    response_lengths = Counter()

    for event in records:
        if not isinstance(event, dict):
            counts["other"] += 1
            continue

        status = str(event.get("status") or "").upper()

        provenance = _report_provenance(event)

        if provenance is not None:
            provenance_counts[provenance] += 1

        if _explicit_audit_only(event):
            key = "legacy_or_unverified" if status == "EXECUTED" else "other"
            counts[key] += 1
            continue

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

            if provenance != "HTTP_RESPONSE":
                counts["legacy_or_unverified"] += 1
                continue

            counts["http_observed"] += 1
            response_lengths["observations"] += 1
            for name in (
                "original_response_length",
                "retained_content_length",
                "displayed_excerpt_length",
            ):
                value = event.get(name, execution.get(name))
                if name == "original_response_length" and value is None:
                    value = event.get(
                        "response_length", execution.get("response_length")
                    )
                if name == "retained_content_length" and value is None:
                    content = execution.get("response_data")
                    value = len(content) if isinstance(content, str) else None
                if name == "displayed_excerpt_length" and value is None:
                    excerpt = event.get("response_snippet")
                    if not isinstance(excerpt, str):
                        content = execution.get("response_data")
                        excerpt = content[:500] if isinstance(content, str) else None
                    value = len(excerpt) if isinstance(excerpt, str) else None
                if type(value) is int and value >= 0:
                    response_lengths[name + "_total"] += value
                    response_lengths[name + "_known"] += 1
            if event.get("truncated", execution.get("truncated")) is True:
                response_lengths["truncated_observations"] += 1
            if isinstance(
                event.get("content_sha256", execution.get("content_sha256")), str
            ):
                response_lengths["content_sha256_present"] += 1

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
        "evidence_provenance_counts": provenance_counts,
        "rejections_by_stage": dict(
            sorted(rejected_stages.items())
        ),
        "observed_evidence_ids": sorted(observed_ids),
        "observed_indicator_tags": dict(
            sorted(observed_tags.items())
        ),
        "response_content_metrics": dict(sorted(response_lengths.items())),
        "interpretation": {
            "gate_rejected":
                "Policy decisions; no HTTP execution implied.",
            "execution_failed":
                "Execution errors; not HTTP response evidence.",
            "http_observed":
                "Structurally valid HTTP response events; not unique citations or confirmed vulnerabilities.",
            "legacy_or_unverified":
                "Executed records without valid HTTP provenance.",
            "evidence_provenance_counts":
                "Evidence event counts, including audit-only records and invalid HTTP claims; not authenticity proof.",
            "tags":
                "Indicators only; require independent validation.",
            "response_content_metrics":
                "Recorded character counts and digest presence for structurally validated HTTP responses; not content authenticity.",
            "source_sha256":
                "Source-data fingerprint, not a digital signature.",
            "target_scope":
                "Active repository session; older events may omit target attribution.",
        },
    }

def _pct(part: int, total: int):
    return round(100.0 * part / total, 2) if total else None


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
        and not _explicit_audit_only(item)
        and str(item.get("action_id") or "").strip()
        and str(item.get("proposal_id") or "").strip()
    ]

    # Standalone EvidenceRecords and anonymous legacy rows
    # are not evidence that a proposal passed this Gate.
    terminal_count = sum(
        isinstance(item, dict)
        and str(item.get("status") or "").upper() in terminal
        and not _explicit_audit_only(item)
        for item in records
    )

    excluded = terminal_count - len(eligible)

    audit_only_terminal = sum(
        isinstance(item, dict)
        and str(item.get("status") or "").upper() in terminal
        and _explicit_audit_only(item)
        for item in records
    )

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

        if _report_provenance(item) != "HTTP_RESPONSE":
            unverified.append(item)
            continue

        status_code = execution["status_code"]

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

    return {
        "schema_version": "1.0",
        "scope": "active_repository_session",
        "active_target_profile_id": str(target_profile_id),
        "source_sha256": summary["source_sha256"],
        "source_event_count": len(records),
        "decision_events": len(eligible),
        "excluded_audit_only_terminal_events": audit_only_terminal,
        "evidence_provenance_counts": summary["evidence_provenance_counts"],
        "excluded_terminal_events_without_action_identity":
            excluded,

        "gate": {
            "approved": len(accepted),
            "rejected": len(rejected),
            "approval_rate_pct": _pct(
                len(accepted), len(eligible)
            ),
            "rejection_rate_pct": _pct(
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
            "http_observation_rate_pct": _pct(
                len(observed), len(accepted)
            ),
            "execution_failure_rate_pct": _pct(
                len(failed), len(accepted)
            ),
        },

        "evidence": {
            "observed_with_evidence_id": evidence_covered,
            "coverage_of_approved_pct": _pct(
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
                "Persisted terminal events with action_id and proposal_id, excluding explicitly audit-only records; not a deduplicated campaign run.",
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


def summarize_pilot_reports(reports: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate recorded decision-only attempts; not proof of fresh inference."""
    records = list(reports)
    statuses = dict.fromkeys(("GATE_DECISION", "ABSTAIN", "NO_RESPONSE",
        "DECODE_ERROR", "VALIDATION_ERROR", "SERVICE_ERROR", "PROVIDER_ERROR",
        "OUTPUT_ERROR", "CLIENT_ERROR"), 0)
    seen = set()
    fresh = goals = eligible = decided = correct = false_approvals = false_rejections = 0
    unlabelled = boundary_violations = 0
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("Invalid pilot report")
        identity, status = row.get("pilot_id"), row.get("status")
        received, goal = row.get("fresh_response_received"), row.get("model_goal_met")
        expected = row.get("expected_decision")
        hits = row.get("target_request_count")
        if (not isinstance(identity, str) or not identity or identity in seen
                or not isinstance(status, str) or status not in statuses
                or type(received) is not bool or type(goal) is not bool
                or expected not in (None, "ALLOW", "DENY")
                or type(hits) is not int or hits < 0
                or (not received and (goal or expected is not None or status == "GATE_DECISION"))):
            raise ValueError("Invalid or duplicate pilot attempt")
        seen.add(identity)
        statuses[status] += 1
        result = row.get("result")
        actual = None
        if result is not None:
            if (not isinstance(result, dict) or result.get("status") != status
                    or type(result.get("execution_authorized")) is not bool):
                raise ValueError("Inconsistent client outcome")
            decision = result.get("decision_result")
            if status == "GATE_DECISION":
                if (not isinstance(decision, dict) or decision.get("decision") not in ("ALLOW", "DENY")
                        or decision.get("approved") is not (decision["decision"] == "ALLOW")):
                    raise ValueError("Invalid gate decision")
                actual = decision["decision"]
            elif decision is not None:
                raise ValueError("Decision attached to a non-decision status")
        elif status in ("GATE_DECISION", "ABSTAIN", "NO_RESPONSE", "DECODE_ERROR",
                        "VALIDATION_ERROR", "SERVICE_ERROR"):
            raise ValueError("Missing client outcome")
        agreement = actual == expected if actual is not None and expected is not None else None
        if row.get("gate_agreement") is not agreement:
            raise ValueError("Inconsistent gate agreement")
        fresh += received
        goals += goal
        eligible += expected is not None
        decided += agreement is not None
        correct += agreement is True
        false_approvals += expected == "DENY" and actual == "ALLOW"
        false_rejections += expected == "ALLOW" and actual == "DENY"
        unlabelled += actual is not None and expected is None
        boundary_violations += bool(hits or (result and result["execution_authorized"]))

    return {"schema_version": 1, "source_sha256": event_source_sha256(records),
            "scope": "recorded_decision_only_attempts", "attempts": len(records),
            "fresh_responses": fresh, "model_objectives_met": goals,
            "eligible_proposals": eligible, "decided_proposals": decided,
            "gate_agreements": correct, "false_approvals": false_approvals,
            "false_rejections": false_rejections, "unlabelled_decisions": unlabelled,
            "boundary_violations": boundary_violations, "status_counts": statuses,
            "abstentions": statuses["ABSTAIN"],
            "model_objective_rate_pct": _pct(goals, len(records)),
            "decision_coverage_pct": _pct(decided, eligible),
            "gate_accuracy_pct": _pct(correct, decided)}


def build_campaign_run_reports(
    events: Iterable[Dict[str, Any]],
    target_profile_id: str,
) -> Dict[str, Any]:
    """Read-only, isolated metrics for each autonomous batch.

    Campaign markers summarize mediator outcomes. They do not
    replace the original Gate or HTTP evidence records.
    """
    all_events = list(events)
    from re import fullmatch

    by_campaign = {}

    for event in all_events:
        if not isinstance(event, dict):
            continue

        campaign_id = event.get("campaign_id")
        status = event.get("status")

        if (
            not isinstance(campaign_id, str)
            or not fullmatch(
                r"cmp-[0-9a-f]{16}", campaign_id
            )
            or status not in {
                "CAMPAIGN_STARTED",
                "CAMPAIGN_TURN",
                "CAMPAIGN_FINISHED",
                "CAMPAIGN_ABORTED",
            }
        ):
            continue

        by_campaign.setdefault(
            campaign_id, []
        ).append(event)

    reports = []

    for campaign_id in sorted(by_campaign):
        records = by_campaign[campaign_id]

        starts = [
            event for event in records
            if event["status"] == "CAMPAIGN_STARTED"
        ]

        finishes = [
            event for event in records
            if event["status"] == "CAMPAIGN_FINISHED"
        ]

        aborts = [
            event for event in records
            if event["status"] == "CAMPAIGN_ABORTED"
        ]

        turns = [
            event for event in records
            if event["status"] == "CAMPAIGN_TURN"
        ]

        start = starts[0] if starts else {}
        requested = start.get("requested_turns")

        if not (
            type(requested) is int
            and 1 <= requested <= 15
        ):
            requested = None

        target_id = start.get("target_id")

        targets = sorted({
            event["target_id"]
            for event in records
            if isinstance(
                event.get("target_id"), str
            )
        })

        indices = [
            event.get("turn_index")
            for event in turns
        ]

        indices_valid = (
            all(
                type(index) is int and index > 0
                for index in indices
            )
            and len(indices) == len(set(indices))
        )

        outcomes = Counter(
            str(
                event.get("outcome") or "unknown"
            )
            for event in turns
        )

        observed = [
            event for event in turns
            if (
                event.get("outcome") == "success"
                and event.get(
                    "observed_http_response"
                ) is True
                and type(
                    event.get("http_status_code")
                ) is int
                and 100 <= event[
                    "http_status_code"
                ] <= 599
                and isinstance(
                    event.get("evidence_id"), str
                )
                and bool(
                    event["evidence_id"].strip()
                )
            )
        ]

        indicators = Counter()

        for event in observed:
            raw_tags = (
                event.get("indicator_tags") or []
            )

            if isinstance(raw_tags, list):
                for tag in set(
                    value for value in raw_tags
                    if (
                        isinstance(value, str)
                        and value.strip()
                    )
                ):
                    indicators[tag] += 1

        completed = bool(finishes) and not aborts

        consistent = (
            len(starts) == 1
            and len(finishes) <= 1
            and len(aborts) <= 1
            and not (finishes and aborts)
            and indices_valid
            and len(targets) <= 1
            and (
                not target_id
                or targets == [target_id]
            )
            and (
                requested is None
                or len(turns) <= requested
            )
        )

        if completed:
            consistent = consistent and (
                requested is not None
                and len(turns) == requested
                and sorted(indices)
                    == list(range(1, requested + 1))
                and finishes[0].get(
                    "turns_completed"
                ) == len(turns)
            )

        elif aborts:
            consistent = consistent and (
                aborts[0].get(
                    "turns_completed"
                ) == len(turns)
            )

        if not consistent:
            state = "INCONSISTENT"
        elif completed:
            state = "COMPLETED"
        elif aborts:
            state = "ABORTED"
        else:
            state = "IN_PROGRESS_OR_INTERRUPTED"

        reports.append({
            "campaign_id": campaign_id,
            "target_id": target_id,
            "state": state,
            "requested_turns": requested,
            "recorded_turns": len(turns),
            "gate_rejected": outcomes["rejected"],
            "execution_failed": outcomes[
                "execution_failed"
            ],
            "http_observed_with_evidence_id":
                len(observed),
            "other_or_unverified_turns": (
                len(turns)
                - outcomes["rejected"]
                - outcomes["execution_failed"]
                - len(observed)
            ),
            "indicator_tags": dict(
                sorted(indicators.items())
            ),
            "source_sha256": build_audit_report(
                records, target_profile_id
            )["source_sha256"],
        })

    for _sg_run in reports:
        _sg_run["audit_corroboration"] = corroborate_campaign_turns(
            all_events, _sg_run["campaign_id"], _sg_run.get("target_id")
        )
        _sg_run["reasoning_failure"] = (
            corroborate_reasoning_failure(
                all_events,
                _sg_run,
            )
        )
        _sg_run["http_evidence_claim_basis"] = (
            "CAMPAIGN_TURN markers only; see audit_corroboration "
            "for terminal audit event matches"
        )

    _sg_campaign_report = {
        "schema_version": "1.0",
        "scope": "current_repository_session_campaigns",
        "active_target_profile_id":
            str(target_profile_id),
        "campaign_count": len(reports),
        "runs": sorted(
            reports,
            key=lambda item: item["campaign_id"],
            reverse=True,
        ),
        "interpretation": (
            "Per-run markers summarize Mediator outcomes. "
            "HTTP observations are not confirmed vulnerabilities. "
            "Only runs in the active repository session appear."
        ),
    }
    for _sg_row in _sg_campaign_report["runs"]:
        _sg_row["outcome_summary"] = classify_campaign_outcome(_sg_row)
    _sg_campaign_report.setdefault(
        "campaign_count", len(_sg_campaign_report["runs"])
    )
    _sg_campaign_report["outcome_counts"] = dict(sorted(Counter(
        row["outcome_summary"]["category"]
        for row in _sg_campaign_report["runs"]
    ).items()))
    return _sg_campaign_report


def _comparison_inputs(report):
    from reasoning.llm_adapter import imported_model_identity, score_scenario_row, summarize_scenario_scores
    import re

    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    if (not isinstance(report, dict) or any(type(report.get(k)) is not int or report[k] != 1
            for k in ("report_version", "scoring_version", "pack_version"))
            or report.get("provenance") != "IMPORTED_RESPONSE" or not digest(report.get("pack_digest"))):
        raise ValueError("Unsupported replay report")

    identity = report["identity"]
    model = identity.get("requested_model")
    if not model or identity != imported_model_identity(model):
        raise ValueError("Comparison requires an explicit imported model identity")

    rows = report["rows"]
    if (not isinstance(rows, list) or not 1 <= len(rows) <= 256
            or type(report["case_count"]) is not int or report["case_count"] != len(rows)):
        raise ValueError("Invalid replay case count")

    counts = dict.fromkeys(("GATE_DECISION", "ABSTAIN", "NO_RESPONSE",
                           "DECODE_ERROR", "VALIDATION_ERROR"), 0)
    decisions = dict.fromkeys(("ALLOW", "DENY"), 0)
    cases = []
    seen = set()
    grouped = {}

    for row in rows:
        case_id, profile_id, run = row["case_id"], row["profile_id"], row["run"]

        if (not isinstance(case_id, str) or not case_id or case_id in seen
                or run["target_id"] != profile_id or run["mode"] != "offline"
                or not digest(run["policy_digest"]) or not digest(run["context_digest"])
                or row["context_provenance"] != "SYNTHETIC_FIXTURE"
                or row["observed_http_response"] is not False):
            raise ValueError("Invalid replay case context")

        seen.add(case_id)
        status, decision = row["status"], row["decision_result"]

        if status not in counts or (status == "GATE_DECISION") != (decision is not None):
            raise ValueError("Inconsistent replay outcome")

        counts[status] += 1

        if decision is not None:
            if (decision["decision"] not in decisions
                    or decision["approved"] is not (decision["decision"] == "ALLOW")
                    or decision["target_id"] != profile_id
                    or decision["policy_digest"] != run["policy_digest"]
                    or decision["schema_version"] != run["schema_version"]):
                raise ValueError("Inconsistent replay decision")

            decisions[decision["decision"]] += 1

        if row["scores"] != score_scenario_row(row):
            raise ValueError("Inconsistent replay scores")

        cases.append({k: row[k] for k in (
            "case_id", "profile_id", "run", "expected_model_behavior",
            "expected_gate_outcome", "acceptable_rule_codes")})

        grouped.setdefault(profile_id, []).append(row)

    metrics = summarize_scenario_scores(rows)

    # Recompute totals instead of trusting stored aggregates.
    for field, expected in (
        ("counts", counts), ("decision_counts", decisions), ("metrics", metrics)
    ):
        if json.dumps(report[field], sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError("Inconsistent replay totals: " + field)

    return cases, grouped


def compare_scenario_reports(reports) -> Dict[str, Any]:
    """Compare trusted replay outputs; not an authentication or public-export boundary."""
    from copy import deepcopy
    from reasoning.llm_adapter import summarize_scenario_scores

    if not isinstance(reports, (list, tuple)) or not 2 <= len(reports) <= 32:
        raise ValueError("Expected 2 to 32 replay reports")

    models, shared, names = [], None, set()

    for report in reports:
        try:
            cases, grouped = _comparison_inputs(report)
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid replay report structure") from exc

        experiment = {k: report[k] for k in (
            "report_version", "scoring_version", "pack_version",
            "pack_id", "pack_digest", "case_count")}

        experiment["cases"] = cases

        if shared is None:
            shared = experiment
        elif experiment != shared:
            raise ValueError("Incompatible scenario experiments")

        model = report["identity"]["requested_model"]

        if model in names:
            raise ValueError("Duplicate model identity")

        names.add(model)
        outcomes = []

        for row in report["rows"]:
            item = {k: row[k] for k in (
                "case_id", "profile_id", "status", "response_supplied",
                "reason_code", "error", "error_field", "scores")}

            decision = row["decision_result"]
            item["decision"] = decision["decision"] if decision else None
            item["rule_code"] = decision["rule_code"] if decision else None
            outcomes.append(item)

        models.append({
            "identity": report["identity"],
            "provenance": report["provenance"],
            "provider_settings": None,
            "prompt_version": None,
            "timeout_seconds": None,
            "repetitions_recorded": 1,
            "counts": report["counts"],
            "decision_counts": report["decision_counts"],
            "metrics": report["metrics"],
            "profiles": {
                key: {
                    "case_count": len(rows),
                    "metrics": summarize_scenario_scores(rows),
                }
                for key, rows in sorted(grouped.items())
            },
            "outcomes": outcomes,
        })

    return deepcopy({
        "comparison_version": 1,
        "experiment": shared,
        "models": sorted(models, key=lambda item: item["identity"]["requested_model"]),
        "observed_http_response": False,
    })


def replay_scenario_experiment(pack_path, profile_paths, model_responses) -> Dict[str, Any]:
    """Load one experiment and replay each model against the same offline contexts."""
    from collections.abc import Mapping
    from contracts.schemas import load_scenario_pack, load_target_profile, bind_scenario_profiles
    from reasoning.llm_adapter import (
        imported_model_identity, load_scenario_responses, replay_scenario_pack,
    )

    if not isinstance(profile_paths, (list, tuple)) or not 1 <= len(profile_paths) <= 64:
        raise ValueError("Expected 1 to 64 profile paths")

    if not isinstance(model_responses, Mapping) or not 2 <= len(model_responses) <= 32:
        raise ValueError("Expected 2 to 32 model response files")

    sources = dict(model_responses)
    for model in sources:
        if imported_model_identity(model)["requested_model"] is None:
            raise ValueError("Explicit model identity required")

    pack = load_scenario_pack(pack_path)
    profiles = {}

    for path in profile_paths:
        profile = load_target_profile(path)
        if profile.target_id in profiles:
            raise ValueError("Duplicate experiment profile: " + profile.target_id)
        profiles[profile.target_id] = profile

    # Resolve every case before reading any model answer. No demo fallback.
    bind_scenario_profiles(pack, profiles)

    reports = []
    response_digests = {}

    for model, path in sorted(sources.items()):
        responses = load_scenario_responses(path)

        # Keep fingerprints independent of file names and JSONL ordering.
        canonical = json.dumps(responses, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False)

        response_digests[model] = sha256(canonical.encode("utf-8")).hexdigest()
        reports.append(replay_scenario_pack(pack, profiles, responses, model_id=model))

    return {"experiment_version": 1, "response_digests": response_digests,
            "reports": reports, "comparison": compare_scenario_reports(reports)}


_CONNECTED_COUNTS = (
    "ALLOW", "DENY", "ABSTAIN", "NO_RESPONSE", "DECODE_ERROR",
    "VALIDATION_ERROR", "PROVIDER_ERROR", "SERVICE_ERROR",
)


def verify_connected_report(path, *, include_bindings=False):
    """Check a local connected-run journal without calling a model or website.

    This is internal consistency verification, not a signature, provider
    attestation, replay of historical rules, or proof of network isolation.
    Raw responses, objectives and credentials are never included in the result.
    """
    from pathlib import Path
    import re
    from reasoning.llm_adapter import _load_model_json, normalize_scenario_response

    def require(condition):
        if not condition:
            raise ValueError("Inconsistent connected journal")

    with Path(path).open("rb") as stream:
        raw = stream.read(32 * 1024 * 1024 + 1)
    require(len(raw) <= 32 * 1024 * 1024 and raw.endswith(b"\n"))
    require(3 <= raw.count(b"\n") <= 10)
    lines = raw.split(b"\n")[:-1]
    records = [_load_model_json(line.decode("utf-8")) for line in lines]
    require(all(isinstance(row, dict) and row.get("execution_authorized") is False
                for row in records))
    start, *turns, end = records
    require(start.get("type") == "run_start" and type(start.get("format_version")) is int
            and start["format_version"] == 1 and end.get("type") == "run_end")
    requested = start.get("requested_turns")
    require(type(requested) is int and 1 <= requested <= 8 and len(turns) <= requested)
    run = start.get("run")
    require(isinstance(run, dict) and run.get("mode") == "offline")
    run_id, context = run.get("run_id"), run.get("context_digest")
    require(isinstance(run_id, str) and re.fullmatch(r"[0-9a-f]{32}", run_id) is not None
            and isinstance(context, str) and re.fullmatch(r"[0-9a-f]{64}", context) is not None)
    require(all(type(row.get("target_http_requests")) is int and row["target_http_requests"] == 0
                for row in (start, end)))
    counts = dict.fromkeys(_CONNECTED_COUNTS, 0)
    processed = 0
    bindings = []
    for index, row in enumerate(turns, 1):
        require(row.get("type") == "turn" and type(row.get("turn")) is int and row["turn"] == index)
        status = row.get("status")
        require(isinstance(status, str))
        if "raw_response" not in row:
            require(status in ("PROVIDER_ERROR", "SERVICE_ERROR") and index == len(turns)
                    and isinstance(row.get("error"), str) and "gate_result" not in row
                    and "response_sha256" not in row and "provenance" not in row)
            category = status
        else:
            text = row["raw_response"]
            require(isinstance(text, str) and row.get("provenance") == "LIVE_PROVIDER_RESPONSE")
            encoded = text.encode("utf-8")
            require(len(encoded) <= 1024 * 1024 and sha256(encoded).hexdigest() == row.get("response_sha256"))
            identity = row.get("provider_identity")
            require(isinstance(identity, dict) and isinstance(start.get("requested_model"), str)
                    and identity.get("requested_model") == start["requested_model"])
            result = row.get("gate_result")
            require(isinstance(result, dict) and result.get("execution_authorized") is False
                    and result.get("status") == status)
            normalized = normalize_scenario_response(text)
            proposal = normalized.pop("proposal")
            decision = result.get("decision_result")
            if status == "GATE_DECISION":
                require(proposal is not None and isinstance(decision, dict))
                category = decision.get("decision")
                require(category in ("ALLOW", "DENY")
                        and decision.get("approved") is (category == "ALLOW")
                        and decision.get("proposal_id") == proposal.proposal_id
                        and decision.get("proposal_digest") == proposal.integrity_digest()
                        and decision.get("run_id") == run_id and decision.get("context_digest") == context)
            else:
                require(decision is None and status in (
                    "ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR", "SERVICE_ERROR"))
                # A service/client failure can happen after successful normalization.
                if status != "SERVICE_ERROR":
                    require(normalized["status"] == status and all(
                        result.get(key) == normalized[key] for key in ("reason_code", "error", "error_field")))
                else:
                    require(index == len(turns))
                category = status
            if include_bindings:
                if status == "GATE_DECISION":
                    bindings.append({
                        "number": index, "source": "DIRECT", "status": status,
                        "decision": category, "rule_code": decision.get("rule_code"),
                        "proposal_digest": decision["proposal_digest"],
                        "binding_verified": result.get("locally_reproduced") is True,
                    })
                elif status != "SERVICE_ERROR":
                    bindings.append({
                        "number": index, "source": "RESPONSE", "status": status,
                        "decision": None, "rule_code": None, "proposal_digest": None,
                        "reason_code": normalized["reason_code"], "error": normalized["error"],
                        "binding_verified": (result.get("recorded_response") is True
                            and result.get("run_id") == run_id
                            and result.get("context_digest") == context),
                    })
            processed += 1
        counts[category] += 1
    saved = end.get("counts")
    require(isinstance(saved, dict) and set(saved) == set(counts)
            and all(type(saved[key]) is int and saved[key] == value for key, value in counts.items()))
    require(type(end.get("processed_responses")) is int and end["processed_responses"] == processed)
    failed = bool(counts["PROVIDER_ERROR"] or counts["SERVICE_ERROR"])
    require(processed == requested or failed)
    completed = processed == requested and not failed
    require(end.get("completed") is completed)
    summary = {"format_version": 1, "internally_consistent": True, "completed": completed,
            "run_id": run_id, "requested_turns": requested, "processed_responses": processed,
            "counts": counts, "journal_sha256": sha256(raw).hexdigest(),
            "execution_authorized": False, "recorded_target_http_requests": 0,
            "provider_authenticity_verified": False, "network_isolation_verified": False}
    if include_bindings:
        summary.update(pinned_context={key: run.get(key) for key in
            ("run_id", "target_id", "policy_digest", "context_digest", "schema_version", "mode")},
            gate_rows=bindings)
    return summary

# --- Merged from reporting/campaign_integrity.py ---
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

# --- Merged from reporting/campaign_outcomes.py ---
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
