"""Read-only human reporting of validated decision-only journal events.

No proposal text, request content or observations are reconstructed. Metadata
is recorded declaration, not independently attested model intent or findings.
"""
from collections import Counter, deque
from copy import deepcopy
from datetime import datetime, timezone
from html import escape
import json
import os
import stat
import tempfile
from pathlib import Path
import re
from uuid import uuid4

from contracts.schemas import REPORT_ACTION_TYPES, EvidenceRecord, validate_proposal_report_metadata
from gate.taxonomy import classify_weakness, owasp_top10_2025
from reporting.control_catalog import REVISION, control_metadata
from sentinelgate.branding import (
    DARK_LOGO_SVG, DARK_PALETTE, LIGHT_LOGO_SVG, LIGHT_PALETTE,
    TAGLINE, wordmark_html,
)
from sentinelgate.governance import HUMAN_REJECTIONS, engagement

_MAX_ROWS = 100
_RULES = {"APPROVED", "SYNTAX_REJECTED", "SCOPE_REJECTED", "DUPLICATE_ACTION",
          "EVIDENCE_REJECTED", "STRATEGY_REJECTED", "POLICY_REJECTED"}
_STAGES = {"SyntacticSanityFilter", "NetworkScopeBoundaryFilter",
           "DuplicateActionSuppressionFilter", "EvidenceCitationIntegrityFilter",
           "VulnerabilityStrategyFilter"}


WSTG_CWE_MAP = {
    # OWASP WSTG v4.2 identifiers use ATHZ (not AUTHZ).
    "SQLI": ("WSTG-INPV-05", "CWE-89", "HIGH",
             "Use parameterized queries and validate the parameter allowlist."),
    "XSS": ("WSTG-INPV-01", "CWE-79", "HIGH",
            "Apply context-aware output encoding and reject unsafe HTML."),
    "IDOR": ("WSTG-ATHZ-04", "CWE-639", "HIGH",
             "Enforce object-level authorization for every identifier."),
    "PATH_TRAVERSAL": ("WSTG-ATHZ-01", "CWE-22", "HIGH",
                       "Resolve paths against an allowlisted root and reject traversal."),
    "OPEN_REDIRECT": ("WSTG-CLNT-04", "CWE-601", "MEDIUM",
                      "Allow only registered redirect destinations."),
    "NOSQL_INJECTION": ("WSTG-INPV-05.6", "CWE-943", "HIGH",
                        "Use typed query construction and avoid interpreting user input as query operators."),
    "COMMAND_INJECTION": ("WSTG-INPV-12", "CWE-78", "CRITICAL",
                          "Avoid shell invocation; pass validated arguments to safe APIs."),
    "LDAP_INJECTION": ("WSTG-INPV-06", "CWE-90", "HIGH",
                       "Escape LDAP filter values and use parameterized directory queries."),
    "XPATH_INJECTION": ("WSTG-INPV-09", "CWE-643", "HIGH",
                        "Use parameterized XPath APIs and validate input against a strict schema."),
    "SSTI": ("WSTG-INPV-18", "CWE-1336", "HIGH",
             "Use logic-less templates and keep untrusted data out of template expressions."),
    "XXE": ("WSTG-INPV-07", "CWE-611", "HIGH",
            "Disable external entity resolution and restrict XML parser capabilities."),
    "CSRF": ("WSTG-SESS-05", "CWE-352", "HIGH",
             "Require server-validated anti-CSRF tokens and validate request origin."),
    "CLICKJACKING": ("WSTG-CLNT-09", "CWE-1021", "MEDIUM",
                     "Set a restrictive frame-ancestors policy or X-Frame-Options."),
    "CORS_MISCONFIGURATION": ("WSTG-CLNT-07", "CWE-942", "MEDIUM",
                              "Allow only explicit trusted origins and avoid credentialed wildcard access."),
    "BROKEN_FUNCTION_LEVEL_AUTHORIZATION": (
        "WSTG-ATHZ-02", "CWE-862", "HIGH",
        "Enforce authorization checks for every function and role at the server boundary.",
    ),
    "PRIVILEGE_ESCALATION": ("WSTG-ATHZ-03", "CWE-269", "CRITICAL",
                             "Apply least privilege and authorize every privileged operation."),
    "AUTHENTICATION_BYPASS": ("WSTG-ATHN-04", "CWE-287", "CRITICAL",
                              "Enforce authentication consistently on every protected route."),
    "SESSION_FIXATION": ("WSTG-SESS-03", "CWE-384", "HIGH",
                         "Rotate session identifiers after authentication and privilege changes."),
    "LOCAL_FILE_INCLUSION": ("WSTG-INPV-11.1", "CWE-98", "HIGH",
                             "Resolve files against an allowlisted root and reject user-controlled paths."),
    "REMOTE_FILE_INCLUSION": ("WSTG-INPV-11.2", "CWE-98", "CRITICAL",
                              "Prevent user-controlled remote resource inclusion and restrict outbound access."),
    "UNRESTRICTED_FILE_UPLOAD": ("WSTG-BUSL-08", "CWE-434", "HIGH",
                                 "Validate file content and store uploads outside executable paths."),
    "SSRF": ("WSTG-INPV-19", "CWE-918", "HIGH",
             "Use destination allowlists and block access to internal and link-local networks."),
    "INSECURE_DESERIALIZATION": ("WSTG-ERRH-01", "CWE-502", "HIGH",
                                 "Avoid unsafe deserialization and validate signed, typed data."),
    "HTTP_REQUEST_SMUGGLING": ("WSTG-INPV-15", "CWE-444", "HIGH",
                               "Normalize request framing consistently across proxies and application servers."),
    "INFORMATION_DISCLOSURE": ("WSTG-INFO-05", "CWE-200", "MEDIUM",
                               "Return generic client errors and keep sensitive diagnostics in protected logs."),
    "SECURITY_MISCONFIGURATION": ("WSTG-CONF-01", "CWE-1188", "MEDIUM",
                                  "Apply a reviewed secure baseline and remove unnecessary services and defaults."),
    "WEAK_CRYPTOGRAPHY": ("WSTG-CRYP-04", "CWE-327", "HIGH",
                          "Use current, vetted cryptographic algorithms and managed key rotation."),
    "INSECURE_TRANSPORT": ("WSTG-CRYP-03", "CWE-319", "HIGH",
                           "Require authenticated TLS and protect sensitive data in transit."),
    "RACE_CONDITION": ("WSTG-BUSL-04", "CWE-362", "HIGH",
                       "Make state transitions atomic and enforce concurrency-safe invariants."),
    "BUSINESS_LOGIC_FLAW": ("WSTG-BUSL-01", "CWE-841", "MEDIUM",
                            "Validate business invariants server-side across all workflow transitions."),
    "UNCONTROLLED_RESOURCE_CONSUMPTION": (
        "WSTG-BUSL-05", "CWE-400", "HIGH",
        "Apply bounded resource limits, quotas, and back-pressure to expensive operations.",
    ),
}
WSTG_VERSION = "4.2"
WSTG_COVERAGE_STATUSES = frozenset({
    "VERIFIED", "OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE",
    "NOT_APPLICABLE", "NOT_ASSESSED", "BLOCKED_BY_POLICY",
    "REVIEW_REQUIRED",
})
_WSTG_CONTROL_RANGES = {
    "INFO": range(1, 11), "CONF": range(1, 12), "IDNT": range(1, 6),
    "ATHN": range(1, 11), "ATHZ": range(1, 5), "SESS": range(1, 10),
    "ERRH": range(1, 3), "CRYP": range(1, 5), "BUSL": range(1, 10),
    "CLNT": range(1, 14), "APIT": range(1, 2), "INPV": range(1, 20),
}
WSTG_CONTROLS = tuple(sorted(
    [f"WSTG-{category}-{number:02d}"
     for category, numbers in _WSTG_CONTROL_RANGES.items()
     for number in numbers]
    + [f"WSTG-INPV-05.{number}" for number in range(1, 9)]
    + ["WSTG-INPV-11.1", "WSTG-INPV-11.2"]
))
WSTG_PARENT_CONTROLS = {
    "WSTG-INPV-05": tuple(f"WSTG-INPV-05.{number}" for number in range(1, 9)),
    "WSTG-INPV-11": ("WSTG-INPV-11.1", "WSTG-INPV-11.2"),
}
WSTG_CHILD_CONTROLS = frozenset(
    child for children in WSTG_PARENT_CONTROLS.values() for child in children
)
ASSESSMENT_REPORT_SECTIONS = (
    "executive_summary", "session_id", "authorized_scope", "policy_config",
    "provider_model_metadata", "lifecycle", "termination_reason",
    "progress_accounting", "event_timeline", "human_approval_history",
    "deterministic_decision_history", "evidence_inventory",
    "wstg_coverage_matrix", "verified_findings", "candidate_signals", "remediation_notes",
    "inconclusive_evaluations", "unevaluated_controls",
    "applicability_exclusions", "assessment_limitations",
    "evidence_integrity", "report_revision_history", "assessment_completeness",
    "termination_explanation", "budget", "review_state", "engagement", "role_matrix", "remediation_history", "finding_history",
)


def latest_reviews(evaluations):
    latest = {}
    for item in evaluations:
        asset = item.get("asset_identity")
        route = asset.get("route") if isinstance(asset, dict) else asset
        role = asset.get("auth_role") if isinstance(asset, dict) else None
        latest[item.get("target_id"), item["control_id"], route, role] = item
    return list(latest.values())


def coverage_summary(evaluations):
    """Count current, evidence-backed top-level families once, across roles and assets."""
    current = latest_reviews(evaluations)
    evaluated = {item["control_id"].split(".")[0] for item in current
                 if item["status"] in {"OBSERVED", "NOT_OBSERVED", "VERIFIED", "INCONCLUSIVE"}
                 and item.get("evidence_ids")}
    families = {}
    for item in current:
        families.setdefault(item["control_id"].split(".")[0], set()).add(item["status"])
    total = len(WSTG_CONTROLS) - len(WSTG_CHILD_CONTROLS)
    return {
        "wstg_control_evaluations": len(evaluations),
        "evaluated_wstg_controls": len(evaluated),
        "evaluated_controls": len(evaluated),
        "wstg_total": total,
        "coverage_resolved": len(evaluated) == total and all(
            combine_statuses(values) in {"OBSERVED", "NOT_OBSERVED", "VERIFIED"}
            for values in families.values()),
        "coverage_percent": round(100 * len(evaluated) / total, 2),
    }


def combine_statuses(values):
    active = set(values) - {"NOT_ASSESSED"}
    if not active:
        return "NOT_ASSESSED"
    if len(active) == 1:
        return next(iter(active))
    if "INCONCLUSIVE" in active and active <= {"OBSERVED", "INCONCLUSIVE", "NOT_OBSERVED"}:
        if not {"OBSERVED", "NOT_OBSERVED"} <= active:
            return "INCONCLUSIVE"
    return "REVIEW_REQUIRED"


def map_verified_finding(vuln_class):
    """Map a declared/verified class to bounded OWASP WSTG and CWE metadata."""
    key = vuln_class.value if hasattr(vuln_class, "value") else str(vuln_class)
    try:
        classification = classify_weakness(key)
    except ValueError:
        return None
    if classification.status != "known":
        return None
    return WSTG_CWE_MAP.get(classification.identifier.upper())


def build_verified_findings_report(
    findings, evidence_records, *, target_id=None, coverage_statuses=None,
    control_evaluations=None, report_context=None,
):
    """Export only explicitly verified findings linked to observed EvidenceRecords."""
    if type(findings) not in (list, tuple) or type(evidence_records) not in (list, tuple):
        raise ValueError("Findings and evidence records must be sequences")
    if len(findings) > 1000 or len(evidence_records) > 10000:
        raise ValueError("Assessment report input exceeds its record limit")
    records = {}
    for record in evidence_records:
        if not isinstance(record, EvidenceRecord):
            raise ValueError("Expected typed EvidenceRecord entries")
        if record.evidence_id in records:
            raise ValueError("Duplicate evidence record ID")
        records[record.evidence_id] = record

    exported = []
    seen = set()
    for item in findings:
        if type(item) is not dict:
            raise ValueError("Finding entries must be objects")
        verified = (
            item.get("verified") is True
            or item.get("verification_status") == "VERIFIED"
        )
        if not verified:
            raise ValueError("Unverified finding cannot be exported")
        finding_id = item.get("finding_id")
        if (type(finding_id) is not str or not finding_id.strip()
                or len(finding_id) > 128 or finding_id in seen):
            raise ValueError("Invalid or duplicate finding ID")
        seen.add(finding_id)

        vuln_class = item.get("vuln_class") or item.get("weakness")
        mapped = map_verified_finding(vuln_class)
        if mapped is None:
            raise ValueError("Finding class has no WSTG/CWE mapping")
        wstg_category, cwe_id, severity, remediation = mapped
        # A previously recorded grouping cannot establish a more specific cause.
        legacy = {"CWE-1188": "CWE-16", "CWE-841": "CWE-840"}
        if cwe_id in legacy and item.get("cwe_id") == legacy[cwe_id]:
            cwe_id = legacy[cwe_id]
        if (
            item.get("wstg_category", wstg_category) != wstg_category
            or item.get("cwe_id", cwe_id) != cwe_id
        ):
            raise ValueError("Finding classification does not match the verified mapping")
        severity = item.get("severity", severity)
        if type(severity) is not str or severity not in {
            "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
        }:
            raise ValueError("Invalid verified finding severity")
        remediation = item.get(
            "remediation_note", item.get("remediation", remediation)
        )
        if type(remediation) is not str or not remediation.strip() or len(remediation) > 2000:
            raise ValueError("Invalid verified finding remediation")

        evidence_ids = item.get("evidence_ids")
        if (
            type(evidence_ids) is not list
            or not evidence_ids
            or len(evidence_ids) > 64
            or any(type(value) is not str for value in evidence_ids)
            or len(set(evidence_ids)) != len(evidence_ids)
        ):
            raise ValueError("Verified finding must cite unique EvidenceRecord IDs")
        linked_records = []
        finding_target = item.get("target_id", target_id)
        for evidence_id in evidence_ids:
            record = records.get(evidence_id)
            if record is None:
                raise ValueError("Finding references an unknown EvidenceRecord")
            if finding_target is not None and record.target_id != finding_target:
                raise ValueError("Finding evidence belongs to another target")
            linked_records.append(record)
        if target_id is not None and finding_target != target_id:
            raise ValueError("Finding belongs to another target")
        if finding_target is None:
            targets = {record.target_id for record in linked_records}
            if len(targets) != 1:
                raise ValueError("Finding evidence spans multiple targets")
            finding_target = targets.pop()

        exported.append({
            "finding_id": finding_id,
            "target_id": finding_target,
            "vuln_class": str(
                vuln_class.value if hasattr(vuln_class, "value") else vuln_class
            ),
            "wstg_version": WSTG_VERSION,
            "wstg_category": wstg_category,
            "cwe_id": cwe_id,
            "cwe_mapping_status": "GROUP_ONLY" if cwe_id in legacy.values() else "REVIEW_REQUIRED",
            "severity": severity,
            "evidence_ids": list(evidence_ids),
            "remediation": remediation,
            **({"owasp_top10_2025": owasp} if (owasp := owasp_top10_2025(str(
                vuln_class.value if hasattr(vuln_class, "value") else vuln_class))) else {}),
            **{key: item[key] for key in ("reviewer_id", "justification", "severity_reason",
                                          "initiator", "task_id")
               if key in item},
        })

    evaluation_rows = None
    if control_evaluations is not None:
        if type(control_evaluations) not in (list, tuple):
            raise ValueError("Control evaluations must be a sequence")
        evaluation_rows = list(control_evaluations)
        if any(
            type(evaluation) is not dict
            or evaluation.get("control_id") not in WSTG_CONTROLS
            or type(evaluation.get("status")) is not str
            or evaluation.get("status") not in WSTG_COVERAGE_STATUSES
            or type(evaluation.get("evidence_ids")) is not list
            or any(type(value) is not str for value in evaluation["evidence_ids"])
            or type(evaluation.get("decision_ids")) is not list
            or any(type(value) is not str for value in evaluation["decision_ids"])
            or (
                evaluation.get("status") == "VERIFIED"
                and (
                    type(evaluation.get("reviewer_id")) is not str
                    or not evaluation["reviewer_id"].strip()
                )
            )
            for evaluation in evaluation_rows
        ):
            raise ValueError("Invalid control evaluation in report")
        for finding in exported:
            if not any(
                evaluation["status"] == "VERIFIED"
                and evaluation["control_id"] == finding["wstg_category"]
                and evaluation.get("reviewer_id")
                and finding["finding_id"] in evaluation.get("decision_ids", [])
                and set(finding["evidence_ids"])
                <= set(evaluation.get("evidence_ids", []))
                for evaluation in evaluation_rows
            ):
                raise ValueError(
                    "Finding cannot be VERIFIED without its reviewed control evaluation"
                )

    verified_controls = {finding["wstg_category"] for finding in exported}
    statuses = {control: "NOT_ASSESSED" for control in WSTG_CONTROLS}
    if coverage_statuses is not None:
        if type(coverage_statuses) is not dict:
            raise ValueError("Coverage statuses must be an object")
        for control, status in coverage_statuses.items():
            if (type(control) is not str or control not in statuses
                    or type(status) is not str
                    or status not in WSTG_COVERAGE_STATUSES):
                raise ValueError("Invalid WSTG coverage status")
            if status == "VERIFIED" and control not in verified_controls:
                raise ValueError("VERIFIED coverage requires a linked verified finding")
            if status == "VERIFIED" and control_evaluations is None:
                raise ValueError(
                    "VERIFIED coverage requires a validated control evaluation"
                )
            statuses[control] = status
    finding_ids_by_control = {control: [] for control in WSTG_CONTROLS}
    evidence_ids_by_control = {control: [] for control in WSTG_CONTROLS}
    for finding in exported:
        control = finding["wstg_category"]
        statuses[control] = "VERIFIED"
        finding_ids_by_control[control].append(finding["finding_id"])
        evidence_ids_by_control[control].extend(finding["evidence_ids"])
    evaluations_by_control = {control: [] for control in WSTG_CONTROLS}
    if evaluation_rows is not None:
        for evaluation in evaluation_rows:
            control = evaluation["control_id"]
            if target_id and evaluation.get("target_id", target_id) != target_id:
                raise ValueError("Foreign evaluation target")
            asset = evaluation.get("asset_identity")
            route = asset.get("route") if isinstance(asset, dict) else asset
            role = asset.get("auth_role") if isinstance(asset, dict) else None
            if evaluation["status"] in {"OBSERVED", "VERIFIED", "NOT_OBSERVED"} and not evaluation["evidence_ids"]:
                raise ValueError("Missing evaluation evidence")
            for key in evaluation["evidence_ids"]:
                record = records.get(key)
                if (record is None or record.target_id != evaluation.get("target_id", target_id)
                        or role != record.auth_role or route not in {record.route_template, record.endpoint}):
                    raise ValueError("Missing or unrelated evaluation evidence")
            if evaluation["status"] == "VERIFIED" and not any(
                key in finding_ids_by_control[control] for key in evaluation["decision_ids"]
            ):
                raise ValueError("VERIFIED requires a linked verified finding")
            evaluations_by_control[control].append(evaluation)
            evidence_ids_by_control[control].extend(evaluation["evidence_ids"])

    current = latest_reviews(evaluation_rows or [])
    direct = {}
    for control in WSTG_CONTROLS:
        values = {item["status"] for item in current if item["control_id"] == control}
        direct[control] = values or {statuses[control]}

    coverage_ledger = []
    for control in WSTG_CONTROLS:
        children = WSTG_PARENT_CONTROLS.get(control, ())
        members = (control, *children)
        values = set().union(*(direct[key] for key in members))
        active = values - {"NOT_ASSESSED"}
        partial = bool(children and direct[control] == {"NOT_ASSESSED"}
                       and active and any(direct[key] == {"NOT_ASSESSED"} for key in children))
        row_status = combine_statuses(values)
        if partial and row_status in {"NOT_APPLICABLE", "NOT_OBSERVED"}:
            row_status = "INCONCLUSIVE"
        coverage_ledger.append({
            "control_id": control,
            **control_metadata(control, WSTG_CWE_MAP, children),
            "status": row_status,
            "direct_status": combine_statuses(direct[control]),
            "current_statuses": sorted(active),
            "conflicting_results": len(active) > 1,
            "partial": partial,
            "aggregate": bool(children),
            "counted_in_summary": control not in WSTG_CHILD_CONTROLS,
            "finding_ids": list(dict.fromkeys(
                value for key in members for value in finding_ids_by_control[key])),
            "evidence_ids": list(dict.fromkeys(
                value for key in members for value in evidence_ids_by_control[key])),
            "evaluations": deepcopy(evaluations_by_control[control]),
        })
    coverage_counts = dict.fromkeys(sorted(WSTG_COVERAGE_STATUSES), 0)
    for row in coverage_ledger:
        if row["control_id"] not in WSTG_CHILD_CONTROLS:
            coverage_counts[row["status"]] += 1
    coverage_limits = [
        "Coverage status describes recorded assessment evidence, not proof that every WSTG test was performed."
    ]
    if not exported:
        coverage_limits.append(
            "Zero verified findings means no finding met the explicit verification and evidence-link requirements; "
            "it does not establish that the target has no vulnerabilities."
        )

    report = {
        "version": 1,
        "wstg_version": WSTG_VERSION,
        "target_id": target_id,
        "catalog_revision": REVISION,
        "finding_count": len(exported),
        "findings": exported,
        "coverage_ledger": coverage_ledger,
        "coverage_counts": coverage_counts,
        "coverage_limits": coverage_limits,
        "finding_status": "EXPLICITLY_VERIFIED",
        "execution_authorized": False,
    }
    context = {} if report_context is None else report_context
    if type(context) is not dict:
        raise ValueError("Assessment report context must be an object")
    for name in (
        "session_id", "authorized_scope", "policy_config",
        "provider_model_metadata", "lifecycle", "termination_reason",
        "progress_accounting", "event_timeline", "human_approval_history",
        "deterministic_decision_history", "evidence_inventory",
        "assessment_limitations", "evidence_integrity",
        "report_revision_history", "assessment_completeness", "termination_explanation", "budget",
        "review_state", "engagement", "role_matrix", "remediation_history", "finding_history",
    ):
        report[name] = deepcopy(context.get(name))
    if report["assessment_limitations"] is None:
        report["assessment_limitations"] = list(coverage_limits)
    report["executive_summary"] = deepcopy(context.get("executive_summary") or {
        "target_id": target_id,
        "verified_findings": len(exported),
        **(report.get("progress_accounting") or coverage_summary(evaluation_rows or [])),
        "assessment_completeness": report.get("assessment_completeness") or "INCOMPLETE",
        "execution_authorized": False,
    })
    severity_counts = Counter(finding["severity"] for finding in exported)
    family_counts = Counter(
        finding["wstg_category"].split("-")[1] for finding in exported
    )
    report["executive_summary"].update({
        "severity_counts": {
            severity: severity_counts[severity]
            for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        },
        "wstg_family_counts": {
            family: family_counts[family] for family in _WSTG_CONTROL_RANGES
        },
    })
    report["wstg_coverage_matrix"] = {
        "version": WSTG_VERSION,
        "controls": coverage_ledger,
        "counts": coverage_counts,
        "summary": coverage_summary(evaluation_rows or []),
        "denominator": f"{len(WSTG_CONTROLS) - len(WSTG_CHILD_CONTROLS)} top-level controls. "
                       f"The table has {len(WSTG_CONTROLS)} rows including sub-controls "
                       "WSTG-INPV-05.1–05.8 and WSTG-INPV-11.1–11.2. "
                       "A family counts once when a current observed, "
                       "not observed, verified or inconclusive evaluation cites evidence. "
                       "This measures review activity, not compliance.",
        "aggregation_counts_each_parent_and_its_subcontrols_once": True,
    }
    report["verified_findings"] = exported
    report["candidate_signals"] = deepcopy(context.get("candidate_signals") or [])
    report["remediation_notes"] = [
        {"finding_id": finding["finding_id"], "note": finding["remediation"]}
        for finding in exported
    ]
    report["inconclusive_evaluations"] = [
        item for item in current
        if item.get("status") in {"INCONCLUSIVE", "REVIEW_REQUIRED"}
    ]
    report["unevaluated_controls"] = [
        row["control_id"] for row in coverage_ledger
        if row["direct_status"] == "NOT_ASSESSED"
    ]
    report["applicability_exclusions"] = [
        {
            "control_id": item["control_id"],
            "evaluation_id": item["evaluation_id"],
            "justification": item["applicability_justification"],
        }
        for item in current
        if item.get("status") == "NOT_APPLICABLE"
    ]
    return report


def build_repository_report_context(
    repository,
    *,
    target_id,
    authorized_scope,
    policy_config,
    provider_model_metadata,
    lifecycle,
    termination_reason=None,
):
    """Build bounded, non-content metadata for the shared assessment snapshot."""
    events = [event for event in repository.load_session_events()
              if event["data"].get("target_id") in (None, target_id)]
    evaluations = repository.get_control_evaluations(target_id=target_id)
    evidence = repository.get_evidence_records(target_id=target_id)
    inventory = repository.get_application_inventory(target_id=target_id)

    def event_projection(event):
        data = event["data"]
        row = {
            "event_id": event["event_id"],
            "revision": event["revision"],
            "timestamp": event["timestamp"],
            "event": event["event"],
            "human_rejection": (data.get("supervisor_event") is True
                                if event["event"] in HUMAN_REJECTIONS else None),
            **{key: data.get(key) for key in (
                "occurrence_id", "decision_id", "policy_decision_id", "approval_id",
                "revalidation_id", "request_revision_sha256",
                "proposal_revision", "approved_proposal_revision", "evidence_id",
                "target_id", "asset_identity", "auth_role", "operation_status",
                "classification", "consecutive_unsuccessful", "last_progress", "model_attempts",
                "persisted_observations", "wstg_control_evaluations", "reviewer_id",
                "finding_id", "lifecycle", "termination_reason", "turn", "failed_stage",
                "action_type", "summary", "evidence_refs", "signal_id",
                "error_code", "error_type", "validation_detail",
            )},
            "evaluation_id": (data.get("evaluation") or {}).get("evaluation_id")
                             if isinstance(data.get("evaluation"), dict) else None,
            "action_id": data.get("action_id"),
            "proposal_id": data.get("proposal_id"),
            "decision": data.get("decision") or data.get("status"),
            "model_summary": data.get("message") if data.get("category") == "ai_decision" else None,
            "rule_code": data.get("rule_code"),
            "reason": (
                data.get("reason_code") or data.get("gate_reason")
                or data.get("reason")
            ),
        }
        return {key: value for key, value in row.items() if value is not None}

    human_events = [
        event_projection(event) for event in events
        if event["data"].get("supervisor_event") is True
        and event["event"] in {
            "AWAITING_APPROVAL", "APPROVED", "EDIT_APPROVED", *HUMAN_REJECTIONS,
            "PAUSE", "RESUME", "KILL", "PAUSED", "RESUMED", "KILLED", "TERMINATED",
            "HUMAN_DECISION_RECEIVED", "OUTCOME_RECONCILED",
        }
    ]
    decision_events = [
        event_projection(event) for event in events
        if event["event"] in {
            "POLICY_APPROVED", "POLICY_REJECTED", "POLICY_DECISION",
            "POLICY_REVALIDATED",
        }
    ]
    inventory_rows = [
        {
            key: item.get(key)
            for key in (
                "inventory_id", "inventory_type", "context_status",
                "asset_identity", "operator_supplied", "redacted",
                "original_length", "retained_length", "content_sha256",
                "timestamp", "reason",
            )
        }
        for item in inventory
    ]
    for item, metadata in zip(inventory, inventory_rows):
        if item["inventory_type"] != "route_manifest" or not item["redacted"]:
            continue
        try:
            manifest = json.loads(item["content"])
        except (ValueError, RecursionError):
            continue
        if not isinstance(manifest, dict) or not isinstance(item["asset_identity"], dict):
            continue
        role, paths = manifest.get("auth_role"), manifest.get("routes")
        if (isinstance(role, str) and role == item["asset_identity"].get("auth_role")
                and isinstance(paths, list) and len(paths) <= 256
                and all(isinstance(path, str) and re.fullmatch(
                    r"/(?!/)[A-Za-z0-9/._{}-]{0,255}", path) for path in paths)):
            metadata["routes"] = paths
    sources = {
        event["data"]["evidence_id"]: event["data"] for event in events
        if event["data"].get("status") == "EXECUTED"
        and isinstance(event["data"].get("evidence_id"), str)
    }
    from evidence_store.repository import sanitize_response_preview
    evidence_rows = [
        {
            "evidence_id": record.evidence_id,
            **({"action_type": action_type} if (
                action_type := (
                    (sources.get(record.evidence_id, {}).get("proposal_metadata") or {}).get(
                        "action_type"
                    )
                )
            ) in REPORT_ACTION_TYPES else {}),
            **{key: sources.get(record.evidence_id, {}).get(key) for key in (
                "occurrence_id", "proposal_id", "policy_decision_id", "approval_id", "revalidation_id",
                "retained_truncated", "excerpt_truncated",
            )},
            "target_id": record.target_id,
            "asset_identity": record.route_template or record.endpoint,
            "auth_role": record.auth_role,
            "http_method": record.http_method,
            "status_code": record.status_code,
            "content_type": record.content_type,
            "response_preview": sanitize_response_preview(record.response_snippet, max_chars=500),
            "evidence_provenance": record.evidence_provenance,
            "timestamp": record.timestamp,
            "original_length": record.original_response_length,
            "retained_length": record.retained_content_length,
            "displayed_excerpt_length": record.displayed_excerpt_length,
            "truncated": record.truncated,
            "content_sha256": record.content_sha256,
            "retained_content_sha256": record.retained_content_sha256,
        }
        for record in evidence
    ]
    revisions = [
        {
            "report_revision_id": event["event_id"],
            "session_revision": event["revision"],
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "event": event["event"],
        }
        for event in events if event["event"] == "REPORT_GENERATED"
    ]
    accounting = repository.get_session_accounting(target_id=target_id)
    return {
        "context": {
            "session_id": events[0]["session_id"] if events else None,
            "authorized_scope": deepcopy(authorized_scope),
            "policy_config": deepcopy(policy_config),
            "provider_model_metadata": deepcopy(provider_model_metadata),
            "lifecycle": lifecycle,
            "termination_reason": termination_reason,
            "progress_accounting": accounting,
            "event_timeline": [event_projection(event) for event in events],
            "human_approval_history": human_events,
            "deterministic_decision_history": decision_events,
            "evidence_inventory": {
                "observations": evidence_rows,
                "operator_supplied_inventory": inventory_rows,
            },
            "assessment_limitations": [
                "A successful HTTP status alone never establishes compliance or a vulnerability.",
                "Finding classifications use local WSTG associations. Review applicability for each asset and role.",
                "Missing evidence is not proof that a control or vulnerability is absent.",
                "Model claims are not promoted to VERIFIED without an independent review decision.",
                "Content hashes detect byte changes only when the corresponding bytes are retained; they do not prove capture authenticity.",
            ],
            "evidence_integrity": repository.get_evidence_integrity(target_id=target_id),
            "report_revision_history": revisions,
        },
        "evaluations": evaluations,
    }


def provider_details(provider, budget, diagnostic=None):
    """Expose only allowlisted attribution, never provider configuration or prompts."""
    adapter = getattr(provider, "_provider", provider)
    identity = getattr(adapter, "last_supervised_identity", None) or provider.model_identity()
    identity = identity if isinstance(identity, dict) else {}
    reported = identity.get("reported_model")
    if identity.get("reported_model_source") != "PROVIDER_RESPONSE":
        reported = None
    requested = identity.get("requested_model")
    capacity = getattr(adapter, "last_capacity", None)
    configured_capacity = getattr(adapter, "context_capacity", 32768)
    has_tokenizer = getattr(adapter, "tokenizer", None) is not None
    estimation_method = (
        capacity.get("estimator")
        if isinstance(capacity, dict) and isinstance(capacity.get("estimator"), str)
        else ("TOKENIZER" if has_tokenizer else "UTF8_BYTES")
    )
    estimation_units = {
        "TOKENIZER": "tokens",
        "TIKTOKEN": "tokens",
        "APPROX_TOKENS": "approximate_tokens",
        "UTF8_BYTES": "utf8_bytes",
    }.get(estimation_method.upper(), "utf8_bytes")
    return {
        "provider": getattr(provider, "provider_kind", None) or type(adapter).__name__,
        "runtime_type": type(adapter).__name__,
        "requested_model": requested,
        "requested_model_source": identity.get("requested_model_source", "UNAVAILABLE"),
        "configuration_source": getattr(provider, "configuration_source", "RUNTIME"),
        "reported_model": reported,
        "reported_model_source": "PROVIDER_RESPONSE" if reported else "UNAVAILABLE",
        "identity_verification_status": "UNAVAILABLE" if not reported else (
            "REPORTED_MISMATCH" if requested and requested != reported else "PROVIDER_REPORTED"
        ),
        "independently_verified": False,
        "configured_context_limits": budget.to_dict(),
        "effective_context_limits": budget.to_dict(),
        "context_unit": "characters",
        "provider_token_limit": "UNKNOWN",
        "configured_capacity": configured_capacity,
        "configured_capacity_is_ceiling": configured_capacity == 32768,
        "capacity_estimation_method": estimation_method,
        "capacity_units": estimation_units,
        "capacity_estimation_units": estimation_units,
        "sdk_attempts": getattr(adapter, "transport_attempts", None),
        "confirmed_responses": getattr(adapter, "confirmed_responses", None),
        "transport_attempts": getattr(adapter, "transport_attempts", None),
        "timeout_failures": getattr(adapter, "transport_timeouts", None),
        "context_reservation": capacity,
        "adapter_type": type(adapter).__name__,
        "diagnostic_classification": diagnostic or "NO_RECORDED_FAILURE",
        "compatibility": "NOT_INDEPENDENTLY_VERIFIED",
    }


def role_matrix(inventory, evaluations):
    contexts = {}

    def cell(route, role):
        return contexts.setdefault((route, role), {"route": route, "auth_role": role,
                                                   "evidence_ids": [], "reviews": []})

    latest = {}
    for entry in inventory["operator_supplied_inventory"]:
        if entry.get("routes"):
            asset = entry["asset_identity"]
            source = asset.get("source")
            if isinstance(source, str):
                latest[source, asset["auth_role"]] = entry
    for (source, role), entry in latest.items():
        for path in entry["routes"]:
            cell(path, role).setdefault("inventory", []).append({
                "source": source, "inventory_id": entry["inventory_id"],
                "context_status": entry["context_status"], "reason": entry["reason"]})
    for row in inventory["observations"]:
        cell(row["asset_identity"], row["auth_role"])["evidence_ids"].append(row["evidence_id"])
    for row in latest_reviews(evaluations):
        asset = row["asset_identity"]
        identity = asset if isinstance(asset, dict) else {"route": asset}
        cell(identity["route"], identity.get("auth_role"))["reviews"].append({
            key: row.get(key) for key in ("control_id", "status", "evidence_ids", "reviewer_id",
                                          "rule_version", "evaluation_id", "applicability_justification")
        })
    return list(contexts.values())


def build_session_report(repository, profile, config, provider_metadata, lifecycle, budget):
    from sentinelgate.supervisor import session_outcome

    target = profile.target_id
    with repository.snapshot_lock():
        outcome = session_outcome(repository.load_supervisor_events(), lifecycle)
        context = build_repository_report_context(
            repository, target_id=target,
            authorized_scope={
                "target_id": target, "base_url": profile.base_url,
                "authorized": profile.authorized, "scope_description": profile.scope_description,
                **{field: sorted(getattr(profile, field)) for field in (
                    "allowed_origins", "allowed_methods", "allowed_hosts", "allowed_ports",
                    "allowed_ip_cidrs",
                )},
            },
            policy_config={
                "version": "1", "target_id": target, "policy_mode": config.policy_mode,
                "authorized": config.authorized, "max_payload_length": config.max_payload_length,
            },
            provider_model_metadata=provider_metadata, lifecycle=outcome["lifecycle"],
        )
        findings = repository.reviewed_findings(context["evaluations"], target)
        provenance = repository.evidence_provenance(target)
        findings = [
            {**row, **next((provenance[item] for item in row.get("evidence_ids", [])
                            if item in provenance), {})}
            for row in findings
        ]
        evaluations = repository.current_evaluations(context["evaluations"])
        details = context["context"]
        details.update(outcome, budget=budget,
                       candidate_signals=repository.candidate_signals(findings, target))
        report = build_verified_findings_report(
            findings,
            repository.get_evidence_records(target_id=target), target_id=target,
            control_evaluations=evaluations, report_context=details,
        )
        report["executive_summary"].update(
            driver_mode=repository.driver_mode(),
            candidate_signals=sum(1 for row in report["candidate_signals"]
                                  if row["status"] == "UNVERIFIED"),
        )
        events = repository.load_session_events()
        report["engagement"] = engagement(events)
        report["finding_history"] = [
            {"revision": row["revision"], "timestamp": row["timestamp"], "event": row["event"],
             "finding_id": row["data"].get("finding_id") or row["data"].get("subject_id"),
             **{key: row["data"].get(key) for key in (
                 "reviewer_id", "reason", "justification", "severity", "severity_reason",
                 "vuln_class", "wstg_category", "cwe_id", "evidence_ids", "remediation_note")}}
            for row in events if row["event"] in {"FINDING_VERIFIED", "FINDING_WITHDRAWN"}]
        report["remediation_history"] = [
            {"revision": row["revision"], "timestamp": row["timestamp"],
             **{key: row["data"].get(key) for key in ("subject_id", "reviewer_id", "resolution", "reason")}}
            for row in events if row["event"] == "REMEDIATION_REVIEWED"]
        report["role_matrix"] = role_matrix(details["evidence_inventory"], evaluations)
        report.update(repository.review_projection())
        if report["review_state"] != "SIGNED_OFF":
            if report["termination_reason"] == "COMPLETED_REVIEW":
                from sentinelgate.supervisor import TERMINATION_REASONS
                report.update(termination_reason="INCOMPLETE_REVIEW",
                              termination_explanation=TERMINATION_REASONS["INCOMPLETE_REVIEW"])
            for phase in report["engagement"]:
                if phase["phase_id"] in {"operator_review", "sign_off"}:
                    phase.update(status="OUTSTANDING", completed_at=None, event_id=None,
                                 outstanding=[phase["requirement"]])
        from sentinelgate.governance import assessment_completeness
        report["assessment_completeness"] = assessment_completeness(report, report["progress_accounting"])
        report["source_revision"] = report["progress_accounting"]["revision"]
        report["executive_summary"].update(
            assessment_completeness=report["assessment_completeness"],
            review_state=report["review_state"], source_revision=report["source_revision"],
            review_digest=report["review_digest"], reviewed_revision=report["reviewed_revision"],
        )
        report["assessment_state"] = outcome["lifecycle"]
        report["session_accounting"] = report["progress_accounting"]
        history = report["report_revision_history"]
        report["report_revision_id"] = history[-1]["event_id"] if history else None
        return repository.redact(report)


def is_report_link(path):
    """Include Windows junctions, even on Python versions before Path.is_junction."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def check_report_path(path):
    path = path.absolute()
    for component in (*reversed(path.parents), path):
        if is_report_link(component):
            raise ValueError("Unsafe assessment report path")


def audit_report_dir(run_dir):
    """Return the same local archive destination for publication, display and deletion."""
    root = os.getenv("AUDIT_LOG_DIR") or Path(__file__).resolve().parents[1] / "audit_logs"
    folder = Path(run_dir).absolute().name
    if folder in {"", ".", ".."}:
        raise ValueError("Invalid assessment run folder")
    destination = Path(root).absolute() / "reports" / folder
    check_report_path(destination)
    return destination


def _publish(path, text, *, immutable=False):
    if is_report_link(path) or is_report_link(path.parent):
        raise ValueError("Unsafe assessment report path")
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if immutable:
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _report_diagnostics(snapshot):
    categories = {
        "operational_and_model_errors": {
            "OPERATIONAL_ERROR", "MODEL_OUTPUT_INVALID", "PROVIDER_ERROR", "SESSION_FAILED",
        },
        "policy_gate_blocks": {"POLICY_REJECTED"},
        "human_rejections": HUMAN_REJECTIONS,
    }
    events = snapshot.get("event_timeline") or []
    groups = {
        key: [row for row in events if row.get("event") in names
              and (key != "human_rejections" or row.get("human_rejection") is not False)]
        for key, names in categories.items()
    }
    return {**groups, "counts": {key: len(rows) for key, rows in groups.items()}}


def mirror_supervisor_session(run_dir):
    """Refresh metadata when the supervisor finalizes a published session."""
    source = run_dir / "supervisor-session.json"
    check_report_path(source)
    if source.is_file():
        destination = audit_report_dir(run_dir) / source.name
        if destination != source.absolute():
            from reporting.publication import archive_lock, PENDING, _check_unsealed
            with archive_lock(run_dir, destination.parent):
                _check_unsealed([run_dir, destination.parent])
                if any(os.path.lexists(root / PENDING) for root in (run_dir, destination.parent)):
                    raise ValueError("Incomplete report publication")
                from reporting.publication import METADATA_LIMIT, MIRROR_PENDING, sync_directory
                with source.open("rb") as stream:
                    content = stream.read(METADATA_LIMIT + 1)
                if len(content) > METADATA_LIMIT:
                    raise ValueError("Oversized supervisor metadata")
                _publish(destination, content.decode("utf-8"))
                sync_directory(destination.parent)
                (run_dir / MIRROR_PENDING).unlink(missing_ok=True)
                sync_directory(run_dir)
        else:
            from reporting.publication import MIRROR_PENDING, archive_lock, sync_directory
            with archive_lock(run_dir):
                (run_dir / MIRROR_PENDING).unlink(missing_ok=True)
                sync_directory(run_dir)


def persist_verified_findings_report(report, path):
    """Publish identical current and immutable report pairs in both archives."""
    destination = Path(path)
    snapshot = json.loads(json.dumps(report, ensure_ascii=False, allow_nan=False))
    json_text = json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"
    html_text = render_assessment_html(snapshot)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    revision = f"{timestamp}-{uuid4().hex[:8]}"
    from reporting.publication import publish
    from reporting.session_catalog import ASSESSMENT_REPORT_MAX_BYTES
    if len(json_text.encode("utf-8")) > ASSESSMENT_REPORT_MAX_BYTES:
        raise ValueError("Assessment report exceeds size limit")
    check_report_path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    mirror = audit_report_dir(destination.parent)
    mirrored_report = mirror / "sentinelgate-wstg-report.json"
    diagnostics = json.dumps(_report_diagnostics(snapshot), ensure_ascii=False, indent=2)
    publish(destination, mirrored_report, revision, snapshot.get("session_id"),
            json_text, html_text, diagnostics + "\n", snapshot.get("source_revision"))
    return destination.parent / (destination.stem + "_history")


def load_verified_findings_history(path):
    """Reload timestamped reports from disk; malformed historical files are errors."""
    destination = Path(path)
    history_dir = destination.parent / (destination.stem + "_history")
    if history_dir.is_symlink():
        raise ValueError("Unsafe history directory")
    if not history_dir.is_dir():
        return []
    reports = []
    from reporting.session_catalog import assessment_revisions
    paths = sorted(history_dir.glob("*.json"))
    if paths and Path(path).exists():
        revisions = assessment_revisions(path)
        if set(revisions) != set(paths):
            raise ValueError("Invalid historical assessment report path")
        paths = revisions
    for item in paths:
        if item.is_symlink() or not item.is_file():
            raise ValueError("Invalid historical assessment report path")
        from reporting.session_catalog import load_assessment_report_snapshot
        report = load_assessment_report_snapshot(item)
        if type(report) is not dict or report.get("wstg_version") != WSTG_VERSION:
            raise ValueError("Invalid historical assessment report")
        reports.append(report)
    return reports


def _enum(value, allowed):
    return value if type(value) is str and value in allowed else "UNAVAILABLE"


def build_assessment_overview(events):
    """Project a previously validated journal into a bounded report.

    Source order is journal filename order, then original batch row order.
    Counts cover all rows, even when the displayed window is truncated.
    """
    recent = deque(maxlen=_MAX_ROWS)
    counts, weaknesses, rules = Counter(), Counter(), Counter()
    total = 0
    by_category, by_method, by_source = {}, Counter(), Counter()
    stages = {name: Counter() for name in sorted(_STAGES)}
    decision_rows = metadata_rows = 0
    for event in events:
        if event["status"] not in ("RUN_DECISION", "RUN_INPUT", "RUN_BATCH"):
            raise ValueError("Unexpected assessment report event")
        direct = event["status"] == "RUN_DECISION"
        response = event["status"] == "RUN_INPUT"
        rows = [event] if direct else [event["input_outcome"]] if response else event["batch_result"]["rows"]
        for row in rows:
            total += 1
            decision = row.get("decision_result")
            metadata = None
            if "proposal_metadata" in row:
                if decision is None:
                    raise ValueError("Metadata without a gate decision")
                metadata = validate_proposal_report_metadata(row["proposal_metadata"])
            status = "GATE_DECISION" if decision is not None else row["status"]
            outcome = decision["decision"] if decision is not None else None
            rule = _enum(decision.get("rule_code"), _RULES) if decision is not None else None
            digest = decision.get("proposal_digest") if decision is not None else None
            if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                digest = None
            trace = []
            stage_counts = Counter()
            stage_first = {}
            if decision is not None and isinstance(decision.get("trace"), list):
                for step in decision["trace"]:
                    if (type(step) is dict and type(step.get("passed")) is bool
                            and _enum(step.get("stage"), _STAGES) != "UNAVAILABLE"):
                        name = step["stage"]
                        stage_counts[name] += 1
                        stage_first.setdefault(name, step["passed"])
                        if len(trace) < len(_STAGES):
                            trace.append({"stage": name, "passed": step["passed"]})
            counts[status if outcome is None else outcome] += 1
            if rule is not None:
                rules[rule] += 1
            source = "DIRECT" if direct else "RESPONSE" if response else "BATCH"
            by_source[source] += 1
            if decision is not None:
                decision_rows += 1
                metadata_rows += int(metadata is not None)
                category = metadata["declared_weakness"] if metadata else "UNAVAILABLE"
                weaknesses[category] += 1
                by_category.setdefault(category, Counter())[outcome] += 1
                by_method[metadata["http_method"] if metadata else "UNAVAILABLE"] += 1
                for name, tally in stages.items():
                    key = (("passed" if stage_first[name] else "rejected")
                           if stage_counts[name] == 1 else "not_recorded_or_ambiguous")
                    tally[key] += 1
            recent.append({"number": total, "source": "DIRECT" if direct else "RESPONSE" if response else "BATCH",
                           "status": status, "decision": outcome, "rule_code": rule,
                           **({"reason_code": row["reason_code"], "error": row["error"]} if response else {}),
                           "proposal_digest": digest, "proposal_metadata": metadata,
                           "filter_outcomes": trace, "execution_authorized": False,
                           "observed_http_response": False})
    return {"version": 1, "row_count": total, "shown_rows": len(recent),
            "truncated": total > _MAX_ROWS, "outcomes": dict(sorted(counts.items())),
            "declared_weaknesses": dict(sorted(weaknesses.items())),
            "gate_rules": dict(sorted(rules.items())), "rows": list(recent),
            "coverage": {
                "decision_rows": decision_rows, "metadata_rows": metadata_rows,
                "by_source": dict(sorted(by_source.items())),
                "by_declared_weakness": {key: {"ALLOW": tally["ALLOW"], "DENY": tally["DENY"]}
                                         for key, tally in sorted(by_category.items())},
                "by_http_method": dict(sorted(by_method.items())),
                "filter_outcomes": {key: {status: tally[status] for status in
                    ("passed", "rejected", "not_recorded_or_ambiguous")} for key, tally in stages.items()},
                "interpretation": "Recorded proposal coverage, not website or vulnerability coverage.",
            },
            "interpretation": "Recorded declarations and decisions only; not execution or confirmed findings."}


def verify_report_totals(report):
    """Check accounting identities; consistency is not evidence authenticity."""
    def count(value):
        if type(value) is not int or value < 0:
            raise ValueError("Invalid report count")
        return value

    def counts(value, keys):
        if type(value) is not dict or set(value) != set(keys):
            raise ValueError("Invalid report count categories")
        return {key: count(n) for key, n in value.items()}

    decisions = counts(report["decision_counts"], ("ALLOW", "DENY"))
    errors = counts(report["input_error_counts"], ("DECODE_ERROR", "VALIDATION_ERROR"))
    responses = counts(report["response_outcome_counts"],
                       ("ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR"))
    expected = {**decisions, **errors, "ABSTAIN": responses["ABSTAIN"],
                "NO_RESPONSE": responses["NO_RESPONSE"]}
    overview = report["assessment_overview"]
    outcomes = overview["outcomes"]
    if type(outcomes) is not dict or not set(outcomes) <= set(expected):
        raise ValueError("Invalid overview outcomes")
    if any(count(outcomes.get(k, 0)) != n for k, n in expected.items()):
        raise ValueError("Inconsistent report outcomes")
    decision_total = sum(decisions.values())
    total = sum(expected.values())
    if (count(report["decision_events"]) != decision_total
            or count(overview["row_count"]) != total
            or count(overview["coverage"]["decision_rows"]) != decision_total
            or count(overview["coverage"]["metadata_rows"]) > decision_total
            or count(overview["shown_rows"]) != min(total, _MAX_ROWS)
            or type(overview["rows"]) is not list
            or len(overview["rows"]) != overview["shown_rows"]
            or overview["truncated"] is not (total > _MAX_ROWS)
            or any(responses[k] > errors[k] for k in errors)):
        raise ValueError("Inconsistent report totals")


def build_assessment_package(report, catalog=None):
    """Compare a validated offline journal with a bounded metadata snapshot.

    Matching digests establish only correspondence, never shared authorization,
    authenticity, or the execution of a particular offline run.
    """
    bindings = {}
    eligible = (report.get("context_digest") is not None
                and (report.get("integrity_state") == "UNSEALED" or
                     (report.get("integrity_state") == "VERIFIED" and report.get("signature_valid") is True)))
    if eligible:
        for item in report.get("direct_decision_bindings", []):
            bindings.setdefault(item["proposal_digest"], set()).add(item["decision"])
    matched, other = [], Counter()
    if catalog is not None:
        for row in catalog["records"]:
            binding = row.get("managed_decision_binding")
            if row["target_id"] != report["target_id"]:
                association = "TARGET_MISMATCH"
            elif not eligible:
                association = "REPORT_NOT_ELIGIBLE"
            elif not binding:
                association = "UNBOUND_RECORD"
            else:
                outcomes = bindings.get(binding["proposal_digest"], set())
                if not outcomes:
                    association = "NO_MATCHING_PROPOSAL"
                elif len(outcomes) != 1:
                    association = "CONFLICTING_JOURNAL_DECISIONS"
                elif binding["decision"] not in outcomes:
                    association = "DECISION_MISMATCH"
                else:
                    association = "MATCHING_RECORDED_DECISION"
            if association == "MATCHING_RECORDED_DECISION":
                matched.append({**row, "association": association})
            else:
                other[association] += 1
    summary = {
        "completion": "closed" if report.get("closed") else "open",
        "completion_scope": "DECISION_JOURNAL",
        "website_assessment_completion": "NOT_ESTABLISHED",
        "target_id": report.get("target_id"), "policy_digest": report.get("policy_digest"),
        "recorded_gate_decisions": report.get("decision_counts", {}),
        "assessment_protocol_outcomes": dict(Counter(r["decision"] for r in report.get("submission_history", []))),
        "operator_reviews": len(report.get("operator_reviews", [])),
        "imported_export_count": len(report.get("tool_imports", [])),
        "unverified_imported_items": sum(len(r["labels"]) for r in report.get("tool_imports", [])),
        "confirmed_findings": [],
        "recommendations": ["Review denied actions against the configured scope.",
                            "Independently verify imported claims before assigning remediation."]
    }
    return {"version": 1, "executive_summary": summary, "offline_report": report, "execution_authorized": False,
            "assessment_kind": "DECISION_ONLY_WITH_SEPARATE_AUDIT_REVIEW",
            "managed_review": {
                "status": "UNAVAILABLE" if catalog is None else "AVAILABLE",
                "provenance": "LOCAL_MANAGED_AUDIT_UNVERIFIED",
                "snapshot_bounded": None if catalog is None else catalog["bounded"],
                "invalid_files": None if catalog is None else catalog["invalid_files"],
                "record_count": None if catalog is None else catalog["record_count"],
                "matching_records": matched, "other_record_counts": dict(sorted(other.items())),
                "matching_is_execution_proof": False,
            },
            "finding_status": "NOT_ESTABLISHED_BY_THIS_REPORT",
            "limitations": ["Decision-only journal does not establish target execution.",
                            "Proposal categories do not establish website test coverage.",
                            "Managed audit correspondence does not prove execution of this run or authenticity.",
                            "A gate decision is not a vulnerability finding or execution authorization."]}


def build_connected_assessment_package(report, journal_path, catalog=None):
    """Reconcile a complete saved provider journal with a closed pinned gate run.

    The journal is an untrusted local file, not provider attestation. Correlate
    the exact ordered outcomes (not just aggregate counts); never interpret
    matching records as observations, findings or execution authorization.
    """
    from reporting.audit_report import verify_connected_report

    verify_report_totals(report)
    connected = verify_connected_report(journal_path, include_bindings=True)
    bindings = connected.pop("gate_rows")
    pinned = connected.pop("pinned_context")
    overview = report["assessment_overview"]
    if any(report.get(key) != value or value is None for key, value in pinned.items()):
        status = "CONTEXT_MISMATCH"
    elif report.get("closed") is not True:
        status = "RUN_NOT_CLOSED"
    elif not (report.get("integrity_state") == "UNSEALED" or
              (report.get("integrity_state") == "VERIFIED" and report.get("signature_valid") is True)):
        status = "JOURNAL_INTEGRITY_UNAVAILABLE"
    elif not connected["completed"]:
        status = "CONNECTED_JOB_INCOMPLETE"
    elif (overview["truncated"] or len(bindings) != connected["requested_turns"]
          or overview["row_count"] != len(bindings)):
        status = "JOURNAL_ROW_COUNT_MISMATCH"
    else:
        status = "MATCHING_RECORDED_TRANSCRIPT"
        for binding, recorded in zip(bindings, overview["rows"]):
            if (binding["binding_verified"] is not True
                    or any(recorded.get(k) != value for k, value in binding.items()
                           if k != "binding_verified")):
                status = "JOURNAL_ROW_MISMATCH"
                break
    package = build_assessment_package(report, catalog)
    package["connected_review"] = {"status": status, "summary": connected,
                                   "row_count": len(bindings),
                                   "provider_authenticity_verified": False,
                                   "execution_authorized": False}
    package["limitations"].append(
        "A matching provider transcript proves only internal correspondence, not identity, execution or findings.")
    return package


def _readable_section(section, value):
    """Accessible reading view with the exact source section available alongside it."""
    def _humanize(raw):
        acronyms = {
            "wstg": "WSTG", "owasp": "OWASP", "id": "ID", "ids": "IDs",
            "http": "HTTP", "url": "URL", "api": "API", "sarif": "SARIF",
            "llm": "LLM", "sha256": "SHA-256", "json": "JSON", "html": "HTML",
            "top10": "Top 10", "csrf": "CSRF", "xss": "XSS", "sqli": "SQLi",
        }
        parts = str(raw).split("_")
        out = []
        for idx, part in enumerate(parts):
            low = part.lower()
            if low in acronyms:
                out.append(acronyms[low])
            elif idx == 0:
                out.append(part.capitalize())
            else:
                out.append(part.lower())
        return " ".join(out)

    def label(key):
        raw = str(key)
        if raw.lower() == "owasp_top10_2025":
            return escape("OWASP Top 10 (2025)")
        return escape(_humanize(raw))

    def render(item):
        if item is None:
            return "Unavailable"
        if isinstance(item, dict):
            return "<dl>" + "".join(
                f"<dt>{label(k)}</dt><dd>{render(v)}</dd>" for k, v in item.items()
            ) + "</dl>"
        if isinstance(item, list):
            if not item:
                return "None recorded"
            if all(isinstance(v, str) for v in item):
                return escape(", ".join(item))
            return "<ol>" + "".join(f"<li>{render(v)}</li>" for v in item) + "</ol>"
        if item in {"VERIFIED", "OBSERVED", "NOT_OBSERVED", "COMPLETE", "SIGNED_OFF", "PASS"}:
            return "<span class='semantic-status pass'>" + escape(str(item)) + "</span>"
        if item in {"REVIEW_REQUIRED", "INCONCLUSIVE", "NOT_ASSESSED",
                    "NOT_APPLICABLE", "INCOMPLETE", "PARTIAL", "WARNING"}:
            return "<span class='semantic-status warning'>" + escape(str(item)) + "</span>"
        if item in {"FAILED", "BLOCKED_BY_POLICY", "FAIL", "ERROR"}:
            return "<span class='semantic-status fail'>" + escape(str(item)) + "</span>"
        return escape(str(item))

    if section == "executive_summary" and isinstance(value, dict):
        severities = value.get("severity_counts")
        families = value.get("wstg_family_counts")
        if isinstance(severities, dict) and isinstance(families, dict):
            def rows(counts, badge=False):
                return "".join(
                    "<tr><th scope='row'>"
                    + ("<span class='severity-badge'>" if badge else "")
                    + render(key)
                    + ("</span>" if badge else "")
                    + "</th><td>" + render(count) + "</td></tr>"
                    for key, count in counts.items()
                )
            table = (
                "<table><caption>Verified findings by severity</caption>"
                "<thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>"
                + rows(severities, badge=True) + "</tbody></table>"
                "<table><caption>Verified findings by WSTG category family</caption>"
                "<thead><tr><th>WSTG family</th><th>Count</th></tr></thead><tbody>"
                + rows(families) + "</tbody></table>"
            )
            return table + render({
                key: item for key, item in value.items()
                if key not in {"severity_counts", "wstg_family_counts"}
            })
    if section == "candidate_signals":
        return ("<p>Unverified, model-suggested signals. They are not findings and are "
                "excluded from verified counts and SARIF until an operator promotes them.</p>"
                + render(value))
    if section == "evidence_inventory" and isinstance(value, dict):
        observations = value.get("observations")
        if isinstance(observations, list):
            rows = "".join(
                "<tr><td>" + render(row.get("evidence_id")) + "</td><td>"
                + render(row.get("status_code")) + "</td><td>"
                + render(row.get("content_type")) + "</td><td>"
                + render(str(row.get("response_preview") or "")[:500]) + "</td><td>"
                + "<details><summary>Observation details</summary>"
                + render({key: item for key, item in row.items() if key not in {
                    "evidence_id", "status_code", "content_type", "response_preview"
                }}) + "</details></td></tr>"
                for row in observations if isinstance(row, dict)
            )
            table = ("<table><caption>HTTP observations</caption>"
                     "<thead><tr><th>Evidence ID</th><th>HTTP status</th>"
                     "<th>Content type</th><th>Safe response preview</th><th>Details</th></tr></thead>"
                     "<tbody>" + rows + "</tbody></table>") if observations else "None recorded"
            return table + render({key: item for key, item in value.items() if key != "observations"})
    if section == "wstg_coverage_matrix" and isinstance(value, dict):
        rows = []
        for row in value.get("controls", []):
            details = ""
            if row.get("evaluations"):
                details = "<details><summary>Review history</summary>" + render(row.get("evaluations", [])) + "</details>"
            suffix = " (partial)" if row.get("partial") else ""
            if row.get("conflicting_results"):
                suffix += " (mixed results)"
            rows.append(
                "<tr><th scope='row'>" + render(row["control_id"]) + " " + render(row.get("title", "")) + "</th><td>"
                + render(row.get("direct_status")) + "</td><td>" + render(row["status"])
                + suffix + "</td><td>" + render(row.get("evidence_ids", [])) + details + "</td></tr>"
            )
        return (render(value.get("summary")) + "<p>" + render(value.get("denominator"))
                + "</p><table><caption>WSTG control reviews</caption>"
                "<thead><tr><th>Control</th><th>Direct</th><th>Summary</th><th>Evidence</th></tr></thead>"
                "<tbody>" + "".join(rows) + "</tbody></table>")
    if section == "event_timeline" and isinstance(value, list):
        return "<ol>" + "".join(
            "<li>" + render(event.get("timestamp")) + " · <strong>" + render(event.get("event"))
            + "</strong> " + render(event.get("operation_status") or event.get("reason") or "")
            + " · " + render(event.get("occurrence_id") or event.get("event_id")) + "</li>"
            for event in value
        ) + "</ol>" if value else "No recorded events"
    return render(value)


def _format_section_title(section):
    acronyms = {
        "wstg": "WSTG", "owasp": "OWASP", "id": "ID", "ids": "IDs",
        "http": "HTTP", "url": "URL", "api": "API", "sarif": "SARIF",
        "llm": "LLM", "sha256": "SHA-256",
    }
    return " ".join(
        acronyms.get(part.lower(), part.capitalize())
        for part in str(section).split("_")
    )


def render_assessment_html(report, *, package=None):
    """Render a static report from the same JSON snapshot that is persisted."""
    if "assessment_overview" not in report:
        values = {
            "executive_summary": report.get("executive_summary", {
                "target_id": report.get("target_id"),
                "verified_findings": report.get("finding_count", 0),
                "execution_authorized": False,
            }),
            "session_id": report.get("session_id"),
            "authorized_scope": report.get("authorized_scope"),
            "policy_config": report.get("policy_config"),
            "provider_model_metadata": report.get("provider_model_metadata"),
            "lifecycle": report.get("lifecycle") or report.get("assessment_state"),
            "termination_reason": report.get("termination_reason"),
            "progress_accounting": report.get("progress_accounting") or report.get("session_accounting"),
            **{name: report.get(name) for name in (
                "event_timeline", "assessment_completeness", "termination_explanation", "budget",
                "review_state", "engagement", "role_matrix", "remediation_history", "finding_history"
            )},
            "human_approval_history": report.get("human_approval_history"),
            "deterministic_decision_history": report.get("deterministic_decision_history"),
            "evidence_inventory": report.get("evidence_inventory"),
            "wstg_coverage_matrix": report.get("wstg_coverage_matrix", {
                "version": report.get("wstg_version", WSTG_VERSION),
                "controls": report.get("coverage_ledger", []),
                "counts": report.get("coverage_counts", {}),
            }),
            "verified_findings": report.get("verified_findings", report.get("findings", [])),
            "candidate_signals": report.get("candidate_signals", []),
            "remediation_notes": report.get("remediation_notes", []),
            "inconclusive_evaluations": report.get("inconclusive_evaluations", []),
            "unevaluated_controls": report.get("unevaluated_controls", []),
            "applicability_exclusions": report.get("applicability_exclusions", []),
            "assessment_limitations": report.get("assessment_limitations", report.get("coverage_limits", [])),
            "evidence_integrity": report.get("evidence_integrity"),
            "report_revision_history": report.get("report_revision_history"),
        }
        rendered_sections = []
        for section in ASSESSMENT_REPORT_SECTIONS:
            serialized = json.dumps(
                values[section], ensure_ascii=False, sort_keys=True, indent=2
            )
            rendered_sections.append(
                f"<section><h2 id='{section}'>{escape(_format_section_title(section))}</h2>"
                + _readable_section(section, values[section])
                + f"<details><summary>Source data</summary><pre data-report-section='{section}'>"
                f"{escape(serialized)}</pre></details></section>"
            )
        brand_header = (
            "<header class='report-brand'>"
            "<div class='brand-theme brand-light'>"
            + LIGHT_LOGO_SVG
            + wordmark_html("light", include_tagline=True)
            + "</div><div class='brand-theme brand-dark'>"
            + DARK_LOGO_SVG
            + wordmark_html("dark", include_tagline=True)
            + "</div><p class='tagline'>"
            + escape(TAGLINE)
            + "</p><h1>SentinelGate assessment report</h1></header>"
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<title>SentinelGate assessment report</title>"
            "<style>:root{color-scheme:light;--page:"
            f"{LIGHT_PALETTE['bg']};--surface:{LIGHT_PALETTE['surface']};--ink:{LIGHT_PALETTE['ink']};"
            f"--accent:{LIGHT_PALETTE['accent']};--muted:{LIGHT_PALETTE['muted']};--line:#c8dce2;"
            "--good:#237A3B;--warning:#A15C00;--fail:#B42318}"
            "@media(prefers-color-scheme:dark){:root{color-scheme:dark;--page:"
            f"{DARK_PALETTE['bg']};--surface:{DARK_PALETTE['surface']};--ink:{DARK_PALETTE['ink']};"
            f"--accent:{DARK_PALETTE['accent']};--muted:{DARK_PALETTE['muted']};--line:#35435d;"
            "--good:#5FCB80;--warning:#F2B84B;--fail:#FF7B72}.brand-light{display:none}.brand-dark{display:flex}}"
            "body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;padding:1rem;max-width:76rem;"
            "background:var(--page);color:var(--ink)}.report-brand{margin-bottom:1.5rem}"
            ".brand-theme{align-items:center;gap:.8rem}.brand-dark{display:none}.sg-wordmark{font-size:1.45rem;"
            "font-weight:700;display:inline-flex;gap:0}.sg-brand-tagline{display:block;font-size:.78rem;margin-left:.75rem;"
            "font-weight:500}.tagline{color:var(--muted);margin:.3rem 0 0}.brand-theme svg{flex:none}"
            "h1{font-size:1.8rem}h2{border-top:2px solid var(--accent);padding-top:.7rem}"
            "section{margin:1.5rem 0;overflow-wrap:anywhere}dl{display:grid;grid-template-columns:32% 1fr}"
            "dt,dd,li,th,td{margin:0;padding:.4rem;border-bottom:1px solid var(--line);vertical-align:top}"
            "dt,th{background:var(--surface);font-weight:600}dd{min-width:0}table{width:100%;border-collapse:collapse;"
            "table-layout:fixed;text-align:left}.severity-badge{display:inline-block;border:1px solid currentColor;"
            "border-radius:.3rem;padding:.1rem .35rem}.semantic-status.pass{color:var(--good);font-weight:700}"
            ".semantic-status.warning{color:var(--warning);font-weight:700}.semantic-status.fail{color:var(--fail);"
            "font-weight:700}summary{cursor:pointer;color:var(--accent)}pre{white-space:pre-wrap;"
            "overflow-wrap:anywhere;background:var(--surface);padding:1rem;border-radius:.4rem}"
            "@media(max-width:40rem){body{padding:.75rem}pre{font-size:.82rem;padding:.65rem}}"
            "@media print{body{max-width:none;padding:0;color:#000}details:not([open])>summary{display:none}tr,li{break-inside:avoid}pre{"
            "background:#fff;border:1px solid #bbb}a{color:#000}.brand-dark{display:none!important}"
            ".brand-light{display:flex!important}}</style></head><body>"
            + brand_header +
            f"<p>OWASP WSTG {escape(str(report.get('wstg_version', WSTG_VERSION)))}. "
            "Hashes and recorded evaluations do not establish capture authenticity.</p>"
            + "".join(rendered_sections)
            + "</body></html>\n"
        )

    overview = report["assessment_overview"]

    def cell(value):
        return "<td>" + escape(str(value if value is not None else "Unavailable")) + "</td>"

    rows = []
    action_counts = Counter()
    for row in overview["rows"]:
        proposal = row["proposal_metadata"] or {}
        action_counts[_enum(proposal.get("action_type"), REPORT_ACTION_TYPES)] += 1
        stages = "; ".join(step["stage"] + (": pass" if step["passed"] else ": reject")
                           for step in row["filter_outcomes"])
        rows.append("<tr>" + "".join(cell(value) for value in (
            row["number"], row["source"], proposal.get("action_type"),
            proposal.get("declared_weakness"), proposal.get("http_method"),
            proposal.get("parameter_location"), proposal.get("payload_present"),
            proposal.get("citation_count"), row["decision"] or row["status"],
            row["rule_code"] or row.get("reason_code") or row.get("error"), stages, row["proposal_digest"])) + "</tr>")
    counts = " ".join(f"{escape(key)}: {value}" for key, value in overview["outcomes"].items())

    def table(headers, values):
        return ("<div class='scroll'><table><thead><tr>" + "".join("<th>" + escape(h) + "</th>" for h in headers)
                + "</tr></thead><tbody>" + "".join("<tr>" + "".join(cell(v) for v in row) + "</tr>" for row in values)
                + "</tbody></table></div>")

    coverage = overview.get("coverage", {})
    coverage_html = ("<h2>Proposal coverage</h2><p>Recorded proposal coverage, not website or vulnerability coverage.</p>"
        + table(("Declared weakness", "ALLOW", "DENY"),
                ((key, count["ALLOW"], count["DENY"]) for key, count in coverage.get("by_declared_weakness", {}).items()))
        + table(("Gate filter", "Passed", "Rejected", "Not recorded or ambiguous"),
                ((key, count["passed"], count["rejected"], count["not_recorded_or_ambiguous"])
                 for key, count in coverage.get("filter_outcomes", {}).items())))
    imported_html = ""
    if report.get("tool_imports"):
        imported_html = ("<h2>Imported tool evidence</h2><p>Operator-associated, independently unverified claims.</p>"
                         + table(("Export", "Source digest", "Reported item"),
                                 ((record["format"], record["sha256"], label)
                                  for record in report["tool_imports"] for label in record["labels"])))
    protocol_html = ""
    if report.get("submission_history"):
        protocol_html = "<h2>Assessment proposal decisions</h2>" + table(
            ("Proposal", "Objective", "Decision", "Rule", "Digest"),
            ((r["proposal_id"], r.get("declarations", {}).get("objective"), r["decision"], r["rule_code"],
              r["submission_digest"]) for r in report["submission_history"]))
    if report.get("imported_response_sources"):
        protocol_html += "<h2>Imported model attribution (unverified)</h2>" + table(
            ("Format", "Reported model", "Records"),
            ((r["format"], r["reported_model"], r["records"]) for r in report["imported_response_sources"]))
    if report.get("capture_replays"):
        protocol_html += "<h2>Recorded capture replays</h2>" + table(
            ("Status", "Turns", "Captures", "Pending", "Report SHA-256"),
            ((r["status"], r["turn_count"], r["capture_count"], r["pending_count"], r["report_sha256"])
             for r in report["capture_replays"]))
    if report.get("passive_reviews"):
        protocol_html += "<h2>Independent checks on supplied captures</h2>" + table(
            ("Evidence summary digest", "Check", "Independent outcome"),
            ((r["summary_sha256"], check["check_id"], check["outcome"])
             for review in report["passive_reviews"] for r in review["observations"] for check in r["checks"]))
    if report.get("operator_reviews"):
        protocol_html += "<h2>Operator reviews</h2>" + table(
            ("Submission digest", "Operator disposition"),
            ((r["submission_digest"], r["disposition"]) for r in report["operator_reviews"]))
    if package and "executive_summary" in package:
        summary = package["executive_summary"]
        protocol_html += "<h2>Assessment summary</h2>" + table(
            ("Measure", "Count"), ((k, summary[k]) for k in ("operator_reviews", "imported_export_count", "unverified_imported_items")))
        protocol_html += "<h2>Recommendations</h2><ul>" + "".join(
            "<li>" + escape(item) + "</li>" for item in summary["recommendations"]) + "</ul>"
    managed_html = ""
    connected_html = ""
    if package is not None:
        review = package["managed_review"]
        if "connected_review" in package:
            connected = package["connected_review"]
            connected_html = ("<h2>Connected provider transcript reconciliation</h2><p>Status: "
                + escape(connected["status"]) + "; processed: "
                + escape(str(connected["summary"]["processed_responses"]))
                + "; requested: " + escape(str(connected["summary"]["requested_turns"]))
                + ". Internal consistency only; no provider authenticity or target execution proof.</p>")
        managed_html = ("<h2>Independent managed audit review</h2><p>Local audit metadata is unverified. "
                        "Matching decisions are not evidence of execution in this assessment.</p>"
                        + "<p>Snapshot: " + escape(review["status"]) + "; records: "
                        + escape(str(review["record_count"])) + "; bounded: " + escape(str(review["snapshot_bounded"])) + "</p>"
                        + table(("Proposal", "Recorded outcome", "Reported HTTP status", "Bytes", "Relationship"),
                            ((row["proposal_id"], row["status"], row.get("reported_status_code"),
                              row.get("reported_response_length"), row["association"]) for row in review["matching_records"]))
                        + table(("Other snapshot records (not associated)", "Count"), review["other_record_counts"].items())
                        + "<h2>Findings and limitations</h2><p>No confirmed findings are established by this report.</p><ul>"
                        + "".join("<li>" + escape(item) + "</li>" for item in package["limitations"]) + "</ul>")
    brand_header = (
        "<header class='report-brand'><div class='brand-theme brand-light'>"
        + LIGHT_LOGO_SVG
        + wordmark_html("light", include_tagline=True)
        + "</div><div class='brand-theme brand-dark'>"
        + DARK_LOGO_SVG
        + wordmark_html("dark", include_tagline=True)
        + "</div><p class='tagline'>"
        + escape(TAGLINE)
        + "</p><h1>SentinelGate assessment report</h1></header>"
    )
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<title>SentinelGate assessment report</title>"
            "<style>:root{color-scheme:light;--page:"
            f"{LIGHT_PALETTE['bg']};--ink:{LIGHT_PALETTE['ink']};--accent:{LIGHT_PALETTE['accent']};"
            f"--muted:{LIGHT_PALETTE['muted']};--surface:{LIGHT_PALETTE['surface']}"
            "@media(prefers-color-scheme:dark){:root{color-scheme:dark;--page:"
            f"{DARK_PALETTE['bg']};--ink:{DARK_PALETTE['ink']};--accent:{DARK_PALETTE['accent']};"
            f"--muted:{DARK_PALETTE['muted']};--surface:{DARK_PALETTE['surface']}"
            ".brand-light{display:none}.brand-dark{display:flex}}"
            "body{font:15px/1.5 system-ui,sans-serif;margin:2rem;background:var(--page);color:var(--ink)}"
            ".brand-theme{align-items:center;gap:.8rem}.brand-dark{display:none}.sg-wordmark{font-size:1.45rem;"
            "font-weight:700;display:inline-flex;gap:0}.sg-brand-tagline{display:block;font-size:.78rem;margin-left:.75rem;"
            "font-weight:500}.tagline{color:var(--muted);margin:.3rem 0 0}"
            "table{border-collapse:collapse;width:100%;font-size:12px}th,td{border-bottom:1px solid #ccc;"
            "padding:.5rem;text-align:left;overflow-wrap:anywhere;max-width:16rem}th{background:var(--surface)}"
            "code{overflow-wrap:anywhere}.scroll{overflow:auto}@media print{.brand-dark{display:none!important}"
            ".brand-light{display:flex!important}body{background:#fff;color:#000}}</style></head><body>"
            + brand_header +
            "<p>Decision-only journal. "
            "ALLOW is not execution permission. No HTTP observations or confirmed findings are established.</p>"
            f"<p>Run: <code>{escape(report['run_id'])}</code><br>Target: {escape(report['target_id'])}"
            f"<br>Context: <code>{escape(report.get('context_digest') or 'Unavailable')}</code>"
            f"<br>Policy: <code>{escape(report['policy_digest'])}</code>"
            f"<br>Integrity: {escape(report['integrity_state'])} (not authenticity proof)"
            f"<br>Decision journal closed: {report['closed']}"
            "<br>Website assessment completion: not established</p>"
            f"<h2>Recorded outcomes</h2><p>{counts}</p>"
            "<h2>Declared actions in displayed rows</h2>"
            + table(("Action", "Rows"), ((key, action_counts[key])
                                        for key in (*REPORT_ACTION_TYPES, "UNAVAILABLE") if action_counts[key]))
            + f"<p>Showing {overview['shown_rows']} of {overview['row_count']} rows in journal file order. "
            "Proposal descriptions are declarations, not confirmed vulnerabilities. Raw request data omitted.</p>"
            "<div class='scroll'><table><thead><tr>"
            + "".join(f"<th>{heading}</th>" for heading in ("Row", "Source", "Action", "Declared weakness",
                "Method", "Location", "Payload present", "Citations", "Outcome", "Rule", "Filter outcomes", "Proposal digest"))
            + "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
            + coverage_html + protocol_html + imported_html + connected_html + managed_html + "</body></html>\n")
