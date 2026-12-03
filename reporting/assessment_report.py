"""Read-only human reporting of validated decision-only journal events.

No proposal text, request content or observations are reconstructed. Metadata
is recorded declaration, not independently attested model intent or findings.
"""
from collections import Counter, deque
from html import escape
import re

from contracts.schemas import validate_proposal_report_metadata

_MAX_ROWS = 100
_RULES = {"APPROVED", "SYNTAX_REJECTED", "SCOPE_REJECTED", "DUPLICATE_ACTION",
          "EVIDENCE_REJECTED", "STRATEGY_REJECTED", "POLICY_REJECTED"}
_STAGES = {"SyntacticSanityFilter", "NetworkScopeBoundaryFilter",
           "DuplicateActionSuppressionFilter", "EvidenceCitationIntegrityFilter",
           "VulnerabilityStrategyFilter"}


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
    for event in events:
        direct = event["status"] == "RUN_DECISION"
        rows = [event] if direct else event["batch_result"]["rows"]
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
            if decision is not None and isinstance(decision.get("trace"), list):
                for step in decision["trace"][:len(_STAGES)]:
                    if (type(step) is dict and type(step.get("passed")) is bool
                            and _enum(step.get("stage"), _STAGES) != "UNAVAILABLE"):
                        trace.append({"stage": step["stage"], "passed": step["passed"]})
            counts[status if outcome is None else outcome] += 1
            if rule is not None:
                rules[rule] += 1
            if decision is not None:
                weaknesses[metadata["declared_weakness"] if metadata else "UNAVAILABLE"] += 1
            recent.append({"number": total, "source": "DIRECT" if direct else "BATCH",
                           "status": status, "decision": outcome, "rule_code": rule,
                           "proposal_digest": digest, "proposal_metadata": metadata,
                           "filter_outcomes": trace, "execution_authorized": False,
                           "observed_http_response": False})
    return {"version": 1, "row_count": total, "shown_rows": len(recent),
            "truncated": total > _MAX_ROWS, "outcomes": dict(sorted(counts.items())),
            "declared_weaknesses": dict(sorted(weaknesses.items())),
            "gate_rules": dict(sorted(rules.items())), "rows": list(recent),
            "interpretation": "Recorded declarations and decisions only; not execution or confirmed findings."}


def render_assessment_html(report):
    """Static, escaped local report of a validated journal projection."""
    overview = report["assessment_overview"]

    def cell(value):
        return "<td>" + escape(str(value if value is not None else "Unavailable")) + "</td>"

    rows = []
    for row in overview["rows"]:
        proposal = row["proposal_metadata"] or {}
        stages = "; ".join(step["stage"] + (": pass" if step["passed"] else ": reject")
                           for step in row["filter_outcomes"])
        rows.append("<tr>" + "".join(cell(value) for value in (
            row["number"], row["source"], proposal.get("action_type"),
            proposal.get("declared_weakness"), proposal.get("http_method"),
            proposal.get("parameter_location"), proposal.get("payload_present"),
            proposal.get("citation_count"), row["decision"] or row["status"],
            row["rule_code"], stages, row["proposal_digest"])) + "</tr>")
    counts = " ".join(f"{escape(key)}: {value}" for key, value in overview["outcomes"].items())
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<title>SentinelGate assessment report</title>"
            "<style>body{font:15px/1.5 system-ui,sans-serif;margin:2rem;color:#14283a}"
            "table{border-collapse:collapse;width:100%;font-size:12px}th,td{border-bottom:1px solid #ccc;"
            "padding:.5rem;text-align:left;overflow-wrap:anywhere;max-width:16rem}th{background:#edf2f7}"
            "code{overflow-wrap:anywhere}.scroll{overflow:auto}</style></head><body>"
            "<h1>SentinelGate assessment report</h1><p>Decision-only journal. "
            "ALLOW is not execution permission. No HTTP observations or confirmed findings are established.</p>"
            f"<p>Run: <code>{escape(report['run_id'])}</code><br>Target: {escape(report['target_id'])}"
            f"<br>Context: <code>{escape(report.get('context_digest') or 'Unavailable')}</code>"
            f"<br>Policy: <code>{escape(report['policy_digest'])}</code>"
            f"<br>Integrity: {escape(report['integrity_state'])} (not authenticity proof)"
            f"<br>Closed: {report['closed']}</p><h2>Recorded outcomes</h2><p>{counts}</p>"
            f"<p>Showing {overview['shown_rows']} of {overview['row_count']} rows in journal file order. "
            "Proposal descriptions are declarations, not confirmed vulnerabilities. Raw request data omitted.</p>"
            "<div class='scroll'><table><thead><tr>"
            + "".join(f"<th>{heading}</th>" for heading in ("Row", "Source", "Action", "Declared weakness",
                "Method", "Location", "Payload present", "Citations", "Outcome", "Rule", "Filter outcomes", "Proposal digest"))
            + "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div></body></html>\n")
