"""Location-free SARIF projection using only bounded identifiers and enums."""

import re
from reporting.control_catalog import TITLES, REFERENCE
from uuid import NAMESPACE_URL, uuid5

LEVELS = {"INFO": "note", "LOW": "note", "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}


def render_sarif(report):
    rules = {}
    results = []
    seen = set()
    observations = (report.get("evidence_inventory") or {}).get("observations", [])
    evidence = {row["evidence_id"] for row in observations}
    withdrawn = {item["finding_id"] for item in (report.get("finding_history") or [])
                 if item.get("event") == "FINDING_WITHDRAWN"}
    for finding in sorted(report.get("verified_findings", []), key=lambda row: row["finding_id"]):
        key = finding["finding_id"]
        rule = finding["wstg_category"]
        cwe = finding["cwe_id"]
        severity = finding["severity"]
        if (key in seen or key in withdrawn or rule not in TITLES or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", key)
                or not re.fullmatch(r"WSTG-[A-Z]{4}-[0-9]{2}(?:\.[0-9])?", rule)
                or not re.fullmatch(r"CWE-[0-9]+", cwe) or severity not in LEVELS
                or not finding["evidence_ids"] or not set(finding["evidence_ids"]) <= evidence):
            raise ValueError("Invalid verified finding")
        seen.add(key)
        rules[rule] = {
            "id": rule, "shortDescription": {"text": TITLES[rule]},
            "fullDescription": {"text": f"Reviewed evidence for OWASP WSTG 4.2 {rule} ({TITLES[rule]})."},
            "helpUri": REFERENCE,
        }
        results.append({"ruleId": rule, "guid": str(uuid5(NAMESPACE_URL, "sentinelgate:" + key)),
                        "partialFingerprints": {"sentinelgateFinding/v1": key},
                        "level": LEVELS[severity], "message": {"text": f"Verified finding {key} ({cwe})"},
                        "properties": {"findingId": key, "severity": severity, "cwe": cwe,
                                       "wstgVersion": "4.2",
                                       **({"owaspTop10": finding["owasp_top10_2025"]}
                                          if re.fullmatch(r"A(?:0[1-9]|10):2025",
                                                          str(finding.get("owasp_top10_2025"))) else {})}})
    if len(results) != report["finding_count"]:
        raise ValueError("Unreconciled verified findings")
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {
        "name": "SentinelGate", "informationUri": "https://github.com/denny6129/SentinelGate",
        "rules": [rules[k] for k in sorted(rules)]}}, "results": results}]}
