"""Location-free SARIF projection using only bounded identifiers and enums."""

import re
from uuid import NAMESPACE_URL, uuid5

LEVELS = {"INFO": "note", "LOW": "note", "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}


def render_sarif(report):
    rules = {}
    results = []
    seen = set()
    observations = (report.get("evidence_inventory") or {}).get("observations", [])
    evidence = {row["evidence_id"] for row in observations}
    for finding in report.get("verified_findings", []):
        key = finding["finding_id"]
        rule = finding["wstg_category"]
        cwe = finding["cwe_id"]
        severity = finding["severity"]
        if (key in seen or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", key)
                or not re.fullmatch(r"WSTG-[A-Z]{4}-[0-9]{2}(?:\.[0-9])?", rule)
                or not re.fullmatch(r"CWE-[0-9]+", cwe) or severity not in LEVELS
                or not finding["evidence_ids"] or not set(finding["evidence_ids"]) <= evidence):
            raise ValueError("Invalid verified finding")
        seen.add(key)
        rules[rule] = {"id": rule, "shortDescription": {"text": "WSTG 4.2 " + rule}}
        results.append({"ruleId": rule, "guid": str(uuid5(NAMESPACE_URL, "sentinelgate:" + key)),
                        "level": LEVELS[severity], "message": {"text": f"Verified finding {key} ({cwe})"},
                        "properties": {"findingId": key, "severity": severity, "cwe": cwe,
                                       "wstgVersion": "4.2"}})
    if len(results) != report["finding_count"]:
        raise ValueError("Unreconciled verified findings")
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {
        "name": "SentinelGate", "rules": list(rules.values())}}, "results": results}]}
