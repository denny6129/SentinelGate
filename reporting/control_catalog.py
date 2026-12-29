"""Local review labels for the pinned WSTG 4.2 ledger. No execution semantics."""

REVISION = "4.2-sg.4"
REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/"
CATEGORY_NAMES = {
    "INFO": "Information Gathering", "CONF": "Configuration and Deployment Management Testing",
    "IDNT": "Identity Management Testing", "ATHN": "Authentication Testing",
    "ATHZ": "Authorization Testing", "SESS": "Session Management Testing",
    "INPV": "Input Validation Testing", "ERRH": "Testing for Error Handling",
    "CRYP": "Testing for Weak Cryptography", "BUSL": "Business Logic Testing",
    "CLNT": "Client-side Testing", "APIT": "API Testing",
}
# Index labels from the OWASP WSTG contributors, v4.2 (section 4).
# https://github.com/OWASP/wstg/blob/v4.2/document/README.md
# https://github.com/OWASP/wstg/blob/v4.2/LICENSE
# Section 4.10.0 is an introduction, not an additional control.
TITLES = {
    "WSTG-INFO-01": "Conduct Search Engine Discovery Reconnaissance for Information Leakage",
    "WSTG-INFO-02": "Fingerprint Web Server",
    "WSTG-INFO-03": "Review Webserver Metafiles for Information Leakage",
    "WSTG-INFO-04": "Enumerate Applications on Webserver",
    "WSTG-INFO-05": "Review Webpage Content for Information Leakage",
    "WSTG-INFO-06": "Identify Application Entry Points",
    "WSTG-INFO-07": "Map Execution Paths Through Application",
    "WSTG-INFO-08": "Fingerprint Web Application Framework",
    "WSTG-INFO-09": "Fingerprint Web Application",
    "WSTG-INFO-10": "Map Application Architecture",
    "WSTG-CONF-01": "Test Network Infrastructure Configuration",
    "WSTG-CONF-02": "Test Application Platform Configuration",
    "WSTG-CONF-03": "Test File Extensions Handling for Sensitive Information",
    "WSTG-CONF-04": "Review Old Backup and Unreferenced Files for Sensitive Information",
    "WSTG-CONF-05": "Enumerate Infrastructure and Application Admin Interfaces",
    "WSTG-CONF-06": "Test HTTP Methods",
    "WSTG-CONF-07": "Test HTTP Strict Transport Security",
    "WSTG-CONF-08": "Test RIA Cross Domain Policy",
    "WSTG-CONF-09": "Test File Permission",
    "WSTG-CONF-10": "Test for Subdomain Takeover",
    "WSTG-CONF-11": "Test Cloud Storage",
    "WSTG-IDNT-01": "Test Role Definitions",
    "WSTG-IDNT-02": "Test User Registration Process",
    "WSTG-IDNT-03": "Test Account Provisioning Process",
    "WSTG-IDNT-04": "Testing for Account Enumeration and Guessable User Account",
    "WSTG-IDNT-05": "Testing for Weak or Unenforced Username Policy",
    "WSTG-ATHN-01": "Testing for Credentials Transported over an Encrypted Channel",
    "WSTG-ATHN-02": "Testing for Default Credentials",
    "WSTG-ATHN-03": "Testing for Weak Lock Out Mechanism",
    "WSTG-ATHN-04": "Testing for Bypassing Authentication Schema",
    "WSTG-ATHN-05": "Testing for Vulnerable Remember Password",
    "WSTG-ATHN-06": "Testing for Browser Cache Weaknesses",
    "WSTG-ATHN-07": "Testing for Weak Password Policy",
    "WSTG-ATHN-08": "Testing for Weak Security Question Answer",
    "WSTG-ATHN-09": "Testing for Weak Password Change or Reset Functionalities",
    "WSTG-ATHN-10": "Testing for Weaker Authentication in Alternative Channel",
    "WSTG-ATHZ-01": "Testing Directory Traversal File Include",
    "WSTG-ATHZ-02": "Testing for Bypassing Authorization Schema",
    "WSTG-ATHZ-03": "Testing for Privilege Escalation",
    "WSTG-ATHZ-04": "Testing for Insecure Direct Object References",
    "WSTG-SESS-01": "Testing for Session Management Schema",
    "WSTG-SESS-02": "Testing for Cookies Attributes",
    "WSTG-SESS-03": "Testing for Session Fixation",
    "WSTG-SESS-04": "Testing for Exposed Session Variables",
    "WSTG-SESS-05": "Testing for Cross Site Request Forgery",
    "WSTG-SESS-06": "Testing for Logout Functionality",
    "WSTG-SESS-07": "Testing Session Timeout",
    "WSTG-SESS-08": "Testing for Session Puzzling",
    "WSTG-SESS-09": "Testing for Session Hijacking",
    "WSTG-INPV-01": "Testing for Reflected Cross Site Scripting",
    "WSTG-INPV-02": "Testing for Stored Cross Site Scripting",
    "WSTG-INPV-03": "Testing for HTTP Verb Tampering",
    "WSTG-INPV-04": "Testing for HTTP Parameter Pollution",
    "WSTG-INPV-05": "Testing for SQL Injection",
    "WSTG-INPV-05.1": "Testing for Oracle",
    "WSTG-INPV-05.2": "Testing for MySQL",
    "WSTG-INPV-05.3": "Testing for SQL Server",
    "WSTG-INPV-05.4": "Testing PostgreSQL",
    "WSTG-INPV-05.5": "Testing for MS Access",
    "WSTG-INPV-05.6": "Testing for NoSQL Injection",
    "WSTG-INPV-05.7": "Testing for ORM Injection",
    "WSTG-INPV-05.8": "Testing for Client-side",
    "WSTG-INPV-06": "Testing for LDAP Injection",
    "WSTG-INPV-07": "Testing for XML Injection",
    "WSTG-INPV-08": "Testing for SSI Injection",
    "WSTG-INPV-09": "Testing for XPath Injection",
    "WSTG-INPV-10": "Testing for IMAP SMTP Injection",
    "WSTG-INPV-11": "Testing for Code Injection",
    "WSTG-INPV-11.1": "Testing for Local File Inclusion",
    "WSTG-INPV-11.2": "Testing for Remote File Inclusion",
    "WSTG-INPV-12": "Testing for Command Injection",
    "WSTG-INPV-13": "Testing for Format String Injection",
    "WSTG-INPV-14": "Testing for Incubated Vulnerability",
    "WSTG-INPV-15": "Testing for HTTP Splitting Smuggling",
    "WSTG-INPV-16": "Testing for HTTP Incoming Requests",
    "WSTG-INPV-17": "Testing for Host Header Injection",
    "WSTG-INPV-18": "Testing for Server-side Template Injection",
    "WSTG-INPV-19": "Testing for Server-Side Request Forgery",
    "WSTG-ERRH-01": "Testing for Improper Error Handling",
    "WSTG-ERRH-02": "Testing for Stack Traces",
    "WSTG-CRYP-01": "Testing for Weak Transport Layer Security",
    "WSTG-CRYP-02": "Testing for Padding Oracle",
    "WSTG-CRYP-03": "Testing for Sensitive Information Sent via Unencrypted Channels",
    "WSTG-CRYP-04": "Testing for Weak Encryption",
    "WSTG-BUSL-01": "Test Business Logic Data Validation",
    "WSTG-BUSL-02": "Test Ability to Forge Requests",
    "WSTG-BUSL-03": "Test Integrity Checks",
    "WSTG-BUSL-04": "Test for Process Timing",
    "WSTG-BUSL-05": "Test Number of Times a Function Can Be Used Limits",
    "WSTG-BUSL-06": "Testing for the Circumvention of Work Flows",
    "WSTG-BUSL-07": "Test Defenses Against Application Misuse",
    "WSTG-BUSL-08": "Test Upload of Unexpected File Types",
    "WSTG-BUSL-09": "Test Upload of Malicious Files",
    "WSTG-CLNT-01": "Testing for DOM-Based Cross Site Scripting",
    "WSTG-CLNT-02": "Testing for JavaScript Execution",
    "WSTG-CLNT-03": "Testing for HTML Injection",
    "WSTG-CLNT-04": "Testing for Client-side URL Redirect",
    "WSTG-CLNT-05": "Testing for CSS Injection",
    "WSTG-CLNT-06": "Testing for Client-side Resource Manipulation",
    "WSTG-CLNT-07": "Testing Cross Origin Resource Sharing",
    "WSTG-CLNT-08": "Testing for Cross Site Flashing",
    "WSTG-CLNT-09": "Testing for Clickjacking",
    "WSTG-CLNT-10": "Testing WebSockets",
    "WSTG-CLNT-11": "Testing Web Messaging",
    "WSTG-CLNT-12": "Testing Browser Storage",
    "WSTG-CLNT-13": "Testing for Cross Site Script Inclusion",
    "WSTG-APIT-01": "Testing GraphQL"
}


def control_metadata(control, mappings, children):
    associations = [{"classification": key, "cwe": cwe, "remediation": remedy}
                    for key, (code, cwe, _, remedy) in mappings.items() if code == control]
    return {"title": TITLES[control], "category": control.split("-")[1],
            "category_name": CATEGORY_NAMES[control.split("-")[1]],
            "parent": control.split(".")[0] if "." in control else None,
            "children": list(children), "associations": associations,
            "mapping_status": "REVIEW_REQUIRED" if associations else "UNMAPPED",
            "reference": REFERENCE, "catalog_revision": REVISION}

# --- Merged from reporting/sarif.py ---
import re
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
