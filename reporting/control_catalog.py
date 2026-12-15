"""Local review labels for the pinned WSTG 4.2 ledger. No execution semantics."""

REVISION = "4.2-sg.2"
REFERENCE = "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/"
_LABELS = {
    "INFO": "Search engine discovery|Web server fingerprint|Web server metafiles|Application enumeration|Page content disclosure|Application entry points|Execution paths|Framework fingerprint|Application fingerprint|Application architecture",
    "CONF": "Network infrastructure configuration|Application platform configuration|File extensions|Backup and unreferenced files|Administrative interfaces|HTTP methods|HTTP Strict Transport Security|Cross-domain policies|File permissions|Subdomain takeover|Cloud storage",
    "IDNT": "Test Role Definitions|Registration process|Account provisioning|Account enumeration|Username policy",
    "ATHN": "Encrypted credential transport|Default credentials|Account lockout|Authentication bypass|Remembered passwords|Browser cache|Password policy|Security questions|Password change and reset|Alternative authentication channels",
    "ATHZ": "Directory traversal and file inclusion|Authorization bypass|Testing for Privilege Escalation|Insecure direct object references",
    "SESS": "Session management|Cookie attributes|Session fixation|Exposed session variables|Cross-site request forgery|Logout|Session timeout|Session puzzling|Session hijacking",
    "INPV": "Reflected cross-site scripting|Stored cross-site scripting|HTTP verb tampering|HTTP parameter pollution|SQL injection|LDAP injection|XML injection|SSI injection|XPath injection|Mail injection|Code injection|Command injection|Format string injection|Incubated vulnerabilities|HTTP splitting and smuggling|HTTP incoming requests|Host header injection|Server-side template injection|Server-side request forgery",
    "ERRH": "Improper error handling|Stack traces",
    "CRYP": "Transport layer security|Padding oracle|Unencrypted sensitive information|Weak encryption",
    "BUSL": "Business logic data validation|Forged requests|Integrity checks|Process timing|Function use limits|Workflow circumvention|Application misuse|Unexpected uploaded file types|Malicious file uploads",
    "CLNT": "DOM-based cross-site scripting|JavaScript execution|HTML injection|Client-side URL redirect|CSS injection|Client-side resource manipulation|Cross-origin resource sharing|Cross-site flashing|Clickjacking|WebSockets|Web messaging|Browser storage|Cross-site script inclusion",
    "APIT": "GraphQL",
}
TITLES = {f"WSTG-{group}-{i:02d}": title
          for group, labels in _LABELS.items() for i, title in enumerate(labels.split("|"), 1)}
for parent, labels in (("05", "Oracle|MySQL|SQL Server|PostgreSQL|MS Access|NoSQL|ORM|Client-side SQL"),
                       ("11", "Local file inclusion|Remote file inclusion")):
    TITLES.update({f"WSTG-INPV-{parent}.{i}": label for i, label in enumerate(labels.split("|"), 1)})


def control_metadata(control, mappings, children):
    associations = [{"classification": key, "cwe": cwe, "remediation": remedy}
                    for key, (code, cwe, _, remedy) in mappings.items() if code == control]
    return {"title": TITLES[control], "category": control.split("-")[1],
            "parent": control.split(".")[0] if "." in control else None,
            "children": list(children), "associations": associations,
            "reference": REFERENCE, "catalog_revision": REVISION}
