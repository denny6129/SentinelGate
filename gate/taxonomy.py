"""Descriptive weakness labels; never a source of execution permission."""

from dataclasses import dataclass
import re
from types import MappingProxyType

TAXONOMY_VERSION = 2


@dataclass(frozen=True)
class WeaknessClassification:
    identifier: str
    family: str | None
    status: str
    taxonomy_version: int = TAXONOMY_VERSION
    cwe_ids: tuple[str, ...] = ()
    cwe_mapping: str = "unmapped"


def _key(label: str) -> str:
    if type(label) is not str or len(label) > 128:
        raise ValueError("Invalid weakness label")

    value = label.strip(" ")

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]*", value):
        raise ValueError("Invalid weakness label")

    return re.sub(r"[ _-]+", "_", value.lower())


# These are descriptive families, not policy levels or proof of a finding.
_GROUPS = (
    ("injection", (
        ("sqli", "sql injection"),
        ("nosql_injection", "nosqli", "nosql"),
        ("command_injection", "os command injection"),
        ("ldap_injection",),
        ("xpath_injection",),
        ("ssti", "server side template injection"),
        ("xxe", "xml external entity"),
    )),
    ("browser", (
        ("xss", "cross site scripting", "stored xss",
         "reflected xss", "dom xss"),
        ("csrf", "cross site request forgery"),
        ("clickjacking",),
        ("open_redirect", "unvalidated redirect"),
        ("cors_misconfiguration",),
    )),
    ("access_control", (
        ("idor", "bola", "insecure direct object reference",
         "broken object level authorization"),
        ("broken_function_level_authorization", "bfla"),
        ("privilege_escalation",),
        ("authentication_bypass", "auth bypass"),
        ("session_fixation",),
    )),
    ("file_handling", (
        ("path_traversal", "directory traversal"),
        ("local_file_inclusion", "lfi"),
        ("remote_file_inclusion", "rfi"),
        ("unrestricted_file_upload",),
    )),
    ("server_side", (
        ("ssrf", "server side request forgery"),
        ("insecure_deserialization",),
        ("http_request_smuggling",),
    )),
    ("configuration_and_data", (
        ("information_disclosure", "sensitive data exposure"),
        ("security_misconfiguration",),
        ("weak_cryptography",),
        ("insecure_transport",),
    )),
    ("application_logic", (
        ("race_condition",),
        ("business_logic_flaw",),
        ("uncontrolled_resource_consumption",),
    )),
)


# Curated descriptive references, not confirmed vulnerability mappings.
# Related references must not be treated as equivalent weakness aliases.
_CWE_REFERENCES = MappingProxyType({
    "sqli": ("CWE-89", "direct"),
    "nosql_injection": ("CWE-943", "related"),
    "command_injection": ("CWE-78", "related"),
    "ldap_injection": ("CWE-90", "direct"),
    "xpath_injection": ("CWE-643", "direct"),
    "ssti": ("CWE-1336", "direct"),
    "xxe": ("CWE-611", "direct"),
    "xss": ("CWE-79", "direct"),
    "csrf": ("CWE-352", "direct"),
    "clickjacking": ("CWE-1021", "related"),
    "open_redirect": ("CWE-601", "direct"),
    "cors_misconfiguration": ("CWE-942", "related"),
    "idor": ("CWE-639", "related"),
    "broken_function_level_authorization": ("CWE-862", "related"),
    "privilege_escalation": ("CWE-269", "related"),
    "authentication_bypass": ("CWE-287", "related"),
    "session_fixation": ("CWE-384", "direct"),
    "path_traversal": ("CWE-22", "direct"),
    "local_file_inclusion": ("CWE-98", "related"),
    "remote_file_inclusion": ("CWE-98", "related"),
    "unrestricted_file_upload": ("CWE-434", "direct"),
    "ssrf": ("CWE-918", "direct"),
    "insecure_deserialization": ("CWE-502", "direct"),
    "http_request_smuggling": ("CWE-444", "direct"),
    "information_disclosure": ("CWE-200", "related"),
    "security_misconfiguration": ("CWE-16", "related"),
    "weak_cryptography": ("CWE-327", "related"),
    "insecure_transport": ("CWE-319", "related"),
    "race_condition": ("CWE-362", "direct"),
    "business_logic_flaw": ("CWE-840", "related"),
    "uncontrolled_resource_consumption": ("CWE-400", "direct"),
})


def _build_catalog():
    catalog = {}

    for family, entries in _GROUPS:
        for identifier, *aliases in entries:
            reference, relation = _CWE_REFERENCES[identifier]

            item = WeaknessClassification(
                identifier,
                family,
                "known",
                cwe_ids=(reference,),
                cwe_mapping=relation,
            )

            for label in (identifier, *aliases):
                key = _key(label)

                if key in catalog:
                    raise RuntimeError("Duplicate taxonomy alias")

                catalog[key] = item

    identifiers = {
        item.identifier for item in catalog.values()
    }

    if identifiers != set(_CWE_REFERENCES):
        raise RuntimeError("Incomplete CWE reference catalog")

    return MappingProxyType(catalog)


_CATALOG = _build_catalog()


def _build_cwe_index():
    index = {}

    for item in set(_CATALOG.values()):
        # Only direct mappings are eligible for reverse lookup.
        # Related references may describe multiple distinct weaknesses.
        if item.cwe_mapping != "direct":
            continue

        for reference in item.cwe_ids:
            if reference in index:
                raise RuntimeError("Ambiguous direct CWE mapping")

            index[reference] = item

    return MappingProxyType(index)


_CWE_INDEX = _build_cwe_index()


def normalize_cwe_id(label: str) -> str:
    """Normalize an explicit CWE reference without inventing a mapping."""
    if type(label) is not str or len(label) > 32:
        raise ValueError("Invalid CWE identifier")

    match = re.fullmatch(
        r"CWE[ _-]([1-9][0-9]{0,8})",
        label.strip(" "),
        flags=re.ASCII | re.IGNORECASE,
    )

    if match is None:
        raise ValueError("Invalid CWE identifier")

    return "CWE-" + match.group(1)


def classify_weakness(label: str) -> WeaknessClassification:
    """Classify a raw label without modifying proposals or the registry."""
    key = _key(label)

    # Explicit CWE identifiers are metadata, never strategy permissions.
    if re.fullmatch(r"cwe_[0-9]+", key):
        reference = normalize_cwe_id(label)

        if reference in _CWE_INDEX:
            return _CWE_INDEX[reference]

        return WeaknessClassification(
            "cwe_" + reference[4:],
            None,
            "unknown",
            cwe_ids=(reference,),
            cwe_mapping="unmapped",
        )

    if key in {"none", "na", "n_a", "recon"}:
        return WeaknessClassification("none", None, "not_specified")

    return _CATALOG.get(
        key,
        WeaknessClassification(key, None, "unknown"),
    )


_OWASP_TOP10_2025 = MappingProxyType({
    **dict.fromkeys((
        "idor", "broken_function_level_authorization", "privilege_escalation",
        "path_traversal", "ssrf", "csrf",
    ), "A01:2025"),
    "security_misconfiguration": "A02:2025",
    **dict.fromkeys(("weak_cryptography", "insecure_transport"), "A04:2025"),
    **dict.fromkeys((
        "sqli", "nosql_injection", "command_injection", "ldap_injection",
        "xpath_injection", "ssti", "xss",
    ), "A05:2025"),
    **dict.fromkeys(("authentication_bypass", "session_fixation"), "A07:2025"),
    "insecure_deserialization": "A08:2025",
})


def owasp_top10_2025(label):
    """Return an OWASP Top 10:2025 tag only for a known, cleanly mapped weakness."""
    try:
        classification = classify_weakness(label)
    except ValueError:
        return None
    if classification.status != "known":
        return None
    return _OWASP_TOP10_2025.get(classification.identifier)


def describe_capabilities(registered_ids):
    """Describe exact strategy registrations without authorizing actions."""

    registered = frozenset(registered_ids)

    known = {
        item.identifier: item
        for item in _CATALOG.values()
    }

    categories = []

    for identifier, item in sorted(known.items()):
        available = identifier in registered

        categories.append({
            "identifier": identifier,
            "family": item.family,
            "cwe_ids": list(item.cwe_ids),
            "cwe_mapping": item.cwe_mapping,
            "strategy_registered": available,
            "capability": (
                "registered" if available else "classification_only"
            ),
        })

    # Keep custom registrations separate. Alias normalization must
    # not make an unrelated catalog entry appear supported.
    for identifier in sorted(registered - known.keys()):
        categories.append({
            "identifier": identifier,
            "family": None,
            "cwe_ids": [],
            "cwe_mapping": "unmapped",
            "strategy_registered": True,
            "capability": "custom_registered",
        })

    known_registered = len(registered & known.keys())

    return {
        "taxonomy_version": TAXONOMY_VERSION,
        "counts": {
            "recognized_categories": len(known),
            "registered_strategies": len(registered),
            "recognized_with_strategy": known_registered,
            "classification_only": len(known) - known_registered,
            "custom_registered": len(registered - known.keys()),
        },
        "categories": categories,
        "authorization_required": True,
    }
