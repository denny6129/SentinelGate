"""Descriptive weakness labels; never a source of execution permission."""

from dataclasses import dataclass
import re
from types import MappingProxyType

TAXONOMY_VERSION = 1


@dataclass(frozen=True)
class WeaknessClassification:
    identifier: str
    family: str | None
    status: str
    taxonomy_version: int = TAXONOMY_VERSION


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


def _build_catalog():
    catalog = {}

    for family, entries in _GROUPS:
        for identifier, *aliases in entries:
            item = WeaknessClassification(identifier, family, "known")

            for label in (identifier, *aliases):
                key = _key(label)

                if key in catalog:
                    raise RuntimeError("Duplicate taxonomy alias")

                catalog[key] = item

    return MappingProxyType(catalog)


_CATALOG = _build_catalog()


def classify_weakness(label: str) -> WeaknessClassification:
    """Classify a raw label without modifying proposals or the registry."""
    key = _key(label)

    if key in {"none", "na", "n_a", "recon"}:
        return WeaknessClassification("none", None, "not_specified")

    return _CATALOG.get(
        key,
        WeaknessClassification(key, None, "unknown"),
    )
