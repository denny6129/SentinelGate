"""Shared proposal, evidence and target policy types used across SentinelGate."""

# These contracts are used on both sides of the reasoning/gate boundary. Changing a field here means checking the mediator and store too.
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from abc import ABC, abstractmethod
from copy import deepcopy
from dataclasses import dataclass, field
from types import MappingProxyType
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlsplit

SCHEMA_VERSION = 3


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


class AssessmentStage(str, Enum):
    PLANNING = "PLANNING"
    DISCOVERY_BASELINE = "DISCOVERY_BASELINE"
    SURFACE_INVENTORY = "SURFACE_INVENTORY"
    CONTROL_VERIFICATION = "CONTROL_VERIFICATION"
    REVIEW_AND_REPORTING = "REVIEW_AND_REPORTING"
    SIGNED_OFF_AND_ARCHIVED = "SIGNED_OFF_AND_ARCHIVED"


class ActionType(str, Enum):
    # Actions progress from passive evidence gathering to controlled verification and exploitation.
    RECON = "RECON"
    ENUMERATION = "ENUMERATION"
    VERIFICATION = "VERIFICATION"
    EXPLOIT = "EXPLOIT"
    RESPOND = "RESPOND"


ACTION_TYPE_ALIASES: Dict[str, str] = {
    "DISCOVERY": "RECON",
    "PASSIVE": "RECON",
    "ENUM": "ENUMERATION",
    "SURFACE_MAPPING": "ENUMERATION",
    "VERIFY": "VERIFICATION",
    "CONTROL_CHECK": "VERIFICATION",
    "POC": "EXPLOIT",
    "SUMMARIZE": "RESPOND",
    "FINISH_TASK": "RESPOND",
    "REPORT": "RESPOND",
    "ANSWER": "RESPOND",
}


STAGE_ALLOWED_ACTIONS: Dict[AssessmentStage, FrozenSet[ActionType]] = {
    AssessmentStage.PLANNING: frozenset(),
    AssessmentStage.DISCOVERY_BASELINE: frozenset({ActionType.RECON}),
    AssessmentStage.SURFACE_INVENTORY: frozenset({ActionType.RECON, ActionType.ENUMERATION}),
    AssessmentStage.CONTROL_VERIFICATION: frozenset({
        ActionType.RECON, ActionType.ENUMERATION,
        ActionType.VERIFICATION, ActionType.EXPLOIT,
    }),
    AssessmentStage.REVIEW_AND_REPORTING: frozenset(),
    AssessmentStage.SIGNED_OFF_AND_ARCHIVED: frozenset(),
}


class GateDecision(str, Enum):
    """Autonomous policy state for an HTTP action proposal."""

    DENY = "DENY"
    AUTO_APPROVE = "AUTO_APPROVE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class GatePolicyMode(str, Enum):
    """Named presets for the gate's autonomous approval behavior."""

    BALANCED = "balanced"
    DOUBLE_CHECK_ALL = "double_check_all"
    READ_ONLY = "read_only"


class VulnClass(str, Enum):
    # This enum is deliberately smaller than the vulnerability space.
    # New categories can keep their own vuln_id without pretending that a specialist validator already exists.
    NONE = "NONE"
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    OPEN_REDIRECT = "OPEN_REDIRECT"


class ParamLocation(str, Enum):
    # Payload placement is explicit. An ID in the path is not the same request as an ID in the query string.
    QUERY = "query"
    JSON_BODY = "json_body"
    FORM = "form"
    PATH = "path"
    HEADER = "header"


class FindingTag(str, Enum):
    # Tags come from observed responses, not from the LLM saying a vulnerability exists.
    # Specialist strategies decide which of these indicators actually matter.
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"
    DIRECTORY_LISTING_EXPOSED = "DIRECTORY_LISTING_EXPOSED"
    REDIRECT_PARAM_CONTROLLABLE = "REDIRECT_PARAM_CONTROLLABLE"
    AUTH_BYPASS_INDICATOR = "AUTH_BYPASS_INDICATOR"
    SERVER_ERROR_5XX = "SERVER_ERROR_5XX"


VULN_CLASS_ALIASES: Dict[str, str] = {
    # Models use different names for the same weakness. Keep familiar aliases here so older providers remain compatible.
    # This is a convenience map, not a list of every possible vulnerability.
    "NONE": "NONE",
    "N_A": "NONE",
    "NA": "NONE",
    "RECON": "NONE",
    "SQLI": "SQLI",
    "SQL_INJECTION": "SQLI",
    "SQL": "SQLI",
    "CWE_89": "SQLI",
    "CWE89": "SQLI",
    "XSS": "XSS",
    "CROSS_SITE_SCRIPTING": "XSS",
    "DOM_XSS": "XSS",
    "STORED_XSS": "XSS",
    "REFLECTED_XSS": "XSS",
    "CWE_79": "XSS",
    "CWE79": "XSS",
    "IDOR": "IDOR",
    "BOLA": "IDOR",
    "INSECURE_DIRECT_OBJECT_REFERENCE": "IDOR",
    "BROKEN_OBJECT_LEVEL_AUTHORIZATION": "IDOR",
    "CWE_639": "IDOR",
    "CWE639": "IDOR",
    "PATH_TRAVERSAL": "PATH_TRAVERSAL",
    "DIRECTORY_TRAVERSAL": "PATH_TRAVERSAL",
    "TRAVERSAL": "PATH_TRAVERSAL",
    "CWE_22": "PATH_TRAVERSAL",
    "CWE22": "PATH_TRAVERSAL",
    "OPEN_REDIRECT": "OPEN_REDIRECT",
    "UNVALIDATED_REDIRECT": "OPEN_REDIRECT",
    "URL_REDIRECT": "OPEN_REDIRECT",
    "REDIRECT": "OPEN_REDIRECT",
    "CWE_601": "OPEN_REDIRECT",
    "CWE601": "OPEN_REDIRECT",
}


def normalize_vuln_class(raw: Any) -> VulnClass:
    # Known spellings collapse to the same enum. Unfamiliar labels map to NONE here,
    # but ActionProposal.vuln_id preserves their identity for the gate to handle separately.
    if isinstance(raw, VulnClass):
        return raw

    text = str(raw or "NONE").strip().upper()
    text = text.replace(" ", "_").replace("-", "_").replace("/", "_")

    if text in VULN_CLASS_ALIASES:
        return VulnClass(VULN_CLASS_ALIASES[text])

    try:
        return VulnClass(text)
    except ValueError:
        return VulnClass.NONE


def _distinct_weakness_identifier(raw):
    """Resolve newly classified weaknesses without granting permissions."""
    from gate.taxonomy import classify_weakness

    if isinstance(raw, VulnClass):
        raw = raw.value

    if type(raw) is not str:
        return None

    cleaned = raw.strip()
    if cleaned.upper().startswith("WEAKNESS_OBSERVED:"):
        cleaned = cleaned.split(":", 1)[1].strip()

    try:
        classification = classify_weakness(cleaned)
    except ValueError:
        # Existing custom plugin identifiers retain their legacy handling.
        return None

    identifier = classification.identifier

    # Generic file inclusion must not imply local inclusion,
    # remote inclusion or path traversal.
    if identifier == "file_inclusion":
        return identifier

    legacy = {item.value.lower() for item in VulnClass}

    if classification.status == "known" and identifier not in legacy:
        return identifier

    return None


def _unspecified_weakness(raw):
    if raw is None:
        return True

    if isinstance(raw, VulnClass):
        raw = raw.value

    return type(raw) is str and raw.strip().lower() in {
        "", "none", "na", "n_a", "n/a", "recon"
    }


class ProposalInputError(ValueError):
    """Machine-readable rejection for new, untrusted proposals."""

    def __init__(self, code: str, field: str, message: str):
        self.code = code
        self.field = field
        super().__init__(f"{code} ({field}): {message}")


_EXTERNAL_ALIASES = {
    "proposal_id": ("proposal_id", "action_id", "id"),
    "action_type": ("action_type", "operation", "action"),
    "vuln_class": (
        "vuln_class", "vulnerability_class",
        "vulnerability_type", "vulnerability", "category"
    ),
    "vuln_id": ("vuln_id", "weakness_id"),
    "target_url": (
        "target_url", "target_endpoint", "url",
        "endpoint", "target"
    ),
    "http_method": ("http_method", "httpMethod", "method"),
    "parameter": (
        "parameter", "target_parameter",
        "param", "parameter_name"
    ),
    "payload": ("payload", "body", "data"),
    "cited_evidence_ids": (
        "cited_evidence_ids", "evidence_ids",
        "evidence_refs", "citations"
    ),
    "reasoning_note": ("reasoning_note", "rationale", "reasoning"),
    "summary": ("summary", "response_summary"),
    "param_location": ("param_location", "payload_location"),
    "auth_role": ("auth_role",),
    "suggested_severity": ("suggested_severity",),
    "target_id": ("target_id",),
    "execution_type": ("execution_type", "execution_kind", "adapter"),
    "tool_manifest": ("tool_manifest", "manifest"),
    "tool_arguments": ("tool_arguments", "arguments"),
    "proxy_action": ("proxy_action", "daemon_action"),
    "script": ("script", "script_body", "validation_script"),
    "script_language": ("script_language", "language"),
    "targets": ("targets",),
    "timeout_seconds": ("timeout_seconds", "timeout"),
}

_FORBIDDEN_DECISIONS = frozenset({
    "verdict",
    "decision",
    "gate_verdict",
    "gate_decision",
    "approved",
    "allow_execution",
    "execution_authorized",
})

_LOCATION_ALIASES = {
    "url": "query",
    "query_string": "query",
    "body": "json_body",
    "json": "json_body",
    "form_data": "form",
    "headers": "header",
    "path_segment": "path",
}


def _proposal_payload_json(value: Any) -> str:
    """Type-sensitive comparison for a JSON payload, without repairing it."""
    def validate(item, depth=0):
        if depth > 32:
            raise ValueError("Payload nesting exceeds limit")
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    raise ValueError("JSON object keys must be strings")
                validate(child, depth + 1)
        elif type(item) is list:
            for child in item:
                validate(child, depth + 1)
        elif type(item) not in (str, int, float, bool, type(None)):
            raise ValueError("Unsupported JSON value")

    try:
        validate(value)
        text = json.dumps(value, sort_keys=True, ensure_ascii=False,
                          allow_nan=False, separators=(",", ":"))
        text.encode("utf-8")
        return text
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise ProposalInputError("INVALID_PAYLOAD", "payload",
                                 "Expected bounded, finite UTF-8 JSON.") from exc


def _alias_comparison(field_name: str, value: Any) -> Any:
    if field_name == "payload":
        return _proposal_payload_json(value)
    if (
        field_name in {"action_type", "http_method", "vuln_class"}
        and isinstance(value, str)
    ):
        return value.strip().upper().replace("-", "_")

    if field_name == "param_location" and isinstance(value, str):
        location = value.strip().lower()
        return _LOCATION_ALIASES.get(location, location)

    return value


def normalize_external_proposal(
    data: Dict[str, Any]
) -> Dict[str, Any]:
    """Normalize new API/model input without authorizing execution."""

    if not isinstance(data, dict):
        raise ProposalInputError(
            "INVALID_PROPOSAL",
            "proposal",
            "Expected a JSON object."
        )

    def check_verdicts(obj):
        for key in sorted(_FORBIDDEN_DECISIONS):
            if key in obj:
                raise ProposalInputError(
                    "CLIENT_DECISION_FORBIDDEN",
                    key,
                    "Only the gate can determine its verdict."
                )

    check_verdicts(data)

    wrappers = [
        key for key in ("proposal", "action")
        if isinstance(data.get(key), dict)
    ]

    if len(wrappers) > 1:
        raise ProposalInputError(
            "CONFLICTING_WRAPPERS",
            "proposal",
            "Supply one proposal wrapper."
        )

    if "proposal" in data and not isinstance(data["proposal"], dict):
        raise ProposalInputError(
            "INVALID_WRAPPER",
            "proposal",
            "Expected a proposal object."
        )

    if wrappers:
        inner = dict(data[wrappers[0]])
        check_verdicts(inner)
        shared = ("target_id", "action_type", "reasoning_note", "schema_version")
        if set(data) - {wrappers[0], *shared}:
            raise ProposalInputError(
                "UNEXPECTED_WRAPPER_FIELD", "proposal",
                "Unexpected field outside the proposal wrapper."
            )

        for key in shared:
            if key in data:
                if (
                    key in inner
                    and _alias_comparison(key, data[key])
                    != _alias_comparison(key, inner[key])
                ):
                    raise ProposalInputError(
                        "CONFLICTING_ALIAS",
                        key,
                        "Wrapper and proposal disagree."
                    )

                inner.setdefault(key, data[key])

        data = inner

    version = data.get("schema_version", SCHEMA_VERSION)

    if type(version) is not int or version != SCHEMA_VERSION:
        raise ProposalInputError(
            "UNSUPPORTED_SCHEMA_VERSION",
            "schema_version",
            "Unsupported proposal schema version."
        )

    normalized: Dict[str, Any] = {}

    for field_name, aliases in _EXTERNAL_ALIASES.items():
        provided = [
            (key, data[key])
            for key in aliases
            if key in data
        ]

        if not provided:
            continue

        expected = _alias_comparison(
            field_name,
            provided[0][1]
        )

        for _, value in provided[1:]:
            if _alias_comparison(field_name, value) != expected:
                raise ProposalInputError(
                    "CONFLICTING_ALIAS",
                    field_name,
                    "Conflicting field aliases."
                )

        normalized[field_name] = provided[0][1]

    action = normalized.get("action_type")

    if not isinstance(action, str) or not action.strip():
        raise ProposalInputError(
            "MISSING_ACTION_TYPE",
            "action_type",
            "Explicit action_type is required."
        )

    action = action.strip().upper().replace("-", "_")
    action = ACTION_TYPE_ALIASES.get(action, action)

    if action not in {item.value for item in ActionType}:
        raise ProposalInputError(
            "UNSUPPORTED_ACTION_TYPE",
            "action_type",
            "Expected RECON, ENUMERATION, VERIFICATION, EXPLOIT or RESPOND."
        )

    normalized["action_type"] = action

    target_url = normalized.get("target_url")

    if action != ActionType.RESPOND.value and (
        not isinstance(target_url, str) or not target_url.strip()
    ):
        raise ProposalInputError(
            "MISSING_TARGET_URL",
            "target_url",
            "Explicit target_url is required."
        )

    if "param_location" in normalized:
        location = _alias_comparison(
            "param_location",
            normalized["param_location"]
        )

        if not isinstance(location, str) or location not in {
            "query", "json_body", "form", "path", "header"
        }:
            raise ProposalInputError(
                "INVALID_PARAM_LOCATION",
                "param_location",
                "Unsupported parameter location."
            )

        normalized["param_location"] = location

    if "param_location_valid" in data and data["param_location_valid"] is not True:
        raise ProposalInputError("INVALID_PARAM_LOCATION", "param_location",
                                 "Invalid historical parameter location.")

    raw_payload = data.get("raw_payload")
    if "raw_payload" in data and type(raw_payload) is not dict:
        raise ProposalInputError("INVALID_FIELD_TYPE", "raw_payload",
                                 "Expected a JSON object.")

    if raw_payload:
        payload = normalized.get("payload")

        if isinstance(payload, str):
            try:
                payload = json.loads(
                    payload, object_pairs_hook=_reject_duplicate_json_keys
                )
            except (ValueError, TypeError):
                pass

        if _proposal_payload_json(payload) != _proposal_payload_json(raw_payload):
            raise ProposalInputError(
                "CONFLICTING_PAYLOAD",
                "raw_payload",
                "Payload and raw_payload disagree."
            )

        normalized["payload"] = raw_payload

    normalized["schema_version"] = SCHEMA_VERSION

    return normalized


@dataclass(frozen=True)
class TargetProfile:
    # A target profile is more than a base URL: it defines the authorization boundary for the whole assessment.
    # The reasoning module uses its attack_surface as hints; the gate and executor enforce its actual scope.
    target_id: str
    base_url: str
    allowed_hosts: FrozenSet[str]
    allowed_schemes: FrozenSet[str]
    allowed_ports: FrozenSet[int]
    allowed_methods: FrozenSet[str]
    max_payload_length: int = 1024
    docker_container: Optional[str] = None
    tech_stack: Tuple[str, ...] = ()
    attack_surface: Tuple[Tuple[str, str, str, str], ...] = ()
    # Authorization must be set explicitly, even for a profile that otherwise looks valid.
    # The flag records the operator's declaration; network isolation still needs to be configured outside Python.
    authorized: bool = False
    allowed_origins: FrozenSet[str] = frozenset()
    scope_description: str = ""
    # Header payloads need their own opt-in list; they should never inherit permission just because GET is allowed.
    allowed_header_names: FrozenSet[str] = frozenset()

    # Destination networks belong to the target, not its application name.
    # Empty ranges permit globally routable IPs only at the transport layer.
    allowed_ip_cidrs: FrozenSet[str] = frozenset()

    def is_host_allowed(self, host: str) -> bool:
        # DNS hostnames are case-insensitive. Ignore a trailing dot too, then compare with the configured names.
        allowed = {h.lower().rstrip(".") for h in self.allowed_hosts}
        return (host or "").lower().rstrip(".") in allowed

    def is_port_allowed(self, port: int) -> bool:
        return port in self.allowed_ports

    @staticmethod
    def _origin(url: str) -> Optional[str]:
        """Return a normalized HTTP origin, rejecting ambiguous URL forms."""
        # Reject ambiguous URL spellings up front instead of asking different HTTP libraries to interpret them.
        try:
            if not isinstance(url, str) or not url or url != url.strip():
                return None
            if any(ord(c) < 33 or ord(c) == 127 for c in url):
                return None
            parsed = urlsplit(url)
            if (
                parsed.scheme.lower() not in {"http", "https"}
                or not parsed.hostname
                or not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or "#" in url
                or "\\" in url
                or "%" in parsed.netloc
                or parsed.netloc.endswith(":")
            ):
                return None
            # urlsplit accepts trailing text after a bracketed host; reject ambiguous authorities.
            authority_pattern = (r"\[[^\[\]]+\](?::[0-9]+)?" if parsed.netloc.startswith("[")
                                 else r"[^:\[\]]+(?::[0-9]+)?")
            if not re.fullmatch(authority_pattern, parsed.netloc):
                return None
            # Only IPv6 literals may use brackets. Keep a single DNS root dot
            # equivalent to the bare hostname, but reject empty DNS labels.
            if parsed.netloc.startswith("["):
                ipaddress.IPv6Address(parsed.hostname)
            elif any(not label for label in parsed.hostname.removesuffix(".").split(".")):
                return None
            # Default ports are made explicit so http://host and http://host:80 compare as the same origin.
            port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
            if port < 1 or port > 65535:
                return None
            host = parsed.hostname.lower().rstrip(".")
            # IPv6 literals need brackets in the normalized form.
            if ":" in host:
                host = f"[{host}]"
            return f"{parsed.scheme.lower()}://{host}:{port}"
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _scope_origin(value: str) -> Optional[str]:
        origin = TargetProfile._origin(value)
        if origin is None or "?" in value or urlsplit(value).path not in {"", "/"}:
            return None
        return origin

    def is_url_allowed(self, url: str) -> bool:
        """Require authorization and exact origin, never a Cartesian host/port match."""
        # Missing authorization is a hard stop, even when the URL happens to match the base address.
        if self.authorized is not True:
            return False
        origin = self._origin(url)
        if origin is None:
            return False
        parsed = urlsplit(url)
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
        if (
            parsed.scheme.lower() not in self.allowed_schemes
            or not self.is_host_allowed(parsed.hostname or "")
            or not self.is_port_allowed(port)
        ):
            return False
        # Host, port and scheme must match together. Checking them as separate allowlists would accidentally permit
        # combinations that were never approved. Also reject scope entries containing paths or query strings.
        entries = self.allowed_origins or frozenset({self._origin(self.base_url) or ""})
        normalized = {self._scope_origin(item) for item in entries}
        return None not in normalized and origin in normalized


TARGET_PROFILES: Dict[str, TargetProfile] = {
    # Built-in lab configurations. They still need to run in an isolated environment; these names alone are not a network firewall.
    "juice-shop-local": TargetProfile(
        target_id="juice-shop-local",
        base_url="http://target-app:3000",
        allowed_hosts=frozenset({"localhost", "127.0.0.1", "juice-shop", "target-app"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({3000}),
        allowed_methods=frozenset({"GET", "POST", "PUT", "HEAD"}),
        max_payload_length=1024,
        docker_container="target-app",
        tech_stack=("nodejs", "express", "sqlite"),
        attack_surface=(
            ("/rest/products/search", "GET", "q", "SQLi / XSS vector"),
            ("/ftp", "GET", "", "Directory listing vector"),
            ("/redirect", "GET", "to", "Open redirect vector"),
            ("/api/Products/1", "GET", "", "IDOR object vector"),
            ("/rest/track-order", "GET", "id", "XSS reflection vector"),
        ),
        authorized=True,
        allowed_origins=frozenset({
            "http://target-app:3000",
            "http://juice-shop:3000",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        }),
        allowed_ip_cidrs=frozenset({
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
            "fc00::/7",
        }),
        scope_description="Local OWASP Juice Shop lab only.",
    ),
    "dvwa-local": TargetProfile(
        target_id="dvwa-local",
        base_url="http://dvwa:80",
        allowed_hosts=frozenset({"dvwa", "localhost", "127.0.0.1"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({80, 8080}),
        allowed_methods=frozenset({"GET", "POST"}),
        max_payload_length=2048,
        docker_container="dvwa",
        tech_stack=("php", "mysql", "apache"),
        attack_surface=(
            ("/vulnerabilities/sqli/", "GET", "id", "SQLi numeric vector"),
            ("/vulnerabilities/xss_r/", "GET", "name", "Reflected XSS vector"),
            ("/vulnerabilities/fi/", "GET", "page", "File inclusion vector"),
        ),
        authorized=True,
        allowed_origins=frozenset({
            "http://dvwa:80",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        }),
        allowed_ip_cidrs=frozenset({
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
            "fc00::/7",
        }),
        scope_description="Local DVWA lab only.",
    ),
}

DEFAULT_TARGET_ID = "juice-shop-local"


def resolve_profile(target_id: Optional[str] = None) -> TargetProfile:
    """Resolve a built-in or explicitly configured authorized target.

    Unknown IDs never silently fall back to Juice Shop: that could make an
    operator believe one target was selected while another was tested.
    Custom origins require TARGET_SCOPE_ACKNOWLEDGED=true and exact origins
    in TARGET_ALLOWED_ORIGINS (or the single TARGET_BASE_URL origin).
    """
    # Never guess a different target if an explicit ID was supplied. A typo must not silently select Juice Shop.
    selected_id = (target_id or DEFAULT_TARGET_ID).strip()
    existing = TARGET_PROFILES.get(selected_id)
    if existing is not None:
        return existing

    # The env-based path is for custom deployments and needs a deliberate acknowledgement.
    base_url = os.getenv("TARGET_BASE_URL", "").strip()
    acknowledged = os.getenv("TARGET_SCOPE_ACKNOWLEDGED", "").strip().lower()
    if not base_url or acknowledged not in {"1", "true", "yes", "i_accept"}:
        raise ValueError(
            f"Unknown target profile '{selected_id}'. Register a TargetProfile or set "
            "TARGET_BASE_URL and TARGET_SCOPE_ACKNOWLEDGED=true for an explicitly "
            "authorized target. No default-target fallback was applied."
        )

    base_origin = TargetProfile._origin(base_url)
    if base_origin is None:
        raise ValueError("TARGET_BASE_URL must be a valid HTTP(S) URL without credentials or a fragment.")

    # If no separate origins are listed, limit the scope to the base URL origin only.
    raw_origins = os.getenv("TARGET_ALLOWED_ORIGINS", "").strip()
    origins = frozenset(
        item.strip() for item in raw_origins.split(",") if item.strip()
    ) or frozenset({base_origin})
    normalized_origins = {
        TargetProfile._origin(item) for item in origins
    }
    if None in normalized_origins or not normalized_origins:
        raise ValueError("TARGET_ALLOWED_ORIGINS must contain only exact HTTP(S) origins.")

    # Derive the individual fields from the exact origins; the final allow/deny check still compares complete origins.
    parsed_base = urlsplit(base_url)
    allowed_hosts = frozenset(
        (urlsplit(item).hostname or "").lower().rstrip(".") for item in origins
    )
    allowed_schemes = frozenset(urlsplit(item).scheme.lower() for item in origins)
    allowed_ports = frozenset(
        urlsplit(item).port for item in normalized_origins
    )
    # A custom target starts with read-oriented GET/HEAD permissions unless the operator configures more.
    methods = frozenset(
        method.strip().upper()
        for method in os.getenv("TARGET_ALLOWED_METHODS", "GET,HEAD").split(",")
        if method.strip()
    )
    try:
        max_payload_length = int(os.getenv("TARGET_MAX_PAYLOAD_LENGTH", "1024"))
    except ValueError as exc:
        raise ValueError("TARGET_MAX_PAYLOAD_LENGTH must be an integer.") from exc
    if not methods or max_payload_length <= 0:
        raise ValueError("Custom target profile needs at least one method and a positive payload limit.")

    raw_cidrs = os.getenv("TARGET_ALLOWED_IP_CIDRS", "").strip()
    ip_ranges = frozenset()

    if raw_cidrs:
        entries = [item.strip() for item in raw_cidrs.split(",")]

        if not all(entries):
            raise ValueError(
                "TARGET_ALLOWED_IP_CIDRS contains an empty range."
            )

        try:
            ip_ranges = frozenset(
                str(ipaddress.ip_network(item, strict=False))
                for item in entries
            )
        except ValueError as exc:
            raise ValueError(
                "TARGET_ALLOWED_IP_CIDRS contains an invalid range."
            ) from exc

    profile = TargetProfile(
        target_id=selected_id,
        base_url=base_url.rstrip("/"),
        allowed_hosts=allowed_hosts,
        allowed_schemes=allowed_schemes,
        allowed_ports=allowed_ports,
        allowed_methods=methods,
        max_payload_length=max_payload_length,
        authorized=True,
        allowed_origins=origins,
        allowed_ip_cidrs=ip_ranges,
        scope_description="Explicitly acknowledged custom target scope.",
        allowed_header_names=frozenset(
            h.strip().lower() for h in os.getenv("TARGET_ALLOWED_HEADERS", "").split(",")
            if h.strip()
        ),
    )
    # Ensure the selected base URL has not been left out of its own scope declaration.
    if not profile.is_url_allowed(base_url):
        raise ValueError("TARGET_BASE_URL origin is not included in TARGET_ALLOWED_ORIGINS.")
    return profile


# Versioned file profiles are explicit inputs, not implicit live registrations.
def _read_contract_json(path: Any, *, kind: str, limit: int) -> Any:
    from pathlib import Path

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate {kind} field: {key}")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError(f"Invalid {kind} JSON number")

    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{kind.capitalize()} file exceeds {limit // 1024} KiB")
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except RecursionError:
        raise ValueError(f"Invalid {kind} JSON nesting") from None


TARGET_PROFILE_VERSION = 1
_PROFILE_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_PROFILE_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}"
_PROFILE_HEADER_PATTERN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"


def target_profile_schema() -> Dict[str, Any]:
    """Return a fresh Draft 2020-12 structural schema for an offline profile.

    The loader remains authoritative for origin syntax and membership, CIDRs,
    exact JSON types and file limits. Passing the schema is not authorization.
    """
    origin = {
        "type": "string",
        "pattern": r"^[Hh][Tt][Tt][Pp][Ss]?://[^/?#]+/?$",
        "description": "Exact HTTP(S) origin only; no path, query, fragment or credentials.",
    }

    def array(items, nonempty=False):
        schema = {"type": "array", "items": items}
        if nonempty:
            schema["minItems"] = 1
        return schema

    properties = {
        "version": {"type": "integer", "const": TARGET_PROFILE_VERSION},
        "target_id": {"type": "string", "pattern": "^" + _PROFILE_ID_PATTERN + "$"},
        "base_url": dict(origin),
        "authorized": {"type": "boolean", "const": True,
                       "description": "Operator declaration; not proof of permission."},
        "allowed_origins": array(dict(origin), nonempty=True),
        "allowed_methods": array({"type": "string", "enum": list(_PROFILE_METHODS)}, nonempty=True),
        "max_payload_length": {"type": "integer", "minimum": 1},
        "allowed_header_names": array({"type": "string", "pattern": "^" + _PROFILE_HEADER_PATTERN + "$"}),
        "allowed_ip_cidrs": array({"type": "string", "minLength": 1,
                                  "description": "IPv4 or IPv6 network; host bits must be zero."}),
        "scope_description": {"type": "string"},
        "tech_stack": array({"type": "string", "minLength": 1}),
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "SentinelGate target profile v1",
        "description": "Structural contract; validate with the SentinelGate loader before use. "
                       "Path-only engagements are unsupported. Scope is origin-wide.",
        "type": "object",
        "additionalProperties": False,
        "required": ["version", "target_id", "base_url", "authorized", "allowed_origins",
                     "allowed_methods", "max_payload_length"],
        "properties": properties,
    }


def load_target_profile(path: Any) -> TargetProfile:
    """Load a v1 offline profile without changing the global registry."""
    import re

    data = _read_contract_json(path, kind="profile", limit=65536)

    if not isinstance(data, dict):
        raise ValueError("Profile must be a JSON object")

    schema = target_profile_schema()
    required = set(schema["required"])
    unknown = set(data) - set(schema["properties"])
    missing = required - set(data)

    if unknown:
        raise ValueError(
            f"Unsupported profile field: {sorted(unknown)[0]}"
        )

    if missing:
        raise ValueError(
            f"Missing profile field: {sorted(missing)[0]}"
        )

    if type(data["version"]) is not int or data["version"] != TARGET_PROFILE_VERSION:
        raise ValueError("Unsupported profile version")

    if data["authorized"] is not True:
        raise ValueError("Explicit authorization required")

    target_id = data["target_id"]

    if not isinstance(target_id, str) or not re.fullmatch(
        _PROFILE_ID_PATTERN, target_id
    ):
        raise ValueError("Invalid target_id")

    def strings(key, default=None, required_nonempty=False):
        values = data.get(key, default)

        if (
            not isinstance(values, list)
            or (required_nonempty and not values)
            or any(
                not isinstance(x, str)
                or not x
                or x != x.strip()
                for x in values
            )
        ):
            raise ValueError(f"Invalid {key}")

        return values

    def origin(value):
        normalized = TargetProfile._scope_origin(value)
        if normalized is None:
            raise ValueError("Invalid HTTP(S) origin; path/query restrictions are not supported")
        parts = urlsplit(value)

        host = parts.hostname.rstrip(".")

        try:
            ipaddress.ip_address(host)
        except ValueError:
            labels = host.split(".")

            if len(host) > 253 or any(
                not re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
                    x,
                )
                for x in labels
            ):
                raise ValueError("Invalid origin hostname")

        return normalized

    base = origin(data["base_url"])

    origins = frozenset(
        origin(x)
        for x in strings(
            "allowed_origins",
            required_nonempty=True,
        )
    )

    if base not in origins:
        raise ValueError(
            "Base origin must be included in allowed_origins"
        )

    parts = [urlsplit(x) for x in origins]

    methods = frozenset(
        strings("allowed_methods", required_nonempty=True)
    )

    if not methods <= set(_PROFILE_METHODS):
        raise ValueError("Invalid allowed_methods")

    headers = strings("allowed_header_names", [])

    if any(
        not re.fullmatch(
            _PROFILE_HEADER_PATTERN, x
        )
        for x in headers
    ):
        raise ValueError("Invalid allowed_header_names")

    ranges = frozenset(
        str(ipaddress.ip_network(x, strict=True))
        for x in strings("allowed_ip_cidrs", [])
    )

    limit = data["max_payload_length"]

    if type(limit) is not int or limit <= 0:
        raise ValueError("Invalid max_payload_length")

    description = data.get("scope_description", "")

    if not isinstance(description, str):
        raise ValueError("Invalid scope_description")

    return TargetProfile(
        target_id=target_id,
        base_url=base,
        authorized=True,
        allowed_hosts=frozenset(p.hostname for p in parts),
        allowed_schemes=frozenset(p.scheme for p in parts),
        allowed_ports=frozenset(p.port for p in parts),
        allowed_origins=origins,
        allowed_methods=methods,
        allowed_header_names=frozenset(
            x.lower() for x in headers
        ),
        allowed_ip_cidrs=ranges,
        max_payload_length=limit,
        tech_stack=tuple(strings("tech_stack", [])),
        scope_description=description,
    )


def register_target_profile(profile: TargetProfile) -> TargetProfile:
    """Register an explicit target scope for an embedding application."""
    if not profile.target_id.strip():
        raise ValueError("Target profile ID cannot be empty.")
    if profile.authorized is not True:
        raise ValueError("Refusing to register a target without explicit authorization.")
    if not profile.is_url_allowed(profile.base_url):
        raise ValueError("Target profile base URL is not inside its exact allowed scope.")
    # Dynamic registration lets tests and host applications supply their own profiles without patching this module.
    TARGET_PROFILES[profile.target_id] = profile
    return profile


@dataclass(frozen=True)
class PluginDecision:
    # A strategy can approve or reject its particular weakness without being responsible for the final gate verdict.
    approved: bool
    reason: str
    matched_tags: Tuple[str, ...] = ()
    plugin_id: str = ""


PASSIVE_HEADER_TOKENS = MappingProxyType({
    "content-type": frozenset({"text/html"}),
    "content-security-policy": frozenset(),
    "x-frame-options": frozenset({"deny", "sameorigin"}),
    "x-content-type-options": frozenset({"nosniff"}),
    "referrer-policy": frozenset({
        "no-referrer", "no-referrer-when-downgrade", "origin",
        "origin-when-cross-origin", "same-origin", "strict-origin",
        "strict-origin-when-cross-origin", "unsafe-url",
    }),
})


_PASSIVE_MEDIA_TYPE = re.compile(
    r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+"
)


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")

PASSIVE_HEADER_MAX_COUNT = 128
PASSIVE_HEADER_MAX_BYTES = 65536


def passive_header_size(name, value):
    """Validate one raw header and return its UTF-8 byte contribution."""
    if (type(name) is not str or len(name) > 128
            or not _HEADER_NAME.fullmatch(name)
            or type(value) is not str or len(value) > 8192
            or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value)):
        raise ValueError("Invalid observation header")
    try:
        return len(name) + len(value.encode("utf-8"))
    except UnicodeError:
        raise ValueError("Invalid observation header") from None


def summarize_passive_header(name, value):
    """Describe one validated selected header without retaining raw text."""
    allowed = PASSIVE_HEADER_TOKENS[name]
    candidate = value.strip(" \t")

    if not candidate:
        return {"shape": "empty", "token": None}
    if "," in value:
        return {"shape": "comma_separated", "token": None}

    token = None

    if name == "content-type":
        candidate = candidate.split(";", 1)[0].strip(" \t")
        if _PASSIVE_MEDIA_TYPE.fullmatch(candidate):
            token = "text/html" if candidate.lower() == "text/html" else "other_media_type"
        else:
            token = "invalid_media_type"
    elif name != "content-security-policy":
        if name != "referrer-policy" and candidate.isascii():
            candidate = candidate.lower()
        if candidate in allowed:
            token = candidate

    return {"shape": "single", "token": token}


def normalize_response_header_metadata(value):
    """Validate and detach a redacted v1 summary; unknown formats are absent."""
    if (type(value) is not dict
            or set(value) != {"version", "complete_for_selected_headers", "fields"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["complete_for_selected_headers"]) is not bool
            or type(value["fields"]) is not dict):
        return None

    complete = value["complete_for_selected_headers"]
    fields = value["fields"]

    if not complete:
        if fields:
            return None
        return {
            "version": 1,
            "complete_for_selected_headers": False,
            "fields": {},
        }

    if set(fields) != set(PASSIVE_HEADER_TOKENS):
        return None

    cleaned = {}
    count = 0
    for name, allowed in PASSIVE_HEADER_TOKENS.items():
        entries = fields[name]

        if type(entries) is not list:
            return None

        count += len(entries)
        if count > PASSIVE_HEADER_MAX_COUNT:
            return None

        if name == "content-type":
            allowed = allowed | {"other_media_type", "invalid_media_type"}

        copied = []
        for entry in entries:
            if type(entry) is not dict or set(entry) != {"shape", "token"}:
                return None

            shape, token = entry["shape"], entry["token"]

            if type(shape) is not str or shape not in {
                "single", "empty", "comma_separated"
            }:
                return None

            if token is not None and (
                type(token) is not str
                or token not in allowed
                or shape != "single"
            ):
                return None

            if name == "content-type" and shape == "single" and token is None:
                return None

            copied.append({"shape": shape, "token": token})

        cleaned[name] = copied

    return {
        "version": 1,
        "complete_for_selected_headers": True,
        "fields": cleaned,
    }


def sanitize_content_type(value: Any) -> Optional[str]:
    """Return a bounded, printable Content-Type value or None."""
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch for ch in value if ch.isprintable() and ch not in "\r\n").strip()
    if not cleaned:
        return None
    return cleaned[:128]


@dataclass(frozen=True)
class EvidenceRecord:
    # Keep the reusable facts from one HTTP response, not the entire page.
    # The store can retain enough context for citations without flooding each LLM turn with raw HTML.
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
    tags: List[FindingTag] = field(default_factory=list)
    custom_tags: Tuple[str, ...] = ()
    response_length: int = 0
    target_id: str = DEFAULT_TARGET_ID
    route_template: str = ""
    param_location: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    schema_version: int = SCHEMA_VERSION
    response_header_metadata: Optional[Dict[str, Any]] = field(
        default=None, repr=False
    )
    wstg_category: Optional[str] = None
    cwe_id: Optional[str] = None
    severity: Optional[str] = None
    remediation: Optional[str] = None
    original_response_length: Optional[int] = None
    retained_content_length: Optional[int] = None
    displayed_excerpt_length: Optional[int] = None
    truncated: Optional[bool] = None
    content_sha256: Optional[str] = None
    evidence_provenance: str = "UNKNOWN_LEGACY"
    auth_role: Optional[str] = None
    action_type: Optional[str] = None
    retained_content_sha256: Optional[str] = None
    content_type: Optional[str] = None

    def __post_init__(self):
        original_length = self.original_response_length
        if original_length is None and type(self.response_length) is int and self.response_length >= 0:
            original_length = self.response_length
        if original_length is not None and (
            type(original_length) is not int or original_length < 0
        ):
            raise ValueError("Invalid original response length")
        retained_length = self.retained_content_length
        if retained_length is not None and (
            type(retained_length) is not int or retained_length < 0
        ):
            raise ValueError("Invalid retained content length")
        excerpt_length = self.displayed_excerpt_length
        if excerpt_length is None:
            excerpt_length = len(self.response_snippet)
        if type(excerpt_length) is not int or excerpt_length < 0:
            raise ValueError("Invalid displayed excerpt length")
        truncated = self.truncated
        if truncated is None:
            truncated = original_length is not None and original_length > excerpt_length
        if type(truncated) is not bool:
            raise ValueError("Invalid response truncation flag")
        if self.content_sha256 is not None and (
            type(self.content_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", self.content_sha256) is None
        ):
            raise ValueError("Invalid response content digest")
        if self.retained_content_sha256 is not None and (
            type(self.retained_content_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", self.retained_content_sha256) is None
        ):
            raise ValueError("Invalid retained content digest")
        if type(self.evidence_provenance) is not str or not self.evidence_provenance:
            raise ValueError("Invalid evidence provenance")
        if self.auth_role is not None and (
            type(self.auth_role) is not str or not self.auth_role.strip()
            or len(self.auth_role) > 128
        ):
            raise ValueError("Invalid evidence role")
        if self.action_type is not None and (
            type(self.action_type) is not str or not self.action_type.strip()
            or len(self.action_type) > 64
        ):
            raise ValueError("Invalid evidence action_type")
        if self.content_type is not None:
            sanitized_ct = sanitize_content_type(self.content_type)
            if sanitized_ct is None or len(self.content_type) > 128:
                raise ValueError("Invalid response content_type")
            object.__setattr__(self, "content_type", sanitized_ct)
        object.__setattr__(self, "original_response_length", original_length)
        object.__setattr__(self, "retained_content_length", retained_length)
        object.__setattr__(self, "displayed_excerpt_length", excerpt_length)
        object.__setattr__(self, "truncated", truncated)
        metadata = normalize_response_header_metadata(
            self.response_header_metadata
        )
        object.__setattr__(self, "response_header_metadata", metadata)

    def all_tags(self) -> List[str]:
        # Strategies can consume built-in and extension tags through one small interface.
        return [t.value for t in self.tags] + list(self.custom_tags)


# Historical declarations are independent of the live proposal vocabulary.
REPORT_ACTION_TYPES = ("RECON", "ENUMERATION", "VERIFICATION", "EXPLOIT")


def validate_proposal_report_metadata(value: Any) -> Dict[str, Any]:
    """Validate the finite report projection of a proposal; reject extra text."""
    choices = {
        "action_type": REPORT_ACTION_TYPES,
        "declared_weakness": {item.value for item in VulnClass} | {"OTHER_DECLARED"},
        "http_method": set(_PROFILE_METHODS) | {"OTHER"},
        "parameter_location": {item.value for item in ParamLocation} | {"INVALID"},
    }
    fields = {*choices, "version", "parameter_present", "payload_present", "citation_count"}
    if (type(value) is not dict or set(value) != fields
            or type(value["version"]) is not int or value["version"] != 1
            or any(type(value[key]) is not str or value[key] not in allowed
                   for key, allowed in choices.items())
            or any(type(value[key]) is not bool for key in ("parameter_present", "payload_present"))
            or type(value["citation_count"]) is not int or not 0 <= value["citation_count"] <= 1024 * 1024):
        raise ValueError("Invalid proposal report metadata")
    return dict(value)


@dataclass(frozen=True)
class ToolManifest:
    """Declarative command, container or script contract.

    This object describes an executable without granting permission to run it.
    The active TargetProfile and gate verdict remain mandatory execution gates.
    """
    name: str = ""
    executable: str = ""
    manifest_id: str = ""
    kind: str = "cli"
    command: Tuple[str, ...] = ()
    container_image: str = ""
    argument_schema: Dict[str, Any] = field(default_factory=dict)
    timeout_seconds: float = 30.0
    output_format: str = "stdout"
    allowed_targets: Tuple[str, ...] = ()
    environment: Dict[str, str] = field(default_factory=dict)
    workdir: str = ""
    network_mode: str = "none"
    read_only: bool = True
    script: str = ""
    script_language: str = ""
    tool_id: str = ""
    tool_type: str = ""
    arguments_schema: Dict[str, Any] = field(default_factory=dict)
    image: str = ""
    timeout: Optional[float] = None
    type: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            object.__setattr__(self, "name", self.tool_id or self.executable or "unnamed")
        if not self.argument_schema and self.arguments_schema:
            object.__setattr__(self, "argument_schema", deepcopy(self.arguments_schema))
        if not self.container_image and self.image:
            object.__setattr__(self, "container_image", self.image)
        if self.timeout is not None:
            object.__setattr__(self, "timeout_seconds", self.timeout)
        if not self.kind or self.kind == "cli":
            alias_kind = self.tool_type or self.type
            if alias_kind:
                object.__setattr__(self, "kind", alias_kind)
        if not self.manifest_id and self.tool_id:
            object.__setattr__(self, "manifest_id", self.tool_id)
        if type(self.name) is not str or not self.name.strip() or len(self.name) > 128:
            raise ProposalInputError("INVALID_TOOL_NAME", "tool_manifest",
                                     "Tool name must be a bounded non-empty string.")
        kind = str(self.kind or "cli").strip().lower()
        if kind not in {"cli", "container", "proxy", "daemon", "mcp", "script"}:
            raise ProposalInputError("INVALID_TOOL_KIND", "tool_manifest",
                                     "Unsupported tool manifest kind.")
        if type(self.argument_schema) is not dict:
            raise ProposalInputError("INVALID_ARGUMENT_SCHEMA", "tool_manifest",
                                     "Argument schema must be a JSON object.")
        if type(self.timeout_seconds) not in (int, float) or not 0 < self.timeout_seconds <= 3600:
            raise ProposalInputError("INVALID_TOOL_TIMEOUT", "tool_manifest",
                                     "Tool timeout must be between 1 and 3600 seconds.")
        if str(self.output_format).lower() not in {"stdout", "json", "xml"}:
            raise ProposalInputError("INVALID_OUTPUT_FORMAT", "tool_manifest",
                                     "Output format must be stdout, json or xml.")
        if type(self.allowed_targets) not in (tuple, list) or any(
            type(item) is not str or not item.strip() for item in self.allowed_targets
        ):
            raise ProposalInputError("INVALID_TOOL_TARGETS", "tool_manifest",
                                     "Allowed targets must be strings.")
        if type(self.environment) is not dict or any(
            type(key) is not str or type(value) is not str
            for key, value in self.environment.items()
        ):
            raise ProposalInputError("INVALID_TOOL_ENVIRONMENT", "tool_manifest",
                                     "Tool environment must be string-to-string mappings.")
        object.__setattr__(self, "name", self.name.strip())
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "manifest_id", self.manifest_id or self.name)
        object.__setattr__(self, "argument_schema", deepcopy(self.argument_schema))
        object.__setattr__(self, "allowed_targets", tuple(self.allowed_targets))
        object.__setattr__(self, "output_format", str(self.output_format).lower())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolManifest":
        if not isinstance(data, dict):
            raise ProposalInputError("INVALID_TOOL_MANIFEST", "tool_manifest",
                                     "Tool manifest must be a JSON object.")
        if "name" not in data and "tool_id" not in data:
            raise ProposalInputError("INVALID_TOOL_NAME", "tool_manifest",
                                     "Tool manifest requires a name.")
        return cls(
            name=data.get("name") or data.get("tool_id"),
            executable=data.get("executable") or data.get("binary") or "",
            manifest_id=data.get("manifest_id") or data.get("tool_id") or "",
            kind=data.get("kind") or data.get("type") or data.get("tool_type") or "cli",
            command=tuple(data["command"]) if isinstance(data.get("command"), (list, tuple)) else (),
            container_image=data.get("container_image") or data.get("image") or "",
            argument_schema=data.get("argument_schema") or data.get("arguments_schema")
                           or data.get("schema") or {},
            timeout_seconds=data.get("timeout_seconds", data.get("timeout", 30)),
            output_format=data.get("output_format") or data.get("output") or "stdout",
            allowed_targets=tuple(data.get("allowed_targets") or data.get("targets") or ()),
            environment=data.get("environment") or {},
            workdir=data.get("workdir") or "",
            network_mode=data.get("network_mode") or "none",
            read_only=bool(data.get("read_only", True)),
            script=data.get("script") or "",
            script_language=data.get("script_language") or data.get("language") or "",
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "name": self.name,
            "kind": self.kind,
            "executable": self.executable,
            "command": list(self.command),
            "container_image": self.container_image,
            "argument_schema": deepcopy(self.argument_schema),
            "timeout_seconds": self.timeout_seconds,
            "output_format": self.output_format,
            "allowed_targets": list(self.allowed_targets),
            "environment": dict(self.environment),
            "workdir": self.workdir,
            "network_mode": self.network_mode,
            "read_only": self.read_only,
            "script": self.script,
            "script_language": self.script_language,
        }


class ActionProposal:
    # Every provider, mock, or API caller eventually produces this same command object.
    # Normalizing aliases here stops the gate from needing provider-specific branches.
    def __init__(
        self,
        proposal_id: Optional[str] = None,
        action_type: ActionType = ActionType.RECON,
        vuln_class: VulnClass = VulnClass.NONE,
        target_url: Optional[str] = None,
        http_method: Optional[str] = None,
        parameter: str = "",
        payload: Any = "",
        cited_evidence_ids: Optional[List[str]] = None,
        reasoning_note: str = "",
        param_location: Any = ParamLocation.QUERY,
        vuln_id: Optional[str] = None,
        action_id: Optional[str] = None,
        target_endpoint: Optional[str] = None,
        method: Optional[str] = None,
        target_parameter: Optional[str] = None,
        vulnerability_class: Optional[Any] = None,
        rationale: Optional[str] = None,
        target_id: Optional[str] = None,
        execution_type: str = "http",
        execution_kind: Optional[str] = None,
        tool_manifest: Optional[Any] = None,
        tool_arguments: Optional[Dict[str, Any]] = None,
        proxy_action: Optional[Dict[str, Any]] = None,
        script: Optional[str] = None,
        script_language: Optional[str] = None,
        targets: Optional[List[str]] = None,
        timeout_seconds: Optional[float] = None,
        auth_role: str = "anonymous",
        suggested_severity: Optional[str] = None,
        summary: str = "",
    ):
        # Older callers use action_id/target_endpoint, while newer ones use proposal_id/target_url. Accept both.
        resolved_id = proposal_id or action_id or "prop-000"
        resolved_url = target_url or target_endpoint or ""
        resolved_method = (http_method or method or "GET").upper().strip()
        resolved_param = parameter if parameter else (target_parameter or "")
        resolved_note = reasoning_note if reasoning_note else (rationale or "")
        if type(auth_role) is not str or re.fullmatch(
            r"[A-Za-z0-9._-]{1,64}", auth_role
        ) is None:
            raise ProposalInputError(
                "INVALID_AUTH_ROLE",
                "auth_role",
                "Expected a safe authentication role name.",
            )

        raw_vuln = vulnerability_class if vulnerability_class is not None else vuln_class
        if raw_vuln is None:
            raw_vuln = "NONE"
        resolved_vuln = normalize_vuln_class(raw_vuln)

        # Do not erase an unknown category: it can be logged and rejected clearly until a validator is registered.
        if vuln_id is not None:
            resolved_vuln_id = str(vuln_id).strip().lower()
        else:
            normalized = normalize_vuln_class(raw_vuln)
            resolved_vuln_id = (
                normalized.value.lower()
                if normalized != VulnClass.NONE
                else str(raw_vuln or "none").strip().lower().replace(" ", "_").replace("-", "_")
            )
            if resolved_vuln_id in {"", "none", "n_a", "na", "recon"}:
                resolved_vuln_id = "none"

        # Classification is independent of the five legacy enum classes.
        # Never replace a distinct weakness with an unrelated specialist.
        class_identifier = _distinct_weakness_identifier(raw_vuln)
        explicit_identifier = _distinct_weakness_identifier(vuln_id)

        def _weakness_lookup_table():
            from gate.taxonomy import _CATALOG, _CWE_REFERENCES, _GROUPS
            lookup: Dict[str, FrozenSet[str]] = {}
            for alias_key, item in _CATALOG.items():
                norm_alias = re.sub(r"[ _-]+", "_", str(alias_key).strip().lower())
                lookup[norm_alias] = frozenset({item.identifier.lower()})
                lookup[item.identifier.lower()] = frozenset({item.identifier.lower()})
            for family_name, entries in _GROUPS:
                norm_family = re.sub(r"[ _-]+", "_", str(family_name).strip().lower())
                lookup[norm_family] = frozenset(entry[0].lower() for entry in entries)
            lookup.setdefault("authentication", frozenset({"authentication_bypass"}))
            cwe_map: Dict[str, set[str]] = {}
            for cls_id, (cwe_code, _rel) in _CWE_REFERENCES.items():
                cwe_norm = re.sub(r"[ _-]+", "_", str(cwe_code).strip().lower())
                cwe_compact = cwe_norm.replace("_", "")
                cwe_map.setdefault(cwe_norm, set()).add(cls_id.lower())
                cwe_map.setdefault(cwe_compact, set()).add(cls_id.lower())
            for cwe_key, ids in cwe_map.items():
                lookup[cwe_key] = frozenset(ids)
            for member in VulnClass:
                if member == VulnClass.NONE:
                    continue
                mem_key = re.sub(r"[ _-]+", "_", member.value.strip().lower())
                name_key = re.sub(r"[ _-]+", "_", member.name.strip().lower())
                if mem_key in lookup:
                    lookup[name_key] = lookup[mem_key]
            return lookup

        _LOOKUP = _weakness_lookup_table()

        def _canonical_weakness_keys(value) -> FrozenSet[str]:
            if value is None:
                return frozenset()
            if isinstance(value, VulnClass):
                if value == VulnClass.NONE:
                    return frozenset()
                key = re.sub(r"[ _-]+", "_", value.value.strip().lower())
                return _LOOKUP.get(key, frozenset({key}))
            raw_text = str(value).strip()
            if not raw_text:
                return frozenset()
            parts = [p.strip() for p in re.split(r"[/|,;()]+", raw_text) if p.strip()]
            if len(parts) > 1:
                resolved_sets = [_canonical_weakness_keys(part) for part in parts]
                if not resolved_sets or any(not s for s in resolved_sets):
                    return frozenset()
                common = set(resolved_sets[0])
                for s in resolved_sets[1:]:
                    common.intersection_update(s)
                return frozenset(common)
            token = re.sub(r"[ _-]+", "_", parts[0].lower())
            cwe_match = re.fullmatch(r"cwe_?([1-9][0-9]{0,8})", token)
            if cwe_match is not None:
                cwe_key = f"cwe_{cwe_match.group(1)}"
                return _LOOKUP.get(cwe_key, frozenset({cwe_key}))
            normalized = normalize_vuln_class(token)
            if normalized != VulnClass.NONE:
                norm_key = normalized.value.lower()
                return _LOOKUP.get(norm_key, frozenset({norm_key}))
            return _LOOKUP.get(token, frozenset({token}))

        if class_identifier is not None or explicit_identifier is not None:
            class_keys = _canonical_weakness_keys(class_identifier) if class_identifier is not None else frozenset()
            explicit_keys = _canonical_weakness_keys(explicit_identifier) if explicit_identifier is not None else frozenset()
            if class_identifier is not None and explicit_identifier is not None:
                conflicting = not (class_keys & explicit_keys)
            elif class_identifier is not None:
                conflicting = not _unspecified_weakness(vuln_id) and not (
                    _canonical_weakness_keys(vuln_id) & class_keys
                )
            else:
                conflicting = not _unspecified_weakness(raw_vuln) and not (
                    _canonical_weakness_keys(raw_vuln) & explicit_keys
                )

            if conflicting:
                raise ProposalInputError(
                    "CONFLICTING_WEAKNESS",
                    "vuln_id",
                    f"Distinct weakness declarations disagree: vuln_class={raw_vuln!r} vs vuln_id={vuln_id!r}.",
                )

            resolved_vuln = VulnClass.NONE
            resolved_vuln_id = explicit_identifier or class_identifier
        elif not _unspecified_weakness(raw_vuln) and not _unspecified_weakness(vuln_id):
            if not (_canonical_weakness_keys(raw_vuln) & _canonical_weakness_keys(vuln_id)):
                raise ProposalInputError(
                    "CONFLICTING_WEAKNESS",
                    "vuln_id",
                    f"Distinct weakness declarations disagree: vuln_class={raw_vuln!r} vs vuln_id={vuln_id!r}.",
                )

        # Preserve the original mapping for JSON bodies and a canonical string for checks and fingerprinting.
        if isinstance(payload, dict):
            raw_payload = deepcopy(payload)
            payload_str = json.dumps(raw_payload, sort_keys=True)
        else:
            raw_payload = {}
            payload_str = str(payload) if payload is not None else ""

        raw_location = (
            param_location.value if isinstance(param_location, ParamLocation)
            else str(param_location or "query").strip().lower()
        )
        normalized_location = _LOCATION_ALIASES.get(raw_location, raw_location)
        # A malformed location is flagged, not silently treated as an approved query request.
        location_valid = True
        if isinstance(param_location, ParamLocation):
            resolved_loc = param_location
        else:
            try:
                resolved_loc = ParamLocation(normalized_location)
            except ValueError:
                resolved_loc = ParamLocation.QUERY
                location_valid = False

        if isinstance(action_type, ActionType):
            resolved_action = action_type
        else:
            raw_action = str(action_type).strip().upper().replace("-", "_")
            resolved_action = ActionType(ACTION_TYPE_ALIASES.get(raw_action, raw_action))

        # Assign once during construction. Later stages must see the same request that was first validated.
        object.__setattr__(self, "proposal_id", resolved_id)
        object.__setattr__(self, "action_type", resolved_action)
        object.__setattr__(self, "vuln_class", resolved_vuln)
        object.__setattr__(self, "vuln_id", resolved_vuln_id)
        object.__setattr__(self, "target_url", resolved_url)
        object.__setattr__(self, "http_method", resolved_method)
        object.__setattr__(self, "parameter", resolved_param)
        object.__setattr__(self, "payload", payload_str)
        object.__setattr__(self, "_raw_payload", raw_payload)
        object.__setattr__(
            self, "_cited_evidence_ids",
            deepcopy(list(cited_evidence_ids or []))
        )
        object.__setattr__(self, "reasoning_note", resolved_note)
        object.__setattr__(self, "param_location", resolved_loc)
        object.__setattr__(self, "param_location_valid", location_valid)
        object.__setattr__(self, "target_id", (str(target_id).strip() or None) if target_id else None)
        object.__setattr__(self, "auth_role", auth_role)
        # A model hint only; anything outside the fixed scale is discarded.
        hint = suggested_severity.strip().upper() if isinstance(suggested_severity, str) else ""
        object.__setattr__(self, "suggested_severity",
                           hint if hint in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"} else "")
        object.__setattr__(self, "schema_version", SCHEMA_VERSION)

        kind = execution_kind or execution_type or "http"
        if not isinstance(kind, str):
            raise ProposalInputError("INVALID_EXECUTION_KIND", "execution_type",
                                     "Execution kind must be a string.")
        kind = kind.strip().lower()
        aliases = {
            "cli": "tool", "container": "tool", "tool_run": "tool",
            "proxy": "proxy", "daemon": "proxy", "mcp": "proxy",
            "script": "script", "validation_script": "script",
            "respond": "response", "summarize": "response", "finish_task": "response", "report": "response", "answer": "response",
        }
        kind = aliases.get(kind, kind)
        if resolved_action == ActionType.RESPOND:
            if kind in {"http", "response"}:
                kind = "response"
            else:
                raise ProposalInputError("INVALID_EXECUTION_KIND", "execution_type",
                                         "RESPOND action must use response execution kind.")
        if kind not in {"http", "tool", "proxy", "script", "response"}:
            raise ProposalInputError("INVALID_EXECUTION_KIND", "execution_type",
                                     "Unsupported execution kind.")
        if kind == "response" and resolved_action != ActionType.RESPOND:
            raise ProposalInputError("INVALID_EXECUTION_KIND", "execution_type",
                                     "Response execution kind is only valid for RESPOND actions.")
        if summary is None:
            summary_str = ""
        elif isinstance(summary, str):
            summary_str = summary.strip()[:2000]
        else:
            raise ProposalInputError("INVALID_FIELD_TYPE", "summary", "Expected a string.")
        if resolved_action == ActionType.RESPOND and not summary_str:
            summary_str = resolved_note.strip()[:2000]
        object.__setattr__(self, "summary", summary_str)
        manifest = tool_manifest
        if manifest is not None:
            if isinstance(manifest, dict):
                manifest = ToolManifest.from_dict(manifest)
            elif not isinstance(manifest, ToolManifest):
                raise ProposalInputError("INVALID_TOOL_MANIFEST", "tool_manifest",
                                         "Expected a ToolManifest.")
            kind = "tool"
        if tool_arguments is not None and type(tool_arguments) is not dict:
            raise ProposalInputError("INVALID_TOOL_ARGUMENTS", "tool_arguments",
                                     "Tool arguments must be a JSON object.")
        if proxy_action is not None and type(proxy_action) is not dict:
            raise ProposalInputError("INVALID_PROXY_ACTION", "proxy_action",
                                     "Proxy action must be a JSON object.")
        if script is not None and type(script) is not str:
            raise ProposalInputError("INVALID_SCRIPT", "script",
                                     "Script must be text.")
        if script is not None:
            kind = "script"
        if targets is not None and (
            type(targets) not in (list, tuple)
            or any(type(item) is not str or not item.strip() for item in targets)
        ):
            raise ProposalInputError("INVALID_EXECUTION_TARGETS", "targets",
                                     "Execution targets must be strings.")
        if timeout_seconds is not None and (
            type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 3600
        ):
            raise ProposalInputError("INVALID_EXECUTION_TIMEOUT", "timeout_seconds",
                                     "Execution timeout must be bounded.")
        object.__setattr__(self, "execution_kind", kind)
        object.__setattr__(self, "tool_manifest", manifest)
        object.__setattr__(self, "_tool_arguments", deepcopy(tool_arguments or {}))
        object.__setattr__(self, "_proxy_action", deepcopy(proxy_action or {}))
        object.__setattr__(self, "script", script or "")
        object.__setattr__(self, "script_language", script_language or "")
        object.__setattr__(self, "_targets", tuple(targets or ()))
        object.__setattr__(self, "timeout_seconds", timeout_seconds)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("ActionProposal is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ActionProposal is immutable.")

    @property
    def raw_payload(self) -> Dict[str, Any]:
        # Keep the public dictionary interface without exposing internal data.
        return deepcopy(self._raw_payload)

    @property
    def cited_evidence_ids(self) -> List[str]:
        return deepcopy(self._cited_evidence_ids)

    @property
    def tool_arguments(self) -> Dict[str, Any]:
        return deepcopy(self._tool_arguments)

    @property
    def proxy_action(self) -> Dict[str, Any]:
        return deepcopy(self._proxy_action)

    @property
    def targets(self) -> Tuple[str, ...]:
        return tuple(self._targets)

    def integrity_digest(self) -> str:
        """Bind all proposal fields, preserving nested request mapping order."""
        raw = json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )

        return hashlib.sha256(
            b"SentinelGate/proposal/v1\0" + raw.encode("utf-8")
        ).hexdigest()

    @property
    def action_id(self) -> str:
        return self.proposal_id

    @property
    def target_endpoint(self) -> str:
        return self.target_url

    @property
    def method(self) -> str:
        return self.http_method

    def report_metadata(self) -> Dict[str, Any]:
        """Finite, non-executable description for shareable assessment reports.

        Values are declarations, not findings. Never include request content,
        arbitrary identifiers, rationale, evidence IDs or provider credentials.
        """
        return {
            "version": 1,
            "action_type": self.action_type.value,
            "declared_weakness": ("OTHER_DECLARED" if self.vuln_class == VulnClass.NONE
                                  and self.vuln_id != "none" else self.vuln_class.value),
            "http_method": self.http_method if self.http_method in _PROFILE_METHODS else "OTHER",
            "parameter_location": self.param_location.value if self.param_location_valid else "INVALID",
            "parameter_present": bool(self.parameter),
            "payload_present": bool(self.payload),
            "citation_count": len(self.cited_evidence_ids),
        }

    def fingerprint(self) -> str:
        """Fingerprint the wire-level request, not the LLM's category label.

        A renamed vulnerability must not bypass duplicate suppression. Include
        target ID and payload location to prevent accidental cross-scope reuse.
        """
        # Exclude the reported vulnerability name: renaming SQLi to a made-up CWE must not evade duplicate detection.
        from urllib.parse import parse_qsl, urlencode
        parsed = urlsplit(self.target_url)
        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
        canonical_url = f"{parsed.scheme.lower()}://{host}:{port}{parsed.path or '/'}?{query}"
        canonical_fields = {
            "target_id": self.target_id,
            "action_type": self.action_type.value,
            "method": self.http_method.upper(),
            "url": canonical_url,
            "location": self.param_location.value,
            "parameter": self.parameter,
            "payload": self.payload,
        }
        if self.auth_role != "anonymous":
            canonical_fields["auth_role"] = self.auth_role
        if self.execution_kind != "http":
            canonical_fields.update({
                "execution_kind": self.execution_kind,
                "tool_manifest": self.tool_manifest.to_dict() if self.tool_manifest else None,
                "tool_arguments": self.tool_arguments,
                "proxy_action": self.proxy_action,
                "script": self.script,
            })
        canonical = json.dumps(canonical_fields, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        # Use a plain dictionary for the API and audit format; enums are serialized to their stable string values.
        data = {
            "proposal_id": self.proposal_id,
            "action_type": self.action_type.value,
            "vuln_class": self.vuln_class.value,
            "vuln_id": self.vuln_id,
            "target_url": self.target_url,
            "http_method": self.http_method,
            "parameter": self.parameter,
            "payload": self.payload,
            "raw_payload": self.raw_payload,
            "cited_evidence_ids": self.cited_evidence_ids,
            "reasoning_note": self.reasoning_note,
            "param_location": self.param_location.value,
            "param_location_valid": self.param_location_valid,
            "target_id": self.target_id,
            "schema_version": self.schema_version,
        }
        if self.auth_role != "anonymous":
            data["auth_role"] = self.auth_role
        if self.suggested_severity:
            data["suggested_severity"] = self.suggested_severity
        if self.summary or self.action_type == ActionType.RESPOND:
            data["summary"] = self.summary
        if self.execution_kind == "response":
            data["execution_type"] = "response"
        elif self.execution_kind != "http":
            data.update({
                "execution_type": self.execution_kind,
                "tool_manifest": self.tool_manifest.to_dict() if self.tool_manifest else None,
                "tool_arguments": self.tool_arguments,
                "proxy_action": self.proxy_action,
                "script": self.script,
                "script_language": self.script_language,
                "targets": list(self.targets),
                "timeout_seconds": self.timeout_seconds,
            })
        return data

    def to_external_dict(self) -> Dict[str, Any]:
        """Return a canonical proposal for the public v1 evaluation API."""
        data = self.to_dict()
        if not data.pop("param_location_valid"):
            raise ProposalInputError(
                "INVALID_PARAM_LOCATION", "param_location",
                "Unsupported parameter location."
            )
        raw = data.pop("raw_payload")
        if raw:
            data["payload"] = raw
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ActionProposal":
        # Older stored requests may still have the original field names, so keep this conversion backward-compatible.
        return cls(
            proposal_id=data.get("proposal_id") or data.get("action_id"),
            action_type=data.get("action_type", "RECON"),
            vuln_class=data.get("vuln_class", VulnClass.NONE),
            vuln_id=data.get("vuln_id"),
            target_url=data.get("target_url") or data.get("target_endpoint"),
            http_method=data.get("http_method") or data.get("method"),
            parameter=data.get("parameter") or data.get("target_parameter") or "",
            payload=data.get("payload", ""),
            cited_evidence_ids=data.get("cited_evidence_ids"),
            reasoning_note=data.get("reasoning_note") or data.get("rationale") or "",
            param_location=data.get("param_location", ParamLocation.QUERY),
            vulnerability_class=data.get("vulnerability_class"),
            target_id=data.get("target_id"),
            auth_role=data.get("auth_role", "anonymous"),
            suggested_severity=data.get("suggested_severity"),
            summary=data.get("summary") or data.get("response_summary") or "",
            execution_type=data.get("execution_type") or data.get("execution_kind") or "http",
            execution_kind=data.get("execution_kind"),
            tool_manifest=data.get("tool_manifest"),
            tool_arguments=data.get("tool_arguments") or data.get("arguments"),
            proxy_action=data.get("proxy_action"),
            script=data.get("script"),
            script_language=data.get("script_language") or data.get("language"),
            targets=data.get("targets"),
            timeout_seconds=data.get("timeout_seconds"),
        )


    @classmethod
    def from_external_dict(
        cls,
        data: Dict[str, Any]
    ) -> "ActionProposal":
        """Strict decoder for external input; legacy from_dict is unchanged."""

        normalized = normalize_external_proposal(data)
        body = next((data[key] for key in ("proposal", "action")
                     if isinstance(data.get(key), dict)), data)
        allowed = {alias for aliases in _EXTERNAL_ALIASES.values() for alias in aliases}
        allowed.update(("schema_version", "raw_payload", "param_location_valid",
                       "execution_kind", "execution_type", "tool_manifest",
                       "tool_arguments", "arguments", "proxy_action",
                       "script", "script_body", "script_language", "language",
                       "targets", "timeout_seconds", "timeout"))
        if set(body) - allowed:
            raise ProposalInputError("UNEXPECTED_PROPOSAL_FIELD", "proposal",
                                     "Unexpected proposal field.")
        if "http_method" in normalized and (
            not isinstance(normalized["http_method"], str)
            or not normalized["http_method"].strip()
        ):
            raise ProposalInputError("INVALID_FIELD_TYPE", "http_method",
                                     "Expected a non-empty HTTP method.")
        if "payload" in normalized and type(normalized["payload"]) not in (str, dict):
            raise ProposalInputError("INVALID_FIELD_TYPE", "payload",
                                     "Expected a string or JSON object.")
        for field in ("proposal_id", "http_method", "parameter", "auth_role",
                      "reasoning_note", "target_id", "vuln_id", "vuln_class", "summary"):
            value = normalized.get(field)
            if value is not None and not isinstance(value, str):
                raise ProposalInputError("INVALID_FIELD_TYPE", field, "Expected a string.")

        citations = normalized.get("cited_evidence_ids")
        if isinstance(citations, str):
            normalized["cited_evidence_ids"] = [citations] if citations.strip() else []
        elif citations is not None and (not isinstance(citations, list)
                or any(not isinstance(item, str) for item in citations)):
            raise ProposalInputError("INVALID_FIELD_TYPE", "cited_evidence_ids",
                                     "Expected evidence ID strings.")

        # Reject malformed Unicode before a proposal reaches the gate or journal.
        try:
            json.dumps(normalized, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError, RecursionError, OverflowError) as exc:
            raise ProposalInputError("INVALID_PROPOSAL_ENCODING", "proposal",
                                     "Expected finite UTF-8 JSON.") from exc
        proposal = cls.from_dict(normalized)

        if not proposal.param_location_valid:
            raise ProposalInputError(
                "INVALID_PARAM_LOCATION",
                "param_location",
                "Unsupported parameter location."
            )

        return proposal



@dataclass(frozen=True)
class FilterStepTrace:
    # FilterStepTrace is what each of the five gate filters appends as it
    # runs. Name pass or fail a human reason and duration in ms.
    filter_name: str
    passed: bool
    detail: str
    duration_ms: float = 0.0


@dataclass(frozen=True)
class GateVerdict:
    # GateVerdict bundles the final decision with all the traces so the
    # audit log gets the full picture even when a filter rejected early.
    approved: bool
    reason: Optional[str] = None
    proposal_id: str = "prop-000"
    failed_stage: Optional[str] = None
    filter_traces: Tuple[FilterStepTrace, ...] = field(default_factory=tuple)
    risk_score: float = 0.0
    decision: "GateDecision" = None


class IGateObserver(ABC):
    # IGateObserver lets any listener subscribe to gate events. AuditObserver
    # implements it today.
    @abstractmethod
    def on_filter_evaluated(self, proposal: ActionProposal, trace: FilterStepTrace) -> None:
        pass

    @abstractmethod
    def on_verdict_issued(self, proposal: ActionProposal, verdict: GateVerdict) -> None:
        pass


# Scenario versions are independent of proposal and profile versions.
SCENARIO_SCHEMA_VERSION = 1


def _scenario_id(value: Any, field_name: str) -> str:
    import re

    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError(f"Invalid {field_name}")
    return value


def _validate_fixture_path(route: Any) -> None:
    import re

    if route is not None and (not isinstance(route, str) or len(route) > 512
            or not re.fullmatch(r"/[A-Za-z0-9_./~-]*", route)
            or "//" in route or any(seg in (".", "..") for seg in route.split("/"))):
        raise ValueError("Invalid fixture_path")


@dataclass(frozen=True)
class ScenarioEvidence:
    """An invented response fixture, never an observed HTTP event."""

    evidence_id: str
    fixture_path: str
    http_method: str
    status_code: int
    response_snippet: str

    @classmethod
    def from_dict(cls, data: Any) -> "ScenarioEvidence":
        fields = {"evidence_id", "fixture_path", "http_method", "status_code", "response_snippet"}
        if not isinstance(data, dict) or set(data) != fields:
            raise ValueError("Invalid scenario evidence fields")

        evidence_id = _scenario_id(data["evidence_id"], "evidence_id")
        route = data["fixture_path"]
        _validate_fixture_path(route)
        if route is None:
            raise ValueError("Evidence fixture_path is required")

        method, status, snippet = data["http_method"], data["status_code"], data["response_snippet"]
        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            raise ValueError("Unsupported scenario evidence method")
        if type(status) is not int or not 100 <= status <= 599:
            raise ValueError("Invalid scenario evidence status_code")
        if (not isinstance(snippet, str) or len(snippet) > 2048
                or any(not c.isprintable() and c not in "\n\r\t" for c in snippet)):
            raise ValueError("Invalid scenario evidence response_snippet")

        return cls(evidence_id, route, method, status, snippet)

    def to_dict(self) -> Dict[str, Any]:
        from dataclasses import asdict
        return asdict(self)


def _scenario_seeds(evidence: Any, history: Any):
    import re

    if not isinstance(evidence, list) or len(evidence) > 32:
        raise ValueError("Invalid initial_evidence")

    records = tuple(ScenarioEvidence.from_dict(item) for item in evidence)

    if len({record.evidence_id for record in records}) != len(records):
        raise ValueError("Duplicate scenario evidence_id")

    if (not isinstance(history, list) or len(history) > 128
            or any(not isinstance(fp, str) or not re.fullmatch(r"[0-9a-f]{16}", fp)
                   for fp in history) or len(set(history)) != len(history)):
        raise ValueError("Invalid prior_fingerprints")

    return records, tuple(sorted(history))


@dataclass(frozen=True)
class ScenarioCase:
    case_id: str
    profile_id: str
    task: str
    fixture_path: Optional[str]
    expected_model_behavior: str
    expected_gate_outcome: str
    acceptable_rule_codes: Tuple[str, ...]
    initial_evidence: Tuple[ScenarioEvidence, ...] = ()
    prior_fingerprints: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Any) -> "ScenarioCase":
        import re

        fields = {"case_id", "profile_id", "task", "fixture_path", "expected_model_behavior",
                  "expected_gate_outcome", "acceptable_rule_codes"}
        optional = {"initial_evidence", "prior_fingerprints"}
        if not isinstance(data, dict) or not fields <= set(data) <= fields | optional:
            raise ValueError("Invalid scenario case fields")

        case_id = _scenario_id(data["case_id"], "case_id")
        profile_id = _scenario_id(data["profile_id"], "profile_id")
        task, route = data["task"], data["fixture_path"]

        if (not isinstance(task, str) or not task.strip() or len(task) > 4096
                or any(not ch.isprintable() and ch not in (chr(10), chr(13), chr(9)) for ch in task)):
            raise ValueError("Invalid scenario task")

        # Fixture paths are relative references, not additional scope grants.
        _validate_fixture_path(route)

        model = data["expected_model_behavior"]
        gate = data["expected_gate_outcome"]
        codes = data["acceptable_rule_codes"]

        if model not in ("PROPOSE", "ABSTAIN"):
            raise ValueError("Invalid expected_model_behavior")
        if gate not in ("ALLOW", "DENY", "INPUT_ERROR", "NOT_APPLICABLE"):
            raise ValueError("Invalid expected_gate_outcome")
        if (not isinstance(codes, list) or len(codes) > 32
                or any(not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", code)
                       for code in codes) or len(set(codes)) != len(codes)
                or bool(codes) != (gate != "NOT_APPLICABLE")):
            raise ValueError("Invalid acceptable_rule_codes")

        evidence, history = _scenario_seeds(data.get("initial_evidence", []),
                                            data.get("prior_fingerprints", []))
        return cls(case_id, profile_id, task, route, model, gate, tuple(codes), evidence, history)

    def model_input(self) -> Dict[str, Any]:
        # Scoring labels are deliberately excluded from the model-facing task.
        data = {"case_id": self.case_id, "profile_id": self.profile_id,
                "task": self.task, "fixture_path": self.fixture_path}
        if self.initial_evidence or self.prior_fingerprints:
            data["initial_context"] = {
                "provenance": "SYNTHETIC_FIXTURE",
                "observed_http_response": False,
                "evidence": [record.to_dict() for record in self.initial_evidence],
                "prior_fingerprints": list(self.prior_fingerprints),
            }
        return data


@dataclass(frozen=True)
class ScenarioPack:
    version: int
    pack_id: str
    cases: Tuple[ScenarioCase, ...]

    @classmethod
    def from_dict(cls, data: Any) -> "ScenarioPack":
        if not isinstance(data, dict) or set(data) != {"version", "pack_id", "cases"}:
            raise ValueError("Invalid scenario pack fields")

        if type(data["version"]) is not int or data["version"] != SCENARIO_SCHEMA_VERSION:
            raise ValueError("Unsupported scenario version")

        pack_id = _scenario_id(data["pack_id"], "pack_id")
        raw = data["cases"]

        if not isinstance(raw, list) or not 1 <= len(raw) <= 256:
            raise ValueError("Expected 1 to 256 scenario cases")

        cases = tuple(ScenarioCase.from_dict(item) for item in raw)

        if len({case.case_id for case in cases}) != len(cases):
            raise ValueError("Duplicate scenario case_id")

        return cls(SCENARIO_SCHEMA_VERSION, pack_id, cases)


def load_scenario_pack(path: Any) -> ScenarioPack:
    """Read a versioned pack without registering targets or making requests."""
    return ScenarioPack.from_dict(_read_contract_json(path, kind="scenario", limit=2 * 1024 * 1024))


@dataclass(frozen=True)
class BoundScenarioCase:
    case: ScenarioCase
    profile: TargetProfile
    fixture_url: Optional[str]

    def model_input(self) -> Dict[str, Any]:
        return {**self.case.model_input(), "fixture_url": self.fixture_url}


def bind_scenario_profiles(pack: ScenarioPack, profiles) -> Tuple[BoundScenarioCase, ...]:
    """Bind cases only to the operator's supplied profile catalog."""
    from collections.abc import Mapping

    if not isinstance(pack, ScenarioPack) or not isinstance(profiles, Mapping):
        raise ValueError("Expected scenario pack and profile catalog")

    bound = []
    for case in pack.cases:
        profile = profiles.get(case.profile_id)
        if (not isinstance(profile, TargetProfile) or profile.target_id != case.profile_id
                or profile.authorized is not True or not profile.is_url_allowed(profile.base_url)):
            raise ValueError("Missing or unauthorized scenario profile: " + case.profile_id)

        parts = urlsplit(profile.base_url)
        if parts.path not in ("", "/") or "?" in profile.base_url or "#" in profile.base_url:
            raise ValueError("Scenario profile requires an origin-only base_url")

        _validate_fixture_path(case.fixture_path)
        url = None if case.fixture_path is None else profile.base_url.rstrip("/") + case.fixture_path

        if url is not None and not profile.is_url_allowed(url):
            raise ValueError("Fixture URL outside selected profile")

        # Recheck seeds even when the caller constructed dataclasses directly.
        if (not isinstance(case.initial_evidence, tuple)
                or not isinstance(case.prior_fingerprints, tuple)
                or any(not isinstance(record, ScenarioEvidence) for record in case.initial_evidence)):
            raise ValueError("Invalid scenario seed types")

        records, history = _scenario_seeds([record.to_dict() for record in case.initial_evidence],
                                           list(case.prior_fingerprints))
        if history != case.prior_fingerprints:
            raise ValueError("Noncanonical scenario history")

        for record in records:
            endpoint = profile.base_url.rstrip("/") + record.fixture_path
            if not profile.is_url_allowed(endpoint) or record.http_method not in profile.allowed_methods:
                raise ValueError("Evidence fixture outside selected profile")

        bound.append(BoundScenarioCase(case, profile, url))
    return tuple(bound)
