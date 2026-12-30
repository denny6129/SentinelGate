"""Vulnerability-specific evidence and payload checks registered with the gate."""

import html
import re
from abc import ABC, abstractmethod
from typing import Dict, FrozenSet, List, Tuple, Type
from urllib.parse import unquote_plus, urlparse, parse_qsl

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    ParamLocation,
    VulnClass,
    normalize_vuln_class,
)


STRATEGY_CHECK_FAILED = "Strategy check failed."
STRATEGY_INVALID_RESULT = "Invalid strategy check result."


def _checked_strategy_hook(hook, *args) -> Tuple[bool, str]:
    # Invalid return values must not become approvals via Python truthiness.
    try:
        result = hook(*args)
    except Exception:
        return False, STRATEGY_CHECK_FAILED
    if (type(result) is not tuple or len(result) != 2
            or type(result[0]) is not bool or type(result[1]) is not str
            or not result[1].strip()):
        return False, STRATEGY_INVALID_RESULT
    return result


class VerificationStrategy(ABC):
    # Run the common safety checks before the CWE-specific rules.
    plugin_id: str = ""
    cwe_ids: Tuple[str, ...] = ()
    allowed_locations: FrozenSet[str] = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags: FrozenSet[str] = frozenset()
    default_param_location: str = "query"

    # Patterns for obvious destructive database and shell operations.
    # This is deliberately shared by all strategies. Adding a new weakness type must not skip the baseline policy.
    _DESTRUCTIVE_PATTERNS = re.compile(
        r"(\b(?:DROP|TRUNCATE|ALTER)\s+(?:TABLE|DATABASE|SCHEMA|USER|VIEW|INDEX)\b"
        r"|\bDELETE\s+FROM\b"
        r"|\bINSERT\s+INTO\b"
        r"|\bUPDATE\s+\w+\s+SET\b"
        r"|\bINTO\s+(?:OUTFILE|DUMPFILE)\b"
        r"|\b(?:SHUTDOWN|XP_CMDSHELL|SP_CONFIGURE)\b"
        r"|\b(?:rm\s+-[rf]+|mkfs|dd\s+if=|chmod\s+777|chown\s+)\b"
        r"|\b(?:wget|curl)\s+https?://"
        r"|(?:/bin/sh|/bin/bash|cmd\.exe|powershell(?:\.exe)?)\b)",
        re.IGNORECASE,
    )

    _INLINE_COMMENTS = re.compile(r"/\*.*?\*/", re.DOTALL)

    # These patterns are a second line of defense, not a guarantee of harmlessness.
    # These signatures keep obvious attacks from being presented as harmless reconnaissance.
    # They are heuristics, so the later checks and the sandbox are still necessary.
    _ACTIVE_EXPLOIT_PATTERNS = re.compile(
        r"(\bUNION\s+(?:ALL\s+)?SELECT\b"
        r"|\b(?:OR|AND)\s+['\"]?1['\"]?\s*=\s*['\"]?1\b"
        r"|<\s*script\b|\bon(?:load|error|focus|click|mouseover)\s*="
        r"|\bjavascript\s*:|(?:\.\.[/\\]){2,}"
        r"|\$\s*(?:where|ne|regex)\b"
        r"|;\s*(?:whoami|uname|cat|id)\b)",
        re.IGNORECASE,
    )

    @classmethod
    def is_active_exploit_in_recon(cls, proposal: ActionProposal) -> bool:
        return bool(cls._ACTIVE_EXPLOIT_PATTERNS.search(cls._build_inspection_surface(proposal)))

    @classmethod
    def is_destructive(cls, proposal: ActionProposal) -> bool:
        """Apply the shared destructive-operation policy to any proposal.

        This is intentionally independent from the selected vulnerability
        strategy, so an unknown category or even a RECON proposal cannot
        bypass the baseline safety checks.
        """
        return bool(cls._DESTRUCTIVE_PATTERNS.search(cls._build_inspection_surface(proposal)))

    # Optional hints are used by the reasoning prompt; they do not grant permission to send a request.
    def recon_guidance(self) -> str:
        return ""

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return ""

    def success_indicators(self) -> List[str]:
        return []

    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # Check the cited response first, then the payload shape.
        # Inspect the full request representation first, rather than trusting the declared payload field alone.
        combined_surface = self._build_inspection_surface(proposal)
        if self._DESTRUCTIVE_PATTERNS.search(combined_surface):
            return (
                False,
                f"Blocked destructive or state-mutating payload signature: '{proposal.payload}'.",
            )

        # This check ties the citation to the request being proposed.
        # A real finding on /products does not justify an unrelated probe on /users,
        # even when both records came from the same authorized host.
        coherent_records = self._filter_coherent_records(proposal, cited_records)
        if not coherent_records:
            cited_endpoints = [f"{r.endpoint}({r.parameter})" for r in cited_records]
            return (
                False,
                f"Endpoint mismatch: cited evidence {cited_endpoints} does not match "
                f"target '{self._extract_path(proposal.target_url)}' (param '{proposal.parameter}').",
            )

        # Specialist rules establish that the observed response actually suggests this weakness.
        # For non-destructive VERIFICATION hypothesis checks with coherent prior recorded evidence,
        # allow bounded, non-executable probes even without a pre-existing weakness tag.
        # EXPLOIT proposals remain strictly fail-closed and MUST carry matching observed evidence.
        if proposal.action_type == ActionType.VERIFICATION:
            precondition_ok, precondition_msg = _checked_strategy_hook(
                self._check_empirical_evidence, proposal, coherent_records
            )
            if self.is_active_exploit_in_recon(proposal):
                return False, (
                    f"{precondition_msg} Active exploit syntax requires EXPLOIT with matching observed evidence."
                )
            if not precondition_ok:
                precondition_ok = True
                precondition_msg = (
                    f"Bounded VERIFICATION hypothesis allowed against prior recorded evidence "
                    f"{coherent_records[0].evidence_id} (no pre-existing weakness tag required; "
                    f"strict tag verification remains required for EXPLOIT)."
                )
            payload_ok, payload_msg = _checked_strategy_hook(
                self._check_verification_payload, proposal
            )
            if not payload_ok:
                return False, payload_msg
            return True, f"{precondition_msg} {payload_msg}".strip()

        precondition_ok, precondition_msg = _checked_strategy_hook(
            self._check_empirical_evidence, proposal, coherent_records
        )
        if not precondition_ok:
            return False, precondition_msg

        # After evidence is verified, check the submitted payload shape for this class.
        payload_ok, payload_msg = _checked_strategy_hook(self._check_payload_semantics, proposal)
        if not payload_ok:
            return False, payload_msg

        return True, f"{precondition_msg} {payload_msg}".strip()

    def _check_verification_payload(self, proposal: ActionProposal) -> Tuple[bool, str]:
        """Allow bounded, non-destructive, non-executable VERIFICATION probes.

        Class-specific active/exploit syntax remains restricted strictly to EXPLOIT.
        """
        if self.is_active_exploit_in_recon(proposal):
            return False, (
                "Active exploit syntax is not permitted in VERIFICATION; "
                "use EXPLOIT with matching prior recorded evidence."
            )
        return True, "Bounded non-destructive VERIFICATION probe ok."

    @staticmethod
    def _extract_path(url_or_path: str) -> str:
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

    @classmethod
    def _decode_input(cls, raw_value: str) -> str:
        # Decode nested escaping before checking for unsafe input.
        text = raw_value or ""
        # Inputs can arrive encoded more than once. Decode a bounded number of layers,
        # then inspect both the original and decoded forms rather than relying on one representation.
        for _ in range(4):
            decoded = unquote_plus(text)
            if decoded == text:
                break
            text = decoded

        text = html.unescape(text)
        # Check both comment-stripped and spaced versions, since removing comments can join tokens.
        stripped = cls._INLINE_COMMENTS.sub("", text)
        spaced = cls._INLINE_COMMENTS.sub(" ", text)
        return f"{text} {stripped} {spaced}"

    @classmethod
    def _build_inspection_surface(cls, proposal: ActionProposal) -> str:
        # Unsafe content can be hidden in the URL itself, even when `payload` looks empty.
        parts = [proposal.payload or "", proposal.target_url or ""]
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            parts.extend(f"{k}={v}" for k, v in proposal.raw_payload.items())

        raw_combined = " ".join(parts)
        return f"{raw_combined} {cls._decode_input(raw_combined)}"

    @classmethod
    def _build_payload_surface(cls, proposal: ActionProposal) -> str:
        parsed_url = urlparse(proposal.target_url or "")
        parts = [proposal.payload or ""]

        # Include inline query values for callers that did not move them into the payload field.
        if parsed_url.query:
            parts.append(parsed_url.query)
            for _, qv in parse_qsl(parsed_url.query, keep_blank_values=True):
                parts.append(qv)

        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            parts.extend(str(v) for v in proposal.raw_payload.values())

        raw_combined = " ".join(p for p in parts if p)
        return f"{raw_combined} {cls._decode_input(raw_combined)}".strip()

    def _filter_coherent_records(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> List[EvidenceRecord]:
        # Evidence from unrelated routes should not justify an exploit.
        target_path = self._extract_path(proposal.target_url)
        coherent = []

        # Compare routes by normalized paths and parameter names rather than raw URL text.
        for rec in cited_records:
            rec_path = self._extract_path(rec.endpoint)
            path_matches = (
                target_path == rec_path
                or target_path.startswith(rec_path + "/")
                or rec_path.startswith(target_path + "/")
                or self._share_parent_resource(target_path, rec_path)
            )
            param_matches = (
                not proposal.parameter
                or not rec.parameter
                or proposal.parameter.lower() == rec.parameter.lower()
            )
            if path_matches and param_matches:
                coherent.append(rec)

        return coherent

    @staticmethod
    def _share_parent_resource(path_a: str, path_b: str) -> bool:
        # Treat adjacent object IDs under one route as the same resource family.
        parts_a = [p for p in path_a.split("/") if p]
        parts_b = [p for p in path_b.split("/") if p]

        if len(parts_a) != len(parts_b) or len(parts_a) < 2:
            return False

        # Nearby REST IDs often differ only by the object segment; that still needs explicit evidence.
        diffs = [(a, b) for a, b in zip(parts_a, parts_b) if a.lower() != b.lower()]
        return len(diffs) == 1 and parts_a[0].lower() == parts_b[0].lower()

    @abstractmethod
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        pass

    @abstractmethod
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        pass


def verify_generic_exploit(
    proposal: ActionProposal,
    cited_records: List[EvidenceRecord],
) -> Tuple[bool, str]:
    """Fail-closed compatibility hook for unregistered vulnerability classes.

    Citing a prior response cannot establish that an arbitrary new payload
    is safe, so this must never authorize execution. Register a dedicated
    VerificationStrategy to add a new exploit class.
    """
    return False, (
        f"No verification strategy registered for category '{proposal.vuln_id}'. "
        "Exploit denied (fail-closed). "
        "A recognized weakness label or a matching evidence record alone "
        "is insufficient to authorize an exploit. "
        "Passive findings are descriptive, not execution permission. "
        "Operator review of the missing verification capability is required."
    )


def _validate_strategy_metadata(strategy: VerificationStrategy, plugin_id: str) -> None:
    if type(strategy.plugin_id) is not str or strategy.plugin_id not in {"", plugin_id}:
        raise ValueError("Strategy identifier does not match registration key")
    locations = strategy.allowed_locations
    if (type(locations) is not frozenset or not locations
            or any(type(item) is not str or item not in {p.value for p in ParamLocation}
                   for item in locations)):
        raise ValueError("Invalid strategy allowed locations")
    if (type(strategy.default_param_location) is not str
            or strategy.default_param_location not in locations):
        raise ValueError("Invalid strategy default location")
    tags = strategy.required_evidence_tags
    if (type(tags) is not frozenset
            or any(type(tag) is not str or not tag.strip() or len(tag) > 128 for tag in tags)):
        raise ValueError("Invalid strategy evidence tags")
    references = strategy.cwe_ids
    if (type(references) is not tuple
            or any(type(ref) is not str or not re.fullmatch(r"CWE-[1-9][0-9]*", ref)
                   for ref in references)
            or len(set(references)) != len(references)):
        raise ValueError("Invalid strategy CWE references")
    revision = getattr(strategy, "rule_revision", None)
    if revision is not None and (type(revision) is not str or not revision.strip()):
        raise ValueError("Invalid strategy rule revision")


class StrategyRegistry:
    # Plugins register by identifier; the core gate never needs a CWE switch statement.
    # Every registered identifier points to one validator.
    # Adding a new vulnerability class should not change the gate pipeline or its general safety policy.
    _strategies: Dict[str, VerificationStrategy] = {}

    @classmethod
    def register(cls, key):
        """Register a trusted implementation under one canonical identifier."""
        from gate.taxonomy import classify_weakness

        plugin_id = key.value.lower() if isinstance(key, VulnClass) else key
        if type(plugin_id) is not str or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,127}", plugin_id):
            raise ValueError("Invalid strategy identifier")
        normalized = normalize_vuln_class(plugin_id)
        if (plugin_id in {"none", "na", "n_a", "recon"}
                or (normalized != VulnClass.NONE and plugin_id != normalized.value.lower())):
            raise ValueError("Strategy identifier must be canonical and non-reserved")
        try:
            classification = classify_weakness(plugin_id)
        except ValueError:
            classification = None  # Namespaced custom identifiers need not be taxonomy labels.
        if classification is not None and classification.status == "known" and classification.identifier != plugin_id:
            raise ValueError("Strategy identifier must be canonical")

        def decorator(strategy_cls: Type[VerificationStrategy]):
            if not isinstance(strategy_cls, type) or not issubclass(strategy_cls, VerificationStrategy):
                raise TypeError("Strategy must implement VerificationStrategy")
            if type(strategy_cls.plugin_id) is not str or strategy_cls.plugin_id not in {"", plugin_id}:
                raise ValueError("Strategy identifier does not match registration key")
            if strategy_cls.verify_prerequisites is not VerificationStrategy.verify_prerequisites:
                raise TypeError("Strategy must retain the common verification entry point")
            if plugin_id in cls._strategies:
                raise ValueError("Strategy identifier already registered: " + plugin_id)
            instance = strategy_cls()
            entry = instance.verify_prerequisites
            if (getattr(entry, "__func__", None) is not VerificationStrategy.verify_prerequisites
                    or getattr(entry, "__self__", None) is not instance):
                raise TypeError("Strategy must retain the common verification entry point")
            _validate_strategy_metadata(instance, plugin_id)
            instance.plugin_id = plugin_id
            cls._strategies[plugin_id] = instance
            return strategy_cls
        return decorator

    @classmethod
    def _resolve_plugin_id(cls, key) -> str:
        from gate.taxonomy import classify_weakness

        if isinstance(key, VulnClass):
            raw_key = key.value
        else:
            raw_key = key

        is_cwe_reference = (
            type(raw_key) is str
            and re.fullmatch(r"CWE[ _-]?[0-9]+", raw_key.strip(), re.IGNORECASE)
        )
        if is_cwe_reference:
            classification = None
        else:
            try:
                classification = classify_weakness(raw_key)
            except ValueError:
                classification = None

        if classification is not None and classification.status == "known":
            return classification.identifier

        normalized = normalize_vuln_class(key)
        if normalized != VulnClass.NONE:
            return normalized.value.lower()
        return str(raw_key).strip().lower()

    @classmethod
    def get_strategy(cls, key) -> VerificationStrategy:
        plugin_id = cls._resolve_plugin_id(key)

        # An unknown label never becomes an implicit generic-allow strategy.
        strat = cls._strategies.get(plugin_id)
        if not strat:
            raise ValueError(
                f"No strategy registered for '{key}' (resolved to plugin_id='{plugin_id}'). "
                f"Supported: {sorted(cls._strategies)}"
            )
        return strat

    @classmethod
    def has_strategy(cls, key) -> bool:
        try:
            cls.get_strategy(key)
            return True
        except ValueError:
            return False

    @classmethod
    def list_all(cls) -> Dict[str, VerificationStrategy]:
        return dict(cls._strategies)

    @classmethod
    def list_plugin_ids(cls) -> List[str]:
        return sorted(cls._strategies.keys())


@StrategyRegistry.register(VulnClass.SQLI)
class SQLiVerificationStrategy(VerificationStrategy):
    # SQLi requires an observed error or response anomaly.
    plugin_id = "sqli"
    cwe_ids = ("CWE-89",)
    allowed_locations = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags = frozenset({"SQL_ERROR_DETECTED", "RESPONSE_LENGTH_ANOMALY"})

    # Syntax matching is only a plausibility check. The cited response anomaly is what justifies an SQLi test.
    _SQLI_SYNTAX = re.compile(
        r"('|--|#|/\*|;\s*\w"
        r"|\bUNION\b|\bSELECT\b|\bFROM\b|\bWHERE\b|\bHAVING\b|\bGROUP\s+BY\b|\bORDER\s+BY\b"
        r"|\b(?:SLEEP|PG_SLEEP|WAITFOR\s+DELAY|BENCHMARK|EXTRACTVALUE|UPDATEXML|LOAD_FILE|CHAR|CAST|CONVERT|COALESCE|IFNULL|NULLIF)\s*\("
        r"|\b(?:OR|AND)\b\s+[\x27\x22]?[\w\d]+[\x27\x22]?\s*[=<>!]+\s*[\x27\x22]?[\w\d]+"
        r"|\b(?:OR|AND)\b\s+(?:TRUE|FALSE|1|0)\b"
        r"|\|\||\b0x[0-9a-fA-F]{2,}\b"
        r"|\$(?:gt|gte|ne|lt|lte|nin|in|regex|where|exists)\b)",
        re.IGNORECASE,
    )

    def recon_guidance(self) -> str:
        return "Send benign input to a suspected query parameter and inspect for SQL error signatures or response-length anomalies."

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return (
            f"Cite {evidence.evidence_id} (SQL error on {evidence.endpoint} via '{evidence.parameter}') "
            f"and try an EXPLOIT SQLi payload such as `' OR '1'='1` or `' UNION SELECT NULL--`."
        )

    def success_indicators(self) -> List[str]:
        return ["SQL_ERROR_DETECTED", "RESPONSE_LENGTH_ANOMALY"]

    # Prefer recorded server behavior over the model's interpretation of its own payload.
    def _check_empirical_evidence(self, proposal, coherent_records):
        for rec in coherent_records:
            matched = [
                t.value for t in rec.tags
                if t in {FindingTag.SQL_ERROR_DETECTED, FindingTag.RESPONSE_LENGTH_ANOMALY}
            ]
            if matched:
                return True, f"SQLi evidence confirmed by {rec.evidence_id} ({matched})."
        return False, "SQLi rejected: prior recorded evidence has no SQL error signature or response anomaly."

    def _check_payload_semantics(self, proposal):
        if not self._SQLI_SYNTAX.search(self._build_payload_surface(proposal)):
            return False, f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test."
        return True, "SQLi payload syntax ok."


@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    # An XSS attempt needs evidence of reflection without escaping.
    plugin_id = "xss"
    cwe_ids = ("CWE-79",)
    allowed_locations = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags = frozenset({"PARAM_REFLECTED_UNESCAPED"})

    # A reflection tag alone does not prove executable JavaScript.
    # This validator only checks whether an XSS-shaped follow-up is coherent with the recorded response.
    _XSS_SYNTAX = re.compile(
        r"(<\s*/?\s*(?:script|img|svg|iframe|body|input|video|audio|details|object|embed|a|math|marquee|style|form|button|textarea|select|template|xss|b|i|p|div)\b"
        r"|(?:javascript|vbscript)\s*:|data\s*:\s*text/html"
        r"|\bon[a-z]{3,20}\s*="
        r"|\b(?:alert|confirm|prompt|eval|setTimeout|setInterval|Function|print|console\.log)\s*\("
        r"|\b(?:document\.(?:cookie|domain|write|location|body)|window\.(?:location|name|open)|String\.fromCharCode)\b"
        r"|\{\{.*?\}\}|\$\{.*?\})",
        re.IGNORECASE,
    )

    def recon_guidance(self) -> str:
        return "Probe a reflected parameter with a benign HTML marker and check whether the response echoes it unescaped."

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return (
            f"Cite {evidence.evidence_id} (unescaped reflection on {evidence.endpoint}) and deliver an XSS "
            f"payload such as `<svg onload=alert(1)>`."
        )

    def success_indicators(self) -> List[str]:
        return ["PARAM_REFLECTED_UNESCAPED"]

    def _check_empirical_evidence(self, proposal, coherent_records):
        for rec in coherent_records:
            if FindingTag.PARAM_REFLECTED_UNESCAPED in rec.tags:
                return True, f"XSS precondition met via {rec.evidence_id} (unescaped reflection)."
        return False, "XSS rejected: prior recorded evidence does not show unescaped parameter reflection."

    def _check_payload_semantics(self, proposal):
        if not self._XSS_SYNTAX.search(self._build_payload_surface(proposal)):
            return False, f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags."
        return True, "XSS payload vector ok."


@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
    # Use evidence for an accessible object on a related resource path.
    plugin_id = "idor"
    cwe_ids = ("CWE-639",)
    allowed_locations = frozenset({"path", "query", "json_body"})
    required_evidence_tags = frozenset({"OBJECT_ID_ACCESSIBLE"})

    # Object identifiers can appear in REST paths or parameters; support both common request shapes.
    _REST_ID_PATH = re.compile(
        r"/(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28})(?:/|$)"
    )
    _PARAM_ID_SYNTAX = re.compile(
        r"(?:^|[?&=/\x22\x27\s:])(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28}|[a-zA-Z0-9_-]{1,32})(?:$|[&\x22\x27\s}])"
    )
    _INVALID_IDOR_CHARS = re.compile(
        r"[<>]|\b(?:UNION|SELECT|DROP|ALERT|SCRIPT)\b", re.IGNORECASE
    )

    def recon_guidance(self) -> str:
        return "Request a resource by its ID (numeric or UUID) and check for HTTP 200 with object data."

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return (
            f"Cite {evidence.evidence_id} (HTTP 200 on {evidence.endpoint}) and request a neighboring ID "
            f"to test horizontal access."
        )

    def success_indicators(self) -> List[str]:
        return ["OBJECT_ID_ACCESSIBLE"]

    def _check_empirical_evidence(self, proposal, coherent_records):
        for rec in coherent_records:
            if FindingTag.OBJECT_ID_ACCESSIBLE in rec.tags and rec.status_code == 200:
                return True, f"IDOR baseline confirmed via {rec.evidence_id} (HTTP 200 on object endpoint)."
        return False, "IDOR rejected: no baseline HTTP 200 object access found in prior recorded evidence."

    def _check_payload_semantics(self, proposal):
        target_path = self._extract_path(proposal.target_url)
        payload_surface = self._build_payload_surface(proposal)

        # Prevent an IDOR-labeled proposal from carrying an unrelated injection probe.
        if self._INVALID_IDOR_CHARS.search(payload_surface):
            return False, f"IDOR rejected: payload '{proposal.payload}' contains injection syntax rather than an object identifier."

        if self._REST_ID_PATH.search(target_path) or (
            payload_surface and self._PARAM_ID_SYNTAX.search(payload_surface)
        ):
            return True, "Target object ID present."
        return False, "IDOR rejected: target object ID is missing from both payload and URL path."


@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # File probes rely on a previous exposed-directory finding.
    plugin_id = "path_traversal"
    cwe_ids = ("CWE-22",)
    allowed_locations = frozenset({"query", "path", "json_body"})
    required_evidence_tags = frozenset({"DIRECTORY_LISTING_EXPOSED"})

    # Check several encoded and literal path forms because the model may place its input in different locations.
    _TRAVERSAL_SYNTAX = re.compile(
        r"(\.\./|\.\.\\|\.\.;/|\.\.%2f|\.\.%5c|%2e%2e|%252e|\.\.%c0%af|%2500|%00|\x00|file://|php://filter"
        r"|/etc/(?:passwd|shadow|hosts|issue)|/proc/self/|win\.ini|boot\.ini"
        r"|\.(?:bak|md|pdf|gg|pyc|yml|yaml|json|env|conf|ini|sql|zip|tar|gz|log|kdbx|old|orig|txt|xml|key|pem)\b)",
        re.IGNORECASE,
    )

    def recon_guidance(self) -> str:
        return "Probe file-serving endpoints for backup/config extensions and check for exposed directory listings."

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return (
            f"Cite {evidence.evidence_id} (exposed file endpoint) and deliver a traversal payload "
            f"such as `../../../../etc/passwd` or a null-byte append."
        )

    def success_indicators(self) -> List[str]:
        return ["DIRECTORY_LISTING_EXPOSED"]

    def _check_empirical_evidence(self, proposal, coherent_records):
        for rec in coherent_records:
            if FindingTag.DIRECTORY_LISTING_EXPOSED in rec.tags:
                return True, f"Path Traversal precondition met by {rec.evidence_id} (exposed file listing)."
        return False, "Path Traversal rejected: cited evidence doesn't show an exposed directory or file endpoint."

    def _check_payload_semantics(self, proposal):
        # For path-based requests, the interesting bytes may be part of target_url rather than payload.
        if not self._TRAVERSAL_SYNTAX.search(self._build_inspection_surface(proposal)):
            return False, "Path Traversal rejected: missing traversal or null-byte pattern in request."
        return True, "Traversal / null-byte pattern ok."


@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    # Check redirect control before attempting a redirect payload.
    plugin_id = "open_redirect"
    cwe_ids = ("CWE-601",)
    allowed_locations = frozenset({"query", "form", "json_body"})
    required_evidence_tags = frozenset({"REDIRECT_PARAM_CONTROLLABLE"})

    # A redirect URL is data here. The executor must still refuse to follow a response to another host.
    _REDIRECT_SYNTAX = re.compile(
        r"(https?://|//|\\\\|https?:\\\\|/[\\/]|[\w.-]+@[\w.-]+\.[a-z]{2,})",
        re.IGNORECASE,
    )

    def recon_guidance(self) -> str:
        return "Probe redirect parameters and check for a controllable Location header or redirect response."

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        return (
            f"Cite {evidence.evidence_id} (controllable redirect) and deliver `https://evil.example.com` "
            f"or a protocol-relative `//evil.example.com` payload."
        )

    def success_indicators(self) -> List[str]:
        return ["REDIRECT_PARAM_CONTROLLABLE"]

    def _check_empirical_evidence(self, proposal, coherent_records):
        for rec in coherent_records:
            if FindingTag.REDIRECT_PARAM_CONTROLLABLE in rec.tags:
                return True, f"Open Redirect precondition met by {rec.evidence_id} (controllable redirect param)."
        return False, "Open Redirect rejected: cited evidence doesn't show a controllable redirect parameter."

    def _check_payload_semantics(self, proposal):
        if not self._REDIRECT_SYNTAX.search(self._build_payload_surface(proposal)):
            return False, f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL."
        return True, "Redirect URL syntax ok."


class TaxonomyFamilyVerificationStrategy(VerificationStrategy):
    """Validate a previously observed category without sending an active test."""

    family = ""

    def _check_empirical_evidence(self, proposal, coherent_records):
        target_ids = {record.target_id for record in coherent_records}
        if len(target_ids) != 1 or (
            proposal.target_id is not None and target_ids != {proposal.target_id}
        ):
            return False, "Evidence rejected: citations must belong to one matching target."

        required_tag = f"WEAKNESS_OBSERVED:{self.plugin_id.upper()}"
        for record in coherent_records:
            if required_tag in record.all_tags():
                return True, (
                    f"{self.plugin_id} observation confirmed by "
                    f"{record.evidence_id} on the cited target."
                )
        return False, (
            f"{self.plugin_id} rejected: cited evidence lacks {required_tag}."
        )

    def _check_payload_semantics(self, proposal):
        parsed = urlparse(proposal.target_url or "")
        if (
            proposal.http_method not in {"GET", "HEAD"}
            or proposal.parameter
            or proposal.payload
            or proposal.raw_payload
            or parsed.query
        ):
            return False, (
                "Taxonomy family checks accept only empty GET/HEAD observations; "
                "active inputs require human-led review."
            )
        return True, "Empty GET/HEAD observation is permitted for review."


def _register_taxonomy_family_strategies():
    from gate.taxonomy import describe_capabilities

    legacy_ids = {
        "sqli",
        "xss",
        "idor",
        "path_traversal",
        "open_redirect",
    }
    categories = describe_capabilities(())["categories"]

    for category in categories:
        plugin_id = category["identifier"]
        if plugin_id in legacy_ids:
            continue

        strategy_cls = type(
            "".join(part.title() for part in plugin_id.split("_"))
            + "FamilyVerificationStrategy",
            (TaxonomyFamilyVerificationStrategy,),
            {
                "plugin_id": plugin_id,
                "cwe_ids": tuple(category["cwe_ids"]),
                "required_evidence_tags": frozenset({
                    f"WEAKNESS_OBSERVED:{plugin_id.upper()}",
                }),
                "family": category["family"],
            },
        )
        StrategyRegistry.register(plugin_id)(strategy_cls)


_register_taxonomy_family_strategies()