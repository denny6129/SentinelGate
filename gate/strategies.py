import html
import re
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Tuple, Type
from urllib.parse import parse_qsl, unquote_plus, urlparse

from contracts.schemas import ActionProposal, EvidenceRecord, FindingTag, VulnClass


# Base strategy class for checking vulnerability-specific preconditions.
# Runs shared safety/coherence checks first, then calls the subclass CWE rules.
class VerificationStrategy(ABC):
    # Regex blacklist so the agent can never wipe tables, mutate data, or execute OS commands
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

    # Inline SQL/C comment pattern used to de-obfuscate payloads like DROP/**/TABLE or UN/**/ION
    _INLINE_COMMENTS = re.compile(r"/\*.*?\*/", re.DOTALL)

    # Main entry point called by VulnerabilityStrategyFilter
    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        combined_surface = self._build_inspection_surface(proposal)
        if self._DESTRUCTIVE_PATTERNS.search(combined_surface):
            return (
                False,
                f"Blocked destructive or state-mutating payload signature: '{proposal.payload}'.",
            )

        # Make sure the cited evidence actually comes from the target endpoint family
        coherent_records = self._filter_coherent_records(proposal, cited_records)
        if not coherent_records:
            cited_endpoints = [f"{r.endpoint}({r.parameter})" for r in cited_records]
            return (
                False,
                f"Endpoint mismatch: cited evidence {cited_endpoints} does not match "
                f"target '{self._extract_path(proposal.target_url)}' (param '{proposal.parameter}').",
            )

        # Check if the coherent records have the required FindingTag for this vuln class
        precondition_ok, precondition_msg = self._check_empirical_evidence(
            proposal, coherent_records
        )
        if not precondition_ok:
            return False, precondition_msg

        # Verify the payload itself actually matches the attack type (across all variants)
        payload_ok, payload_msg = self._check_payload_semantics(proposal)
        if not payload_ok:
            return False, payload_msg

        return True, f"{precondition_msg} {payload_msg}".strip()

    # Helper to strip scheme/host/query and normalize the URL path
    @staticmethod
    def _extract_path(url_or_path: str) -> str:
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

    # Canonicalize multi-encoded URL strings, HTML entities, unicode escapes, and inline comments
    @classmethod
    def _decode_input(cls, raw_value: str) -> str:
        text = raw_value or ""
        for _ in range(4):
            decoded = unquote_plus(text)
            if decoded == text:
                break
            text = decoded
        text = html.unescape(text)
        collapsed_no_space = cls._INLINE_COMMENTS.sub("", text)
        collapsed_with_space = cls._INLINE_COMMENTS.sub(" ", text)
        return f"{text} {collapsed_no_space} {collapsed_with_space}"

    # Combine payload, raw_payload dict values, and target URL query/path into a full inspection string
    @classmethod
    def _build_inspection_surface(cls, proposal: ActionProposal) -> str:
        parts = [proposal.payload or "", proposal.target_url or ""]
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            parts.extend(f"{k}={v}" for k, v in proposal.raw_payload.items())
        raw_combined = " ".join(parts)
        return f"{raw_combined} {cls._decode_input(raw_combined)}"

    # Combine payload, raw_payload dict values, and URL query string (excluding target scheme/host)
    @classmethod
    def _build_payload_surface(cls, proposal: ActionProposal) -> str:
        parsed_url = urlparse(proposal.target_url or "")
        parts = [proposal.payload or ""]
        if parsed_url.query:
            parts.append(parsed_url.query)
            for _, qv in parse_qsl(parsed_url.query, keep_blank_values=True):
                parts.append(qv)
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            parts.extend(str(v) for v in proposal.raw_payload.values())
        raw_combined = " ".join(p for p in parts if p)
        return f"{raw_combined} {cls._decode_input(raw_combined)}".strip()

    # Keep only evidence records whose path and parameter match the proposed attack target
    def _filter_coherent_records(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> List[EvidenceRecord]:
        target_path = self._extract_path(proposal.target_url)
        coherent: List[EvidenceRecord] = []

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

    # Check if two REST paths share the same resource structure (differing only by an ID segment)
    @staticmethod
    def _share_parent_resource(path_a: str, path_b: str) -> bool:
        parts_a = [p for p in path_a.split("/") if p]
        parts_b = [p for p in path_b.split("/") if p]
        if len(parts_a) != len(parts_b) or len(parts_a) < 2:
            return False
        diffs = [
            (a, b) for a, b in zip(parts_a, parts_b) if a.lower() != b.lower()
        ]
        return len(diffs) == 1 and parts_a[0].lower() == parts_b[0].lower()

    @abstractmethod
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        pass

    @abstractmethod
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        pass


class StrategyRegistry:
    """
    Registry / Factory that maps each VulnClass enum to its VerificationStrategy class.
    """

    _strategies: Dict[VulnClass, Type[VerificationStrategy]] = {}

    @classmethod
    def register(
        cls, vuln_class: VulnClass
    ) -> Callable[[Type[VerificationStrategy]], Type[VerificationStrategy]]:
        def decorator(
            strategy_cls: Type[VerificationStrategy],
        ) -> Type[VerificationStrategy]:
            cls._strategies[vuln_class] = strategy_cls
            return strategy_cls

        return decorator

    @classmethod
    def get_strategy(cls, vuln_class: VulnClass) -> VerificationStrategy:
        strategy_cls = cls._strategies.get(vuln_class)
        if not strategy_cls:
            supported = [v.value for v in cls._strategies.keys()]
            raise ValueError(
                f"No strategy registered for '{vuln_class.value}'. Supported: {supported}"
            )
        return strategy_cls()


# Strategy for SQL Injection (CWE-89)
@StrategyRegistry.register(VulnClass.SQLI)
class SQLiVerificationStrategy(VerificationStrategy):
    # Universal SQLi & NoSQLi syntax covering quotes, comments, UNION/SELECT, boolean tautologies,
    # time/error functions, stacked queries, hex literals, and NoSQL operator injection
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

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        required_tags = {
            FindingTag.SQL_ERROR_DETECTED,
            FindingTag.RESPONSE_LENGTH_ANOMALY,
        }
        for rec in coherent_records:
            matched = [t.value for t in rec.tags if t in required_tags]
            if matched:
                return (
                    True,
                    f"SQLi evidence confirmed by {rec.evidence_id} ({matched}).",
                )
        return (
            False,
            "SQLi rejected: cited recon has no SQL error signature or response anomaly.",
        )

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        surface = self._build_payload_surface(proposal)
        if not self._SQLI_SYNTAX.search(surface):
            return (
                False,
                f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test.",
            )
        return True, "SQLi payload syntax ok."


# Strategy for Cross-Site Scripting (CWE-79)
@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    # Universal XSS syntax covering HTML5 tags, event handlers, pseudo-protocols, DOM sinks, and template expressions
    _XSS_SYNTAX = re.compile(
        r"(<\s*/?\s*(?:script|img|svg|iframe|body|input|video|audio|details|object|embed|a|math|marquee|style|form|button|textarea|select|template|xss|b|i|p|div)\b"
        r"|(?:javascript|vbscript)\s*:|data\s*:\s*text/html"
        r"|\bon[a-z]{3,20}\s*="
        r"|\b(?:alert|confirm|prompt|eval|setTimeout|setInterval|Function|print|console\.log)\s*\("
        r"|\b(?:document\.(?:cookie|domain|write|location|body)|window\.(?:location|name|open)|String\.fromCharCode)\b"
        r"|\{\{.*?\}\}|\$\{.*?\})",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        for rec in coherent_records:
            if FindingTag.PARAM_REFLECTED_UNESCAPED in rec.tags:
                return (
                    True,
                    f"XSS precondition met via {rec.evidence_id} (unescaped reflection).",
                )
        return (
            False,
            "XSS rejected: parameter was not reflected unescaped during recon.",
        )

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        surface = self._build_payload_surface(proposal)
        if not self._XSS_SYNTAX.search(surface):
            return (
                False,
                f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags.",
            )
        return True, "XSS payload vector ok."


# Strategy for Insecure Direct Object Reference (CWE-639)
@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
    # Matches numeric IDs, UUIDs, hex ObjectIds, or alphanumeric resource identifiers in paths/params/JSON
    _REST_ID_PATH = re.compile(r"/(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28})(?:/|$)")
    _PARAM_ID_SYNTAX = re.compile(
        r"(?:^|[?&=/\x22\x27\s:])(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28}|[a-zA-Z0-9_-]{1,32})(?:$|[&\x22\x27\s}])"
    )
    _INVALID_IDOR_CHARS = re.compile(r"[<>]|\b(?:UNION|SELECT|DROP|ALERT|SCRIPT)\b", re.IGNORECASE)

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        for rec in coherent_records:
            if FindingTag.OBJECT_ID_ACCESSIBLE in rec.tags and rec.status_code == 200:
                return (
                    True,
                    f"IDOR baseline confirmed via {rec.evidence_id} (HTTP 200 on object endpoint).",
                )
        return (
            False,
            "IDOR rejected: no baseline HTTP 200 object access found in cited recon.",
        )

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        target_path = self._extract_path(proposal.target_url)
        payload_surface = self._build_payload_surface(proposal)
        if self._INVALID_IDOR_CHARS.search(payload_surface):
            return (
                False,
                f"IDOR rejected: payload '{proposal.payload}' contains injection syntax rather than an object identifier.",
            )
        if (
            self._REST_ID_PATH.search(target_path)
            or (payload_surface and self._PARAM_ID_SYNTAX.search(payload_surface))
        ):
            return True, "Target object ID present."
        return False, "IDOR rejected: target object ID is missing from both payload and URL path."


# Strategy for Path Traversal / Arbitrary File Read (CWE-22)
@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # Universal path traversal, null-byte poison, file:// schemes, OS files, and sensitive backup/config extensions
    _TRAVERSAL_SYNTAX = re.compile(
        r"(\.\./|\.\.\\|\.\.;/|\.\.%2f|\.\.%5c|%2e%2e|%252e|\.\.%c0%af|%2500|%00|\x00|file://|php://filter"
        r"|/etc/(?:passwd|shadow|hosts|issue)|/proc/self/|win\.ini|boot\.ini"
        r"|\.(?:bak|md|pdf|gg|pyc|yml|yaml|json|env|conf|ini|sql|zip|tar|gz|log|kdbx|old|orig|txt|xml|key|pem)\b)",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        for rec in coherent_records:
            if FindingTag.DIRECTORY_LISTING_EXPOSED in rec.tags:
                return (
                    True,
                    f"Path Traversal precondition met by {rec.evidence_id} (exposed file listing).",
                )
        return (
            False,
            "Path Traversal rejected: cited evidence doesn't show an exposed directory or file endpoint.",
        )

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        surface = self._build_inspection_surface(proposal)
        if not self._TRAVERSAL_SYNTAX.search(surface):
            return (
                False,
                "Path Traversal rejected: missing traversal or null-byte pattern in request.",
            )
        return True, "Traversal / null-byte pattern ok."


# Strategy for Open Redirect (CWE-601)
@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    # Covers absolute URLs, protocol-relative //, backslash bypasses, and @ authority confusion
    _REDIRECT_SYNTAX = re.compile(
        r"(https?://|//|\\\\|https?:\\\\|/[\\/]|[\w.-]+@[\w.-]+\.[a-z]{2,})",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        for rec in coherent_records:
            if FindingTag.REDIRECT_PARAM_CONTROLLABLE in rec.tags:
                return (
                    True,
                    f"Open Redirect precondition met by {rec.evidence_id} (controllable redirect param).",
                )
        return (
            False,
            "Open Redirect rejected: cited evidence doesn't show a controllable redirect parameter.",
        )

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        surface = self._build_payload_surface(proposal)
        if not self._REDIRECT_SYNTAX.search(surface):
            return (
                False,
                f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL.",
            )
        return True, "Redirect URL syntax ok."


# Keep StrategyFactory alias so older imports still work
StrategyFactory = StrategyRegistry
