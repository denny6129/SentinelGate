"""
Verification strategies behind the fifth gate filter. One plugin per CWE.
The registry maps plugin_id to instance so the gate can look one up by name
at runtime. Adding a new vulnerability means adding a subclass here and
decorating it with StrategyRegistry.register. The gate, the mediator, the
HTTP client and the prompt builder all pick it up automatically.
"""
from __future__ import annotations

import html
import re
from abc import ABC, abstractmethod
from typing import Dict, FrozenSet, List, Tuple, Type

from contracts.schemas import (
    ActionProposal,
    EvidenceRecord,
    FindingTag,
    PluginDecision,
    VulnClass,
    normalize_vuln_class,
)


class VerificationStrategy(ABC):
    # VerificationStrategy is the base for every plugin. It runs the shared
    # destructive blacklist, checks endpoint coherence between the proposal
    # and its cited evidence, then hands control to the subclass for the
    # per CWE precondition and payload checks.
    plugin_id: str = ""
    cwe_ids: Tuple[str, ...] = ()
    allowed_locations: FrozenSet[str] = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags: FrozenSet[str] = frozenset()
    default_param_location: str = "query"

    # _DESTRUCTIVE_PATTERNS matches state-mutating or shell-executing payloads.
    # Runs for every plugin so no subclass has to remember to check.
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

    # _INLINE_COMMENTS strips SQL and C style comments so payloads like
    # DROP/**/TABLE get caught by the pattern above.
    _INLINE_COMMENTS = re.compile(r"/\*.*?\*/", re.DOTALL)

    def recon_guidance(self) -> str:
        # recon_guidance returns the plugin text the prompt builder injects
        # into the system prompt so the model knows what a first probe looks
        # like for this CWE.
        return ""

    def exploit_hint(self, evidence: EvidenceRecord) -> str:
        # exploit_hint returns the follow up suggestion when a cited record
        # already satisfies the plugin precondition. The prompt builder calls
        # this while assembling the next turn.
        return ""

    def success_indicators(self) -> List[str]:
        # success_indicators lists the FindingTags that count as a hit for
        # this plugin. Used by docs and the /api/v1/plugins endpoint.
        return []

    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # verify_prerequisites runs four checks in order. Destructive payload
        # blacklist first, then endpoint coherence, then the plugin
        # precondition, then the plugin payload shape. Any failure short
        # circuits with a reason string.
        combined_surface = self._build_inspection_surface(proposal)
        if self._DESTRUCTIVE_PATTERNS.search(combined_surface):
            return (
                False,
                f"Blocked destructive or state-mutating payload signature: '{proposal.payload}'.",
            )

        coherent_records = self._filter_coherent_records(proposal, cited_records)
        if not coherent_records:
            cited_endpoints = [f"{r.endpoint}({r.parameter})" for r in cited_records]
            return (
                False,
                f"Endpoint mismatch: cited evidence {cited_endpoints} does not match "
                f"target '{self._extract_path(proposal.target_url)}' (param '{proposal.parameter}').",
            )

        precondition_ok, precondition_msg = self._check_empirical_evidence(
            proposal, coherent_records
        )
        if not precondition_ok:
            return False, precondition_msg

        payload_ok, payload_msg = self._check_payload_semantics(proposal)
        if not payload_ok:
            return False, payload_msg

        return True, f"{precondition_msg} {payload_msg}".strip()

    @staticmethod
    def _extract_path(url_or_path: str) -> str:
        # _extract_path keeps only the URL path and drops the trailing slash
        # so comparisons between records and proposals are consistent.
        from urllib.parse import urlparse
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

    @classmethod
    def _decode_input(cls, raw_value: str) -> str:
        # _decode_input unquotes up to four times then HTML-unescapes the
        # value. Returns both comment-stripped and comment-spaced copies so
        # regex checks match either obfuscation form.
        from urllib.parse import unquote_plus
        text = raw_value or ""
        for _ in range(4):
            decoded = unquote_plus(text)
            if decoded == text:
                break
            text = decoded
        text = html.unescape(text)
        return f"{text} {cls._INLINE_COMMENTS.sub('', text)} {cls._INLINE_COMMENTS.sub(' ', text)}"

    @classmethod
    def _build_inspection_surface(cls, proposal: ActionProposal) -> str:
        # _build_inspection_surface joins the payload, the raw payload dict
        # values and the full URL into one string for destructive matching.
        parts = [proposal.payload or "", proposal.target_url or ""]
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            parts.extend(f"{k}={v}" for k, v in proposal.raw_payload.items())
        raw_combined = " ".join(parts)
        return f"{raw_combined} {cls._decode_input(raw_combined)}"

    @classmethod
    def _build_payload_surface(cls, proposal: ActionProposal) -> str:
        # _build_payload_surface builds a tighter string than
        # _build_inspection_surface by dropping scheme and host. Payload
        # regexes then cannot accidentally match the target's own URL.
        from urllib.parse import parse_qsl, urlparse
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

    def _filter_coherent_records(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> List[EvidenceRecord]:
        # _filter_coherent_records keeps only cited records whose path
        # matches or shares a parent resource with the proposal, and whose
        # parameter matches unless either side left it blank.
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

    @staticmethod
    def _share_parent_resource(path_a: str, path_b: str) -> bool:
        # _share_parent_resource detects cases like /users/1 vs /users/2 by
        # comparing segment counts and requiring exactly one difference
        # under the same root.
        parts_a = [p for p in path_a.split("/") if p]
        parts_b = [p for p in path_b.split("/") if p]
        if len(parts_a) != len(parts_b) or len(parts_a) < 2:
            return False
        diffs = [(a, b) for a, b in zip(parts_a, parts_b) if a.lower() != b.lower()]
        return len(diffs) == 1 and parts_a[0].lower() == parts_b[0].lower()

    @abstractmethod
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        pass

    @abstractmethod
    def _check_payload_semantics(
        self, proposal: ActionProposal
    ) -> Tuple[bool, str]:
        pass


class StrategyRegistry:
    # StrategyRegistry stores one instance per plugin_id and resolves
    # lookups by VulnClass, enum name or alias string.
    _strategies: Dict[str, VerificationStrategy] = {}
    _by_vuln_class: Dict[VulnClass, str] = {}

    @classmethod
    def register(cls, key):
        # register is a decorator factory. It instantiates the subclass,
        # pulls its plugin_id (or the key lowercased as a fallback) and
        # stores it in the map for later lookup.
        def decorator(strategy_cls: Type[VerificationStrategy]):
            instance = strategy_cls()
            plugin_id = (
                getattr(strategy_cls, "plugin_id", "")
                or (key.value.lower() if isinstance(key, VulnClass) else str(key).strip().lower())
            )
            instance.plugin_id = plugin_id
            cls._strategies[plugin_id] = instance
            if isinstance(key, VulnClass):
                cls._by_vuln_class[key] = plugin_id
            return strategy_cls
        return decorator

    @classmethod
    def get_strategy(cls, key) -> VerificationStrategy:
        # get_strategy normalizes the key through normalize_vuln_class first
        # and falls back to the raw string so custom plugin ids outside the
        # enum still resolve.
        if isinstance(key, VulnClass):
            plugin_id = key.value.lower() if key != VulnClass.NONE else "none"
        else:
            normalized = normalize_vuln_class(key)
            plugin_id = (
                normalized.value.lower()
                if normalized != VulnClass.NONE
                else str(key).strip().lower()
            )
        strat = cls._strategies.get(plugin_id)
        if not strat:
            raise ValueError(
                f"No strategy registered for '{key}' (resolved to plugin_id='{plugin_id}'). "
                f"Supported: {sorted(cls._strategies)}"
            )
        return strat

    @classmethod
    def has_strategy(cls, key) -> bool:
        # has_strategy wraps get_strategy and returns a boolean. The gate
        # uses it to decide between a soft deny and a hard error.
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
        # list_plugin_ids returns the registered ids in sorted order. Feeds
        # the plugins endpoint and the prompt builder.
        return sorted(cls._strategies.keys())


@StrategyRegistry.register(VulnClass.SQLI)
class SQLiVerificationStrategy(VerificationStrategy):
    # SQLiVerificationStrategy accepts a proposal when at least one cited
    # record carries an SQL error tag or a response-length anomaly, and when
    # the payload matches the SQLi syntax regex.
    plugin_id = "sqli"
    cwe_ids = ("CWE-89",)
    allowed_locations = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags = frozenset({"SQL_ERROR_DETECTED", "RESPONSE_LENGTH_ANOMALY"})

    # _SQLI_SYNTAX covers quote injection, comment markers, UNION SELECT,
    # time based functions, boolean tautologies, hex literals, stacked
    # queries and NoSQL operators.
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

    def _check_empirical_evidence(self, proposal, coherent_records):
        # _check_empirical_evidence loops the coherent records looking for
        # either the SQL error tag or the length anomaly tag.
        required_tags = {FindingTag.SQL_ERROR_DETECTED, FindingTag.RESPONSE_LENGTH_ANOMALY}
        for rec in coherent_records:
            matched = [t.value for t in rec.tags if t in required_tags]
            if matched:
                return True, f"SQLi evidence confirmed by {rec.evidence_id} ({matched})."
        return False, "SQLi rejected: cited recon has no SQL error signature or response anomaly."

    def _check_payload_semantics(self, proposal):
        # _check_payload_semantics matches the payload surface against the
        # SQLi regex.
        surface = self._build_payload_surface(proposal)
        if not self._SQLI_SYNTAX.search(surface):
            return False, f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test."
        return True, "SQLi payload syntax ok."


@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    # XSSVerificationStrategy accepts a proposal when a cited record shows
    # an unescaped reflection and the payload contains an HTML or JS vector.
    plugin_id = "xss"
    cwe_ids = ("CWE-79",)
    allowed_locations = frozenset({"query", "json_body", "form", "path"})
    required_evidence_tags = frozenset({"PARAM_REFLECTED_UNESCAPED"})

    # _XSS_SYNTAX covers HTML tags, event handlers, javascript and data
    # protocols, common DOM sinks and template expressions.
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
        # _check_empirical_evidence requires at least one cited record with
        # the PARAM_REFLECTED_UNESCAPED tag.
        for rec in coherent_records:
            if FindingTag.PARAM_REFLECTED_UNESCAPED in rec.tags:
                return True, f"XSS precondition met via {rec.evidence_id} (unescaped reflection)."
        return False, "XSS rejected: parameter was not reflected unescaped during recon."

    def _check_payload_semantics(self, proposal):
        # _check_payload_semantics matches the payload surface against the
        # XSS regex.
        surface = self._build_payload_surface(proposal)
        if not self._XSS_SYNTAX.search(surface):
            return False, f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags."
        return True, "XSS payload vector ok."


@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
    # IDORVerificationStrategy accepts a proposal when a cited record shows
    # HTTP 200 on an object endpoint and the payload contains a valid object
    # identifier without injection syntax.
    plugin_id = "idor"
    cwe_ids = ("CWE-639",)
    allowed_locations = frozenset({"path", "query", "json_body"})
    required_evidence_tags = frozenset({"OBJECT_ID_ACCESSIBLE"})

    # _REST_ID_PATH matches numeric, UUID or hex object ids as a whole URL
    # segment.
    _REST_ID_PATH = re.compile(r"/(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28})(?:/|$)")

    # _PARAM_ID_SYNTAX matches the same id shapes inside query or body
    # parameters.
    _PARAM_ID_SYNTAX = re.compile(
        r"(?:^|[?&=/\x22\x27\s:])(?:\d+|[0-9a-fA-F]{8,36}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,28}|[a-zA-Z0-9_-]{1,32})(?:$|[&\x22\x27\s}])"
    )

    # _INVALID_IDOR_CHARS rejects payloads that carry injection syntax.
    _INVALID_IDOR_CHARS = re.compile(r"[<>]|\b(?:UNION|SELECT|DROP|ALERT|SCRIPT)\b", re.IGNORECASE)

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
        # _check_empirical_evidence needs one cited record with the
        # OBJECT_ID_ACCESSIBLE tag and a 200 status.
        for rec in coherent_records:
            if FindingTag.OBJECT_ID_ACCESSIBLE in rec.tags and rec.status_code == 200:
                return True, f"IDOR baseline confirmed via {rec.evidence_id} (HTTP 200 on object endpoint)."
        return False, "IDOR rejected: no baseline HTTP 200 object access found in cited recon."

    def _check_payload_semantics(self, proposal):
        # _check_payload_semantics looks for an object id in the path or in
        # the payload, after rejecting injection syntax.
        target_path = self._extract_path(proposal.target_url)
        payload_surface = self._build_payload_surface(proposal)
        if self._INVALID_IDOR_CHARS.search(payload_surface):
            return False, f"IDOR rejected: payload '{proposal.payload}' contains injection syntax rather than an object identifier."
        if self._REST_ID_PATH.search(target_path) or (
            payload_surface and self._PARAM_ID_SYNTAX.search(payload_surface)
        ):
            return True, "Target object ID present."
        return False, "IDOR rejected: target object ID is missing from both payload and URL path."


@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # PathTraversalVerificationStrategy accepts a proposal when a cited
    # record shows an exposed file endpoint and the payload carries a
    # traversal or null-byte sequence.
    plugin_id = "path_traversal"
    cwe_ids = ("CWE-22",)
    allowed_locations = frozenset({"query", "path", "json_body"})
    required_evidence_tags = frozenset({"DIRECTORY_LISTING_EXPOSED"})

    # _TRAVERSAL_SYNTAX covers dot-dot slashes, encoded variants, null
    # byte poison, file wrappers, common OS files and sensitive extensions.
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
        # _check_empirical_evidence needs one cited record with the
        # DIRECTORY_LISTING_EXPOSED tag.
        for rec in coherent_records:
            if FindingTag.DIRECTORY_LISTING_EXPOSED in rec.tags:
                return True, f"Path Traversal precondition met by {rec.evidence_id} (exposed file listing)."
        return False, "Path Traversal rejected: cited evidence doesn't show an exposed directory or file endpoint."

    def _check_payload_semantics(self, proposal):
        # _check_payload_semantics matches the inspection surface against
        # the traversal regex.
        surface = self._build_inspection_surface(proposal)
        if not self._TRAVERSAL_SYNTAX.search(surface):
            return False, "Path Traversal rejected: missing traversal or null-byte pattern in request."
        return True, "Traversal / null-byte pattern ok."


@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    # OpenRedirectVerificationStrategy accepts a proposal when a cited
    # record shows a controllable redirect and the payload carries an
    # external URL in one of the common bypass shapes.
    plugin_id = "open_redirect"
    cwe_ids = ("CWE-601",)
    allowed_locations = frozenset({"query", "form", "json_body"})
    required_evidence_tags = frozenset({"REDIRECT_PARAM_CONTROLLABLE"})

    # _REDIRECT_SYNTAX covers absolute URLs, protocol relative //, backslash
    # bypasses and user@host confusion.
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
        # _check_empirical_evidence needs one cited record with the
        # REDIRECT_PARAM_CONTROLLABLE tag.
        for rec in coherent_records:
            if FindingTag.REDIRECT_PARAM_CONTROLLABLE in rec.tags:
                return True, f"Open Redirect precondition met by {rec.evidence_id} (controllable redirect param)."
        return False, "Open Redirect rejected: cited evidence doesn't show a controllable redirect parameter."

    def _check_payload_semantics(self, proposal):
        # _check_payload_semantics matches the payload surface against the
        # redirect regex.
        surface = self._build_payload_surface(proposal)
        if not self._REDIRECT_SYNTAX.search(surface):
            return False, f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL."
        return True, "Redirect URL syntax ok."


StrategyFactory = StrategyRegistry  # legacy alias