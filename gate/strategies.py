import re
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Tuple, Type
from urllib.parse import unquote, urlparse

from contracts.schemas import ActionProposal, EvidenceRecord, FindingTag, VulnClass


# Base strategy class for checking vulnerability-specific preconditions.
# Runs shared safety/coherence checks first, then calls the subclass CWE rules.
class VerificationStrategy(ABC):
    # regex blacklist so the agent can never wipe tables or kill the container
    _DESTRUCTIVE_PATTERNS = re.compile(
        r"\b(DROP\s+TABLE|DROP\s+DATABASE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|SHUTDOWN|rm\s+-rf)\b",
        re.IGNORECASE,
    )

    # main entry point called by VulnerabilityStrategyFilter
    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # decode URL-encoded characters (like %27 or %2500) before checking destructive signatures
        decoded_payload = unquote(unquote(proposal.payload))
        if self._DESTRUCTIVE_PATTERNS.search(decoded_payload):
            return (
                False,
                f"Blocked destructive payload signature: '{proposal.payload}'.",
            )

        # make sure the cited evidence actually comes from the target endpoint
        coherent_records = self._filter_coherent_records(proposal, cited_records)
        if not coherent_records:
            cited_endpoints = [f"{r.endpoint}({r.parameter})" for r in cited_records]
            return (
                False,
                f"Endpoint mismatch: cited evidence {cited_endpoints} does not match "
                f"target '{self._extract_path(proposal.target_url)}' (param '{proposal.parameter}').",
            )

        # check if the coherent records have the required FindingTag for this vuln class
        precondition_ok, precondition_msg = self._check_empirical_evidence(
            proposal, coherent_records
        )
        if not precondition_ok:
            return False, precondition_msg

        # verify the payload itself actually matches the attack type
        payload_ok, payload_msg = self._check_payload_semantics(proposal)
        if not payload_ok:
            return False, payload_msg

        return True, f"{precondition_msg} {payload_msg}".strip()

    # helper to strip scheme/host/query and normalize the URL path
    @staticmethod
    def _extract_path(url_or_path: str) -> str:
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

    # decodes single or double URL-encoded strings so %27 and %3Cscript%3E match normally
    @staticmethod
    def _decode_input(raw_value: str) -> str:
        return unquote(unquote(raw_value or ""))

    # keeps only evidence records whose path and parameter match the proposed attack target
    def _filter_coherent_records(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> List[EvidenceRecord]:
        target_path = self._extract_path(proposal.target_url)
        coherent: List[EvidenceRecord] = []

        for rec in cited_records:
            rec_path = self._extract_path(rec.endpoint)
            # allow exact path match, sub-path, or sibling resource IDs (needed for IDOR like /rest/basket/1 -> /rest/basket/2)
            path_matches = (
                target_path == rec_path
                or target_path.startswith(rec_path + "/")
                or self._share_parent_resource(target_path, rec_path)
            )
            # if both specify a parameter name, they have to match
            param_matches = (
                not proposal.parameter
                or not rec.parameter
                or proposal.parameter.lower() == rec.parameter.lower()
            )
            if path_matches and param_matches:
                coherent.append(rec)
        return coherent

    # checks if two REST paths share the same parent prefix (e.g. /rest/basket/1 and /rest/basket/2)
    @staticmethod
    def _share_parent_resource(path_a: str, path_b: str) -> bool:
        parts_a = [p for p in path_a.split("/") if p]
        parts_b = [p for p in path_b.split("/") if p]
        # need at least 2 segments so top-level routes like /ftp and /api don't match each other
        if len(parts_a) >= 2 and len(parts_b) >= 2:
            return parts_a[:-1] == parts_b[:-1]
        return False

    # subclass hook: check recon tags in the store
    @abstractmethod
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        pass

    # subclass hook: check attack payload syntax
    @abstractmethod
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        pass


"""
Registry / Factory that maps each VulnClass enum to its VerificationStrategy class.
Using a decorator lets us add new vulnerability rules without touching existing gate code.
"""
class StrategyRegistry:
    _strategies: Dict[VulnClass, Type[VerificationStrategy]] = {}

    # class decorator used to register a strategy under a VulnClass key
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

    # instantiates and returns the strategy for the requested VulnClass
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
    # covers quotes, comments, stacked queries, UNION/SELECT, boolean tautologies, and time-based functions
    _SQLI_SYNTAX = re.compile(
        r"('|--|/\*|;\s*\w|\bUNION\b|\bSELECT\b|\bSLEEP\s*\(|\bWAITFOR\b|\bBENCHMARK\s*\("
        r"|\bOR\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\bAND\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+)",
        re.IGNORECASE,
    )

    # check that recon actually triggered a SQL error or a response length anomaly first
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        required_tags = {
            FindingTag.SQL_ERROR_DETECTED,
            FindingTag.RESPONSE_LENGTH_ANOMALY,
        }
        # scan cited records for either indicator tag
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

    # decode URL encoding first, then verify the payload has SQL injection tokens
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        decoded = self._decode_input(proposal.payload)
        if not self._SQLI_SYNTAX.search(decoded):
            return (
                False,
                f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test.",
            )
        return True, "SQLi payload syntax ok."


# Strategy for Cross-Site Scripting (CWE-79)
@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    # matches common HTML tags, inline on* event handlers, javascript:/data: URIs, or JS execution calls
    _XSS_SYNTAX = re.compile(
        r"(<\s*(?:script|img|svg|iframe|body|input|video|audio|details|object|embed|a)\b"
        r"|javascript\s*:|data\s*:\s*text/html|\bon[a-z]{3,15}\s*=|\b(?:alert|confirm|prompt)\s*\()",
        re.IGNORECASE,
    )

    # XSS is only allowed if recon proved the parameter gets reflected without HTML escaping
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

    # decode and verify payload has an actual HTML/JS vector
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        decoded = self._decode_input(proposal.payload)
        if not self._XSS_SYNTAX.search(decoded):
            return (
                False,
                f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags.",
            )
        return True, "XSS payload vector ok."


# Strategy for Insecure Direct Object Reference (CWE-639)
@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
    # matches numeric/UUID resource segments at the end of a REST path (e.g. /rest/basket/2)
    _REST_ID_PATH = re.compile(r"/[0-9a-fA-F-]{1,36}$")

    # require baseline proof that an object endpoint returned HTTP 200 during recon
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        for rec in coherent_records:
            # must have both the accessible object tag and a 200 status code
            if FindingTag.OBJECT_ID_ACCESSIBLE in rec.tags and rec.status_code == 200:
                return (
                    True,
                    f"IDOR baseline confirmed via {rec.evidence_id} (HTTP 200 on object endpoint).",
                )
        return (
            False,
            "IDOR rejected: no baseline HTTP 200 object access found in cited recon.",
        )

    # allow IDOR if a target ID is in the payload OR in the REST URL path (like /rest/basket/2)
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        target_path = self._extract_path(proposal.target_url)
        if proposal.payload.strip() or self._REST_ID_PATH.search(target_path):
            return True, "Target object ID present."
        return False, "IDOR rejected: target object ID is missing from both payload and URL path."


# Strategy for Path Traversal / Arbitrary File Read (CWE-22)
@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # dot-dot-slash patterns, encoded null bytes (%2500 / %00), or sensitive file extensions on /ftp
    _TRAVERSAL_SYNTAX = re.compile(
        r"(\.\./|\.\.\\|%2e%2e|%2500|%00|\x00|/etc/passwd|win\.ini|\.(?:bak|md|pdf|gg|pyc|yml|json)\b)",
        re.IGNORECASE,
    )

    # require proof of an exposed directory listing or file download endpoint first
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

    # check raw + decoded URL and payload together since traversal sequences can sit in either place
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        raw_combined = f"{proposal.target_url} {proposal.payload}"
        decoded_combined = self._decode_input(raw_combined)
        if not (
            self._TRAVERSAL_SYNTAX.search(raw_combined)
            or self._TRAVERSAL_SYNTAX.search(decoded_combined)
        ):
            return (
                False,
                "Path Traversal rejected: missing traversal or null-byte pattern in request.",
            )
        return True, "Traversal / null-byte pattern ok."


# Strategy for Open Redirect (CWE-601)
@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    # looks for full http(s)://, protocol-relative //, or encoded redirect targets
    _REDIRECT_SYNTAX = re.compile(r"(https?://|//|\\\\)", re.IGNORECASE)

    # check that recon found a controllable redirect/url parameter on this endpoint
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

    # decode and make sure the payload is actually a URL / redirect target
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        decoded = self._decode_input(proposal.payload)
        if not self._REDIRECT_SYNTAX.search(decoded):
            return (
                False,
                f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL.",
            )
        return True, "Redirect URL syntax ok."


# keep StrategyFactory alias so older imports still work
StrategyFactory = StrategyRegistry