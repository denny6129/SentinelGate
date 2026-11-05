import re
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Tuple, Type
from urllib.parse import urlparse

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
        # Step 1: immediately block destructive payloads
        if self._DESTRUCTIVE_PATTERNS.search(proposal.payload):
            return (
                False,
                f"Blocked destructive payload signature: '{proposal.payload}'.",
            )

        # Step 2: filter cited records to make sure they actually belong to the target endpoint.
        # Stops the LLM from citing evidence on /ftp to justify an attack on /rest/products/search.
        coherent_records = self._filter_coherent_records(proposal, cited_records)
        if not coherent_records:
            cited_endpoints = [f"{r.endpoint}({r.parameter})" for r in cited_records]
            return (
                False,
                f"Endpoint mismatch: cited evidence {cited_endpoints} does not match "
                f"target '{self._extract_path(proposal.target_url)}' (param '{proposal.parameter}').",
            )

        # Step 3: check if the coherent records have the required FindingTag for this vuln class
        precondition_ok, precondition_msg = self._check_empirical_evidence(
            proposal, coherent_records
        )
        if not precondition_ok:
            return False, precondition_msg

        # Step 4: verify the payload itself actually matches the attack type
        payload_ok, payload_msg = self._check_payload_semantics(proposal)
        if not payload_ok:
            return False, payload_msg

        return True, f"{precondition_msg} {payload_msg}".strip()

    # helper to strip scheme/host/query and normalize the URL path
    @staticmethod
    def _extract_path(url_or_path: str) -> str:
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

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
    # common SQLi tokens (quotes, comments, UNION/SELECT, boolean tautologies)
    _SQLI_SYNTAX = re.compile(
        r"('|--|/\*|\bUNION\b|\bSELECT\b|\bOR\b\s+1\s*=\s*1|\bAND\b\s+1\s*=\s*1)",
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

    # make sure the payload actually contains SQL injection syntax
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        if not self._SQLI_SYNTAX.search(proposal.payload):
            return (
                False,
                f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test.",
            )
        return True, "SQLi payload syntax ok."


# Strategy for Cross-Site Scripting (CWE-79)
@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    # matches script/img/svg/iframe tags or inline JS event handlers
    _XSS_SYNTAX = re.compile(
        r"(<script|<img|<svg|<iframe|javascript:|onerror\s*=|onload\s*=)",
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

    # verify payload has an actual HTML/JS vector
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        if not self._XSS_SYNTAX.search(proposal.payload):
            return (
                False,
                f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags.",
            )
        return True, "XSS payload vector ok."


# Strategy for Insecure Direct Object Reference (CWE-639)
@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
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

    # make sure a target resource ID was actually provided in the payload
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        if not proposal.payload.strip():
            return False, "IDOR rejected: target object ID payload is empty."
        return True, "Target object ID present."


# Strategy for Path Traversal / Arbitrary File Read (CWE-22)
@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # dot-dot-slash patterns plus Juice Shop's poison null byte (%2500) on /ftp
    _TRAVERSAL_SYNTAX = re.compile(
        r"(\.\./|\.\.\\|%2e%2e|%2500|%00|\.bak|\.md|\.pdf)", re.IGNORECASE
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

    # check URL and payload together since traversal sequences can sit in the URL path
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        combined = f"{proposal.target_url} {proposal.payload}"
        if not self._TRAVERSAL_SYNTAX.search(combined):
            return (
                False,
                "Path Traversal rejected: missing traversal or null-byte pattern in request.",
            )
        return True, "Traversal / null-byte pattern ok."


# Strategy for Open Redirect (CWE-601)
@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    # looks for full http(s):// or protocol-relative // redirect targets
    _REDIRECT_SYNTAX = re.compile(r"(https?://|//)", re.IGNORECASE)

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

    # make sure the payload is actually a URL / redirect target
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        if not self._REDIRECT_SYNTAX.search(proposal.payload):
            return (
                False,
                f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL.",
            )
        return True, "Redirect URL syntax ok."


# keep StrategyFactory alias so older imports still work
StrategyFactory = StrategyRegistry