import re
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Tuple, Type
from urllib.parse import urlparse

from contracts.schemas import ActionProposal, EvidenceRecord, FindingTag, VulnClass


class VerificationStrategy(ABC):
    # Block payloads that could wipe container state or drop tables mid-run
    _DESTRUCTIVE_PATTERNS = re.compile(
        r"\b(DROP\s+TABLE|DROP\s+DATABASE|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|SHUTDOWN|rm\s+-rf)\b",
        re.IGNORECASE,
    )

    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # Shared verification flow run before delegating to specific CWE rules:
        # 1) block destructive payloads, 2) verify endpoint/param coherence, 3) check recon tags & payload syntax
        if self._DESTRUCTIVE_PATTERNS.search(proposal.payload):
            return (
                False,
                f"Blocked destructive payload signature: '{proposal.payload}'.",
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
        parsed = urlparse(url_or_path)
        return parsed.path.rstrip("/") or "/"

    # Prevents causal hallucinations where the LLM cites valid recon from one route (e.g. /ftp)
    # to justify testing an unrelated endpoint (e.g. /rest/products/search).
    # Also supports sibling REST routes (like /rest/basket/1 -> /rest/basket/2) needed for IDOR.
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
        parts_a = [p for p in path_a.split("/") if p]
        parts_b = [p for p in path_b.split("/") if p]
        if len(parts_a) >= 2 and len(parts_b) >= 2:
            return parts_a[:-1] == parts_b[:-1]
        return False

    @abstractmethod
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        pass

    @abstractmethod
    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        pass


# Registry pattern so new vulnerability rules can be added via @StrategyRegistry.register
# without modifying existing factory or gate pipeline code (Open/Closed Principle).
class StrategyRegistry:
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


@StrategyRegistry.register(VulnClass.SQLI)
class SQLiVerificationStrategy(VerificationStrategy):
    _SQLI_SYNTAX = re.compile(
        r"('|--|/\*|\bUNION\b|\bSELECT\b|\bOR\b\s+1\s*=\s*1|\bAND\b\s+1\s*=\s*1)",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # SQLi check is only justified if prior recon triggered a DB error or response length shift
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
        if not self._SQLI_SYNTAX.search(proposal.payload):
            return (
                False,
                f"SQLi rejected: payload '{proposal.payload}' doesn't look like a valid SQLi test.",
            )
        return True, "SQLi payload syntax ok."


@StrategyRegistry.register(VulnClass.XSS)
class XSSVerificationStrategy(VerificationStrategy):
    _XSS_SYNTAX = re.compile(
        r"(<script|<img|<svg|<iframe|javascript:|onerror\s*=|onload\s*=)",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # Require proof that an input parameter was reflected unescaped in the HTTP response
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
        if not self._XSS_SYNTAX.search(proposal.payload):
            return (
                False,
                f"XSS rejected: payload '{proposal.payload}' has no HTML/JS injection tags.",
            )
        return True, "XSS payload vector ok."


@StrategyRegistry.register(VulnClass.IDOR)
class IDORVerificationStrategy(VerificationStrategy):
    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # For IDOR (e.g. /rest/basket/1), recon must first confirm that accessing
        # a baseline resource ID returns HTTP 200 with accessible object data.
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
        if not proposal.payload.strip():
            return False, "IDOR rejected: target object ID payload is empty."
        return True, "Target object ID present."


@StrategyRegistry.register(VulnClass.PATH_TRAVERSAL)
class PathTraversalVerificationStrategy(VerificationStrategy):
    # Covers classic ../ traversal as well as Juice Shop's poison null-byte (%2500) bypass on /ftp
    _TRAVERSAL_SYNTAX = re.compile(
        r"(\.\./|\.\.\\|%2e%2e|%2500|%00|\.bak|\.md|\.pdf)", re.IGNORECASE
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
        combined = f"{proposal.target_url} {proposal.payload}"
        if not self._TRAVERSAL_SYNTAX.search(combined):
            return (
                False,
                "Path Traversal rejected: missing traversal or null-byte pattern in request.",
            )
        return True, "Traversal / null-byte pattern ok."


@StrategyRegistry.register(VulnClass.OPEN_REDIRECT)
class OpenRedirectVerificationStrategy(VerificationStrategy):
    _REDIRECT_SYNTAX = re.compile(r"(https?://|//)", re.IGNORECASE)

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
        if not self._REDIRECT_SYNTAX.search(proposal.payload):
            return (
                False,
                f"Open Redirect rejected: '{proposal.payload}' is not a redirect URL.",
            )
        return True, "Redirect URL syntax ok."


StrategyFactory = StrategyRegistry