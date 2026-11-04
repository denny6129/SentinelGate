import re
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Tuple, Type
from urllib.parse import urlparse

from contracts.schemas import ActionProposal, EvidenceRecord, FindingTag, VulnClass


class VerificationStrategy(ABC):
    # Block destructive SQL commands so the agent cannot drop tables mid-run
    _DESTRUCTIVE_PATTERNS = re.compile(
        r"\b(DROP\s+TABLE|DROP\s+DATABASE|DELETE\s+FROM|TRUNCATE\s+TABLE)\b",
        re.IGNORECASE,
    )

    def verify_prerequisites(
        self, proposal: ActionProposal, cited_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # Shared validation steps run before delegating to specific CWE rules:
        # 1) block destructive payloads, 2) verify endpoint match, 3) check recon tags & payload syntax
        if self._DESTRUCTIVE_PATTERNS.search(proposal.payload):
            return False, f"Blocked destructive payload: '{proposal.payload}'."

        target_path = urlparse(proposal.target_url).path.rstrip("/") or "/"
        coherent_records = [
            r for r in cited_records
            if (urlparse(r.endpoint).path.rstrip("/") or "/") == target_path
        ]
        if not coherent_records:
            return (
                False,
                f"Cited evidence does not match target endpoint '{target_path}'.",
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
            raise ValueError(f"No strategy registered for '{vuln_class.value}'.")
        return strategy_cls()


@StrategyRegistry.register(VulnClass.SQLI)
class SQLiVerificationStrategy(VerificationStrategy):
    _SQLI_SYNTAX = re.compile(
        r"('|--|/\*|\bUNION\b|\bSELECT\b|\bOR\b\s+1\s*=\s*1)",
        re.IGNORECASE,
    )

    def _check_empirical_evidence(
        self, proposal: ActionProposal, coherent_records: List[EvidenceRecord]
    ) -> Tuple[bool, str]:
        # SQLi exploit is only justified if prior recon triggered a DB error or response length shift
        required_tags = {
            FindingTag.SQL_ERROR_DETECTED,
            FindingTag.RESPONSE_LENGTH_ANOMALY,
        }
        for rec in coherent_records:
            matched = [t.value for t in rec.tags if t in required_tags]
            if matched:
                return True, f"SQLi evidence confirmed by {rec.evidence_id} ({matched})."
        return False, "SQLi rejected: cited recon has no SQL error or length anomaly."

    def _check_payload_semantics(self, proposal: ActionProposal) -> Tuple[bool, str]:
        if not self._SQLI_SYNTAX.search(proposal.payload):
            return False, f"SQLi rejected: '{proposal.payload}' lacks SQL tokens."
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


StrategyFactory = StrategyRegistry