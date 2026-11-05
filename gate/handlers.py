import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional, Set
from urllib.parse import urlparse

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FilterStepTrace,
    GateVerdict,
    IGateObserver,
    VulnClass,
)


@dataclass
class GatePolicyConfig:
    allowed_schemes: Set[str] = field(default_factory=lambda: {"http", "https"})
    allowed_hosts: Set[str] = field(
        default_factory=lambda: {"localhost", "127.0.0.1", "juice-shop"}
    )
    allowed_ports: Set[int] = field(default_factory=lambda: {3000, 80})
    allowed_methods: Set[str] = field(default_factory=lambda: {"GET", "POST", "PUT"})
    max_payload_length: int = 1024


# Pipe-and-Filter envelope carrying the candidate proposal, read-only store snapshot,
# and per-filter execution traces through the verification chain.
@dataclass
class ValidationEnvelope:
    proposal: ActionProposal
    store_records: List[EvidenceRecord]
    executed_fingerprints: Set[str] = field(default_factory=set)
    traces: List[FilterStepTrace] = field(default_factory=list)
    halted: bool = False
    failed_stage: Optional[str] = None
    failure_reason: str = ""

    def record_pass(self, filter_name: str, detail: str, duration_ms: float) -> FilterStepTrace:
        trace = FilterStepTrace(
            filter_name=filter_name,
            passed=True,
            detail=detail,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        return trace

    def record_failure(self, filter_name: str, reason: str, duration_ms: float) -> FilterStepTrace:
        trace = FilterStepTrace(
            filter_name=filter_name,
            passed=False,
            detail=reason,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        self.halted = True
        self.failed_stage = filter_name
        self.failure_reason = reason
        return trace

    def to_verdict(self) -> GateVerdict:
        if self.halted:
            return GateVerdict(
                proposal_id=self.proposal.proposal_id,
                approved=False,
                failed_stage=self.failed_stage,
                reason=self.failure_reason,
                filter_traces=tuple(self.traces),
            )
        return GateVerdict(
            proposal_id=self.proposal.proposal_id,
            approved=True,
            failed_stage=None,
            reason="All gate checks passed.",
            filter_traces=tuple(self.traces),
        )


# Chain of Responsibility handler: measures filter execution time, notifies any attached
# audit observers, and short-circuits the pipeline as soon as a check fails.
class GateFilterHandler(ABC):
    def __init__(self, successor: Optional["GateFilterHandler"] = None):
        self._successor = successor

    def set_next(self, successor: "GateFilterHandler") -> "GateFilterHandler":
        self._successor = successor
        return successor

    def handle(
        self, envelope: ValidationEnvelope, observers: Optional[List[IGateObserver]] = None
    ) -> GateVerdict:
        start_ns = time.perf_counter_ns()
        passed, message = self._inspect(envelope)
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        filter_name = self.__class__.__name__
        if passed:
            trace = envelope.record_pass(filter_name, message, elapsed_ms)
        else:
            trace = envelope.record_failure(filter_name, message, elapsed_ms)

        if observers:
            for obs in observers:
                obs.on_filter_evaluated(envelope.proposal, trace)

        if envelope.halted or not self._successor:
            return envelope.to_verdict()

        return self._successor.handle(envelope, observers)

    @abstractmethod
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        pass


class SyntacticSanityFilter(GateFilterHandler):
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        method = prop.http_method.upper().strip()

        if method not in self.config.allowed_methods:
            return False, f"HTTP method '{method}' not allowed."

        if len(prop.payload) > self.config.max_payload_length:
            return False, f"Payload too long ({len(prop.payload)} chars)."

        if prop.action_type == ActionType.EXPLOIT and prop.vuln_class == VulnClass.NONE:
            return False, "EXPLOIT proposals must specify a target VulnClass."

        return True, f"Request format valid ({method}, {len(prop.payload)}B)."


# Enforces strict sandbox network boundaries using urllib.parse rather than startswith()
# so host-spoofing URLs (like http://localhost:3000.attacker.com) get caught reliably.
class NetworkScopeBoundaryFilter(GateFilterHandler):
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        parsed = urlparse(envelope.proposal.target_url.strip())

        if parsed.scheme.lower() not in self.config.allowed_schemes:
            return False, f"Disallowed URL scheme '{parsed.scheme}'."

        hostname = (parsed.hostname or "").lower()
        if hostname not in self.config.allowed_hosts:
            return False, f"Host '{hostname}' is out of scope."

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in self.config.allowed_ports:
            return False, f"Port {port} is out of scope."

        return True, f"Target {hostname}:{port}{parsed.path} is in scope."