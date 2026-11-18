"""
Five stage verification gate. Chain of responsibility. Each filter records
a trace and either halts the chain or passes the envelope on. Order runs
cheap to expensive so an invalid or out of scope proposal never reaches
the evidence store.
"""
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
    ParamLocation,
    TargetProfile,
    VulnClass,
)
from gate.strategies import StrategyRegistry


@dataclass
class GatePolicyConfig:
    # GatePolicyConfig holds the limits the scope filter enforces. Allowed
    # hosts, ports, methods, schemes and max payload are read from the active
    # TargetProfile through from_profile.
    allowed_schemes: Set[str] = field(default_factory=lambda: {"http", "https"})
    allowed_hosts: Set[str] = field(
        default_factory=lambda: {"localhost", "127.0.0.1", "juice-shop", "target-app"}
    )
    allowed_ports: Set[int] = field(default_factory=lambda: {3000, 80, 443})
    allowed_methods: Set[str] = field(default_factory=lambda: {"GET", "POST", "PUT", "HEAD"})
    max_payload_length: int = 1024

    @classmethod
    def from_profile(cls, profile: TargetProfile) -> "GatePolicyConfig":
        # from_profile copies every relevant field off the TargetProfile so
        # the gate never sees a hardcoded host or port.
        return cls(
            allowed_schemes=set(profile.allowed_schemes),
            allowed_hosts=set(profile.allowed_hosts),
            allowed_ports=set(profile.allowed_ports),
            allowed_methods=set(profile.allowed_methods),
            max_payload_length=profile.max_payload_length,
        )


@dataclass
class ValidationEnvelope:
    # ValidationEnvelope is what travels between filters. It carries the
    # proposal, the current evidence snapshot, the session fingerprints and
    # an append only list of traces.
    proposal: ActionProposal
    store_records: List[EvidenceRecord]
    executed_fingerprints: Set[str] = field(default_factory=set)
    traces: List[FilterStepTrace] = field(default_factory=list)
    halted: bool = False
    failed_stage: Optional[str] = None
    failure_reason: str = ""

    def record_pass(self, filter_name: str, detail: str, duration_ms: float) -> FilterStepTrace:
        # record_pass appends a passing trace and returns it so the handler
        # can hand it to observers without rebuilding it.
        trace = FilterStepTrace(
            filter_name=filter_name, passed=True, detail=detail,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        return trace

    def record_failure(self, filter_name: str, reason: str, duration_ms: float) -> FilterStepTrace:
        # record_failure appends a failing trace and flips the halt flags so
        # downstream filters stop immediately.
        trace = FilterStepTrace(
            filter_name=filter_name, passed=False, detail=reason,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        self.halted = True
        self.failed_stage = filter_name
        self.failure_reason = reason
        return trace

    def to_verdict(self) -> GateVerdict:
        # to_verdict converts the envelope state into the GateVerdict the
        # mediator consumes. A halted envelope returns a rejection, otherwise
        # an approval with all traces attached.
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


class GateFilterHandler(ABC):
    # GateFilterHandler is the base for every filter. handle times the
    # _inspect call, records the trace, notifies observers, then either
    # short circuits or calls the next handler.
    def __init__(self, successor: Optional["GateFilterHandler"] = None):
        self._successor = successor

    def set_next(self, successor: "GateFilterHandler") -> "GateFilterHandler":
        # set_next links the next handler in the chain and returns it so
        # calls can be chained fluently.
        self._successor = successor
        return successor

    def handle(
        self, envelope: ValidationEnvelope, observers: Optional[List[IGateObserver]] = None
    ) -> GateVerdict:
        # handle is the template method. It times the subclass check, records
        # the trace, notifies observers and then short circuits on failure or
        # continues down the chain.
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
    # SyntacticSanityFilter rejects malformed proposals by checking the HTTP
    # method against the profile whitelist, the payload length against the
    # profile limit and that an EXPLOIT proposal names a vulnerability.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        # _inspect runs three cheap checks in order and returns on the first
        # failure.
        prop = envelope.proposal
        method = prop.http_method.upper().strip()

        if method not in self.config.allowed_methods:
            return False, f"HTTP method '{method}' not allowed (permitted: {sorted(self.config.allowed_methods)})."

        if len(prop.payload) > self.config.max_payload_length:
            return False, f"Payload too long ({len(prop.payload)} chars, max {self.config.max_payload_length})."

        if prop.action_type == ActionType.EXPLOIT and prop.vuln_id == "none":
            return False, "EXPLOIT proposals must specify a target vulnerability (vuln_id / vulnerability_class)."

        return True, f"Request format valid ({method}, {len(prop.payload)}B)."


class NetworkScopeBoundaryFilter(GateFilterHandler):
    # NetworkScopeBoundaryFilter rejects proposals whose target URL falls
    # outside the active profile by comparing scheme, host and port against
    # the policy config.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        # _inspect parses the target URL with urlparse so tricks like
        # localhost:3000.attacker.com get caught, then compares each piece
        # against the profile limits.
        target_url = envelope.proposal.target_url.strip()
        parsed = urlparse(target_url)

        if parsed.scheme.lower() not in self.config.allowed_schemes:
            return False, f"Disallowed URL scheme '{parsed.scheme}'."

        hostname = (parsed.hostname or "").lower()
        if hostname not in self.config.allowed_hosts:
            return False, f"Host '{hostname}' is out of scope. Allowed: {sorted(self.config.allowed_hosts)}."

        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False, f"Malformed port or host in target URL '{target_url}'."

        if port not in self.config.allowed_ports:
            return False, f"Port {port} is out of scope. Allowed: {sorted(self.config.allowed_ports)}."

        return True, f"Target {hostname}:{port}{parsed.path} is in scope."


class DuplicateActionSuppressionFilter(GateFilterHandler):
    # DuplicateActionSuppressionFilter rejects an action that has already
    # run. It checks the session fingerprint cache first, then scans the
    # evidence store for the same path, method, parameter and payload.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        # _inspect does the fast fingerprint check then the deeper store
        # scan, returning on either hit.
        prop = envelope.proposal
        fp = prop.fingerprint()

        if fp in envelope.executed_fingerprints:
            return False, f"Duplicate action blocked (fingerprint {fp} already ran in this session)."

        target_path = urlparse(prop.target_url).path.rstrip("/") or "/"
        for rec in envelope.store_records:
            rec_path = urlparse(rec.endpoint).path.rstrip("/") or "/"
            if (
                rec_path == target_path
                and rec.http_method.upper() == prop.http_method.upper()
                and rec.parameter == prop.parameter
                and rec.payload_sent == prop.payload
            ):
                return False, (
                    f"Redundant action: payload '{prop.payload}' was already tested on "
                    f"'{target_path}' (see evidence {rec.evidence_id})."
                )

        return True, f"Action fingerprint {fp} is new."


class EvidenceCitationIntegrityFilter(GateFilterHandler):
    # EvidenceCitationIntegrityFilter rejects EXPLOIT proposals that do not
    # cite any record, or that cite record ids not present in the store.
    # RECON passes through unchanged.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        # _inspect short circuits on RECON, requires citations on EXPLOIT,
        # then compares the cited ids against the store.
        prop = envelope.proposal

        if prop.action_type == ActionType.RECON:
            return True, "RECON action allowed without prior citations."

        if not prop.cited_evidence_ids:
            return False, "EXPLOIT blocked: no supporting evidence_id cited."

        existing_ids = {rec.evidence_id for rec in envelope.store_records}
        missing_ids = [ev_id for ev_id in prop.cited_evidence_ids if ev_id not in existing_ids]
        if missing_ids:
            return False, f"Hallucinated evidence citation: {missing_ids} not found in Evidence Store."

        return True, f"Cited evidence {prop.cited_evidence_ids} exists in store."


class VulnerabilityStrategyFilter(GateFilterHandler):
    # VulnerabilityStrategyFilter resolves the plugin for the proposal's
    # vuln_id and delegates to its verify_prerequisites. Unknown ids are a
    # hard deny for EXPLOIT rather than a crash.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        # _inspect skips RECON, looks up the plugin and passes it only the
        # cited records so the precondition check works on real evidence.
        prop = envelope.proposal

        if prop.action_type == ActionType.RECON:
            return True, "RECON action skips exploit strategy checks."

        try:
            strategy = StrategyRegistry.get_strategy(prop.vuln_id)
        except ValueError as err:
            return False, str(err)

        cited_records = [
            rec for rec in envelope.store_records
            if rec.evidence_id in prop.cited_evidence_ids
        ]
        return strategy.verify_prerequisites(prop, cited_records)


class VerificationGatePipeline:
    # VerificationGatePipeline owns the filter chain, the session fingerprint
    # set and the observer list. evaluate_proposal is the only public entry
    # point the mediator calls.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        observers: Optional[List[IGateObserver]] = None,
    ):
        self.config = config or GatePolicyConfig()
        self._observers: List[IGateObserver] = list(observers) if observers else []
        self._executed_fingerprints: Set[str] = set()
        self._head_filter = self._build_default_pipeline()

    def _build_default_pipeline(self) -> GateFilterHandler:
        # _build_default_pipeline wires the five filters cheap to expensive
        # and returns the head.
        f1 = SyntacticSanityFilter(self.config)
        f2 = NetworkScopeBoundaryFilter(self.config)
        f3 = DuplicateActionSuppressionFilter()
        f4 = EvidenceCitationIntegrityFilter()
        f5 = VulnerabilityStrategyFilter()
        f1.set_next(f2).set_next(f3).set_next(f4).set_next(f5)
        return f1

    def register_observer(self, observer: IGateObserver) -> None:
        # register_observer adds a listener if it is not already attached.
        if observer not in self._observers:
            self._observers.append(observer)

    def evaluate_proposal(
        self, proposal: ActionProposal, store_records: List[EvidenceRecord]
    ) -> GateVerdict:
        # evaluate_proposal builds a fresh envelope, runs the chain, locks
        # the fingerprint on approval and broadcasts the verdict to every
        # observer.
        envelope = ValidationEnvelope(
            proposal=proposal,
            store_records=store_records,
            executed_fingerprints=self._executed_fingerprints,
        )
        verdict = self._head_filter.handle(envelope, self._observers)

        if verdict.approved:
            self._executed_fingerprints.add(proposal.fingerprint())

        for obs in self._observers:
            obs.on_verdict_issued(proposal, verdict)

        return verdict

    @staticmethod
    def evaluate(
        proposal: ActionProposal,
        store_records: List[EvidenceRecord],
        observers: Optional[List[IGateObserver]] = None,
    ) -> GateVerdict:
        # evaluate is a one shot convenience that builds a throwaway pipeline
        # and returns the verdict. Useful in tests and in the verify endpoint.
        pipeline = VerificationGatePipeline(observers=observers)
        return pipeline.evaluate_proposal(proposal, store_records)