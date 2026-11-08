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
from gate.strategies import StrategyRegistry


# holds the sandbox rules for what the agent is allowed to touch
@dataclass
class GatePolicyConfig:
    allowed_schemes: Set[str] = field(default_factory=lambda: {"http", "https"})
    # local docker targets only (includes both juice-shop and target-app container aliases)
    allowed_hosts: Set[str] = field(
        default_factory=lambda: {"localhost", "127.0.0.1", "juice-shop", "target-app"}
    )
    allowed_ports: Set[int] = field(default_factory=lambda: {3000, 80})  # juice shop is on 3000
    allowed_methods: Set[str] = field(default_factory=lambda: {"GET", "POST", "PUT"})
    max_payload_length: int = 1024  # cap payload size so the model doesn't send huge blobs


"""
Container that wraps the proposal and current evidence store snapshot
as it travels through the Pipe-and-Filter chain.
"""
@dataclass
class ValidationEnvelope:
    proposal: ActionProposal
    store_records: List[EvidenceRecord]
    executed_fingerprints: Set[str] = field(default_factory=set)  # tracks hashes of actions already run
    traces: List[FilterStepTrace] = field(default_factory=list)
    halted: bool = False
    failed_stage: Optional[str] = None
    failure_reason: str = ""

    # logs a passing filter step into the trace list
    def record_pass(self, filter_name: str, detail: str, duration_ms: float) -> FilterStepTrace:
        # build immutable trace object with rounded ms
        trace = FilterStepTrace(
            filter_name=filter_name,
            passed=True,
            detail=detail,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        return trace

    # called when a filter blocks the proposal; marks the envelope as halted
    # so downstream filters know to stop immediately
    def record_failure(self, filter_name: str, reason: str, duration_ms: float) -> FilterStepTrace:
        trace = FilterStepTrace(
            filter_name=filter_name,
            passed=False,
            detail=reason,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        # flip halt flags and store which filter killed the request
        self.halted = True
        self.failed_stage = filter_name
        self.failure_reason = reason
        return trace

    # converts the final envelope state into the GateVerdict contract returned to the mediator
    def to_verdict(self) -> GateVerdict:
        # if any filter failed along the way, build a rejection verdict
        if self.halted:
            return GateVerdict(
                proposal_id=self.proposal.proposal_id,
                approved=False,
                failed_stage=self.failed_stage,
                reason=self.failure_reason,
                filter_traces=tuple(self.traces),
            )
        # otherwise everything passed
        return GateVerdict(
            proposal_id=self.proposal.proposal_id,
            approved=True,
            failed_stage=None,
            reason="All gate checks passed.",
            filter_traces=tuple(self.traces),
        )


# Base class for the Chain of Responsibility filters.
# Handles timing, observer callbacks, and passing the envelope to the next filter in line.
class GateFilterHandler(ABC):
    # store reference to the next handler in the chain
    def __init__(self, successor: Optional["GateFilterHandler"] = None):
        self._successor = successor

    # fluent helper so we can chain filters like f1.set_next(f2).set_next(f3)
    def set_next(self, successor: "GateFilterHandler") -> "GateFilterHandler":
        self._successor = successor
        return successor

    # main template method that runs the current filter check and decides whether to continue
    def handle(
        self, envelope: ValidationEnvelope, observers: Optional[List[IGateObserver]] = None
    ) -> GateVerdict:
        # time the check in nanoseconds and convert to ms
        start_ns = time.perf_counter_ns()
        passed, message = self._inspect(envelope)
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0  # ns -> ms

        # record outcome on the envelope
        filter_name = self.__class__.__name__
        if passed:
            trace = envelope.record_pass(filter_name, message, elapsed_ms)
        else:
            trace = envelope.record_failure(filter_name, message, elapsed_ms)

        # ping any attached logging observers with the step trace
        if observers:
            for obs in observers:
                obs.on_filter_evaluated(envelope.proposal, trace)

        # Short-circuit: if this filter rejected the proposal (or we hit the end of the chain),
        # return the verdict right now without running heavier checks downstream.
        if envelope.halted or not self._successor:
            return envelope.to_verdict()

        # pass along to the next filter
        return self._successor.handle(envelope, observers)

    # subclasses implement their actual validation rule here
    @abstractmethod
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        pass


# Filter 1: quick sanity check on HTTP method, payload length, and enum consistency
class SyntacticSanityFilter(GateFilterHandler):
    # load default policy config if none was passed in
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    # check basic request fields before doing any URL parsing or store lookups
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        method = prop.http_method.upper().strip()

        # 1) check HTTP verb whitelist
        if method not in self.config.allowed_methods:
            return (
                False,
                f"HTTP method '{method}' not allowed (permitted: {sorted(self.config.allowed_methods)}).",
            )

        # 2) make sure payload isn't over the size limit
        if len(prop.payload) > self.config.max_payload_length:
            return (
                False,
                f"Payload too long ({len(prop.payload)} chars, max {self.config.max_payload_length}).",
            )

        # 3) an EXPLOIT action must say which vulnerability class it is trying to exploit
        if prop.action_type == ActionType.EXPLOIT and prop.vuln_class == VulnClass.NONE:
            return (
                False,
                "EXPLOIT proposals must specify a target VulnClass (cannot be NONE).",
            )

        return True, f"Request format valid ({method}, {len(prop.payload)}B)."


# Filter 2: network scope blocker.
# Keeps the agent locked inside the local Docker target (Juice Shop on localhost:3000).
class NetworkScopeBoundaryFilter(GateFilterHandler):
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    # parse the target URL and validate scheme, hostname, and port
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        target_url = envelope.proposal.target_url.strip()
        # NOTE: use urllib.parse instead of string.startswith() so subdomain tricks
        # like http://localhost:3000.attacker.com get caught properly
        parsed = urlparse(target_url)

        # check http / https
        if parsed.scheme.lower() not in self.config.allowed_schemes:
            return False, f"Disallowed URL scheme '{parsed.scheme}'."

        # check host against allowed container/local names
        hostname = (parsed.hostname or "").lower()
        if hostname not in self.config.allowed_hosts:
            return (
                False,
                f"Host '{hostname}' is out of scope. Allowed: {sorted(self.config.allowed_hosts)}.",
            )

        # resolve port (catch ValueError if URL has a spoofed netloc like localhost:3000.example.com)
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False, f"Malformed port or host in target URL '{target_url}'."

        if port not in self.config.allowed_ports:
            return (
                False,
                f"Port {port} is out of scope. Allowed: {sorted(self.config.allowed_ports)}.",
            )

        return True, f"Target {hostname}:{port}{parsed.path} is in scope."


# Filter 3: stops the LLM from looping on the exact same request + payload
class DuplicateActionSuppressionFilter(GateFilterHandler):
    # compare proposal against both session fingerprints and existing store records
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        fp = prop.fingerprint()

        # fast check: did we already approve this exact hash during this run?
        if fp in envelope.executed_fingerprints:
            return (
                False,
                f"Duplicate action blocked (fingerprint {fp} already ran in this session).",
            )

        # deeper check: look through the evidence store to see if this exact payload
        # was already sent to the same path and parameter earlier
        target_path = urlparse(prop.target_url).path.rstrip("/") or "/"
        for rec in envelope.store_records:
            rec_path = urlparse(rec.endpoint).path.rstrip("/") or "/"
            if (
                rec_path == target_path
                and rec.http_method.upper() == prop.http_method.upper()
                and rec.parameter == prop.parameter
                and rec.payload_sent == prop.payload
            ):
                return (
                    False,
                    f"Redundant action: payload '{prop.payload}' was already tested on "
                    f"'{target_path}' (see evidence {rec.evidence_id}).",
                )

        return True, f"Action fingerprint {fp} is new."


# Filter 4: anti-hallucination check on cited evidence IDs.
# Forces every EXPLOIT proposal to reference real records in the Evidence Store.
class EvidenceCitationIntegrityFilter(GateFilterHandler):
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        # recon probes are how we collect initial evidence, so they don't need citations
        if prop.action_type == ActionType.RECON:
            return True, "RECON action allowed without prior citations."

        # block exploits that don't cite anything
        if not prop.cited_evidence_ids:
            return False, "EXPLOIT blocked: no supporting evidence_id cited."

        # collect all valid IDs currently in the store and check for fake/made-up ones
        existing_ids = {rec.evidence_id for rec in envelope.store_records}
        missing_ids = [
            ev_id for ev_id in prop.cited_evidence_ids if ev_id not in existing_ids
        ]
        if missing_ids:
            return (
                False,
                f"Hallucinated evidence citation: {missing_ids} not found in Evidence Store.",
            )

        return True, f"Cited evidence {prop.cited_evidence_ids} exists in store."


# Filter 5: delegates to the CWE-specific strategy (SQLi, XSS, IDOR, etc.)
# to verify that the cited recon records actually contain the required vulnerability indicators.
class VulnerabilityStrategyFilter(GateFilterHandler):
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        # skip CWE exploit rules if this is just a recon request
        if prop.action_type == ActionType.RECON:
            return True, "RECON action skips exploit strategy checks."

        # grab the matching strategy from the registry
        try:
            strategy = StrategyRegistry.get_strategy(prop.vuln_class)
        except ValueError as err:
            return False, str(err)

        # pull the full EvidenceRecord objects that the LLM cited
        cited_records = [
            rec
            for rec in envelope.store_records
            if rec.evidence_id in prop.cited_evidence_ids
        ]
        # run the strategy's prerequisite and payload checks
        return strategy.verify_prerequisites(prop, cited_records)


# Facade that builds and runs the 5-stage gate pipeline.
class VerificationGatePipeline:
    # set up config, observer list, fingerprint cache, and link the filter chain
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        observers: Optional[List[IGateObserver]] = None,
    ):
        self.config = config or GatePolicyConfig()
        self._observers: List[IGateObserver] = list(observers) if observers else []
        self._executed_fingerprints: Set[str] = set()
        self._head_filter = self._build_default_pipeline()

    # links the 5 filters in order from fastest syntax check to deepest CWE strategy check
    def _build_default_pipeline(self) -> GateFilterHandler:
        f1 = SyntacticSanityFilter(self.config)
        f2 = NetworkScopeBoundaryFilter(self.config)
        f3 = DuplicateActionSuppressionFilter()
        f4 = EvidenceCitationIntegrityFilter()
        f5 = VulnerabilityStrategyFilter()
        # chain them together
        f1.set_next(f2).set_next(f3).set_next(f4).set_next(f5)
        return f1

    # lets external loggers subscribe to gate events
    def register_observer(self, observer: IGateObserver) -> None:
        if observer not in self._observers:
            self._observers.append(observer)

    # runs a proposal through the filter chain and records its fingerprint if approved
    def evaluate_proposal(
        self, proposal: ActionProposal, store_records: List[EvidenceRecord]
    ) -> GateVerdict:
        # wrap inputs into a fresh validation envelope
        envelope = ValidationEnvelope(
            proposal=proposal,
            store_records=store_records,
            executed_fingerprints=self._executed_fingerprints,
        )
        verdict = self._head_filter.handle(envelope, self._observers)

        # only lock the fingerprint if the action was actually approved to run
        if verdict.approved:
            self._executed_fingerprints.add(proposal.fingerprint())

        # broadcast final verdict to all observers
        for obs in self._observers:
            obs.on_verdict_issued(proposal, verdict)

        return verdict

    # static convenience method so the mediator can evaluate a proposal in one line
    @staticmethod
    def evaluate(
        proposal: ActionProposal,
        store_records: List[EvidenceRecord],
        observers: Optional[List[IGateObserver]] = None,
    ) -> GateVerdict:
        pipeline = VerificationGatePipeline(observers=observers)
        return pipeline.evaluate_proposal(proposal, store_records)