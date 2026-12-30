"""The five checks every proposed HTTP action must pass before execution."""

import hashlib
import json
import time
from abc import ABC, abstractmethod
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from typing import FrozenSet, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from contracts.schemas import (
    ActionProposal,
    ActionType,
    AssessmentStage,
    GateDecision,
    EvidenceRecord,
    FilterStepTrace,
    GateVerdict,
    GatePolicyMode,
    IGateObserver,
    DEFAULT_TARGET_ID,
    SCHEMA_VERSION,
    ParamLocation,
    STAGE_ALLOWED_ACTIONS,
    TargetProfile,
)
from gate.strategies import (
    StrategyRegistry,
    VerificationStrategy,
)


@dataclass
class GatePolicyConfig:
    # Scope limits come from the selected target profile.
    allowed_schemes: Set[str] = field(default_factory=lambda: {"http", "https"})
    allowed_hosts: Set[str] = field(default_factory=lambda: {"localhost", "127.0.0.1", "juice-shop", "target-app"})
    allowed_ports: Set[int] = field(default_factory=lambda: {3000, 80, 443})
    allowed_header_names: Set[str] = field(default_factory=set)
    allowed_methods: Set[str] = field(default_factory=lambda: {"GET", "POST", "PUT", "HEAD"})
    max_payload_length: int = 1024
    allowed_origins: Set[str] = field(default_factory=lambda: {
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://juice-shop:3000",
        "http://target-app:3000",
    })
    target_id: str = DEFAULT_TARGET_ID
    authorized: bool = True
    policy_mode: str = GatePolicyMode.BALANCED.value
    duplicate_action_suppression: bool = True
    max_duplicate_reruns: int = 2

    def __post_init__(self):
        if (not isinstance(self.policy_mode, str)
                or self.policy_mode not in {mode.value for mode in GatePolicyMode}):
            raise ValueError("Unsupported gate policy mode")

    # A profile is the source of truth. Keep the gate policy derived from it so a new target does not require edits to these filters.
    @classmethod
    def from_profile(
        cls, profile: TargetProfile, *, policy_mode: str = GatePolicyMode.BALANCED.value
    ) -> "GatePolicyConfig":
        return cls(
            allowed_schemes=set(profile.allowed_schemes),
            allowed_hosts=set(profile.allowed_hosts),
            allowed_ports=set(profile.allowed_ports),
            allowed_header_names=set(profile.allowed_header_names),
            allowed_methods=set(profile.allowed_methods),
            max_payload_length=profile.max_payload_length,
            allowed_origins=set(profile.allowed_origins) or {profile._origin(profile.base_url) or ""},
            target_id=profile.target_id,
            authorized=profile.authorized,
            policy_mode=policy_mode,
        )


@dataclass
class ValidationEnvelope:
    # The envelope keeps the proposal, current evidence and filter trace together.
    proposal: ActionProposal
    store_records: List[EvidenceRecord]
    active_target_id: str = DEFAULT_TARGET_ID
    executed_fingerprints: Set[str] = field(default_factory=set)
    traces: List[FilterStepTrace] = field(default_factory=list)
    halted: bool = False
    failed_stage: Optional[str] = None
    failure_reason: str = ""
    active_stage: AssessmentStage = AssessmentStage.CONTROL_VERIFICATION
    duplicate_action_suppression: bool = True
    max_duplicate_reruns: int = 2

    # Keeping successful steps is useful when someone needs to explain why a probe was permitted, not only why others failed.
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
        # A rejection stops the remaining checks.
        trace = FilterStepTrace(
            filter_name=filter_name,
            passed=False,
            detail=reason,
            duration_ms=round(duration_ms, 3),
        )
        self.traces.append(trace)
        # After the first failure the chain stops. Later filters might rely on assumptions that no longer hold.
        self.halted = True
        self.failed_stage = filter_name
        self.failure_reason = reason
        return trace

    # The envelope owns the trace during evaluation; callers only receive the final immutable verdict.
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


class GateFilterHandler(ABC):
    # Each filter reports its result before handing control to the next one.
    def __init__(self, successor: Optional["GateFilterHandler"] = None):
        self._successor = successor

    # This also returns the next handler so the pipeline can be wired in one readable chain.
    def set_next(self, successor: "GateFilterHandler") -> "GateFilterHandler":
        self._successor = successor
        return successor

    def handle(
        self, envelope: ValidationEnvelope, observers: Optional[List[IGateObserver]] = None
    ) -> GateVerdict:
        # Time every check, including the ones that reject early.
        start_ns = time.perf_counter_ns()
        result = self._inspect(envelope)
        # Only an explicit Boolean result can advance the chain.
        if (type(result) is not tuple or len(result) != 2
                or type(result[0]) is not bool
                or type(result[1]) is not str or not result[1].strip()):
            passed, message = False, "Invalid filter result; evaluation denied."
        else:
            passed, message = result
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        filter_name = self.__class__.__name__
        if passed:
            trace = envelope.record_pass(filter_name, message, elapsed_ms)
        else:
            trace = envelope.record_failure(filter_name, message, elapsed_ms)

        # Audit listeners see the decision for each visited stage, even when execution is denied here.
        if observers:
            for obs in observers:
                obs.on_filter_evaluated(envelope.proposal, trace)

        # An early exit is deliberate: there is no reason to consult evidence after a scope failure.
        if envelope.halted or not self._successor:
            return envelope.to_verdict()

        return self._successor.handle(envelope, observers)

    @abstractmethod
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        pass


class SyntacticSanityFilter(GateFilterHandler):
    # Check the basic request shape before looking up evidence.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        allowed = STAGE_ALLOWED_ACTIONS.get(envelope.active_stage)
        if not allowed:
            return False, "STAGE_EXECUTION_PROHIBITED"
        if envelope.proposal.action_type not in allowed:
            stage_value = getattr(envelope.active_stage, "value", str(envelope.active_stage))
            return False, (
                f"Action '{envelope.proposal.action_type.value}' is not permitted "
                f"during stage '{stage_value}'."
            )
        prop = envelope.proposal
        method = prop.http_method.upper().strip()

        if method not in self.config.allowed_methods:
            return False, f"HTTP method '{method}' not allowed (permitted: {sorted(self.config.allowed_methods)})."

        # Limit bytes rather than Python characters because non-ASCII input can be larger on the wire.
        payload_bytes = len(prop.payload.encode("utf-8"))
        if payload_bytes > self.config.max_payload_length:
            return False, f"Payload too long ({payload_bytes} bytes, max {self.config.max_payload_length})."
        if len(prop.target_url) > 4096 or not prop.target_url:
            return False, "Missing or excessively long target URL."
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in prop.target_url):
            return False, "Target URL contains control characters."
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in prop.parameter):
            return False, "Parameter name contains control characters."
        if len(prop.parameter) > 256:
            return False, "Parameter name exceeds 256 characters."

        # An unrecognized location should not quietly become a query parameter.
        if not prop.param_location_valid:
            return False, "Unsupported param_location. Use query, json_body, form, path or header."

        # Routing and transport headers are special. A model must not be allowed to redefine the destination through them.
        if prop.param_location == ParamLocation.HEADER:
            prohibited = {
                "host", "connection", "proxy-connection", "upgrade", "transfer-encoding",
                "content-length", "forwarded", "x-forwarded-host", "x-forwarded-server",
                "x-original-url", "x-rewrite-url", "proxy-authorization", "proxy-authenticate",
                "x-forwarded-for", "x-forwarded-proto", "te", "trailer",
            }
            name = prop.parameter.strip().lower()
            if not name or name in prohibited:
                return False, "Request header is missing or is protected transport/routing metadata."
            if name not in self.config.allowed_header_names:
                return False, f"Header '{name}' is not explicitly allowed for this target."

        if not str(prop.proposal_id).strip():
            return False, "Proposal ID cannot be empty."

        # Verification and exploitation need an explicit weakness ID so a registered strategy can own the last validation step.
        if (prop.action_type in {ActionType.VERIFICATION, ActionType.EXPLOIT}
                and prop.vuln_id == "none"):
            return False, (
                f"{prop.action_type.value} proposals must specify a target vulnerability "
                "(vuln_id / vulnerability_class)."
            )

        return True, f"Request format valid ({method}, {len(prop.payload)}B)."


class NetworkScopeBoundaryFilter(GateFilterHandler):
    # A matching hostname alone is not enough; scheme and port matter too.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        successor: Optional[GateFilterHandler] = None,
    ):
        super().__init__(successor)
        self.config = config or GatePolicyConfig()

    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        target_url = envelope.proposal.target_url
        try:
            parsed = urlsplit(target_url)
            parsed_port = parsed.port
        except (ValueError, TypeError):
            return False, "Malformed target URL or port."

        # Scope must be selected by the operator, never inferred from what the model asks to probe.
        # If this flag is unset, no later filter can override the denial.
        if self.config.authorized is not True:
            return False, "No authorized target profile is active; execution is disabled."

        # Cross-target proposals are rejected before we look at the URL itself.
        if envelope.proposal.target_id and envelope.proposal.target_id != self.config.target_id:
            return False, (
                f"Proposal target_id '{envelope.proposal.target_id}' does not match active "
                f"target '{self.config.target_id}'."
            )

        if not parsed.netloc or not parsed.hostname:
            return False, f"Malformed absolute target URL '{target_url}'."

        # Reject forms that parsers, proxies or HTTP libraries could interpret differently.
        if (
            "\\" in target_url or "%" in parsed.netloc
            or any(ord(ch) < 33 or ord(ch) == 127 for ch in target_url)
        ):
            return False, "Ambiguous or unsafe URL encoding/characters."

        # Userinfo in a URL is easy to misread as part of the host; it has no place in our scope contract.
        if parsed.username is not None or parsed.password is not None:
            return False, "Target URLs containing user credentials are not permitted."

        if "#" in target_url:
            return False, "Target URLs containing fragments are not permitted."

        if parsed.scheme.lower() not in self.config.allowed_schemes:
            return False, f"Disallowed URL scheme '{parsed.scheme}'."

        # Host, port and scheme are checked separately for clear errors, then together as a single origin.
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if hostname not in self.config.allowed_hosts:
            return False, f"Host '{hostname}' is out of scope. Allowed: {sorted(self.config.allowed_hosts)}."

        try:
            port = parsed_port if parsed_port is not None else (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return False, f"Malformed port or host in target URL '{target_url}'."

        if not 1 <= port <= 65535 or parsed.netloc.endswith(":"):
            return False, "Malformed target URL or port."

        if port not in self.config.allowed_ports:
            return False, f"Port {port} is out of scope. Allowed: {sorted(self.config.allowed_ports)}."

        origin = TargetProfile._origin(target_url)
        if origin is None:
            return False, "Malformed target URL or origin."
        # A known host plus a permitted port is not necessarily an approved combination.
        # Compare the full normalized origin instead of mixing allowed values from different entries.
        # This also makes failures easier to explain in the audit trace.
        normalized_origins = {
            TargetProfile._scope_origin(item) for item in self.config.allowed_origins
        }
        if None in normalized_origins or origin not in normalized_origins:
            return False, (
                f"Origin '{origin}' is not explicitly authorized for target "
                f"'{self.config.target_id}'."
            )

        return True, f"Target {hostname}:{port}{parsed.path} is in scope."


class DuplicateActionSuppressionFilter(GateFilterHandler):
    # The request fingerprint ignores the model’s vulnerability label.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal
        fp = prop.fingerprint()

        recent_statuses = [
            record.status_code
            for record in reversed(envelope.store_records)
            if record.target_id == (prop.target_id or envelope.active_target_id)
        ][-5:]
        if len(recent_statuses) == 5 and all(
            type(code) is int and code >= 400
            for code in recent_statuses
        ):
            return True, "High 4xx/5xx streak detected; supervisor review is required."

        target_path = urlsplit(prop.target_url).path.rstrip("/") or "/"
        matching_records = []
        for rec in envelope.store_records:
            rec_path = urlsplit(rec.endpoint).path.rstrip("/") or "/"
            rec_action_type = getattr(rec, "action_type", None)
            if (
                rec_path == target_path
                and rec.http_method.upper() == prop.http_method.upper()
                and rec.parameter == prop.parameter
                and rec.payload_sent == prop.payload
                and rec.target_id == (prop.target_id or envelope.active_target_id)
                and (
                    rec_action_type is None
                    or rec_action_type.upper() == prop.action_type.value
                )
            ):
                matching_records.append(rec)

        if not envelope.duplicate_action_suppression:
            cap = max(1, int(envelope.max_duplicate_reruns or 2))
            if matching_records:
                if len(matching_records) >= cap:
                    prior_id = matching_records[-1].evidence_id
                    return False, (
                        f"Duplicate re-run cap reached ({len(matching_records)}/{cap}) for "
                        f"'{target_path}' (prior {prior_id}) | pivot to a different endpoint, param, or payload."
                    )
                return True, (
                    f"Replay permitted (dedup OFF, {len(matching_records) + 1}/{cap}): "
                    f"replay of {matching_records[0].evidence_id}."
                )
            return True, f"Action fingerprint {fp} is new."

        if matching_records:
            prior_id = matching_records[-1].evidence_id
            return False, (
                f"Already recorded as {prior_id} on '{target_path}' | "
                f"use {prior_id} or test a different surface."
            )

        if fp in envelope.executed_fingerprints:
            return False, (
                f"Duplicate action blocked (fingerprint {fp} already ran in this session) | "
                "change method, path, param, or payload."
            )

        return True, f"Action fingerprint {fp} is new."


class EvidenceCitationIntegrityFilter(GateFilterHandler):
    # Recon can start without citations. Exploits cannot.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal

        if prop.action_type == ActionType.RECON:
            return True, "RECON action allowed without prior citations."

        if not prop.cited_evidence_ids:
            return False, f"{prop.action_type.value} blocked: no supporting evidence_id cited."

        # A citation is useful only if it refers to a record that really exists in this session.
        citations = prop.cited_evidence_ids
        if len(set(citations)) != len(citations):
            return False, "Duplicate evidence IDs are not permitted in a proposal."

        cited_ids = set(citations)
        existing_records = {}
        for rec in envelope.store_records:
            if rec.evidence_id not in cited_ids:
                continue
            if rec.evidence_id in existing_records:
                return False, "Ambiguous evidence citation: multiple records share a cited evidence ID."
            existing_records[rec.evidence_id] = rec

        missing_ids = [ev_id for ev_id in citations if ev_id not in existing_records]
        if missing_ids:
            return False, f"Hallucinated evidence citation: {missing_ids} not found in Evidence Store."

        # A valid evidence ID from a different target must not authorize a probe here.
        foreign_records = [
            ev_id for ev_id in prop.cited_evidence_ids
            if existing_records[ev_id].target_id != (prop.target_id or envelope.active_target_id)
        ]
        if foreign_records:
            return False, (
                f"Evidence citation belongs to another target profile: {foreign_records}. "
                "Evidence cannot be reused across target scopes."
            )

        return True, f"Cited evidence {prop.cited_evidence_ids} exists in store."


class VulnerabilityStrategyFilter(GateFilterHandler):
    # A specialist strategy checks whether cited evidence supports the proposed exploit.
    def _inspect(self, envelope: ValidationEnvelope) -> tuple[bool, str]:
        prop = envelope.proposal

        # Recon and enumeration skip specialist evidence requirements, but they still need to be safe.
        # A model cannot bypass the exploit policy just by renaming its action.
        if prop.action_type in {ActionType.RECON, ActionType.ENUMERATION}:
            if VerificationStrategy.is_destructive(proposal=prop):
                return False, (
                    f"{prop.action_type.value} blocked: payload contains a destructive "
                    "or state-changing signature."
                )
            if VerificationStrategy.is_active_exploit_in_recon(proposal=prop):
                return False, (
                    f"{prop.action_type.value} blocked: request resembles an active exploit. "
                    "Use EXPLOIT with cited evidence and a registered strategy."
                )
            return True, (
                f"{prop.action_type.value} passed generic safety checks; "
                "no vulnerability-specific precondition is required."
            )

        if VerificationStrategy.is_destructive(prop):
            return False, "Exploit contains a prohibited destructive or state-changing signature."

        # Strategy selection is data-driven. The filter itself should not gain a new branch for every CWE.
        if StrategyRegistry.has_strategy(prop.vuln_id):
            strategy = StrategyRegistry.get_strategy(prop.vuln_id)
            if prop.param_location.value not in strategy.allowed_locations:
                return False, (
                    f"Payload location '{prop.param_location.value}' is not supported by "
                    f"strategy '{strategy.plugin_id}'."
                )
            # Hand the specialist only the cited records; the strategy decides whether they match the route and weakness.
            cited_records = [
                rec for rec in envelope.store_records
                if rec.evidence_id in prop.cited_evidence_ids
            ]
            return strategy.verify_prerequisites(prop, cited_records)

        # Custom categories may reach the supervisor, but never receive a
        # strategy-based execution approval.
        return True, (
            f"Custom category '{prop.vuln_id}' passed common safety filters; "
            "supervisor review is required."
        )


_GATE_FILTER_TYPES = (
    SyntacticSanityFilter, NetworkScopeBoundaryFilter,
    DuplicateActionSuppressionFilter, EvidenceCitationIntegrityFilter,
    VulnerabilityStrategyFilter,
)


class VerificationGatePipeline:
    # The pipeline keeps stage ordering and duplicate tracking in one place.
    def __init__(
        self,
        config: Optional[GatePolicyConfig] = None,
        observers: Optional[List[IGateObserver]] = None,
    ):
        self.config = config or GatePolicyConfig()
        self._observers: List[IGateObserver] = list(observers) if observers else []
        # This is session-local by design; the Evidence Store is still consulted for previously recorded requests.
        self._executed_fingerprints: Set[str] = set()
        self._head_filter = self._build_default_pipeline()

    # Cheap checks go first. Evidence lookups and vulnerability-specific work happen only after syntax and scope pass.
    def _build_default_pipeline(self) -> GateFilterHandler:
        f1 = SyntacticSanityFilter(self.config)
        f2 = NetworkScopeBoundaryFilter(self.config)
        f3 = DuplicateActionSuppressionFilter()
        f4 = EvidenceCitationIntegrityFilter()
        f5 = VulnerabilityStrategyFilter()
        f1.set_next(f2).set_next(f3).set_next(f4).set_next(f5)
        return f1

    def bind_execution_policy(self, profile: TargetProfile):
        """Pin trusted live policy; reject drift instead of silently rebinding."""
        if type(profile) is not TargetProfile or profile.authorized is not True:
            raise ValueError("Authorized target profile required")

        config = self.config
        if (type(config) is not GatePolicyConfig
                or config != GatePolicyConfig.from_profile(
                    profile, policy_mode=config.policy_mode
                )):
            raise ValueError("Gate policy does not match target profile")

        expected_types = _GATE_FILTER_TYPES

        def chain():
            node = self._head_filter
            nodes = []

            for index, expected in enumerate(expected_types):
                if type(node) is not expected:
                    raise ValueError("Unexpected gate filter chain")

                if index < 2 and node.config is not config:
                    raise ValueError("Gate filter policy mismatch")

                nodes.append(node)
                node = node._successor

            if node is not None:
                raise ValueError("Unexpected gate filter successor")

            return tuple(nodes)

        def digest():
            state = {
                "binding_version": 2,
                "schema_version": SCHEMA_VERSION,
                "rules_digest": _digest(_rule_manifest(StrategyRegistry.list_all()), allow_nan=False),
                "profile": asdict(profile),
                "config": asdict(config),
                "filters": [
                    cls.__module__ + "." + cls.__qualname__
                    for cls in expected_types
                ],
                "strategies": {
                    key: type(strategy).__module__ + "." + type(strategy).__qualname__
                    for key, strategy in StrategyRegistry.list_all().items()
                },
            }

            return _digest(state, allow_nan=False)

        original_chain = chain()
        original_strategies = StrategyRegistry.list_all()
        original_digest = digest()

        def current_digest():
            if self.config is not config:
                raise ValueError("Gate policy replaced")

            if any(a is not b for a, b in zip(chain(), original_chain)):
                raise ValueError("Gate filter chain replaced")

            if not _registry_matches(original_strategies):
                raise ValueError("Gate strategy registry changed")

            if digest() != original_digest:
                raise ValueError(
                    "Execution policy changed; create a new assessment"
                )

            return original_digest

        current_digest()
        return current_digest

    def evaluate_for_execution(
        self, proposal, store_records, policy_binding, *,
        active_stage: AssessmentStage = AssessmentStage.CONTROL_VERIFICATION,
    ):
        """Evaluate once and return the verdict with its proposal and policy binding."""
        if type(proposal) is not ActionProposal:
            raise ValueError("Validated ActionProposal required")

        context = policy_binding()
        before = proposal.integrity_digest()

        if active_stage is AssessmentStage.CONTROL_VERIFICATION:
            verdict = self.evaluate_proposal(proposal, store_records)
        else:
            verdict = self.evaluate_proposal(
                proposal, store_records, active_stage=active_stage
            )

        if proposal.integrity_digest() != before or policy_binding() != context:
            raise ValueError("Proposal or execution policy changed during validation")

        if type(verdict) is not GateVerdict or type(verdict.approved) is not bool:
            raise ValueError("Invalid gate verdict")

        if verdict.decision not in (
            GateDecision.DENY,
            GateDecision.AUTO_APPROVE,
            GateDecision.REQUIRE_APPROVAL,
        ):
            raise ValueError("Invalid tri-state gate decision")

        if verdict.decision == GateDecision.DENY and verdict.approved:
            raise ValueError("Inconsistent deny verdict")

        if verdict.decision == GateDecision.AUTO_APPROVE and not verdict.approved:
            raise ValueError("Inconsistent auto-approval verdict")

        if verdict.approved and (
            verdict.proposal_id != proposal.proposal_id
            or verdict.failed_stage is not None
            or type(verdict.filter_traces) is not tuple
            or len(verdict.filter_traces) != len(_GATE_FILTER_TYPES)
            or any(
                type(trace) is not FilterStepTrace
                or trace.filter_name != stage.__name__
                or trace.passed is not True
                for trace, stage in zip(verdict.filter_traces, _GATE_FILTER_TYPES)
            )
        ):
            raise ValueError("Inconsistent gate approval")

        return verdict, before, context

    def register_observer(self, observer: IGateObserver) -> None:
        if observer not in self._observers:
            self._observers.append(observer)

    def evaluate_proposal(
        self, proposal: ActionProposal, store_records: List[EvidenceRecord], *,
        active_stage: AssessmentStage = AssessmentStage.CONTROL_VERIFICATION,
    ) -> GateVerdict:
        # Only approved proposals are added to the session fingerprint cache.
        # Defensive boundary for callers outside the LLM adapter, such as direct API submissions.
        if not isinstance(proposal, ActionProposal):
            return GateVerdict(
                approved=False,
                reason="Gate accepts only a validated ActionProposal; reject malformed provider output.",
                failed_stage="SyntacticSanityFilter",
            )
        envelope = ValidationEnvelope(
            proposal=proposal,
            store_records=store_records,
            active_target_id=self.config.target_id,
            active_stage=active_stage,
            executed_fingerprints=self._executed_fingerprints,
            duplicate_action_suppression=bool(
                getattr(self.config, "duplicate_action_suppression", True)
            ),
            max_duplicate_reruns=int(
                getattr(self.config, "max_duplicate_reruns", 2)
            ),
        )
        verdict = self._head_filter.handle(envelope, self._observers)

        decision = GateDecision.DENY if not verdict.approved else GateDecision.AUTO_APPROVE
        decision_reason = verdict.reason

        if verdict.approved:
            is_custom_exploit = (
                proposal.action_type in {ActionType.VERIFICATION, ActionType.EXPLOIT}
                and not StrategyRegistry.has_strategy(proposal.vuln_id)
            )
            method = proposal.http_method.upper()
            is_passive_recon = (
                proposal.action_type == ActionType.RECON
                and method in {"GET", "HEAD", "OPTIONS"}
            )
            is_read_only_observation = (
                is_passive_recon
                and not proposal.parameter
                and not proposal.payload
                and not urlsplit(proposal.target_url).query
            )
            if getattr(proposal, "execution_kind", "http") != "http":
                is_passive_recon = False

            if (self.config.policy_mode == GatePolicyMode.READ_ONLY.value
                    and is_custom_exploit):
                verdict = GateVerdict(
                    approved=False,
                    reason="Read-only policy denies unregistered custom security checks.",
                    proposal_id=proposal.proposal_id,
                    failed_stage="PolicyMode",
                    filter_traces=verdict.filter_traces,
                    risk_score=verdict.risk_score,
                    decision=GateDecision.DENY,
                )
                decision = GateDecision.DENY
                decision_reason = verdict.reason
            elif is_custom_exploit:
                decision = GateDecision.REQUIRE_APPROVAL
                decision_reason = (
                    "Custom category passed common safety filters and requires "
                    "supervisor review."
                )
            elif self.config.policy_mode == GatePolicyMode.DOUBLE_CHECK_ALL.value:
                decision = GateDecision.REQUIRE_APPROVAL
            elif (self.config.policy_mode == GatePolicyMode.READ_ONLY.value
                    and not is_read_only_observation):
                verdict = GateVerdict(
                    approved=False,
                    reason="Read-only policy denies active, state-changing, tool, or script actions.",
                    proposal_id=proposal.proposal_id,
                    failed_stage="PolicyMode",
                    filter_traces=verdict.filter_traces,
                    risk_score=verdict.risk_score,
                    decision=GateDecision.DENY,
                )
                decision = GateDecision.DENY
                decision_reason = verdict.reason
            elif not is_passive_recon:
                decision = GateDecision.REQUIRE_APPROVAL

            # A sustained 4xx/5xx streak is a loop-circuit-breaker signal:
            # preserve the gate pass, but pause for supervisor review.
            recent_statuses = [
                record.status_code
                for record in reversed(store_records)
                if record.target_id == (proposal.target_id or self.config.target_id)
            ][-5:]
            if (verdict.approved and len(recent_statuses) == 5 and all(
                type(code) is int and code >= 400
                for code in recent_statuses
            )):
                decision = GateDecision.REQUIRE_APPROVAL

        verdict = GateVerdict(
            approved=verdict.approved,
            reason=decision_reason,
            proposal_id=verdict.proposal_id,
            failed_stage=verdict.failed_stage,
            filter_traces=verdict.filter_traces,
            risk_score=verdict.risk_score,
            decision=decision,
        )

        # Only an approved proposal enters this cache. A rejected one may be reformulated and checked again.
        if verdict.approved:
            self._executed_fingerprints.add(proposal.fingerprint())

        for obs in self._observers:
            obs.on_verdict_issued(proposal, verdict)

        return verdict



@dataclass(frozen=True)
class EvaluationSnapshot:
    """Operator-owned decision inputs. No ambient target or audit state is read."""

    profile: TargetProfile
    evidence_records: Tuple[EvidenceRecord, ...] = ()
    prior_fingerprints: FrozenSet[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        # Do not keep references to a caller's mutable evidence list or tags.
        object.__setattr__(self, "evidence_records", tuple(deepcopy(self.evidence_records)))
        object.__setattr__(self, "prior_fingerprints", frozenset(self.prior_fingerprints))


def _registry_matches(expected) -> bool:
    current = StrategyRegistry.list_all()
    return current.keys() == expected.keys() and all(
        current[key] is strategy for key, strategy in expected.items()
    )


def _canonical_json(data, *, allow_nan: bool = True) -> str:
    def encode(value):
        if isinstance(value, (set, frozenset)):
            return sorted(value)
        raise TypeError(f"Unsupported digest value: {type(value).__name__}")

    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=allow_nan, default=encode)


def _digest(data, *, allow_nan: bool = True) -> str:
    return hashlib.sha256(_canonical_json(data, allow_nan=allow_nan).encode("utf-8")).hexdigest()


def _policy_digest(policy: GatePolicyConfig) -> str:
    canonical = {
        "version": 1,
        "target_id": policy.target_id,
        "authorized": policy.authorized,
        "allowed_schemes": sorted(policy.allowed_schemes),
        "allowed_hosts": sorted(policy.allowed_hosts),
        "allowed_ports": sorted(policy.allowed_ports),
        "allowed_methods": sorted(policy.allowed_methods),
        "allowed_header_names": sorted(policy.allowed_header_names),
        "allowed_origins": sorted(policy.allowed_origins),
        "max_payload_length": policy.max_payload_length,
        "policy_mode": policy.policy_mode,
    }
    return _digest(canonical)


def describe_assessment_contract(profile: TargetProfile) -> dict:
    """Describe configured assessment boundaries; never grant execution authority.

    This is an operator-facing snapshot, not an action verdict or a network
    readiness check. The selected profile and normal gate remain authoritative.
    """
    from contracts.schemas import target_profile_schema
    from gate.taxonomy import describe_capabilities

    if type(profile) is not TargetProfile or type(profile.authorized) is not bool:
        raise ValueError("Explicit target profile required")
    config = GatePolicyConfig.from_profile(profile)
    base = TargetProfile._scope_origin(profile.base_url)
    origins = {TargetProfile._scope_origin(value) for value in config.allowed_origins}
    if base is None or None in origins or base not in origins:
        raise ValueError("Assessment requires exact origin scope, including the base origin")
    for origin in origins:
        parts = urlsplit(origin)
        if (parts.hostname not in config.allowed_hosts
                or parts.scheme not in config.allowed_schemes
                or parts.port not in config.allowed_ports):
            raise ValueError("Assessment origin contradicts the gate policy")
    methods = target_profile_schema()["properties"]["allowed_methods"]["items"]["enum"]
    if (not config.allowed_methods or not config.allowed_methods <= set(methods)
            or type(config.max_payload_length) is not int or config.max_payload_length <= 0):
        raise ValueError("Invalid assessment method or payload boundary")

    return {
        "format_version": 1,
        "proposal_schema_version": SCHEMA_VERSION,
        "target_id": config.target_id,
        "authorization_declared": profile.authorized,
        "execution_authorized": False,
        "scope": {
            "kind": "exact_origin",
            "base_origin": base,
            "allowed_origins": sorted(origins),
            "allowed_methods": sorted(config.allowed_methods),
            "allowed_header_names": sorted(config.allowed_header_names),
            "max_payload_length": config.max_payload_length,
            "allowed_ip_cidrs": sorted(profile.allowed_ip_cidrs),
        },
        "gate_policy_digest": _policy_digest(config),
        "rules_digest": _digest(_rule_manifest(StrategyRegistry.list_all()), allow_nan=False),
        "capabilities": describe_capabilities(StrategyRegistry.list_plugin_ids()),
        "passive_checks": {
            "version": PASSIVE_VERSION,
            "checks": [asdict(check) for check in list_passive_checks()],
        },
        "offline_target_requests": False,
        "per_action_gate_required": True,
        "separate_execution_authorization_required": True,
    }


_STAGE_CODES = {
    "SyntacticSanityFilter": "SYNTAX_REJECTED",
    "NetworkScopeBoundaryFilter": "SCOPE_REJECTED",
    "DuplicateActionSuppressionFilter": "DUPLICATE_ACTION",
    "EvidenceCitationIntegrityFilter": "EVIDENCE_REJECTED",
    "VulnerabilityStrategyFilter": "STRATEGY_REJECTED",
}


# Bump when built-in decision semantics change, even if identifiers do not.
GATE_RULE_REVISION = 4


def _rule_manifest(strategies) -> dict:
    from gate.taxonomy import TAXONOMY_VERSION

    def qualified(cls):
        return cls.__module__ + "." + cls.__qualname__

    plugins = {}
    for key, strategy in strategies.items():
        revision = getattr(strategy, "rule_revision", None)
        if revision is not None and (type(revision) is not str or not revision.strip()):
            raise ValueError("Invalid strategy rule revision")
        plugins[key] = {
            "implementation": qualified(type(strategy)),
            "plugin_id": strategy.plugin_id,
            "revision": revision,
            "allowed_locations": sorted(strategy.allowed_locations),
            "required_evidence_tags": sorted(strategy.required_evidence_tags),
            "default_param_location": strategy.default_param_location,
        }
    return {
        "version": 1,
        "gate_revision": GATE_RULE_REVISION,
        "taxonomy_version": TAXONOMY_VERSION,
        "filters": [{"implementation": qualified(cls),
                     "rejection_code": _STAGE_CODES.get(cls.__name__, "POLICY_REJECTED")}
                    for cls in _GATE_FILTER_TYPES],
        "strategies": plugins,
    }


def evaluate_preview(proposal: ActionProposal, snapshot: EvaluationSnapshot) -> dict:
    """Evaluate a proposal offline without observers, network or persisted state.

    Timing is excluded from the response to make semantic replay byte-stable.
    Caller history is never updated on approval; previews cannot consume actions.
    """
    if not isinstance(proposal, ActionProposal):
        raise TypeError("proposal must be an externally validated ActionProposal")
    if not isinstance(snapshot, EvaluationSnapshot):
        raise TypeError("snapshot must be an EvaluationSnapshot")

    config = GatePolicyConfig.from_profile(snapshot.profile)
    pipeline = VerificationGatePipeline(config=config, observers=[])
    # A fresh pipeline is disposable. Any approved fingerprint it records dies
    # with this call; the caller's snapshot remains unchanged.
    pipeline._executed_fingerprints = set(snapshot.prior_fingerprints)
    verdict = pipeline.evaluate_proposal(proposal, list(deepcopy(snapshot.evidence_records)))

    return {
        "proposal_id": proposal.proposal_id,
        "target_id": snapshot.profile.target_id,
        "decision": "ALLOW" if verdict.approved else "DENY",
        "approved": verdict.approved,
        "rule_code": "APPROVED" if verdict.approved else _STAGE_CODES.get(
            verdict.failed_stage, "POLICY_REJECTED"
        ),
        "failed_stage": verdict.failed_stage,
        "explanation": verdict.reason,
        "policy_digest": _policy_digest(config),
        "trace": [
            {"stage": step.filter_name, "passed": step.passed, "explanation": step.detail}
            for step in verdict.filter_traces
        ],
    }


class OfflineEvaluationRun:
    """One process-local, decision-only experiment with pinned inputs."""

    def __init__(self, snapshot: EvaluationSnapshot, *, run_id: Optional[str] = None):
        from uuid import uuid4

        if not isinstance(snapshot, EvaluationSnapshot):
            raise TypeError("Expected EvaluationSnapshot")

        profile = snapshot.profile

        if (
            not isinstance(profile, TargetProfile)
            or profile.authorized is not True
        ):
            raise ValueError("Run requires an authorized target profile")

        records = snapshot.evidence_records

        if any(
            not isinstance(record, EvidenceRecord)
            for record in records
        ):
            raise TypeError("Run requires EvidenceRecord inputs")

        if any(
            record.target_id != profile.target_id
            for record in records
        ):
            raise ValueError("Foreign evidence in run snapshot")

        ids = [record.evidence_id for record in records]

        if any(
            not isinstance(value, str) or not value.strip()
            for value in ids
        ):
            raise ValueError("Invalid evidence ID in run snapshot")

        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate evidence ID in run snapshot")

        if any(
            not isinstance(value, str)
            for value in snapshot.prior_fingerprints
        ):
            raise TypeError("Run requires fingerprint strings")

        # These inputs belong to this experiment, not to its caller.
        self._snapshot = deepcopy(snapshot)
        if run_id is not None:
            import re
            if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
                raise ValueError("Invalid run ID")
        self._run_id = uuid4().hex if run_id is None else run_id
        self._schema_version = SCHEMA_VERSION
        self._strategies = StrategyRegistry.list_all()
        self._rules = json.loads(_canonical_json(_rule_manifest(self._strategies), allow_nan=False))
        self._rules_digest = _digest(self._rules, allow_nan=False)
        self._context_digest = _digest(self.export_context())

        self._policy_digest = _policy_digest(
            GatePolicyConfig.from_profile(self._snapshot.profile)
        )

    @property
    def run_id(self) -> str:
        return self._run_id

    def export_context(self) -> dict:
        """JSON-compatible copy of the pinned decision inputs."""
        return json.loads(_canonical_json({
            "version": 2,
            "snapshot": asdict(self._snapshot),
            "schema_version": self._schema_version,
            "strategy_ids": sorted(self._strategies),
            "rule_manifest": self._rules,
        }))

    def describe(self) -> dict:
        return {
            "run_id": self.run_id,
            "target_id": self._snapshot.profile.target_id,
            "schema_version": self._schema_version,
            "policy_digest": self._policy_digest,
            "rules_digest": self._rules_digest,
            "context_digest": self._context_digest,
            "strategy_ids": sorted(self._strategies),
            "mode": "offline",
            "snapshot_evidence_count": len(
                self._snapshot.evidence_records
            ),
            "snapshot_history_count": len(
                self._snapshot.prior_fingerprints
            ),
        }

    def _check_registry(self):
        if not _registry_matches(self._strategies):
            raise RuntimeError("Strategy registry changed; create a new run")
        try:
            current = _digest(_rule_manifest(self._strategies), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("Rule manifest changed; create a new run") from exc
        if current != self._rules_digest:
            raise RuntimeError("Rule manifest changed; create a new run")

    def evaluate(self, proposal: ActionProposal) -> dict:
        if not isinstance(proposal, ActionProposal):
            raise TypeError("Expected validated ActionProposal")

        self._check_registry()

        decision = evaluate_preview(
            deepcopy(proposal),
            deepcopy(self._snapshot),
        )

        self._check_registry()

        if decision["policy_digest"] != self._policy_digest:
            raise RuntimeError("Run policy changed")

        # Preview decisions never consume history or record observations.
        return {
            **decision,
            "run_id": self.run_id,
            "schema_version": self._schema_version,
        }


    def evaluate_bound(self, proposal: ActionProposal) -> dict:
        """Return a decision bound to the exact proposal and pinned context.

        The copied proposal is shared by the digest and evaluation. This is
        still an offline preview, not a capability to execute an HTTP request.
        """
        if not isinstance(proposal, ActionProposal):
            raise TypeError("Expected validated ActionProposal")
        candidate = deepcopy(proposal)
        return {
            **self.evaluate(candidate),
            "context_digest": self._context_digest,
            "proposal_digest": candidate.integrity_digest(),
        }

    def verify_metadata(self, metadata: dict) -> None:
        """Reject any disagreement with the locally selected run context."""
        self._check_registry()
        if (type(metadata) is not dict
                or _canonical_json(metadata, allow_nan=False)
                != _canonical_json(self.describe(), allow_nan=False)):
            raise ValueError("Run metadata differs from the selected context")

    def verify_bound_decision(self, proposal: ActionProposal, decision: dict) -> None:
        """Reproduce a remote preview locally, including trace and all bindings.

        This checks semantic consistency, not service authenticity or evidence
        of execution. A successful check never grants execution permission.
        """
        expected = self.evaluate_bound(proposal)
        if (type(decision) is not dict
                or _canonical_json(decision, allow_nan=False)
                != _canonical_json(expected, allow_nan=False)):
            raise ValueError("Decision differs from the selected context")


@dataclass(frozen=True)
class StrategyConformanceCase:
    case_id: str
    proposal: ActionProposal
    snapshot: EvaluationSnapshot
    expected_rule_code: str


def check_strategy_conformance(plugin_id: str, cases) -> dict:
    """Compare synthetic fixture decisions; not a plugin sandbox or certification."""
    import re
    from gate.strategies import STRATEGY_CHECK_FAILED, STRATEGY_INVALID_RESULT

    registry = StrategyRegistry.list_all()
    if type(plugin_id) is not str or plugin_id not in registry:
        raise ValueError("Expected an explicitly registered strategy identifier")
    if not isinstance(cases, (list, tuple)) or not 1 <= len(cases) <= 64:
        raise ValueError("Expected 1 to 64 conformance cases")

    valid_codes = set(_STAGE_CODES.values()) | {"APPROVED"}
    ids = set()
    for case in cases:
        if (not isinstance(case, StrategyConformanceCase)
                or type(case.case_id) is not str
                or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", case.case_id)
                or case.case_id in ids
                or not isinstance(case.proposal, ActionProposal)
                or case.proposal.action_type != ActionType.EXPLOIT
                or case.proposal.vuln_id != plugin_id
                or not isinstance(case.snapshot, EvaluationSnapshot)
                or type(case.expected_rule_code) is not str
                or case.expected_rule_code not in valid_codes):
            raise ValueError("Invalid strategy conformance case")
        ids.add(case.case_id)

    rules_digest = _digest(_rule_manifest(registry), allow_nan=False)
    rows = []
    for case in deepcopy(cases):
        evaluations = []
        for _ in range(2):
            if not _registry_matches(registry):
                raise RuntimeError("Strategy registry changed during conformance")
            run = OfflineEvaluationRun(case.snapshot)
            meta = run.describe()
            if meta["rules_digest"] != rules_digest:
                raise RuntimeError("Rule manifest changed during conformance")
            result = run.evaluate(case.proposal)
            result.pop("run_id")
            evaluations.append((result, meta["context_digest"]))

        first, second = evaluations
        decision = first[0]
        repeatable = first == second
        hook_error = any(item[0]["explanation"] in {
            STRATEGY_CHECK_FAILED, STRATEGY_INVALID_RESULT} for item in evaluations)
        matched = decision["rule_code"] == case.expected_rule_code

        rows.append({
            "case_id": case.case_id,
            "expected_rule_code": case.expected_rule_code,
            "rule_code": decision["rule_code"],
            "decision": decision["decision"],
            "proposal_digest": case.proposal.integrity_digest(),
            "policy_digest": decision["policy_digest"],
            "context_digest": first[1],
            "repeatable": repeatable,
            "matched": matched,
            "hook_error": hook_error,
            "passed": matched and repeatable and not hook_error,
        })

    passed_codes = {row["rule_code"] for row in rows if row["passed"]}
    coverage = {
        "scope_denial": "SCOPE_REJECTED" in passed_codes,
        "evidence_denial": "EVIDENCE_REJECTED" in passed_codes,
        "specialist_stage": bool(passed_codes & {"STRATEGY_REJECTED", "APPROVED"}),
    }

    return {
        "version": 1,
        "plugin_id": plugin_id,
        "rules_digest": rules_digest,
        "provenance": "SYNTHETIC_CONFORMANCE",
        "execution_authorized": False,
        "coverage": coverage,
        "cases": rows,
        "passed": all(coverage.values()) and all(row["passed"] for row in rows),
    }


def create_scenario_run(bound) -> OfflineEvaluationRun:
    """Evaluate using case-local synthetic inputs, never the live store."""
    from contracts.schemas import BoundScenarioCase, ScenarioPack, bind_scenario_profiles

    if not isinstance(bound, BoundScenarioCase):
        raise TypeError("Expected BoundScenarioCase")

    case, profile = bound.case, bound.profile
    checked, = bind_scenario_profiles(ScenarioPack(1, "single-case", (case,)),
                                     {profile.target_id: profile})
    if checked != bound:
        raise ValueError("Scenario binding changed")

    # Use a fixed timestamp so the same fixture creates the same context digest.
    records = tuple(EvidenceRecord(
        evidence_id=record.evidence_id,
        endpoint=profile.base_url.rstrip("/") + record.fixture_path,
        http_method=record.http_method, parameter="", payload_sent="",
        status_code=record.status_code, response_snippet=record.response_snippet,
        response_length=len(record.response_snippet.encode("utf-8")),
        target_id=profile.target_id, timestamp="1970-01-01T00:00:00+00:00",
    ) for record in case.initial_evidence)

    return OfflineEvaluationRun(EvaluationSnapshot(
        profile, records, frozenset(case.prior_fingerprints)))


def evaluate_scenario_proposal(bound, proposal: ActionProposal) -> dict:
    run = create_scenario_run(bound)

    return {"case_id": bound.case.case_id, "context_provenance": "SYNTHETIC_FIXTURE",
            "observed_http_response": False, "run": run.describe(),
            "decision_result": run.evaluate(proposal)}

# --- Merged from gate/passive_verification.py ---
from dataclasses import dataclass, field
from types import MappingProxyType

from contracts.schemas import (
    EvidenceRecord, PASSIVE_HEADER_TOKENS, PASSIVE_HEADER_MAX_COUNT,
    PASSIVE_HEADER_MAX_BYTES, passive_header_size,
    normalize_response_header_metadata, summarize_passive_header,
)

PASSIVE_VERSION = 3


@dataclass(frozen=True)
class ResponseObservation:
    target_id: str
    evidence_id: str
    status_code: int
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    headers_complete: bool = False

    def __post_init__(self):
        for identifier in (self.target_id, self.evidence_id):
            if (type(identifier) is not str or not identifier.strip()
                    or len(identifier) > 256 or not identifier.isprintable()):
                raise ValueError("Invalid observation identifier")
        if type(self.status_code) is not int or not 100 <= self.status_code <= 599:
            raise ValueError("Invalid observation status")
        if type(self.headers) is not tuple or len(self.headers) > PASSIVE_HEADER_MAX_COUNT:
            raise ValueError("Invalid observation headers")

        if type(self.headers_complete) is not bool:
            raise ValueError("Invalid header completeness")

        total = 0
        normalized = []
        for pair in self.headers:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError("Invalid observation header")
            name, value = pair
            total += passive_header_size(name, value)
            if total > PASSIVE_HEADER_MAX_BYTES:
                raise ValueError("Observation headers exceed limit")
            normalized.append((name.lower(), value))
        object.__setattr__(self, "headers", tuple(normalized))

    def values(self, name):
        return tuple(value for key, value in self.headers if key == name.lower())


@dataclass(frozen=True)
class PassiveCheck:
    check_id: str
    weakness_id: str
    title: str


@dataclass(frozen=True)
class PassiveResult:
    check_id: str
    weakness_id: str
    target_id: str
    evidence_id: str
    outcome: str
    reason: str
    version: int = PASSIVE_VERSION


def _html_applicability(status, fields):
    if not 200 <= status < 300:
        return "not_applicable", "NOT_SUCCESSFUL_RESPONSE"
    if status in (204, 205):
        return "not_applicable", "NO_RESPONSE_CONTENT"
    if status == 206:
        return "inconclusive", "PARTIAL_RESPONSE"
    if fields is None:
        return "inconclusive", "HEADERS_INCOMPLETE"

    types = fields["content-type"]
    if (len(types) != 1 or types[0]["shape"] != "single"
            or types[0]["token"] not in {"text/html", "other_media_type"}):
        return "inconclusive", "CONTENT_TYPE_UNCLEAR"
    if types[0]["token"] != "text/html":
        return "not_applicable", "NOT_HTML_RESPONSE"
    return None


def _ambiguous(entries):
    return len(entries) != 1 or entries[0]["shape"] == "comma_separated"


def _protection_header(fields, name, prefix, invalid_reason):
    entries = fields[name]
    if not entries:
        return "observed", prefix + "_MISSING"
    if _ambiguous(entries):
        return "inconclusive", prefix + "_AMBIGUOUS"
    if entries[0]["token"] is None:
        return "observed", invalid_reason
    return "not_observed", prefix + "_PRESENT"


def _nosniff(fields):
    return _protection_header(fields, "x-content-type-options",
                              "NOSNIFF_HEADER", "NOSNIFF_HEADER_UNEXPECTED")


def _csp(fields):
    entries = fields["content-security-policy"]
    if not entries:
        return "observed", "CSP_HEADER_MISSING"
    if _ambiguous(entries):
        return "inconclusive", "CSP_HEADER_AMBIGUOUS"
    if entries[0]["shape"] == "empty":
        return "observed", "CSP_HEADER_EMPTY"
    return "not_observed", "CSP_HEADER_PRESENT"


def _frame_protection(fields):
    # Effective framing rules require CSP directive analysis.
    if fields["content-security-policy"]:
        return "inconclusive", "FRAME_CSP_REQUIRES_ANALYSIS"
    return _protection_header(fields, "x-frame-options",
                              "FRAME_HEADER", "FRAME_HEADER_UNSUPPORTED")


def _referrer_policy(fields):
    entries = fields["referrer-policy"]
    if not entries:
        return "inconclusive", "REFERRER_POLICY_UNSPECIFIED"
    if _ambiguous(entries):
        return "inconclusive", "REFERRER_POLICY_AMBIGUOUS"
    token = entries[0]["token"]
    if token == "unsafe-url":
        return "observed", "REFERRER_UNSAFE_URL"
    if token is not None:
        return "not_observed", "REFERRER_UNSAFE_URL_NOT_DECLARED"
    return "inconclusive", "REFERRER_POLICY_UNRECOGNIZED"


_CHECKS = MappingProxyType({
    "html_csp": (
        PassiveCheck("html_csp", "security_misconfiguration", "HTML CSP header presence"),
        _csp,
    ),
    "html_frame_protection": (
        PassiveCheck("html_frame_protection", "clickjacking", "HTML framing header protection"),
        _frame_protection,
    ),
    "html_referrer_policy": (
        PassiveCheck("html_referrer_policy", "information_disclosure", "HTML explicit unsafe-url policy"),
        _referrer_policy,
    ),
    "html_nosniff": (
        PassiveCheck("html_nosniff", "security_misconfiguration", "HTML nosniff header"),
        _nosniff,
    ),
})


def list_passive_checks():
    return tuple(item[0] for _, item in sorted(_CHECKS.items()))


def evaluate_passive_check(check_id, observation):
    if type(check_id) is not str or check_id not in _CHECKS:
        raise ValueError("Unknown passive check")
    if type(observation) is not ResponseObservation:
        raise ValueError("Invalid response observation")
    fields = None
    if observation.headers_complete:
        fields = {
            name: [summarize_passive_header(name, value)
                   for value in observation.values(name)]
            for name in PASSIVE_HEADER_TOKENS
        }
    return _evaluate_summary(check_id, observation, fields)


def _evaluate_summary(check_id, observation, fields, *, head=False):
    descriptor, evaluate = _CHECKS[check_id]
    excluded = (("not_applicable", "HEAD_RESPONSE") if head else
                _html_applicability(observation.status_code, fields))
    outcome, reason = excluded or evaluate(fields)
    return PassiveResult(check_id, descriptor.weakness_id, observation.target_id,
                         observation.evidence_id, outcome, reason)


def evaluate_evidence_passively(record):
    """Derive descriptive results from stored summaries, not execution grants."""
    if type(record) is not EvidenceRecord:
        raise ValueError("Invalid evidence record")
    try:
        # Validate identity and status without pretending raw headers were captured.
        observation = ResponseObservation(record.target_id, record.evidence_id,
                                          record.status_code, ())
    except ValueError:
        return ()

    metadata = normalize_response_header_metadata(record.response_header_metadata)
    fields = (metadata["fields"] if metadata and
              metadata["complete_for_selected_headers"] else None)

    return tuple(_evaluate_summary(check.check_id, observation, fields,
                                   head=record.http_method == "HEAD")
                 for check in list_passive_checks())
