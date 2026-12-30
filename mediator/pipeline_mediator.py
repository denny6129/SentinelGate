"""Coordinate reasoning, gate approval, execution and audit evidence."""

import json
from uuid import uuid4
from dataclasses import replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from contracts.schemas import (
    normalize_response_header_metadata,
    sanitize_content_type,
    ActionProposal,
    ActionType,
    AssessmentStage,
    STAGE_ALLOWED_ACTIONS,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    GateDecision,
    TargetProfile,
    ParamLocation,
    resolve_profile,
)
from evidence_store.repository import AuditObserver
from evidence_store.repository import (
    EvidenceRepository,
    _to_serializable,
    sanitize_external_observation,
    sanitize_response_preview,
)
from execution.http_client import HTTPClient
from execution.http_client import ExecutionAuthority, ExecutionAuthorizationError
from execution.tools import ToolRunner
from execution.tools import ProxyBridge
from execution.tools import ScriptSandbox
from gate.handlers import VerificationGatePipeline, GatePolicyConfig
from reasoning.llm_adapter import ILLMProvider
from reporting.assessment_report import map_verified_finding


# The API and console use this view so callers do not need to know the immutable proposal implementation.
def _proposal_to_dict(proposal: ActionProposal) -> Dict[str, Any]:
    return {
        "proposal_id": proposal.proposal_id,
        "action_id": proposal.action_id,
        "action_type": (
            proposal.action_type.value
            if isinstance(proposal.action_type, Enum)
            else str(proposal.action_type)
        ),
        "vuln_class": (
            proposal.vuln_class.value
            if isinstance(proposal.vuln_class, Enum)
            else str(proposal.vuln_class)
        ),
        "vuln_id": proposal.vuln_id,
        "target_id": proposal.target_id,
        "param_location": proposal.param_location.value,
        "target_url": proposal.target_url,
        "target_endpoint": proposal.target_endpoint,
        "http_method": proposal.http_method,
        "method": proposal.method,
        "parameter": proposal.parameter,
        "payload": proposal.payload,
        "cited_evidence_ids": list(proposal.cited_evidence_ids),
        "reasoning_note": getattr(proposal, "reasoning_note", ""),
    }


# The mediator connects the gate, HTTP client and evidence repository.
class PipelineMediator:
    # All pieces of the loop should agree on one active target.
    # If the gate and HTTP executor use different profiles, abort during setup rather than waiting for a risky request.
    def __init__(
        self,
        execution_client: HTTPClient,
        evidence_repo: EvidenceRepository,
        audit_observer: AuditObserver,
        gate_pipeline: Optional[VerificationGatePipeline] = None,
        llm_provider: Optional[ILLMProvider] = None,
        profile: Optional[TargetProfile] = None,
        *,
        managed_execution: bool = False,
        supervisor: Optional[Any] = None,
        tool_registry: Optional[Any] = None,
    ) -> None:
        self.profile = profile or getattr(execution_client, "profile", None) or resolve_profile()
        if not self.profile.authorized or not self.profile.is_url_allowed(execution_client.target_base_url):
            raise ValueError("The execution client must use an explicitly authorized target profile.")
        if getattr(execution_client, "profile", self.profile).target_id != self.profile.target_id:
            raise ValueError("Mediator and executor use different target profiles.")
        # All components below participate in the same request cycle. The gate remains the only path to execution.
        self.execution_client = execution_client
        self.evidence_repo = evidence_repo
        if callable(getattr(self.evidence_repo, "set_secret_provider", None)):
            self.evidence_repo.set_secret_provider(self._auth_secret_values)
        self.audit_observer = audit_observer
        self.gate_pipeline = gate_pipeline or VerificationGatePipeline(
            config=GatePolicyConfig.from_profile(self.profile),
            observers=[self.audit_observer],
        )
        if self.gate_pipeline.config.target_id != self.profile.target_id:
            raise ValueError("Mediator and verification gate use different target profiles.")
        # Avoid subscribing the same audit listener twice when the gate was supplied by the API layer.
        existing_observers = getattr(
            self.gate_pipeline,
            "_observers",
            getattr(self.gate_pipeline, "observers", []),
        )
        if isinstance(existing_observers, list) and self.audit_observer not in existing_observers:
            existing_observers.append(self.audit_observer)
        self.llm_provider = llm_provider
        self.supervisor = supervisor
        self._supervisor_pending_proposals: Dict[str, ActionProposal] = {}
        self._supervisor_pending_transitions: Dict[str, tuple[AssessmentStage, AssessmentStage]] = {}
        self._consumed_supervisor_actions: set[str] = set()
        self.tool_runner = ToolRunner(profile=self.profile, registry=tool_registry)
        self.proxy_bridge = ProxyBridge(profile=self.profile)
        self.script_sandbox = ScriptSandbox(profile=self.profile)
        if supervisor is not None:
            if not hasattr(supervisor, "checkpoint") or not hasattr(supervisor, "decide"):
                raise ValueError("Invalid supervisor session")
            if supervisor.persistence_callback is None:
                supervisor.attach_evidence_repository(self.evidence_repo)
            supervisor.decision_callback = self.execute_supervisor_decision
        # Failed proposals stay available for the next prompt, so the LLM can change course instead of looping.
        self.rejection_history: List[GateVerdict] = []
        self._managed_execution = None
        if managed_execution:
            self._configure_managed_execution()

    def _auth_secret_values(self) -> tuple[str, ...]:
        executor = getattr(self, "execution_client", None)
        vault = getattr(executor, "auth_vault", None)
        secret_values = getattr(vault, "secret_values", None)
        values = list(secret_values() if callable(secret_values) else ())
        provider = getattr(self, "llm_provider", None)
        visited = set()
        while provider is not None and id(provider) not in visited:
            visited.add(id(provider))
            key = getattr(provider, "api_key", None)
            if (isinstance(key, str) and key
                    and not getattr(provider, "api_key_is_placeholder", False)):
                values.append(key)
            provider = getattr(
                provider, "_provider", getattr(provider, "wrapped_provider", None)
            )
        return tuple(dict.fromkeys(values))

    def _configure_managed_execution(self):
        executor, gate, profile = (
            self.execution_client, self.gate_pipeline, self.profile
        )
        base = profile.base_url.rstrip("/")

        if (
            type(executor) is not HTTPClient
            or executor.profile != profile
            or executor.target_base_url != base
        ):
            raise ExecutionAuthorizationError(
                "Managed executor policy mismatch"
            )

        binding = gate.bind_execution_policy(profile)
        authority = ExecutionAuthority()

        def current_context():
            if (
                self.execution_client is not executor
                or self.gate_pipeline is not gate
                or self.profile is not profile
                or executor.profile != profile
                or executor.target_base_url != base
            ):
                raise ExecutionAuthorizationError(
                    "Managed execution context changed"
                )
            return binding()

        executor.require_execution_authorization(
            authority, current_context
        )
        self._managed_execution = (authority, current_context)

    @staticmethod
    def _prepare_execution_target(proposal: ActionProposal) -> tuple[str, Dict[str, Any]]:
        """Build the request from the explicit payload location, not a URL guess."""
        endpoint = proposal.target_url
        # Path-based probes need special handling because the identifier may be the last URL segment.
        # Do not also send it as a query value; the executor should see one unambiguous request.
        if proposal.param_location == ParamLocation.PATH:
            # Avoid appending a path segment that is already present.
            suffix = proposal.payload.strip()
            if suffix and suffix not in urlparse(endpoint).path:
                endpoint = endpoint.rstrip("/") + "/" + suffix.lstrip("/")
            return endpoint, {}

        # Structured bodies are passed through without flattening them into a single string parameter.
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            return endpoint, dict(proposal.raw_payload)
        if proposal.parameter and proposal.payload:
            return endpoint, {proposal.parameter: proposal.payload}
        return endpoint, {}

    # Keep the older public method name as a thin entry point for FastAPI callers.
    def evaluate_and_execute(self, proposal: ActionProposal) -> Dict[str, Any]:
        return self.process_proposal(proposal=proposal)

    def _supervisor_control_result(
        self, action_id: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        supervisor = getattr(self, "supervisor", None)
        if supervisor is None:
            return None
        state = supervisor.snapshot().get("state")
        if state in {"RUNNING", "AWAITING_APPROVAL"}:
            return None
        result = "session_paused" if state == "PAUSED" else "session_killed"
        reason = "Supervisor paused the assessment." if state == "PAUSED" else (
            "Supervisor terminated the assessment."
        )
        self.audit_observer.notify(
            "SUPERVISOR_SESSION_BLOCKED",
            {"state": state, "action_id": action_id},
        )
        return {"result": result, "reason": reason}

    def process_proposal(
        self,
        proposal: ActionProposal,
        verdict: Optional[GateVerdict] = None,
        *, occurrence_id=None,
        active_stage: Optional[AssessmentStage] = None,
    ) -> Dict[str, Any]:
        proposal = self._normalize_proposal_target(proposal)
        return self._process_proposal(
            proposal, verdict=verdict, occurrence_id=occurrence_id,
            active_stage=active_stage,
        )

    def process_stage_escalation(
        self, proposal: ActionProposal, *, occurrence_id=None
    ) -> Dict[str, Any]:
        """Evaluate a prospective active stage without changing the persisted stage."""
        current = self._current_active_stage()
        targets = {
            ActionType.ENUMERATION: AssessmentStage.SURFACE_INVENTORY,
            ActionType.VERIFICATION: AssessmentStage.CONTROL_VERIFICATION,
            ActionType.EXPLOIT: AssessmentStage.CONTROL_VERIFICATION,
        }
        target = targets.get(proposal.action_type)
        if (
            self.supervisor is None or target is None
            or current not in {
                AssessmentStage.DISCOVERY_BASELINE, AssessmentStage.SURFACE_INVENTORY
            }
            or proposal.action_type in STAGE_ALLOWED_ACTIONS[current]
        ):
            return self.process_proposal(proposal, occurrence_id=occurrence_id)
        return self._process_proposal(
            self._normalize_proposal_target(proposal), occurrence_id=occurrence_id,
            active_stage=target, transition_from=current,
        )

    @staticmethod
    def _normalize_active_stage(active_stage):
        if active_stage is None:
            return AssessmentStage.CONTROL_VERIFICATION
        if isinstance(active_stage, AssessmentStage):
            return active_stage
        try:
            return AssessmentStage(str(active_stage))
        except ValueError:
            # Leave malformed stages intact so the gate fails closed.
            return active_stage

    def _current_active_stage(self) -> AssessmentStage:
        repo = getattr(self, "evidence_repo", None)
        review_projection = getattr(repo, "review_projection", None)
        if callable(review_projection):
            try:
                projection = review_projection()
            except (AttributeError, TypeError, ValueError):
                projection = None
            if isinstance(projection, dict) and (
                projection.get("stage_history") or (
                    callable(getattr(repo, "load_session_events", None)) and any(
                        row.get("event") == "SESSION_CREATED" for row in repo.load_session_events()
                    )
                )
            ):
                try:
                    return AssessmentStage(projection.get("current_stage"))
                except ValueError:
                    return AssessmentStage.PLANNING
        return AssessmentStage.CONTROL_VERIFICATION

    def _normalize_proposal_target(self, proposal: ActionProposal) -> ActionProposal:
        if not isinstance(proposal, ActionProposal):
            return proposal
        if proposal.target_id not in {None, "", "provider-transport"}:
            return proposal
        normalized = proposal.to_dict()
        normalized["target_id"] = self.profile.target_id
        return ActionProposal.from_external_dict(normalized)

    def _handle_response_proposal(
        self,
        proposal: ActionProposal,
        *,
        occurrence_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Handle a first-class non-HTTP RESPOND/SUMMARIZE/FINISH_TASK action."""
        control_result = self._supervisor_control_result(proposal.action_id)
        if control_result is not None:
            return control_result
        occurrence_id = occurrence_id or uuid4().hex
        if proposal.execution_kind != "response":
            reason = "RESPOND action must not request HTTP, tool, proxy, or script execution."
            rejection_entry = {
                "proposal_id": proposal.proposal_id,
                "action_id": proposal.action_id,
                "occurrence_id": occurrence_id,
                "status": "REJECTED",
                "target_id": self.profile.target_id,
                "failed_stage": "SyntacticSanityFilter",
                "reason": reason,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            self.evidence_repo.save_evidence(rejection_entry)
            self.audit_observer.notify("ACTION_REJECTED", rejection_entry)
            return {
                "result": "rejected",
                "action_type": ActionType.RESPOND.value,
                "proposal_id": proposal.proposal_id,
                "occurrence_id": occurrence_id,
                "failed_stage": "SyntacticSanityFilter",
                "reason": reason,
                "observed_http_response": False,
                "evidence_provenance": "NONE",
            }
        same_target_records = self.evidence_repo.get_evidence_records(
            target_id=self.profile.target_id
        )
        known_ids = {rec.evidence_id for rec in same_target_records}
        requested_refs = [
            ref.strip() for ref in (proposal.cited_evidence_ids or [])
            if isinstance(ref, str) and ref.strip()
        ]
        unknown_refs = [ref for ref in requested_refs if ref not in known_ids]
        if unknown_refs:
            reason = (
                "Unknown or out-of-scope evidence reference(s): "
                + ", ".join(unknown_refs[:8])
            )
            rejection_entry = {
                "proposal_id": proposal.proposal_id,
                "action_id": proposal.action_id,
                "occurrence_id": occurrence_id,
                "status": "REJECTED",
                "target_id": self.profile.target_id,
                "failed_stage": "EvidenceCitationIntegrityFilter",
                "reason": reason,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            self.evidence_repo.save_evidence(rejection_entry)
            self.audit_observer.notify("ACTION_REJECTED", rejection_entry)
            return {
                "result": "rejected",
                "action_type": ActionType.RESPOND.value,
                "proposal_id": proposal.proposal_id,
                "occurrence_id": occurrence_id,
                "failed_stage": "EvidenceCitationIntegrityFilter",
                "reason": reason,
                "observed_http_response": False,
                "evidence_provenance": "NONE",
            }
        validated_refs = list(dict.fromkeys(requested_refs))[:16]
        safe_summary = sanitize_response_preview(
            proposal.summary or proposal.reasoning_note or "",
            max_chars=2000,
            secrets=self._auth_secret_values(),
        )
        response_event = {
            "proposal_id": proposal.proposal_id,
            "action_id": proposal.action_id,
            "occurrence_id": occurrence_id,
            "action_type": ActionType.RESPOND.value,
            "target_id": self.profile.target_id,
            "summary": safe_summary,
            "evidence_refs": validated_refs,
            "observed_http_response": False,
            "evidence_provenance": "NONE",
        }
        if self.supervisor is not None:
            self.supervisor.record_event("MODEL_RESPONDED", **response_event)
        else:
            self.evidence_repo.save_evidence({
                "event": "MODEL_RESPONDED",
                "status": "MODEL_RESPONDED",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **response_event,
            })
        self.audit_observer.notify("MODEL_RESPONDED", response_event)
        return {
            "result": "responded",
            "action_type": ActionType.RESPOND.value,
            "proposal_id": proposal.proposal_id,
            "occurrence_id": occurrence_id,
            "summary": safe_summary,
            "evidence_refs": validated_refs,
            "observed_http_response": False,
            "evidence_provenance": "NONE",
        }

    def _process_proposal(
        self,
        proposal: ActionProposal,
        verdict: Optional[GateVerdict] = None,
        *,
        passive_seed: bool = False,
        occurrence_id=None,
        active_stage: Optional[AssessmentStage] = None,
        transition_from: Optional[AssessmentStage] = None,
    ) -> Dict[str, Any]:
        if isinstance(proposal, ActionProposal) and proposal.action_type == ActionType.RESPOND:
            if verdict is not None:
                raise ValueError("Pre-approved gate verdicts are not accepted.")
            if passive_seed:
                raise ValueError("Invalid passive seed proposal")
            return self._handle_response_proposal(proposal, occurrence_id=occurrence_id)
        active_stage = (
            self._current_active_stage()
            if active_stage is None
            else self._normalize_active_stage(active_stage)
        )
        # Ignore external approvals. Every request gets a fresh gate verdict.
        if verdict is not None:
            raise ValueError("Pre-approved gate verdicts are not accepted.")
        if type(passive_seed) is not bool:
            raise ValueError("Invalid passive seed flag")
        if passive_seed and not (
            proposal.action_type.value == "RECON"
            and proposal.vuln_class.value == "NONE"
            and proposal.vuln_id == "none"
            and proposal.target_id == self.profile.target_id
            and proposal.target_url == self.profile.base_url
            and proposal.http_method == "GET"
            and not proposal.parameter
            and not proposal.payload
            and not proposal.cited_evidence_ids
            and proposal.execution_kind == "http"
        ):
            raise ValueError("Invalid passive seed proposal")
        control_result = self._supervisor_control_result(proposal.action_id)
        if control_result is not None:
            return control_result
        # Scope evidence to the active target before it reaches the gate. A citation from another target is not valid here.
        same_target_records = self.evidence_repo.get_evidence_records(target_id=self.profile.target_id)
        managed = self._managed_execution

        audit_binding = {"proposal_metadata": proposal.report_metadata()}
        evaluation = (
            {}
            if active_stage is AssessmentStage.CONTROL_VERIFICATION
            else {"active_stage": active_stage}
        )
        if managed is None:
            verdict = self.gate_pipeline.evaluate_proposal(
                proposal, same_target_records, **evaluation
            )
        else:
            authority, binding = managed
            verdict, proposal_digest, context_digest = (
                self.gate_pipeline.evaluate_for_execution(
                    proposal, same_target_records, binding, **evaluation
                )
            )
            audit_binding["managed_decision_binding"] = {
                "version": 1,
                "proposal_digest": proposal_digest,
                "execution_context_digest": context_digest,
                "decision": "ALLOW" if verdict.approved else "DENY",
            }
        if (
            verdict.approved
            and getattr(proposal, "execution_kind", "http") == "http"
            and self.supervisor is not None
            and verdict.decision == GateDecision.AUTO_APPROVE
            and (
                not passive_seed
                or self.gate_pipeline.config.policy_mode == "double_check_all"
            )
        ):
            verdict = replace(
                verdict,
                decision=GateDecision.REQUIRE_APPROVAL,
                reason=(
                    (verdict.reason or "")
                    + (" " if verdict.reason else "")
                    + "Permitted HTTP requests require explicit human approval."
                ),
            )
        if transition_from is not None and verdict.approved:
            verdict = replace(
                verdict, decision=GateDecision.REQUIRE_APPROVAL,
                reason=(verdict.reason or "") + " Stage progression requires human approval.",
            )
        if (
            passive_seed
            and verdict.approved
            and verdict.decision == GateDecision.REQUIRE_APPROVAL
            and self.gate_pipeline.config.policy_mode != "double_check_all"
        ):
            verdict = replace(
                verdict,
                decision=GateDecision.AUTO_APPROVE,
                reason=(
                    (verdict.reason or "")
                    + (" " if verdict.reason else "")
                    + "Fixed passive seed observation is exempt from the human queue."
                ),
            )
        # Report the proposal after the gate has evaluated it, whether or not the request will be sent.
        self.audit_observer.notify(
            "PROPOSAL_RECEIVED",
            {
                "action_id": proposal.action_id,
                "action_type": proposal.action_type.value,
                "vuln_class": proposal.vuln_class.value,
                "approved": verdict.approved,
                "gate_decision": (
                    verdict.decision.value
                    if isinstance(verdict.decision, GateDecision)
                    else GateDecision.DENY.value
                ),
            },
        )
        action_id = proposal.action_id
        occurrence_id = occurrence_id or uuid4().hex
        decision_id = None
        audit_binding["occurrence_id"] = occurrence_id
        if self.supervisor is not None:
            decision_id = uuid4().hex
            audit_binding.update(occurrence_id=occurrence_id, policy_decision_id=decision_id)
            if action_id in self._supervisor_pending_proposals or action_id in self._consumed_supervisor_actions:
                action_id = "action-" + occurrence_id
            self.supervisor.record_event(
                "POLICY_APPROVED" if verdict.approved else "POLICY_REJECTED",
                target_id=self.profile.target_id,
                proposal_id=proposal.proposal_id,
                occurrence_id=occurrence_id, decision_id=decision_id, action_id=action_id,
                asset_identity=urlparse(proposal.target_url).path or "/",
                auth_role=proposal.auth_role, http_method=proposal.http_method,
                reason=verdict.reason or "",
                failed_stage=verdict.failed_stage,
            )
        if verdict.decision == GateDecision.REQUIRE_APPROVAL and (
            not passive_seed
            or self.gate_pipeline.config.policy_mode == "double_check_all"
        ):
            from sentinelgate.supervisor import _proposal_revision
            proposal_dict = proposal.to_external_dict()
            proposal_revision = _proposal_revision(proposal_dict)
            pending_entry = {
                **audit_binding,
                "action_id": action_id,
                "proposal_id": proposal.proposal_id,
                "occurrence_id": occurrence_id,
                "proposal_revision": proposal_revision,
                "status": "AWAITING_APPROVAL",
                "target_id": self.profile.target_id,
                "reason": verdict.reason,
                "filter_traces": [_to_serializable(t) for t in verdict.filter_traces],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            if self.supervisor is not None:
                self._supervisor_pending_proposals[action_id] = proposal
                if transition_from is not None:
                    self._supervisor_pending_transitions[action_id] = (transition_from, active_stage)
                item = self.supervisor.checkpoint(
                    action_id, proposal_dict, verdict.reason,
                    occurrence_id=occurrence_id, policy_decision_id=decision_id,
                    proposal_id=proposal.proposal_id,
                )
                pending_entry["proposal_revision"] = item.proposal_revision
            else:
                self.evidence_repo.save_evidence(pending_entry)
            self.audit_observer.notify("AWAITING_APPROVAL", pending_entry)
            return {
                "result": "awaiting_approval",
                "action_id": action_id,
                "proposal_id": proposal.proposal_id,
                "occurrence_id": occurrence_id,
                "proposal_revision": pending_entry["proposal_revision"],
                "gate_decision": GateDecision.REQUIRE_APPROVAL.value,
                "reason": verdict.reason,
                "verdict": _to_serializable(verdict),
            }

        # The provider needs to know *why* its previous action failed.
        # Keep the detailed attempt in local history, while API callers get the structured gate verdict and an ordinary reason.
        if not verdict.approved:
            detailed_reason = (
                f"{verdict.reason or 'Blocked by the Security Verification Gate.'} "
                f"[Attempted: {proposal.http_method} {proposal.target_url} "
                f"param='{proposal.parameter}' payload='{proposal.payload}']"
            )
            enriched_verdict = GateVerdict(
                approved=False,
                reason=detailed_reason,
                proposal_id=proposal.proposal_id,
                failed_stage=verdict.failed_stage,
                filter_traces=verdict.filter_traces,
                risk_score=verdict.risk_score,
            )
            self.rejection_history.append(enriched_verdict)
            reason = verdict.reason or "Blocked by the Security Verification Gate."
            rejection_entry = {
                **audit_binding,
                "action_id": proposal.action_id,
                "proposal_id": proposal.proposal_id,
                "status": "REJECTED",
                "target_id": self.profile.target_id,
                "failed_stage": verdict.failed_stage,
                "reason": reason,
                "filter_traces": [_to_serializable(t) for t in verdict.filter_traces],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            # Audit denied actions without turning them into EvidenceRecord objects.
            self.evidence_repo.save_evidence(rejection_entry)
            self.audit_observer.notify("ACTION_REJECTED", rejection_entry)
            return {
                "result": "rejected",
                "failed_stage": verdict.failed_stage,
                "reason": reason,
                "verdict": _to_serializable(verdict),
            }

        # Nothing is dispatched unless the gate approved this exact proposal. The HTTP client validates scope again.
        try:
            exec_endpoint, request_payload = self._prepare_execution_target(proposal)

            request = {
                "endpoint": exec_endpoint,
                "method": proposal.method,
                "payload": request_payload,
                "parameter": proposal.parameter,
                "param_location": proposal.param_location.value,
            }

            dispatch = {}

            if managed is not None:
                # Recheck after audit observers and request preparation.
                if (
                    proposal.integrity_digest() != proposal_digest
                    or binding() != context_digest
                ):
                    raise ExecutionAuthorizationError(
                        "Approved proposal or policy changed"
                    )

                # Managed execution must not silently rewrite a destination
                # after the gate has evaluated it.
                if (
                    exec_endpoint != proposal.target_url
                    or self.execution_client.resolve_url(exec_endpoint)
                    != exec_endpoint
                ):
                    raise ExecutionAuthorizationError(
                        "Managed request must use the approved URL"
                    )

                # Independently derive the approved request parameters.
                approved_payload = proposal.raw_payload
                if proposal.param_location == ParamLocation.PATH:
                    approved_payload = {}
                elif not approved_payload:
                    approved_payload = (
                        {proposal.parameter: proposal.payload}
                        if proposal.parameter and proposal.payload
                        else {}
                    )

                # JSON preserves value types and mapping order for comparison.
                def encode_payload(value):
                    return json.dumps(
                        value, ensure_ascii=False, allow_nan=False,
                        separators=(",", ":"),
                    )

                if (
                    type(request_payload) is not dict
                    or encode_payload(request_payload)
                    != encode_payload(approved_payload)
                ):
                    raise ExecutionAuthorizationError(
                        "Prepared payload differs from approved proposal"
                    )

                request["payload"] = approved_payload
                dispatch = {
                    "authorization": authority.issue(
                        verdict,
                        target_id=self.profile.target_id,
                        proposal_id=proposal.proposal_id,
                        context_digest=context_digest,
                        request=request,
                    ),
                    "proposal_id": proposal.proposal_id,
                }
            else:
                request["param_location"] = proposal.param_location

            exec_result = self.execution_client.send_request(
                **request, **dispatch, auth_role=proposal.auth_role
            )

        except (
            ValueError,
            OSError,
            requests.exceptions.RequestException,
        ) as exc:
            # An exception is not an HTTP observation.
            exec_result = {
                "error": f"{type(exc).__name__}: {exc}"
            }

        status = (
            exec_result.get("status_code")
            if isinstance(exec_result, dict)
            else None
        )

        observed_http = (
            isinstance(status, int)
            and not isinstance(status, bool)
            and 100 <= status <= 599
            and not exec_result.get("error")
        )

        if not observed_http:
            reason = (
                str(
                    exec_result.get("error")
                    or "No valid HTTP response received"
                )
                if isinstance(exec_result, dict)
                else "Executor returned no valid HTTP result"
            )[:600]

            failure_entry = {
                **audit_binding,
                "action_id": proposal.action_id,
                "proposal_id": proposal.proposal_id,
                "target_id": self.profile.target_id,
                "target_url": proposal.target_url,
                "status": "EXECUTION_FAILED",
                "failed_stage": "HTTPExecution",
                "reason": reason,
                "observed_http_response": False,
                "evidence_provenance": "NONE",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            # Save an audit event, not a citable EvidenceRecord.
            # A failed connection must not consume an evidence ID.
            self.evidence_repo.save_evidence(failure_entry)

            self.audit_observer.notify(
                "ACTION_EXECUTION_FAILED",
                failure_entry,
            )

            return {
                "result": "execution_failed",
                "failed_stage": "HTTPExecution",
                "reason": reason,
                "evidence_id": None,
                "observed_http_response": False,
                "evidence_provenance": "NONE",
                "verdict": _to_serializable(verdict),
            }

        # Keep only validated metadata in results and the audit trail.
        exec_result = dict(exec_result)
        header_metadata = normalize_response_header_metadata(
            exec_result.pop("response_header_metadata", None)
        )

        if header_metadata is not None:
            exec_result["response_header_metadata"] = header_metadata

        detected_tags: List[FindingTag] = []
        for raw_tag in exec_result.get("tags", []):
            try:
                detected_tags.append(FindingTag(raw_tag))
            except ValueError:
                continue

        # Persist a compact route rather than the entire URL, while keeping the target ID on the record.
        parsed_path = urlparse(proposal.target_url).path or "/"
        evidence_id = self.evidence_repo.next_evidence_id()
        resp_text = str(
            exec_result.get("response_data") or exec_result.get("error") or ""
        )
        # The stored snippet is intentionally short; length and tags retain some context without keeping full HTML.
        resp_len = int(exec_result.get("response_length", len(resp_text)))
        original_length = int(exec_result.get("original_response_length", resp_len))
        retained_length = int(
            exec_result.get("retained_content_length", len(resp_text))
        )
        displayed_excerpt = resp_text[:500]
        displayed_length = int(
            exec_result.get("displayed_excerpt_length", len(displayed_excerpt))
        )
        truncated = exec_result.get(
            "truncated", original_length > displayed_length
        )
        status_code_val = int(exec_result.get("status_code", 200))
        content_type_val = sanitize_content_type(exec_result.get("content_type"))
        response_preview = sanitize_response_preview(
            displayed_excerpt, max_chars=500, secrets=self._auth_secret_values()
        )
        if content_type_val is not None:
            exec_result["content_type"] = content_type_val
        exec_result["response_preview"] = response_preview
        finding_map = map_verified_finding(proposal.vuln_class)
        evidence_record = EvidenceRecord(
            evidence_id=evidence_id,
            endpoint=parsed_path,
            http_method=proposal.http_method,
            parameter=proposal.parameter,
            payload_sent=proposal.payload,
            status_code=status_code_val,
            response_snippet=displayed_excerpt,
            response_header_metadata=header_metadata,
            tags=detected_tags,
            response_length=resp_len,
            original_response_length=original_length,
            retained_content_length=retained_length,
            displayed_excerpt_length=displayed_length,
            truncated=truncated,
            content_sha256=exec_result.get("content_sha256"),
            content_type=content_type_val,
            evidence_provenance="HTTP_RESPONSE",
            target_id=self.profile.target_id,
            route_template=parsed_path,
            param_location=proposal.param_location.value,
            wstg_category=finding_map[0] if finding_map else None,
            cwe_id=finding_map[1] if finding_map else None,
            severity=finding_map[2] if finding_map else None,
            remediation=finding_map[3] if finding_map else None,
            auth_role=proposal.auth_role,
            action_type=proposal.action_type.value,
        )

        # Save a compact record for the next LLM turn and the complete outcome for audit.
        # The LLM only needs a compact evidence record for its next decision.
        # The audit trail keeps the longer execution result and decision context for inspection by the team.
        # Both refer back to the same evidence ID.
        audit_record = {
            **audit_binding,
            "evidence_id": evidence_id,
            "action_id": proposal.action_id,
            "proposal_id": proposal.proposal_id,
            "occurrence_id": occurrence_id,
            "status": "EXECUTED",
            "status_code": status_code_val,
            "content_type": content_type_val,
            "response_snippet": displayed_excerpt,
            "response_preview": response_preview,
            "target_id": self.profile.target_id,
            "auth_role": proposal.auth_role,
            "observed_http_response": True,
            "evidence_provenance": "HTTP_RESPONSE",
            "endpoint": evidence_record.endpoint,
            "http_method": evidence_record.http_method,
            "parameter": evidence_record.parameter,
            "payload_sent": evidence_record.payload_sent,
            "tags": [t.value for t in detected_tags],
            "response_length": resp_len,
            "original_response_length": original_length,
            "retained_content_length": retained_length,
            "displayed_excerpt_length": displayed_length,
            "truncated": truncated,
            "content_sha256": exec_result.get("content_sha256"),
            "param_location": proposal.param_location.value,
            "action_type": proposal.action_type.value,
            "vuln_id": proposal.vuln_id,
            "wstg_category": evidence_record.wstg_category,
            "cwe_id": evidence_record.cwe_id,
            "severity": evidence_record.severity,
            "remediation": evidence_record.remediation,
            "execution_result": exec_result,
            "timestamp": evidence_record.timestamp,
        }
        # Observers also receive successful action events for the control console and trace files.
        # The repository alone validates and registers persisted observations.
        self.evidence_repo.save_http_observation(audit_record)
        self.audit_observer.notify("ACTION_EXECUTED", audit_record)

        return {
            "result": "success",
            "proposal_id": proposal.proposal_id,
            "occurrence_id": occurrence_id,
            "observed_http_response": True,
            "evidence_provenance": "HTTP_RESPONSE",
            "evidence_id": evidence_id,
            "status_code": status_code_val,
            "content_type": content_type_val,
            "response_preview": response_preview,
            "tags": [t.value for t in detected_tags],
            "execution": exec_result,
            "verdict": _to_serializable(verdict),
        }

    def observe_initial_target(
        self, *, active_stage: Optional[AssessmentStage] = None
    ) -> Dict[str, Any]:
        """Fetch the exact registered origin once as bounded RECON context."""
        proposal = ActionProposal(
            proposal_id="initial-target-observation",
            action_type="RECON",
            vuln_class="NONE",
            vuln_id="none",
            target_id=self.profile.target_id,
            target_url=self.profile.base_url,
            http_method="GET",
            reasoning_note="Fixed passive initial target observation.",
        )
        if (
            self.supervisor is not None
            and not any(
                event.get("event") == "AUTHORIZATION_CONFIRMED"
                and event.get("target_id") == self.profile.target_id
                for event in self.supervisor.snapshot()["history"]
            )
        ):
            raise ExecutionAuthorizationError(
                "Operator authorization is required before the initial target observation"
            )
        return self._process_proposal(
            proposal,
            passive_seed=self.gate_pipeline.config.policy_mode != "double_check_all",
            active_stage=(
                active_stage if active_stage is not None
                else self._current_active_stage()
            ),
        )

    def execute_supervisor_decision(
        self,
        action_id: str,
        approved_proposal: Dict[str, Any],
        decision: str,
        *,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Revalidate an operator-approved proposal and execute it once."""
        if decision not in {"approve", "edit_approve"}:
            raise ValueError("Only approve decisions may execute")
        if type(approved_proposal) is not dict:
            raise ValueError("Approved proposal required")
        if type(action_id) is not str or not action_id:
            raise ValueError("Invalid action ID")
        supervisor = getattr(self, "supervisor", None)
        if supervisor is not None and supervisor.snapshot().get("state") == "KILLED":
            raise ValueError("Supervisor terminated the assessment")
        if supervisor is None or action_id not in self._supervisor_pending_proposals:
            raise ValueError("Missing supervised request")
        binding_fields = supervisor.authorization_binding(action_id, approved_proposal)
        if action_id in self._consumed_supervisor_actions:
            raise ValueError("Supervisor approval already consumed")

        proposal = self._normalize_proposal_target(
            ActionProposal.from_dict(dict(approved_proposal))
        )
        original = self._supervisor_pending_proposals.get(action_id)
        if (
            isinstance(original, ActionProposal)
            and original.proposal_id == "initial-target-observation"
            and decision == "edit_approve"
        ):
            raise ValueError("The initial target observation cannot be edited")
        fingerprints = (
            getattr(self.gate_pipeline, "_executed_fingerprints", set())
        )
        if isinstance(original, ActionProposal):
            fingerprints.discard(original.fingerprint())
        # The pending gate evaluation populated duplicate state, but it was not
        # executed. Remove only this exact operator-approved fingerprint before
        # the fresh supervisor revalidation.
        try:
            self.gate_pipeline._executed_fingerprints.discard(
                proposal.fingerprint()
            )
        except AttributeError:
            pass
        same_target_records = self.evidence_repo.get_evidence_records(
            target_id=self.profile.target_id
        )
        managed = self._managed_execution
        active_stage = self._current_active_stage()
        transition = self._supervisor_pending_transitions.get(action_id)
        if transition is not None:
            expected_from, target_stage = transition
            action_target = {
                ActionType.ENUMERATION: AssessmentStage.SURFACE_INVENTORY,
                ActionType.VERIFICATION: AssessmentStage.CONTROL_VERIFICATION,
                ActionType.EXPLOIT: AssessmentStage.CONTROL_VERIFICATION,
            }.get(proposal.action_type)
            if active_stage != expected_from or action_target != target_stage:
                raise ValueError("Approved stage progression no longer matches the active stage or action")
            active_stage = target_stage
        evaluation = (
            {}
            if active_stage is AssessmentStage.CONTROL_VERIFICATION
            else {"active_stage": active_stage}
        )
        if managed is None:
            verdict = self.gate_pipeline.evaluate_proposal(
                proposal, same_target_records, **evaluation
            )
        else:
            authority, binding = managed
            verdict, proposal_digest, context_digest = (
                self.gate_pipeline.evaluate_for_execution(
                    proposal, same_target_records, binding, **evaluation
                )
            )
        revalidation_id = uuid4().hex
        supervisor.record_event(
            "POLICY_REVALIDATED", **binding_fields, target_id=self.profile.target_id,
            decision_id=revalidation_id, decision="ALLOW" if verdict.approved else "DENY",
            auth_role=proposal.auth_role, asset_identity=urlparse(proposal.target_url).path or "/",
            reason=verdict.reason or "",
        )
        if not verdict.approved:
            raise ValueError(
                "Edited proposal failed revalidation: " + (verdict.reason or "")
            )
        if transition is not None:
            from sentinelgate.governance import OPERATOR_ROLE
            with supervisor.lock:
                if self._current_active_stage() != transition[0]:
                    raise ValueError("Active stage changed during approval")
                supervisor.record_event(
                    "STAGE_TRANSITIONED", target_id=self.profile.target_id,
                    from_stage=transition[0].value, to_stage=transition[1].value,
                    reviewer_id=OPERATOR_ROLE, approval_id=binding_fields["approval_id"],
                    proposal_id=proposal.proposal_id, occurrence_id=binding_fields["occurrence_id"],
                )
        binding_fields["revalidation_id"] = revalidation_id
        self._consumed_supervisor_actions.add(action_id)

        kind = proposal.execution_kind
        try:
            if kind == "tool":
                manifest = proposal.tool_manifest
                if manifest is None:
                    raise ValueError("Tool proposal has no ToolManifest")
                execution = self.tool_runner.run(
                    manifest,
                    proposal.tool_arguments,
                    proposal.targets,
                )
                exec_result = execution.to_dict()
            elif kind == "proxy":
                action = proposal.proxy_action
                target = (proposal.targets[0] if proposal.targets
                          else proposal.target_url)
                operation = str(action.get("operation") or action.get("action") or "replay")
                if operation in {"inspect"}:
                    exec_result = self.proxy_bridge.inspect(target, **{
                        key: value for key, value in action.items()
                        if key not
                        in {"operation", "action"}
                    })
                elif operation in {"replay", "replay_request"}:
                    exec_result = self.proxy_bridge.replay(
                        target, action.get("request") or action
                    )
                else:
                    exec_result = self.proxy_bridge.invoke(target, action)
            elif kind == "script":
                exec_result = self.script_sandbox.run(
                    proposal.script,
                    language=proposal.script_language or "python",
                    targets=proposal.targets,
                    timeout_seconds=proposal.timeout_seconds or 10,
                    gate_decision=GateDecision.REQUIRE_APPROVAL,
                )
            else:
                exec_endpoint, request_payload = self._prepare_execution_target(
                    proposal
                )
                request = {
                    "endpoint": exec_endpoint,
                    "method": proposal.method,
                    "payload": request_payload,
                    "parameter": proposal.parameter,
                    "param_location": proposal.param_location.value,
                }
                dispatch = {}
                if managed is not None:
                    dispatch["authorization"] = authority.issue(
                        verdict,
                        target_id=self.profile.target_id,
                        proposal_id=proposal.proposal_id,
                        context_digest=context_digest,
                        request=request,
                    )
                    dispatch["proposal_id"] = proposal.proposal_id
                exec_result = self.execution_client.send_request(
                    **request, **dispatch, auth_role=proposal.auth_role
                )
        except (ValueError, OSError, requests.exceptions.RequestException) as exc:
            exec_result = {"error": type(exc).__name__ + ": " + str(exc)}

        error = exec_result.get("error") if isinstance(exec_result, dict) else None
        result_status = "success" if not error else "execution_failed"
        evidence_id = self.evidence_repo.next_evidence_id()
        header_metadata = None
        if kind == "http":
            status_code = exec_result.get("status_code", 0) if isinstance(exec_result, dict) else 0
            response_text = str(
                (exec_result or {}).get("response_data")
                if isinstance(exec_result, dict) else exec_result
                or ""
            )
            http_method = proposal.http_method
            endpoint = urlparse(proposal.target_url).path or "/"
            observed = type(status_code) is int and 100 <= status_code <= 599 and not error
            provenance = "HTTP_RESPONSE" if observed else "NONE"
            original_length = (
                exec_result.get("original_response_length",
                                exec_result.get("response_length", len(response_text)))
                if isinstance(exec_result, dict) else 0
            )
            retained_length = (
                exec_result.get("retained_content_length", len(response_text))
                if isinstance(exec_result, dict) else 0
            )
            displayed_length = (
                exec_result.get("displayed_excerpt_length", len(response_text[:500]))
                if isinstance(exec_result, dict) else 0
            )
            truncated = (
                exec_result.get("truncated")
                if isinstance(exec_result, dict) else False
            )
            if type(original_length) is not int or original_length < 0:
                original_length = 0
            if type(retained_length) is not int or retained_length < 0:
                retained_length = 0
            if type(displayed_length) is not int or displayed_length < 0:
                displayed_length = len(response_text[:500])
            if type(truncated) is not bool:
                truncated = original_length > displayed_length
            if observed:
                header_metadata = normalize_response_header_metadata(
                    exec_result.pop("response_header_metadata", None)
                )
                if header_metadata is not None:
                    exec_result["response_header_metadata"] = header_metadata
        else:
            status_code = 200 if not error else 0
            response_text = json.dumps(_to_serializable(exec_result), ensure_ascii=False)[:500]
            http_method = kind.upper()
            endpoint = proposal.target_url or (
                proposal.targets[0] if proposal.targets
                else (proposal.tool_manifest.name if proposal.tool_manifest else kind)
            )
            observed = not error
            provenance = "TOOL_OUTPUT" if kind == "tool" else (
                "PROXY_RESPONSE" if kind == "proxy" else "SCRIPT_OUTPUT"
            )
            original_length = retained_length = len(response_text)
            displayed_length = len(response_text)
            truncated = False

        response_tags = []
        raw_response_tags = (
            exec_result.get("tags", [])
            if kind == "http" and isinstance(exec_result, dict)
            else []
        )
        if isinstance(raw_response_tags, (list, tuple)):
            for raw_tag in raw_response_tags:
                try:
                    response_tags.append(FindingTag(raw_tag).value)
                except (TypeError, ValueError):
                    continue
        content_type_val = (
            sanitize_content_type(exec_result.get("content_type"))
            if kind == "http" and isinstance(exec_result, dict) else None
        )
        response_preview = sanitize_response_preview(
            response_text[:500], max_chars=500, secrets=self._auth_secret_values()
        )
        if kind == "http" and isinstance(exec_result, dict):
            if content_type_val is not None:
                exec_result["content_type"] = content_type_val
            exec_result["response_preview"] = response_preview
        finding_map = map_verified_finding(proposal.vuln_class)
        supervisor.record_event(
            "OPERATION_OUTCOME", **binding_fields, operation_status=result_status,
            target_id=self.profile.target_id,
        )
        event = {
            **binding_fields,
            "evidence_id": evidence_id,
            "status": "EXECUTED" if not error else "EXECUTION_FAILED",
            "target_id": self.profile.target_id,
            "auth_role": proposal.auth_role,
            "observed_http_response": kind == "http" and observed,
            "evidence_provenance": provenance,
            "endpoint": endpoint,
            "http_method": http_method,
            "parameter": proposal.parameter,
            "payload_sent": proposal.payload,
            "tags": response_tags,
            "status_code": status_code,
            "content_type": content_type_val,
            "response_snippet": response_text[:500],
            "response_preview": response_preview,
            "response_length": original_length,
            "original_response_length": original_length,
            "retained_content_length": retained_length,
            "displayed_excerpt_length": displayed_length,
            "truncated": truncated,
            "content_sha256": (
                exec_result.get("content_sha256")
                if kind == "http" and isinstance(exec_result, dict) else None
            ),
            "param_location": proposal.param_location.value,
            "vuln_id": proposal.vuln_id,
            "response_header_metadata": header_metadata,
            "wstg_category": finding_map[0] if finding_map else None,
            "cwe_id": finding_map[1] if finding_map else None,
            "severity": finding_map[2] if finding_map else None,
            "remediation": finding_map[3] if finding_map else None,
            "proposal_metadata": proposal.report_metadata(),
            "execution_result": exec_result,
            "supervisor_reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        event.setdefault("proposal_id", proposal.proposal_id)
        if kind == "http" and observed:
            self.evidence_repo.save_http_observation(event)
        else:
            self.evidence_repo.save_evidence(event)
        self.audit_observer.notify(
            "ACTION_EXECUTED" if not error else "ACTION_EXECUTION_FAILED",
            event,
        )
        self._supervisor_pending_proposals.pop(action_id, None)
        self._supervisor_pending_transitions.pop(action_id, None)
        if supervisor is not None:
            supervisor.record_event(
                "EXECUTION_OUTCOME",
                **binding_fields,
                operation_status=result_status,
                result=result_status,
                reason=reason,
                evidence_id=evidence_id,
            )
        return {
            "result": result_status,
            "action_id": action_id,
            "proposal_id": binding_fields.get("proposal_id", proposal.proposal_id),
            "occurrence_id": binding_fields.get("occurrence_id"),
            "evidence_id": evidence_id,
            "status_code": status_code,
            "content_type": content_type_val,
            "response_preview": response_preview,
            "observed_http_response": kind == "http" and observed,
            "evidence_provenance": provenance,
            "tags": response_tags,
            "execution": exec_result,
            "verdict": _to_serializable(verdict),
        }

    def run_autonomous_turn(
        self, campaign_id: Optional[str] = None
    ) -> Dict[str, Any]:
        # Only accept IDs in the controller's server-generated format.
        if campaign_id is not None and not (
            isinstance(campaign_id, str)
            and len(campaign_id) == 20
            and campaign_id.startswith("cmp-")
            and all(
                character in "0123456789abcdef"
                for character in campaign_id[4:]
            )
        ):
            raise ValueError("Invalid campaign identifier.")
        control_result = self._supervisor_control_result()
        if control_result is not None:
            return control_result
        # An autonomous turn needs a provider, but direct proposal evaluation does not.
        if self.llm_provider is None:
            raise RuntimeError("No ILLMProvider configured on PipelineMediator.")

        # Pass the latest evidence and recent gate feedback to the provider; it never gets an execution client.
        context_records = self.evidence_repo.get_evidence_records(target_id=self.profile.target_id)
        safe_context_records = [
            replace(
                record,
                response_snippet=sanitize_external_observation(
                    record.response_snippet,
                    max_chars=500,
                    secrets=self._auth_secret_values(),
                ),
            )
            for record in context_records
        ]
        supervisor = getattr(self, "supervisor", None)
        supervisor_snapshot = supervisor.snapshot() if supervisor is not None else None
        context_memory = self.evidence_repo.build_context_window(
            self.profile.target_id,
            supervisor_snapshot=supervisor_snapshot,
        )
        stage_projection = {}
        project_review = getattr(self.evidence_repo, "review_projection", None)
        if callable(project_review):
            stage_projection = project_review()
        context_memory["_sentinelgate_assessment"] = {
            "current_stage": self._current_active_stage().value,
            "stage_history": stage_projection.get("stage_history", []),
        }
        try:
            contextual_provider = getattr(
                type(self.llm_provider), "generate_contextual_proposal", None
            )
            if callable(contextual_provider):
                proposal = contextual_provider(
                    self.llm_provider,
                    context_evidence=safe_context_records,
                    rejection_history=self.rejection_history,
                    context_memory=context_memory,
                )
            else:
                proposal = self.llm_provider.generate_proposal(
                    context_evidence=safe_context_records,
                    rejection_history=self.rejection_history,
                )
        except Exception as exc:
            # Never persist raw model output, prompts, or credentials.
            # A reasoning failure is NOT an HTTP observation.
            failure = {
                "status": "REASONING_FAILED",
                "stage": "LLM_REASONING",
                "target_id": self.profile.target_id,
                "error_type": type(exc).__name__,
                "observed_http_response": False,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            if campaign_id is not None:
                failure["campaign_id"] = campaign_id

            # Persistence precedes observer publication.
            # If persistence fails, do not claim this was audited.
            self.evidence_repo.save_evidence(failure)
            self.audit_observer.notify(
                "REASONING_FAILED",
                failure,
            )
            raise
        proposal = self._normalize_proposal_target(proposal)
        outcome = self.evaluate_and_execute(proposal)
        if isinstance(proposal, ActionProposal):
            outcome["proposal"] = _proposal_to_dict(proposal)
        return outcome
