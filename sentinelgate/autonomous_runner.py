"""Human-supervised multi-turn assessment orchestration."""

import os
import re
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional

from contracts.schemas import ActionProposal, EvidenceRecord
from evidence_store.repository import EvidenceRepository, sanitize_external_observation
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import ContextBudget, ILLMProvider, ProviderOutputError
from reporting.assessment_report import (
    build_repository_report_context,
    build_verified_findings_report,
    persist_verified_findings_report,
)
from sentinelgate.supervisor import SupervisorSession


class SupervisedAssessmentRunner:
    def __init__(
        self,
        llm_provider: ILLMProvider,
        mediator: PipelineMediator,
        supervisor: SupervisorSession,
        evidence_repository: Optional[EvidenceRepository] = None,
        *,
        tool_registry: Optional[Any] = None,
        max_turns: int = 10,
        report_out: Optional[os.PathLike | str] = None,
        context_profile: str = "compact_local",
        context_max_chars: Optional[int] = None,
        snippet_max_chars: Optional[int] = None,
    ) -> None:
        if not isinstance(llm_provider, ILLMProvider):
            raise TypeError("Expected an ILLMProvider")
        if not isinstance(mediator, PipelineMediator):
            raise TypeError("Expected a PipelineMediator")
        if not isinstance(supervisor, SupervisorSession):
            raise TypeError("Expected a SupervisorSession")
        if mediator.supervisor is not supervisor:
            raise ValueError("Runner and mediator must share the same SupervisorSession")
        if type(max_turns) is not int or max_turns < 1:
            raise ValueError("max_turns must be a positive integer")
        budget = ContextBudget.for_profile(context_profile)
        if context_max_chars is not None:
            if type(context_max_chars) is not int or context_max_chars < 512:
                raise ValueError("context_max_chars must be at least 512")
            budget = ContextBudget(
                budget.profile, context_max_chars, budget.max_snippet_chars
            )
        if snippet_max_chars is not None:
            if type(snippet_max_chars) is not int or snippet_max_chars < 128:
                raise ValueError("snippet_max_chars must be at least 128")
            budget = ContextBudget(
                budget.profile, budget.max_context_chars, snippet_max_chars
            )
        ContextBudget.from_dict(budget.to_dict())
        if tool_registry is not None and not callable(
            getattr(tool_registry, "render_prompt_catalog", None)
        ):
            raise TypeError("Tool registry must render a prompt catalog")

        self.llm_provider = llm_provider
        self.mediator = mediator
        self.supervisor = supervisor
        self.evidence_repository = evidence_repository or mediator.evidence_repo
        if self.evidence_repository is not mediator.evidence_repo:
            raise ValueError("Runner and mediator must share the same EvidenceRepository")
        if self.supervisor.persistence_callback is None:
            self.supervisor.attach_evidence_repository(
                self.evidence_repository
            )
        self.tool_registry = tool_registry
        self.max_turns = max_turns
        self.report_out = Path(report_out) if report_out is not None else None
        self.context_budget = budget
        self.context_diagnostics = None
        self.status = "ready"
        self.turns: List[Dict[str, Any]] = []
        self.initial_observation: Optional[Dict[str, Any]] = None
        self.steps_completed = 0
        self.operator_focus = ""
        self._continuation_lock = threading.RLock()
        self._continuation_ids: set[str] = set()

    def set_operator_focus(self, value: str) -> None:
        if type(value) is not str or len(value) > 2000:
            raise ValueError("Operator focus must be a string of at most 2000 characters")
        opening = "<<<BEGIN UNTRUSTED EXTERNAL DATA>>>\n"
        closing = "\n<<<END UNTRUSTED EXTERNAL DATA>>>"
        submitted = value.strip()
        bounded = sanitize_external_observation(
            submitted,
            max_chars=1200,
            secrets=self.evidence_repository._secret_values(),
        )
        self.operator_focus = bounded[len(opening):-len(closing)]
        self.supervisor.record_event(
            "OPERATOR_FOCUS_UPDATED",
            input_length=len(value),
            stored_length=len(self.operator_focus),
            sanitized=submitted != self.operator_focus,
            truncated="[TRUNCATED]" in self.operator_focus,
        )

    @property
    def lifecycle_state(self) -> str:
        state = self.supervisor.snapshot().get("state")
        if state == "PAUSED":
            return "PAUSED"
        if state == "AWAITING_APPROVAL":
            return "AWAITING_APPROVAL"
        return {
            "ready": "READY",
            "running": "RUNNING",
            "max_turns": "BUDGET_EXHAUSTED",
            "provider_complete": "COMPLETED",
            "completed": "COMPLETED",
            "failed": "FAILED",
            "interrupted": "INTERRUPTED",
            "killed": "STOPPED",
            "stopped": "STOPPED",
        }.get(self.status, "CREATED")

    def extend_step_budget(
        self, additional_steps: int = 8, *, continuation_id: Optional[str] = None
    ) -> bool:
        with self._continuation_lock:
            if type(additional_steps) is not int or additional_steps != 8:
                raise ValueError("Continuation must add exactly eight steps")
            if continuation_id is not None and (
                type(continuation_id) is not str
                or not continuation_id.strip()
                or len(continuation_id) > 128
            ):
                raise ValueError("Invalid continuation ID")
            if continuation_id is not None and continuation_id in self._continuation_ids:
                return False
            if self.status not in {"max_turns", "provider_complete", "completed"}:
                raise ValueError("Only a completed assessment can be continued")
            if self.max_turns + additional_steps > 256:
                raise ValueError("Assessment step budget cannot exceed 256")
            previous = self.max_turns
            self.max_turns += additional_steps
            if continuation_id is not None:
                self._continuation_ids.add(continuation_id)
            self.supervisor.record_event(
                "BUDGET_AMENDED",
                previous_max_steps=previous,
                max_steps=self.max_turns,
                additional_steps=additional_steps,
                continuation_id=continuation_id,
            )
            return True

    def has_continuation(self, continuation_id: str) -> bool:
        with self._continuation_lock:
            return continuation_id in self._continuation_ids

    def _record_activity(self, message: str, **fields: Any) -> None:
        opening = "<<<BEGIN UNTRUSTED EXTERNAL DATA>>>\n"
        closing = "\n<<<END UNTRUSTED EXTERNAL DATA>>>"

        def safe_text(value: str, max_chars: int = 1000) -> str:
            # Strip private reasoning before the HTML sanitizer discards its delimiters.
            if re.search(r"<\s*/?\s*think\b", value, re.I):
                value = re.sub(r"<\s*think\b[^>]*>.*?<\s*/\s*think\s*>", "", value,
                               flags=re.I | re.S)
                if re.search(r"<\s*/?\s*think\b", value, re.I):
                    return "Private reasoning omitted."
            bounded = sanitize_external_observation(
                value,
                max_chars=max_chars,
                secrets=self.evidence_repository._secret_values(),
            )
            return bounded[len(opening):-len(closing)]

        safe_message = safe_text(message)
        for key, value in fields.items():
            if isinstance(value, str):
                fields[key] = safe_text(value, max_chars=500)
        fields.setdefault("category", "assessment_progress")
        self.supervisor.record_event(
            "SESSION_ACTIVITY",
            message=safe_message,
            **fields,
        )

    def _context(self) -> tuple[List[EvidenceRecord], Dict[str, Any]]:
        profile = self.mediator.profile
        records = self.evidence_repository.get_evidence_records(
            target_id=profile.target_id
        )
        bounded = []
        used_chars = 0
        secrets = self.evidence_repository._secret_values()
        for record in reversed(records):
            safe_snippet = sanitize_external_observation(
                record.response_snippet,
                max_chars=self.context_budget.max_snippet_chars,
                secrets=secrets,
            )
            cost = len(safe_snippet) + len(record.endpoint) + 128
            if bounded and used_chars + cost > self.context_budget.max_context_chars // 2:
                break
            if not bounded and cost > self.context_budget.max_context_chars // 2:
                safe_snippet = sanitize_external_observation(
                    record.response_snippet,
                    max_chars=max(
                        128,
                        self.context_budget.max_context_chars // 2
                        - len(record.endpoint) - 128,
                    ),
                    secrets=secrets,
                )
                cost = len(safe_snippet) + len(record.endpoint) + 128
            bounded.append(replace(record, response_snippet=safe_snippet))
            used_chars += cost
        bounded.reverse()

        diagnostics = {
            "evidence_omitted": len(bounded) < len(records),
            "snippet_truncated": any(
                "[TRUNCATED]" in record.response_snippet for record in bounded
            ),
        }
        memory = self.evidence_repository.build_context_window(
            profile.target_id,
            max_chars=max(256, self.context_budget.max_context_chars // 3),
            supervisor_snapshot=self.supervisor.snapshot(),
            diagnostics=diagnostics,
        )
        self.context_diagnostics = diagnostics
        memory["_sentinelgate_budget"] = self.context_budget.to_dict()
        memory["_sentinelgate_active_target_profile"] = profile
        memory["_sentinelgate_operator_focus"] = self.operator_focus
        return bounded, memory

    def _wait_until_resolved(self, action_id: str) -> Dict[str, Any]:
        while True:
            snapshot = self.supervisor.snapshot()
            for event in reversed(snapshot["history"]):
                if (
                    event.get("action_id") == action_id
                    and event.get("event")
                    in {"APPROVED", "EDIT_APPROVED", "REJECTED"}
                ):
                    decision = event["event"]
                    return {
                        "state": snapshot["state"],
                        "feedback": {
                            "decision": decision,
                            "reason": event.get("reason", ""),
                            "action_id": action_id,
                            "execution_result": event.get("execution_result"),
                        },
                    }
            if snapshot["state"] == "KILLED":
                return {"state": "KILLED", "feedback": snapshot.get("feedback")}
            if snapshot["state"] == "PAUSED" or any(
                item["action_id"] == action_id for item in snapshot["pending"]
            ):
                self.supervisor.wait_for_change(snapshot["revision"])
                continue
            return {"state": snapshot["state"], "feedback": snapshot.get("feedback")}

    def _wait_if_paused(self) -> bool:
        while True:
            snapshot = self.supervisor.snapshot()
            if snapshot["state"] == "KILLED":
                return False
            if snapshot["state"] != "PAUSED":
                return True
            self.supervisor.wait_for_change(snapshot["revision"])

    def _export_report(self) -> Optional[Dict[str, Any]]:
        if self.report_out is None:
            return None

        self.supervisor.record_event(
            "REPORT_GENERATED",
            target_id=self.mediator.profile.target_id,
            assessment_state=self.lifecycle_state,
        )
        findings = []
        target_id = self.mediator.profile.target_id
        for event in self.evidence_repository.get_all_evidences():
            if event.get("target_id") != target_id:
                continue
            if not (
                event.get("finding_verified") is True
                or event.get("verification_status") == "VERIFIED"
            ):
                continue
            finding = {
                "finding_id": event.get("finding_id"),
                "verified": True,
                "vuln_class": event.get("vuln_class") or event.get("weakness"),
                "evidence_ids": event.get("evidence_ids"),
                "target_id": event.get("target_id"),
            }
            for field in ("wstg_category", "cwe_id", "severity"):
                if event.get(field) is not None:
                    finding[field] = event[field]
            findings.append(finding)

        profile = self.mediator.profile
        gate_config = self.mediator.gate_pipeline.config
        identity = self.llm_provider.model_identity()
        provider_metadata = {
            key: identity[key]
            for key in (
                "provider", "requested_model", "reported_model",
                "requested_model_source", "reported_model_source",
            )
            if isinstance(identity, dict) and key in identity
        }
        events = self.evidence_repository.load_session_events()
        termination = next(
            (
                event["data"].get("reason") or event["data"].get("status")
                for event in reversed(events)
                if event["event"] in {"TERMINATED", "EXECUTION_OUTCOME"}
            ),
            None,
        )
        report_context = build_repository_report_context(
            self.evidence_repository,
            target_id=target_id,
            authorized_scope={
                "target_id": profile.target_id,
                "base_url": profile.base_url,
                "authorized": profile.authorized,
                "scope_description": profile.scope_description,
                "allowed_origins": sorted(profile.allowed_origins),
                "allowed_methods": sorted(profile.allowed_methods),
                "allowed_hosts": sorted(profile.allowed_hosts),
                "allowed_ports": sorted(profile.allowed_ports),
            },
            policy_config={
                "version": "1",
                "policy_mode": gate_config.policy_mode,
                "target_id": gate_config.target_id,
                "authorized": gate_config.authorized,
                "max_payload_length": gate_config.max_payload_length,
            },
            provider_model_metadata=provider_metadata,
            lifecycle=self.lifecycle_state,
            termination_reason=termination,
        )
        evaluations = report_context.pop("evaluations")
        report = build_verified_findings_report(
            findings,
            self.evidence_repository.get_evidence_records(
                target_id=target_id
            ),
            target_id=target_id,
            coverage_statuses=self.evidence_repository.get_control_coverage_statuses(
                target_id
            ),
            control_evaluations=evaluations,
            report_context=report_context["context"],
        )
        report["assessment_state"] = self.lifecycle_state
        report["session_accounting"] = (
            self.evidence_repository.get_session_accounting()
        )
        persist_verified_findings_report(report, self.report_out)
        return report

    def run(self) -> Dict[str, Any]:
        turns = self.turns
        operator_guidance: List[str] = []
        secret_values = self.evidence_repository._secret_values()
        status = "max_turns"
        self.status = "running"

        if self.initial_observation is None and self._wait_if_paused():
            self._record_activity(
                "Fetching initial target observation...",
                phase="initial_observation",
            )
            seed_outcome = self.mediator.observe_initial_target()
            if seed_outcome.get("result") == "awaiting_approval":
                self._record_activity(
                    "Initial target observation queued for explicit operator approval.",
                    phase="initial_observation_queued",
                    proposal_id="initial-target-observation",
                )
                resolved = self._wait_until_resolved(
                    seed_outcome["action_id"]
                )
                feedback = resolved.get("feedback") or {}
                if feedback.get("decision") in {"APPROVED", "EDIT_APPROVED"}:
                    seed_outcome = feedback.get("execution_result") or {
                        "result": "execution_failed",
                        "reason": "Approved initial observation returned no result.",
                    }
                elif feedback.get("decision") == "REJECTED":
                    seed_outcome = {
                        "result": "authorization_rejected",
                        "reason": feedback.get("reason") or "Operator rejected initial observation.",
                    }
                elif resolved.get("state") in {"KILLED", "INTERRUPTED"}:
                    status = "killed"
                    seed_outcome = {
                        "result": "authorization_interrupted",
                        "reason": "Session stopped before initial observation authorization.",
                    }
                else:
                    seed_outcome = {
                        "result": "authorization_failed",
                        "reason": "Initial observation was not explicitly authorized.",
                    }
            self.initial_observation = {
                "result": seed_outcome.get("result"),
                "observed_http_response": (
                    seed_outcome.get("observed_http_response") is True
                ),
                "evidence_id": seed_outcome.get("evidence_id"),
            }
            if self.initial_observation["observed_http_response"]:
                self._record_activity(
                    "Initial target observation recorded as "
                    f"{self.initial_observation['evidence_id']}.",
                    phase="initial_observation",
                    evidence_id=self.initial_observation["evidence_id"],
                )
            else:
                self._record_activity(
                    "Initial target observation did not produce an HTTP response: "
                    + str(seed_outcome.get("reason") or
                          seed_outcome.get("result") or "unknown result"),
                    phase="initial_observation",
                )
                if status != "killed":
                    status = (
                        "stopped"
                        if seed_outcome.get("result") == "authorization_rejected"
                        else "failed"
                    )
        else:
            if self.initial_observation is None:
                status = "killed"

        last_decision = ""
        last_gate_rejection = ""
        for turn_number in (
            range(self.steps_completed + 1, self.max_turns + 1)
            if status == "max_turns" else ()
        ):
            if not self._wait_if_paused():
                status = "killed"
                break
            self.steps_completed = turn_number

            self._record_activity(
                f"Waiting for AI proposal (Turn {turn_number})...",
                phase="waiting_for_proposal",
                turn=turn_number,
            )
            records, memory = self._context()
            catalog = (
                sanitize_external_observation(
                    self.tool_registry.render_prompt_catalog(),
                    max_chars=4096,
                    secrets=secret_values,
                )
                if self.tool_registry is not None else ""
            )
            rejection_history = [
                replace(
                    verdict,
                    reason=sanitize_external_observation(
                        verdict.reason or "",
                        max_chars=500,
                        secrets=secret_values,
                    ),
                )
                for verdict in self.mediator.rejection_history[-8:]
            ]
            auth_vault = getattr(
                self.mediator.execution_client, "auth_vault", None
            )
            available_roles = getattr(auth_vault, "available_roles", ())

            def generate(guidance, *, allow_schema_retry=True):
                self.supervisor.record_event(
                    "MODEL_ATTEMPT",
                    turn=turn_number,
                    target_id=self.mediator.profile.target_id,
                )
                try:
                    result = self.llm_provider.generate_supervised_decision(
                        context_evidence=records,
                        rejection_history=rejection_history,
                        tool_catalog=catalog,
                        operator_guidance=guidance[-4:],
                        context_memory=memory,
                        available_roles=(
                            list(available_roles) if len(available_roles) > 1 else None
                        ),
                    )
                except ProviderOutputError as exc:
                    err_code = getattr(exc, "code", "INVALID_MODEL_OUTPUT")
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_INVALID",
                        turn=turn_number,
                        stage="MODEL_ATTEMPT",
                        error_type=type(exc).__name__,
                        error_code=err_code,
                    )
                    if allow_schema_retry and err_code in {"INVALID_JSON", "INVALID_MODEL_OUTPUT"}:
                        self._record_activity(
                            f"Model output failed validation ({err_code}); retrying once with stricter JSON schema reminder.",
                            phase="model_output_retry",
                            turn=turn_number,
                        )
                        schema_hint = (
                            f"Previous response failed schema validation ({err_code}). "
                            "Return ONLY one valid JSON object matching the exact schema; "
                            "set vuln_class='NONE' when specifying a custom or taxonomy vuln_id."
                        )
                        return generate(list(guidance) + [schema_hint], allow_schema_retry=False)
                    raise
                except Exception as exc:
                    self.supervisor.record_event(
                        "OPERATIONAL_ERROR",
                        turn=turn_number,
                        stage="MODEL_ATTEMPT",
                        error_type=type(exc).__name__,
                    )
                    raise
                if type(result) is not tuple or len(result) != 2:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_INVALID",
                        turn=turn_number,
                        output_type=type(result).__name__,
                    )
                    raise TypeError(
                        "Provider must return a proposal and completion reason"
                    )
                proposal_result = result[0]
                if proposal_result is None:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_EMPTY",
                        turn=turn_number,
                        completion_reason_length=(
                            len(result[1]) if isinstance(result, tuple)
                            and len(result) > 1 and isinstance(result[1], str)
                            else 0
                        ),
                    )
                elif isinstance(proposal_result, ActionProposal):
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_VALID",
                        turn=turn_number,
                        proposal_id=proposal_result.proposal_id,
                    )
                else:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_INVALID",
                        turn=turn_number,
                        output_type=type(proposal_result).__name__,
                    )
                return result

            proposal, completion_reason = generate(operator_guidance)
            if proposal is None:
                observation_count = len(
                    self.evidence_repository.get_evidence_records(
                        target_id=self.mediator.profile.target_id
                    )
                )
                finish_reason = (
                    completion_reason.strip()
                    if isinstance(completion_reason, str)
                    and completion_reason.strip()
                    else "the planner returned no proposal and supplied no "
                         "completion rationale."
                )
                last_decision = "FINISH — " + finish_reason
                retry_finish = (
                    turn_number == 1
                    and observation_count < 2
                    and self.max_turns >= 1
                )
                if retry_finish:
                    self._record_activity(
                        "AI rationale / decision: " + last_decision,
                        category="ai_decision",
                        turn=turn_number,
                        decision="FINISH",
                    )
                    profile = self.mediator.profile
                    observed = records[-1].endpoint if records else (
                        profile.base_url
                    )
                    retry_guidance = (
                        "Turn 1 FINISH is premature: fewer than two observations "
                        "are available. Propose one concrete passive RECON GET "
                        f"against this observed endpoint on the active target: {observed}. "
                        "Use no payload and do not change target state before finishing."
                    )
                    self._record_activity(
                        "Re-prompting Turn 1 to request a concrete passive RECON GET "
                        "before FINISH.",
                        phase="turn_one_finish_retry",
                        turn=turn_number,
                    )
                    proposal, completion_reason = generate(
                        operator_guidance + [retry_guidance]
                    )
                if proposal is None:
                    if retry_finish:
                        finish_reason = (
                            completion_reason.strip()
                            if isinstance(completion_reason, str)
                            and completion_reason.strip()
                            else "the planner returned no proposal after the "
                                 "Turn 1 passive-RECON retry."
                        )
                        last_decision = "FINISH — " + finish_reason
                    self._record_activity(
                        "AI rationale / decision: " + last_decision,
                        category="ai_decision",
                        turn=turn_number,
                        decision="FINISH",
                    )
                    status = "provider_complete"
                    break
            if not isinstance(proposal, ActionProposal):
                raise TypeError("Provider must return an ActionProposal or None")
            if proposal.target_id in {None, "", "provider-transport"}:
                normalized = proposal.to_dict()
                normalized["target_id"] = self.mediator.profile.target_id
                proposal = ActionProposal.from_external_dict(normalized)

            rationale = proposal.reasoning_note.strip() or (
                "The model proposed an action without a rationale."
            )
            last_decision = (
                f"{proposal.action_type.value} {proposal.http_method} proposal: "
                f"{rationale}"
            )
            self._record_activity(
                "AI rationale / decision: " + last_decision,
                category="ai_decision",
                turn=turn_number,
                decision=proposal.action_type.value,
                proposal_id=proposal.proposal_id,
            )
            outcome = self.mediator.process_proposal(proposal)
            turn = {
                "turn": turn_number,
                "proposal_id": proposal.proposal_id,
                "auth_role": proposal.auth_role,
                "outcome": outcome,
            }
            turns.append(turn)

            if outcome.get("result") == "awaiting_approval":
                self._record_activity(
                    "Queued proposal for human approval.",
                    phase="proposal_queued",
                    turn=turn_number,
                    proposal_id=proposal.proposal_id,
                )
                resolved = self._wait_until_resolved(proposal.action_id)
                turn["supervisor"] = resolved
                if resolved["state"] == "KILLED":
                    status = "killed"
                    break
                feedback = resolved.get("feedback") or {}
                if (
                    feedback.get("decision") in {"APPROVED", "EDIT_APPROVED"}
                    and isinstance(feedback.get("execution_result"), dict)
                ):
                    turn["outcome"] = feedback["execution_result"]
                if feedback.get("decision") == "REJECTED":
                    guidance = sanitize_external_observation(
                        feedback.get("reason", ""),
                        max_chars=500,
                        secrets=secret_values,
                    )
                    if guidance:
                        operator_guidance.append(guidance)
                if feedback.get("decision") == "KILLED":
                    status = "killed"
                    break
            elif outcome.get("result") in {"session_killed", "session_paused"}:
                if outcome["result"] == "session_killed":
                    status = "killed"
                    break
                continue
            elif outcome.get("result") == "rejected":
                verdict = outcome.get("verdict") or {}
                traces = verdict.get("filter_traces") or []
                failed_trace = next(
                    (
                        trace for trace in traces
                        if isinstance(trace, dict)
                        and trace.get("passed") is False
                    ),
                    {},
                )
                filter_name = (
                    verdict.get("failed_stage")
                    or failed_trace.get("filter_name")
                    or outcome.get("failed_stage")
                    or "UnknownFilter"
                )
                reason = (
                    verdict.get("reason")
                    or failed_trace.get("detail")
                    or outcome.get("reason")
                    or "No gate reason supplied."
                )
                self._record_activity(
                    "Deterministic gate blocked proposal "
                    f"({filter_name}: {reason})",
                    phase="gate_rejection",
                    turn=turn_number,
                    proposal_id=proposal.proposal_id,
                    filter_name=filter_name,
                    reason=reason,
                )
                last_gate_rejection = f"{filter_name}: {reason}"
                guidance = sanitize_external_observation(
                    outcome.get("reason", ""),
                    max_chars=500,
                    secrets=secret_values,
                )
                if guidance:
                    operator_guidance.append(guidance)
            else:
                guidance = sanitize_external_observation(
                    outcome.get("reason", ""),
                    max_chars=500,
                    secrets=secret_values,
                )
                if guidance:
                    operator_guidance.append(guidance)

        self.status = status
        approved_steps = sum(
            1
            for turn in turns
            if (
                (turn.get("supervisor") or {}).get("feedback") or {}
            ).get("decision") in {"APPROVED", "EDIT_APPROVED"}
        )
        approved_summary = (
            f"{approved_steps} approved "
            f"{'step' if approved_steps == 1 else 'steps'}"
        )
        completion = f"Assessment ended with {approved_summary} (status: {status})."
        if approved_steps == 0:
            completion += (
                " No actions were approved or executed; this does not establish "
                "that the target has no vulnerabilities."
            )
            if last_gate_rejection:
                completion += " Last gate rejection: " + last_gate_rejection + "."
            completion += " Last AI decision: " + (
                last_decision or "No proposal reached human approval."
            )
        self.supervisor.record_event(
            "EXECUTION_OUTCOME",
            status=status,
            target_id=self.mediator.profile.target_id,
        )
        if status in {"killed", "stopped"}:
            self.supervisor.record_event(
                "TERMINATED",
                status="TERMINATED",
                target_id=self.mediator.profile.target_id,
            )
        self._record_activity(
            completion,
            phase="assessment_completed",
            status=status,
            approved_steps=approved_steps,
            last_decision=last_decision,
        )
        report = self._export_report()
        result = {
            "status": status,
            "turns": turns,
            "initial_observation": self.initial_observation,
        }
        if self.report_out is not None:
            result["report"] = report
            result["report_path"] = str(self.report_out)
            result["report_history_path"] = str(
                self.report_out.parent / (self.report_out.stem + "_history")
            )
        return result
