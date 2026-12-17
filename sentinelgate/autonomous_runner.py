"""Human-supervised multi-turn assessment orchestration."""

import os
import re
from uuid import uuid4
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional

from contracts.schemas import ActionProposal, EvidenceRecord
from evidence_store.repository import EvidenceRepository, sanitize_external_observation
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import ContextBudget, ILLMProvider, ProviderOutputError
from reporting.assessment_report import (
    build_session_report,
    provider_details,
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
        from sentinelgate.governance import ProgressMonitor
        self.monitor = ProgressMonitor()
        self.context_budget = budget
        self.context_diagnostics = None
        self.status = "ready"
        self.turns: List[Dict[str, Any]] = []
        self.initial_observation: Optional[Dict[str, Any]] = None
        self.steps_completed = 0
        self.operator_focus = ""
        from sentinelgate.locking import OrderedLock, RUNNER
        self._continuation_lock = OrderedLock(RUNNER)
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
            self.supervisor.record_event(
                "BUDGET_AMENDED",
                previous_max_steps=previous,
                max_steps=previous + additional_steps,
                additional_steps=additional_steps,
                continuation_id=continuation_id,
            )
            self.supervisor.record_event("SESSION_CONTINUED", target_id=self.mediator.profile.target_id,
                                         max_steps=previous + additional_steps)
            self.max_turns += additional_steps
            if continuation_id is not None:
                self._continuation_ids.add(continuation_id)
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
        stage_projection = self.evidence_repository.review_projection()
        memory["_sentinelgate_assessment"] = {
            "current_stage": stage_projection["current_stage"],
            "stage_history": stage_projection["stage_history"],
        }
        return bounded, memory

    def _wait_until_resolved(self, action_id: str) -> Dict[str, Any]:
        while True:
            snapshot = self.supervisor.snapshot()
            if snapshot["state"] == "INTERRUPTED":
                return {"state": "INTERRUPTED", "feedback": None}
            if snapshot["state"] == "PAUSED":
                self.supervisor.wait_for_change(snapshot["revision"])
                continue
            for event in reversed(snapshot["history"]):
                if (
                    event.get("action_id") == action_id
                    and event.get("event")
                    in {"OUTCOME_RECONCILED", "REJECTED"}
                ):
                    decision = event.get("decision", event["event"])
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
            if snapshot["state"] in {"KILLED", "INTERRUPTED"}:
                return False
            if snapshot["state"] != "PAUSED":
                return True
            self.supervisor.wait_for_change(snapshot["revision"])

    def _export_report(self) -> Optional[Dict[str, Any]]:
        if self.report_out is None:
            return None

        from reporting.publication import archive_lock, publication_event
        self.publication_error = None
        try:
            report = self._report_snapshot()
            persist_verified_findings_report(report, self.report_out)
            return report
        except (OSError, ValueError) as exc:
            self.publication_error = "STORAGE_ERROR" if isinstance(exc, OSError) else "INVALID_REPORT"
            try:
                revision = self.evidence_repository.get_session_accounting()["revision"]
                with archive_lock(self.report_out.parent):
                    publication_event(self.report_out.parent, "REPORT_PUBLICATION_FAILED",
                                      revision, self.publication_error)
            except (OSError, ValueError):
                self.publication_error = "RECEIPT_UNAVAILABLE"
            raise

    def _record_attempt_duration(self, started):
        from time import monotonic
        elapsed = (monotonic() - started) * 1000
        self.provider_latency_ms = round(elapsed, 2)
        self.cumulative_attempt_ms = getattr(self, "cumulative_attempt_ms", 0.0) + elapsed

    def _report_snapshot(self):
        # Review exports reuse the attribution captured when the worker finished.
        if getattr(self, "_report_attribution", None) is None:
            self._report_attribution = provider_details(
                self.llm_provider, self.context_budget, getattr(self, "provider_diagnostic", None))
        attribution = self._report_attribution
        with self.supervisor.lock, self.evidence_repository.snapshot_lock():
            self.supervisor.record_event("REPORT_GENERATION_REQUESTED",
                                         target_id=self.mediator.profile.target_id)
            self.supervisor.record_event(
                "REPORT_GENERATED", target_id=self.mediator.profile.target_id,
                assessment_state=self.lifecycle_state,
            )
            return build_session_report(
                self.evidence_repository, self.mediator.profile,
                self.mediator.gate_pipeline.config,
                {**attribution,
                 "context_diagnostics": getattr(self, "context_diagnostics", None),
                 "input_truncated": getattr(self.llm_provider, "last_prompt_truncated", None),
                 "latency_ms": getattr(self, "provider_latency_ms", None),
                 "cumulative_attempt_ms": round(getattr(self, "cumulative_attempt_ms", 0.0), 2),
                 "output_contract": getattr(self, "output_contract", "UNKNOWN")},
                self.lifecycle_state,
                {"steps_completed": self.steps_completed, "max_steps": self.max_turns},
            )

    def run(self) -> Dict[str, Any]:
        from reasoning.llm_adapter import ProviderFailure

        stage = self.evidence_repository.review_projection()["current_stage"]
        if stage in {"REVIEW_AND_REPORTING", "SIGNED_OFF_AND_ARCHIVED"}:
            raise ValueError("Session is closed for execution")
        if stage == "PLANNING" and any(
                row["event"] == "SESSION_CREATED" for row in self.evidence_repository.load_session_events()):
            raise ValueError("Planning prohibits execution")
        self.provider_diagnostic = None
        self._report_attribution = None
        try:
            return self._run()
        except Exception as exc:
            self.status = "failed"
            history = self.supervisor.snapshot()["history"]
            last = history[-1] if history else {}
            reason = "INTERNAL_ERROR"
            if isinstance(exc, ProviderOutputError) or last.get("event") == "MODEL_OUTPUT_INVALID":
                reason = "INVALID_MODEL_OUTPUT"
            elif isinstance(exc, ProviderFailure) or last.get("stage") == "MODEL_ATTEMPT":
                reason = "PROVIDER_UNAVAILABLE"
            if reason != "INTERNAL_ERROR":
                self.provider_diagnostic = getattr(exc, "code", reason)
            if last.get("event") != "OPERATIONAL_ERROR":
                self.supervisor.record_event("OPERATIONAL_ERROR", stage="RUNNER",
                                             error_type=type(exc).__name__)
            self.supervisor.record_event(
                "EXECUTION_OUTCOME", status="failed", lifecycle="FAILED",
                termination_reason=reason, target_id=self.mediator.profile.target_id,
                steps_completed=self.steps_completed, max_steps=self.max_turns,
            )
            raise

    def _run(self) -> Dict[str, Any]:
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
            before = self.evidence_repository.get_session_accounting()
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

            occurrence_id = uuid4().hex

            def generate(guidance, *, allow_schema_retry=True):
                self.supervisor.record_event(
                    "MODEL_ATTEMPT",
                    turn=turn_number,
                    target_id=self.mediator.profile.target_id,
                )
                try:
                    from time import monotonic
                    started = monotonic()
                    self.output_contract = "UNKNOWN"
                    from sentinelgate.locking import require_unlocked
                    require_unlocked()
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
                    self.output_contract = "INVALID"
                    self._record_attempt_duration(started)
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
                    self._record_attempt_duration(started)
                    self.supervisor.record_event(
                        "OPERATIONAL_ERROR",
                        turn=turn_number,
                        stage="MODEL_ATTEMPT",
                        error_type=type(exc).__name__,
                    )
                    raise
                self._record_attempt_duration(started)
                self.output_contract = "INVALID"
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
                        occurrence_id=occurrence_id,
                    )
                else:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_INVALID",
                        turn=turn_number,
                        output_type=type(proposal_result).__name__,
                    )
                    raise ProviderOutputError("INVALID_MODEL_OUTPUT")
                self.output_contract = "VALID"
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
            outcome = self.mediator.process_proposal(proposal, occurrence_id=occurrence_id)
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
                resolved = self._wait_until_resolved(outcome["action_id"])
                turn["supervisor"] = resolved
                if resolved["state"] in {"KILLED", "INTERRUPTED"}:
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

            suspension = self.monitor.observe(before, self.evidence_repository.get_session_accounting())
            if suspension and self.steps_completed < self.max_turns:
                with self.supervisor.lock:
                    if self.supervisor.state == "RUNNING":
                        self.supervisor.record_event("PROGRESS_SUSPENDED", **suspension)
                        self.supervisor.decide("", "pause", self.supervisor.revision,
                                               reason=suspension["reason"])
                if not self._wait_if_paused():
                    status = "killed"
                    break
                self.monitor.unsuccessful = self.monitor.policy_streak = 0

        if self.supervisor.snapshot()["state"] == "INTERRUPTED":
            status = "interrupted"
        self.status = status
        counters = self.evidence_repository.get_session_accounting()
        approved_steps = counters["human_approvals"] + counters["edited_approvals"]
        approved_summary = (
            f"{approved_steps} approved "
            f"{'step' if approved_steps == 1 else 'steps'}"
        )
        completion = f"Assessment ended with {approved_summary} (status: {status})."
        if approved_steps == 0:
            completion += (
                " No human approvals were recorded. Check the separate observation count."
            )
            if last_gate_rejection:
                completion += " Last gate rejection: " + last_gate_rejection + "."
            completion += " Last AI decision: " + (
                last_decision or "No proposal reached human approval."
            )
        self.supervisor.record_event(
            "EXECUTION_OUTCOME",
            status=status, lifecycle=self.lifecycle_state,
            termination_reason={
                "max_turns": "BUDGET_EXHAUSTED", "killed": "OPERATOR_STOPPED",
                "stopped": "OPERATOR_STOPPED", "interrupted": "INTERRUPTED",
                "provider_complete": "INCOMPLETE_REVIEW", "completed": "COMPLETED_REVIEW",
                "failed": "POLICY_RESTRICTION" if (self.initial_observation or {}).get("result") == "rejected" else "INTERNAL_ERROR",
            }.get(status),
            steps_completed=self.steps_completed, max_steps=self.max_turns,
            target_id=self.mediator.profile.target_id,
        )
        if status in {"killed", "stopped", "failed", "interrupted"}:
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
        try:
            report = self._export_report()
        except (OSError, ValueError):
            if not getattr(self, "publication_error", None):
                raise
            report = None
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
