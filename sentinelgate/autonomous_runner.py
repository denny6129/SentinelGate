"""Human-supervised multi-turn assessment orchestration."""

import os
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional

from contracts.schemas import ActionProposal, EvidenceRecord, VulnClass
from evidence_store.repository import EvidenceRepository, sanitize_external_observation
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import ContextBudget, ILLMProvider
from reporting.assessment_report import (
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
        self.tool_registry = tool_registry
        self.max_turns = max_turns
        self.report_out = Path(report_out) if report_out is not None else None
        self.context_budget = budget
        self.status = "ready"
        self.turns: List[Dict[str, Any]] = []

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

        memory = self.evidence_repository.build_context_window(
            profile.target_id,
            max_chars=max(256, self.context_budget.max_context_chars // 3),
            supervisor_snapshot=self.supervisor.snapshot(),
        )
        memory["_sentinelgate_budget"] = self.context_budget.to_dict()
        return bounded, memory

    def _wait_until_resolved(self, action_id: str) -> Dict[str, Any]:
        while True:
            snapshot = self.supervisor.snapshot()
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

        report = build_verified_findings_report(
            findings,
            self.evidence_repository.get_evidence_records(
                target_id=target_id
            ),
            target_id=target_id,
        )
        persist_verified_findings_report(report, self.report_out)
        return report

    def run(self) -> Dict[str, Any]:
        turns = self.turns = []
        operator_guidance: List[str] = []
        secret_values = self.evidence_repository._secret_values()
        status = "max_turns"
        self.status = "running"

        for turn_number in range(1, self.max_turns + 1):
            if not self._wait_if_paused():
                status = "killed"
                break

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
            proposal = self.llm_provider.generate_supervised_proposal(
                context_evidence=records,
                rejection_history=rejection_history,
                tool_catalog=catalog,
                operator_guidance=operator_guidance[-4:],
                context_memory=memory,
                available_roles=(
                    list(available_roles) if len(available_roles) > 1 else None
                ),
            )
            if proposal is None:
                status = "provider_complete"
                break
            if not isinstance(proposal, ActionProposal):
                raise TypeError("Provider must return an ActionProposal or None")

            outcome = self.mediator.process_proposal(proposal)
            turn = {
                "turn": turn_number,
                "proposal_id": proposal.proposal_id,
                "auth_role": proposal.auth_role,
                "outcome": outcome,
            }
            turns.append(turn)

            if outcome.get("result") == "awaiting_approval":
                resolved = self._wait_until_resolved(proposal.action_id)
                turn["supervisor"] = resolved
                if resolved["state"] == "KILLED":
                    status = "killed"
                    break
                feedback = resolved.get("feedback") or {}
                if (
                    feedback.get("decision") == "APPROVED"
                    and proposal.vuln_class == VulnClass.NONE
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

        report = self._export_report()
        self.status = status
        result = {"status": status, "turns": turns}
        if self.report_out is not None:
            result["report"] = report
            result["report_path"] = str(self.report_out)
            result["report_history_path"] = str(
                self.report_out.parent / (self.report_out.stem + "_history")
            )
        return result
