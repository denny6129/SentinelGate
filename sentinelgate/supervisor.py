"""Phase 2 human-supervisor state machine.

This module is deliberately independent from HTTP execution.  It only records
and validates operator decisions; proposals still have to pass the gate again
before execution.
"""

import hashlib
import json
import re
import secrets
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Condition, get_ident
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class SupervisorDecision:
    decision: str
    reason: str = ""
    revision: str = ""


@dataclass
class PendingAction:
    action_id: str
    proposal: Dict[str, Any]
    gate_reason: str
    occurrence_id: str = field(default_factory=lambda: secrets.token_hex(16))
    policy_decision_id: Optional[str] = None
    proposal_id: str = ""
    proposal_revision: str = ""
    status: str = "AWAITING_APPROVAL"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


def _proposal_revision(proposal: Dict[str, Any]) -> str:
    try:
        serialized = json.dumps(
            proposal, ensure_ascii=False, sort_keys=True, allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid proposal revision") from None
    return hashlib.sha256(serialized).hexdigest()


TERMINATION_REASONS = {
    "BUDGET_EXHAUSTED": "The step budget was used up. Assessment remains incomplete.",
    "OPERATOR_STOPPED": "The operator stopped the session.",
    "INITIAL_OBSERVATION_DECLINED": "The operator declined the initial target observation before assessment began.",
    "INTERRUPTED": "The session ended without a reconciled outcome. No operation was retried.",
    "PROVIDER_UNAVAILABLE": "The provider could not complete the request.",
    "INVALID_MODEL_OUTPUT": "The model output failed validation.",
    "POLICY_RESTRICTION": "Policy prevented further progress.",
    "INTERNAL_ERROR": "An internal error stopped the session.",
    "COMPLETED_REVIEW": "The operator completed the review.",
    "INCOMPLETE_REVIEW": "The planner finished without an explicit review sign-off.",
}


def session_outcome(events, lifecycle=None, *, accounting=None):
    """Project terminal state from session events, ignoring individual operations."""
    reason = None
    signed_off = None
    for event in reversed(events):
        name = event.get("event")
        if name in {"SESSION_CONTINUED", "SESSION_CREATED"}:
            break
        if name in {"REVIEW_COMPLETED", "REVIEW_REOPENED"} and signed_off is None:
            signed_off = name == "REVIEW_COMPLETED"
        if name == "REPORT_GENERATED" and not lifecycle:
            lifecycle = event.get("assessment_state")
        if name in {"KILL", "INTERRUPTED"}:
            lifecycle = "STOPPED" if name == "KILL" else "INTERRUPTED"
            break
        if name == "EXECUTION_OUTCOME" and not event.get("action_id"):
            lifecycle = event.get("lifecycle") or {
                "max_turns": "BUDGET_EXHAUSTED", "provider_complete": "COMPLETED",
                "completed": "COMPLETED", "failed": "FAILED", "killed": "STOPPED",
                "stopped": "STOPPED", "interrupted": "INTERRUPTED",
            }.get(event.get("status"), lifecycle)
            reason = event.get("termination_reason")
            break
    if lifecycle == "COMPLETED" and signed_off is not None:
        reason = "COMPLETED_REVIEW" if signed_off else "INCOMPLETE_REVIEW"
    if reason not in TERMINATION_REASONS:
        if lifecycle == "STOPPED":
            initial_declined = any(
                (event.get("event") in {"REJECTED", "SUPERVISOR_REJECTED"})
                and (event.get("proposal_id") == "initial-target-observation"
                     or event.get("action_id") == "initial-target-observation")
                for event in events
            )
            has_executed = any(
                event.get("event") == "EXECUTED" or event.get("status") == "EXECUTED"
                for event in events
            )
            reason = "INITIAL_OBSERVATION_DECLINED" if (initial_declined and not has_executed) else "OPERATOR_STOPPED"
        else:
            reason = {
                "INTERRUPTED": "INTERRUPTED",
                "BUDGET_EXHAUSTED": "BUDGET_EXHAUSTED", "FAILED": "INTERNAL_ERROR",
                "COMPLETED": "INCOMPLETE_REVIEW",
            }.get(lifecycle)
    from sentinelgate.governance import assessment_completeness
    outcome = {
        "lifecycle": lifecycle,
        "termination_reason": reason,
        "termination_explanation": TERMINATION_REASONS.get(reason, "Review in progress."),
        "review_state": "SIGNED_OFF" if signed_off else "OPEN",
    }
    outcome["assessment_completeness"] = assessment_completeness(outcome, accounting or {})
    return outcome


DRIVER_MODES = ("human_driven", "autonomous")
MAX_OPERATOR_TASKS = 8
_OPEN_STATES = ("RUNNING", "PAUSED", "AWAITING_APPROVAL")


class SupervisorSession:
    def __init__(self, decision_callback=None, persistence_callback=None, evidence_repository=None) -> None:
        from sentinelgate.locking import OrderedLock, SUPERVISOR
        self.lock = OrderedLock(SUPERVISOR)
        self._changed = Condition(self.lock.mutex)
        self.state = "RUNNING"
        self.driver_mode = "autonomous"
        self.operator_tasks: list[dict[str, Any]] = []
        self.active_task: Optional[dict[str, Any]] = None
        self.revision = secrets.token_urlsafe(32)
        self.pending: Dict[str, PendingAction] = {}
        self.history: list[dict[str, Any]] = []
        self.feedback: Optional[dict[str, Any]] = None
        self._authorization = None
        self._decision_owner = None
        self._binding_read = False
        self.decision_callback = decision_callback
        self.persistence_callback = persistence_callback
        if evidence_repository is not None:
            self.attach_evidence_repository(evidence_repository)
            loader = getattr(evidence_repository, "load_supervisor_events", None)
            if callable(loader):
                self.restore_from_events(loader())

    def attach_evidence_repository(self, repository) -> None:
        if not callable(getattr(repository, "save_supervisor_event", None)):
            raise ValueError("Invalid evidence repository")
        self.persistence_callback = repository.save_supervisor_event
        self._repository = repository
        self._redact = getattr(repository, "redact", None)
        self._review_projection = getattr(repository, "review_projection", None)
        self._accounting = getattr(repository, "get_session_accounting", None)
        enable_ledger = getattr(repository, "enable_session_ledger", None)
        if callable(enable_ledger):
            enable_ledger()

    def record_event(self, event: str, **fields: Any) -> Dict[str, Any]:
        with self.lock:
            if (event == "STAGE_TRANSITIONED" and self._decision_owner is not None
                    and self._decision_owner != get_ident()):
                raise ValueError("Cannot change stage during an approval decision")
            if (event == "EXECUTION_OUTCOME" and not fields.get("action_id")
                    and fields.get("lifecycle") not in {None, "COMPLETED", "BUDGET_EXHAUSTED",
                                                        "STOPPED", "FAILED", "INTERRUPTED"}):
                raise ValueError("Invalid runtime outcome")
            if event == "SESSION_CONTINUED" and self.state not in {"BUDGET_EXHAUSTED", "COMPLETED"}:
                raise ValueError("Cannot continue this session")
            self._record(event, **fields)
            if event == "EXECUTION_OUTCOME" and not fields.get("action_id") and fields.get("lifecycle"):
                self.state = fields["lifecycle"]
                self.pending.clear()
                self.revision = secrets.token_urlsafe(32)
                self._changed.notify_all()
            elif event == "SESSION_CONTINUED":
                self.revision = secrets.token_urlsafe(32)
                self.state = "RUNNING"
            return self.snapshot()

    def set_driver_mode(self, mode: str, *, reason: str = "operator_request", force: bool = False) -> bool:
        """Atomically switch the planner driver; returns False when nothing changed."""
        if type(mode) is not str or mode not in DRIVER_MODES:
            raise ValueError("Invalid driver mode")
        with self.lock:
            if self.state not in _OPEN_STATES:
                raise ValueError("Supervisor session is closed")
            if mode == self.driver_mode and not force:
                return False
            previous = self.driver_mode
            self.driver_mode = mode
            self._record("DRIVER_MODE_CHANGED", previous_mode=previous,
                         driver_mode=mode, reason=reason)
            self._changed.notify_all()
            return True

    def submit_operator_task(self, task: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            if self.state not in _OPEN_STATES:
                raise ValueError("Supervisor session is closed")
            if len(self.operator_tasks) >= MAX_OPERATOR_TASKS:
                raise ValueError("Operator task queue is full")
            self.operator_tasks.append(task)
            self._record(
                "OPERATOR_TASK_SUBMITTED", task_id=task["task_id"],
                driver_mode=self.driver_mode, behavior=task["behavior"],
                max_task_steps=task["max_task_steps"],
                prompt_length=task["prompt_length"],
                prompt_sha256=task["prompt_sha256"],
                recent_turns=task["context"]["recent_turns"],
                evidence_ids=list(task["context"]["evidence_ids"]),
                queue_depth=len(self.operator_tasks),
            )
            self._changed.notify_all()
            return self._task_view(task)

    def start_next_task(self) -> Optional[Dict[str, Any]]:
        with self.lock:
            if self.active_task is not None or not self.operator_tasks:
                return self.active_task
            task = self.operator_tasks.pop(0)
            task["steps_used"] = 0
            task["started_mode"] = self.driver_mode
            self.active_task = task
            self._changed.notify_all()
            return task

    def finish_active_task(self, reason: str) -> None:
        with self.lock:
            task, self.active_task = self.active_task, None
            if task is None:
                return
            self._record(
                "OPERATOR_TASK_FINISHED", task_id=task["task_id"],
                driver_mode=self.driver_mode,
                max_task_steps=task["max_task_steps"],
                steps_used=task.get("steps_used", 0), termination_reason=reason,
            )
            self._changed.notify_all()

    def wait_until(self, predicate) -> None:
        """Block without polling until the predicate holds or the session is stopped."""
        with self.lock:
            self._changed.wait_for(
                lambda: self.state in {"KILLED", "INTERRUPTED"} or bool(predicate())
            )

    @staticmethod
    def _task_view(task: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "task_id": task["task_id"],
            "prompt": task["prompt"][:200],
            "behavior": task["behavior"],
            "max_task_steps": task["max_task_steps"],
            "steps_used": task.get("steps_used", 0),
            "submitted_at": task["submitted_at"],
        }

    def _task_state(self) -> str:
        if self.state not in _OPEN_STATES:
            return "CLOSED"
        if self.state == "PAUSED":
            return "PAUSED"
        if self.active_task is not None:
            return "TASK_RUNNING"
        if self.driver_mode == "autonomous":
            return "AUTONOMOUS_RUNNING"
        return "QUEUED_TASK" if self.operator_tasks else "AWAITING_OPERATOR_TASK"

    def restore_from_events(self, events: list[dict[str, Any]]) -> Dict[str, Any]:
        """Recover history without restoring consumed approvals or live pending state."""
        if type(events) is not list:
            raise ValueError("Invalid supervisor event history")
        with self.lock:
            if self._decision_owner is not None:
                raise ValueError("Decision already in progress")
            self._authorization = None
            if not events:
                self.pending = {}
                self.history = []
                self.feedback = None
                self.state = "RUNNING"
                self.revision = secrets.token_urlsafe(32)
                return self.snapshot()
            feedback = None
            history: list[dict[str, Any]] = []
            for event in events:
                if type(event) is not dict:
                    continue
                action_id = event.get("action_id")
                name = str(event.get("event") or event.get("status") or "")
                history.append({
                    "event": name,
                    "time": event.get("timestamp") or event.get("time") or "",
                    **{key: value for key, value in event.items()
                       if key not in {"event", "timestamp", "time"}},
                })
                if name in {"APPROVED", "EDIT_APPROVED", "REJECTED", "PAUSE", "RESUME", "KILL"}:
                    feedback = {
                        "decision": "EDIT_APPROVED" if name == "EDIT_APPROVED" else (
                            "KILLED" if name in {"KILL", "KILLED"} else name
                        ),
                        "reason": event.get("reason") or "",
                        "action_id": action_id,
                    }

            self.pending = {}
            self.history = history
            self.feedback = feedback
            modes = [row.get("driver_mode") for row in history if row["event"] == "DRIVER_MODE_CHANGED"]
            if modes and modes[-1] in DRIVER_MODES:
                self.driver_mode = modes[-1]
            self.operator_tasks = []
            self.active_task = None
            outcome = session_outcome(events)
            self.state = outcome["lifecycle"] or "INTERRUPTED"
            self.revision = secrets.token_urlsafe(32)
            if self.state not in {"COMPLETED", "BUDGET_EXHAUSTED", "STOPPED", "FAILED", "INTERRUPTED"}:
                self.state = "INTERRUPTED"
            if self.state == "INTERRUPTED" and history and history[-1]["event"] != "INTERRUPTED":
                self._record("INTERRUPTED", reason="Recovered session after process restart",
                             termination_reason="INTERRUPTED", lifecycle=self.state)
            return self.snapshot()

    def checkpoint(
        self,
        action_id: str,
        proposal: Dict[str, Any],
        gate_reason: str = "",
        *, occurrence_id=None, policy_decision_id=None, proposal_id=None,
    ) -> PendingAction:
        if type(action_id) is not str or not action_id.strip():
            raise ValueError("Invalid action ID")
        if type(proposal) is not dict:
            raise ValueError("Invalid proposal")
        if any(re.search(r"<\s*/?\s*think\b", str(proposal.get(key, "")), re.I)
               for key in ("reasoning_note", "rationale")):
            raise ValueError("Private reasoning is not accepted")
        with self.lock:
            if self.state != "RUNNING":
                raise ValueError("Supervisor session is closed")
            if action_id in self.pending:
                raise ValueError("Duplicate pending action")
            proposal_copy = json.loads(json.dumps(
                proposal, ensure_ascii=False, allow_nan=False
            ))
            resolved_proposal_id = (
                proposal_id
                if isinstance(proposal_id, str) and proposal_id.strip()
                else (proposal_copy.get("proposal_id") if isinstance(proposal_copy.get("proposal_id"), str) and proposal_copy.get("proposal_id").strip() else action_id)
            )
            revision_hash = _proposal_revision(proposal_copy)
            item = PendingAction(
                action_id=action_id,
                proposal=proposal_copy,
                occurrence_id=occurrence_id or secrets.token_hex(16),
                policy_decision_id=policy_decision_id,
                proposal_id=resolved_proposal_id,
                gate_reason=gate_reason,
                proposal_revision=revision_hash,
            )
            self.pending[action_id] = item
            self.state = "AWAITING_APPROVAL"
            self.revision = secrets.token_urlsafe(32)
            self._record("AWAITING_APPROVAL", action_id=action_id,
                         proposal_id=item.proposal_id,
                         target_id=proposal_copy.get("target_id"),
                         proposal=proposal_copy, reason=gate_reason,
                         proposal_revision=item.proposal_revision,
                         occurrence_id=item.occurrence_id, policy_decision_id=policy_decision_id)
            self._changed.notify_all()
        return item

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            outcome = session_outcome(self.history, self.state)
            if getattr(self, "_review_projection", None):
                outcome.update(self._review_projection())
                if outcome["review_state"] == "OPEN" and outcome["termination_reason"] == "COMPLETED_REVIEW":
                    outcome.update(termination_reason="INCOMPLETE_REVIEW",
                                   termination_explanation=TERMINATION_REASONS["INCOMPLETE_REVIEW"],
                                   assessment_completeness="INCOMPLETE")
                if self._accounting:
                    from sentinelgate.governance import assessment_completeness
                    outcome["assessment_completeness"] = assessment_completeness(outcome, self._accounting())
                outcome["commit_status"] = getattr(self._repository, "commit_status", None)
            reconciled = {row.get("approval_id") for row in self.history
                          if row["event"] == "OUTCOME_RECONCILED"}
            return {
                "state": self.state,
                **outcome,
                "revision": self.revision,
                "driver_mode": self.driver_mode,
                "task_state": self._task_state(),
                "active_task": self._task_view(self.active_task) if self.active_task else None,
                "operator_tasks": [self._task_view(task) for task in self.operator_tasks],
                "operator_task_limit": MAX_OPERATOR_TASKS,
                "decision_in_progress": self._decision_owner is not None,
                "outcome_uncertain": self.state == "INTERRUPTED" and any(
                    row["event"] in {"APPROVED", "EDIT_APPROVED"}
                    and row.get("approval_id") not in reconciled for row in self.history
                ),
                "pending": [
                    {
                        "action_id": item.action_id,
                        "proposal_id": item.proposal_id or item.proposal.get("proposal_id") or item.action_id,
                        "proposal": deepcopy(item.proposal),
                        "occurrence_id": item.occurrence_id,
                        "proposal_revision": item.proposal_revision,
                        "gate_reason": item.gate_reason,
                        "status": item.status,
                        "created_at": item.created_at,
                    }
                    for item in self.pending.values()
                ],
                "history": deepcopy(self.history),
                "feedback": deepcopy(self.feedback),
            }

    def decide(
        self,
        action_id: str,
        decision: str,
        revision: str,
        *,
        edited_proposal: Optional[Dict[str, Any]] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        if type(action_id) is not str:
            raise ValueError("Invalid action ID")
        if type(revision) is not str:
            raise ValueError("Invalid supervisor revision")
        normalized = str(decision).lower()
        aliases = {
            "approve": "approve",
            "edit_approve": "edit_approve",
            "edit_and_approve": "edit_approve",
            "reject": "reject",
            "pause": "pause",
            "resume": "resume",
            "kill": "kill",
            "stop": "kill",
            "terminate": "kill",
        }
        if normalized not in aliases:
            raise ValueError("Invalid supervisor decision")
        decision = aliases[normalized]
        if normalized == "resume":
            return self.resume(revision)

        with self.lock:
            if revision != self.revision:
                raise ValueError("Stale supervisor revision")
            if self.state not in ("RUNNING", "PAUSED", "AWAITING_APPROVAL"):
                raise ValueError("Supervisor session is closed")
            if self._authorization is not None or self._decision_owner is not None:
                raise ValueError("Decision already in progress")
            if self.state == "PAUSED" and decision not in {"reject", "kill"}:
                raise ValueError("Explicit resume required")
            if decision == "pause":
                if type(reason) is not str:
                    raise ValueError("Invalid human feedback")
                self.state = "PAUSED"
                self.feedback = {"decision": "PAUSED", "reason": reason}
                self.revision = secrets.token_urlsafe(32)
                self._record("PAUSE", reason=reason)
                self._changed.notify_all()
                return self.snapshot()
            if decision == "kill":
                if type(reason) is not str:
                    raise ValueError("Invalid human feedback")
                self.state = "KILLED"
                self.feedback = {"decision": "KILLED", "reason": reason}
                self.pending.clear()
                self.revision = secrets.token_urlsafe(32)
                self._record("KILL", reason=reason)
                self._changed.notify_all()
                return self.snapshot()
            if action_id not in self.pending:
                raise ValueError("Unknown pending action")

            item = self.pending[action_id]
            if _proposal_revision(item.proposal) != item.proposal_revision:
                raise ValueError("Pending proposal changed after approval request")
            if type(reason) is not str or len(reason) > 2000:
                raise ValueError("Invalid human feedback")
            if decision == "edit_approve" and type(edited_proposal) is not dict:
                raise ValueError("Edited proposal required")
            name = {"approve": "APPROVED", "edit_approve": "EDIT_APPROVED",
                    "reject": "REJECTED"}[decision]
            result = None if decision == "reject" else deepcopy(
                edited_proposal if decision == "edit_approve" else item.proposal
            )
            binding = {
                "action_id": action_id,
                "proposal_id": item.proposal_id or item.proposal.get("proposal_id") or action_id,
                "occurrence_id": item.occurrence_id,
                "policy_decision_id": item.policy_decision_id,
                "approval_id": secrets.token_hex(16),
                "request_revision_sha256": hashlib.sha256(revision.encode()).hexdigest(),
                "proposal_revision": item.proposal_revision,
                "approved_proposal_revision": _proposal_revision(result) if result is not None else None,
            }
            feedback = {"decision": name, "reason": reason, "action_id": action_id}
            durable = callable(self.persistence_callback)
            try:
                self._record("HUMAN_DECISION_RECEIVED", decision=name, **binding)
                self._record(name, reason=reason, proposal=result,
                             target_id=item.proposal.get("target_id"), **binding)
                if result is not None:
                    self._authorization = binding
                    outcome = None
                    if callable(self.decision_callback):
                        # Reserve this revision while allowing status readers through.
                        self._decision_owner = get_ident()
                        self._binding_read = False
                        self.lock.release()
                        try:
                            from sentinelgate.locking import require_unlocked
                            require_unlocked()
                            outcome = self.decision_callback(
                                action_id, deepcopy(result), decision, reason=reason
                            )
                        finally:
                            self.lock.acquire()
                            self._decision_owner = None
                    feedback["execution_result"] = outcome
                    self._record("OUTCOME_RECONCILED", decision=name, reason=reason,
                                 operation_status=(outcome or {}).get("result")
                                 if isinstance(outcome, dict) else "NO_RESULT",
                                 evidence_id=outcome.get("evidence_id") if isinstance(outcome, dict) else None,
                                 **binding)
                    # Keep callback feedback available to the waiting runner only.
                    self.history[-1]["execution_result"] = deepcopy(outcome)
            except Exception:
                if durable:
                    self._interrupt()
                else:
                    # In-memory decision simulations have no durable side effects.
                    self.history = [row for row in self.history
                                    if row.get("approval_id") != binding["approval_id"]]
                raise
            finally:
                self._authorization = None
            self.feedback = feedback
            item.status = name
            self.pending.pop(action_id)
            self.revision = secrets.token_urlsafe(32)
            if self.state in {"RUNNING", "AWAITING_APPROVAL"}:
                self.state = "RUNNING" if not self.pending else "AWAITING_APPROVAL"
            self._changed.notify_all()
            return {
                "state": self.snapshot()["state"],
                "revision": self.revision,
                "approved_proposal": result,
                "feedback": dict(self.feedback),
            }

    def resume(self, revision: str) -> Dict[str, Any]:
        if type(revision) is not str:
            raise ValueError("Invalid supervisor revision")
        with self.lock:
            if revision != self.revision:
                raise ValueError("Stale supervisor revision")
            if self.state not in ("PAUSED",):
                raise ValueError("Supervisor session is not paused")
            self.state = "AWAITING_APPROVAL" if self.pending else "RUNNING"
            self.revision = secrets.token_urlsafe(32)
            self.feedback = {"decision": "RESUMED"}
            self._record("RESUME")
            self._changed.notify_all()
            return self.snapshot()

    def wait_for_change(self, revision: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        """Block until an operator transition changes the one-use revision."""
        if type(revision) is not str:
            raise ValueError("Invalid supervisor revision")
        if timeout is not None and (
            type(timeout) not in (int, float) or isinstance(timeout, bool) or timeout < 0
        ):
            raise ValueError("Invalid supervisor wait timeout")
        with self.lock:
            self._changed.wait_for(
                lambda: self.revision != revision or self.state == "KILLED",
                timeout=timeout,
            )
            return self.snapshot()

    def _interrupt(self):
        self._authorization = None
        self.pending.clear()
        self.state = "INTERRUPTED"
        self.feedback = None
        self.revision = secrets.token_urlsafe(32)
        self._changed.notify_all()

    def authorization_binding(self, action_id, proposal):
        with self.lock:
            binding = self._authorization
            if (self._decision_owner != get_ident() or self._binding_read
                    or not binding or binding["action_id"] != action_id
                    or binding["approved_proposal_revision"] != _proposal_revision(proposal)):
                raise ValueError("Missing or stale authorization")
            self._binding_read = True
            return dict(binding)

    def _record(self, event: str, **fields: Any) -> None:
        if event == "REVIEW_COMPLETED" and getattr(self, "_review_projection", None):
            projection = self._review_projection()
            fields.update(review_digest=projection["review_digest"],
                          content_revision=projection["content_revision"])
        record = {
            "event": event,
            "time": datetime.now(timezone.utc).isoformat(),
            **deepcopy(fields),
        }
        proposal = record.get("proposal")
        if isinstance(proposal, dict):
            for key in ("reasoning_note", "rationale"):
                if re.search(r"<\s*/?\s*think\b", str(proposal.get(key, "")), re.I):
                    proposal[key] = "Private reasoning omitted."
        if callable(self.persistence_callback):
            persisted = deepcopy(record)
            persisted["timestamp"] = persisted.pop("time")
            persisted["supervisor_event"] = True
            persisted.setdefault("status", event)
            try:
                if self.persistence_callback(persisted) is False:
                    raise OSError("Supervisor event was not persisted")
            except Exception as exc:
                self._interrupt()
                if getattr(exc, "outcome", None) == "APPEND_UNCERTAIN":
                    repository = getattr(self, "_repository", None)
                    if repository is not None:
                        self.history = [dict(row, time=row.get("timestamp"))
                                        for row in repository.load_supervisor_events()]
                raise
        self.history.append(record)


def mount_supervisor_api(app, session: SupervisorSession, guard, *, snapshot_extra=None, snapshot_capture=None):
    """Mount authenticated one-use operator decisions on a FastAPI application."""
    from fastapi import Body, HTTPException, Request
    from fastapi.responses import JSONResponse

    def no_store(value, source=None):
        redact = getattr(source or get_session(), "_redact", None)
        return JSONResponse(
            redact(value) if callable(redact) else value,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    if not callable(guard):
        raise ValueError("Supervisor guard required")
    get_session = session if callable(session) else lambda: session

    @app.get("/api/v1/supervisor")
    def snapshot(request: Request):
        guard(request)
        if snapshot_capture:
            source, result = snapshot_capture()
        else:
            source = get_session()
            result = source.snapshot()
        for pending in result.get("pending", []):
            proposal = pending.get("proposal")
            if isinstance(proposal, dict):
                proposal.setdefault("auth_role", "anonymous")
        for event in result.get("history", []):
            proposal = event.get("proposal")
            if isinstance(proposal, dict):
                proposal.setdefault("auth_role", "anonymous")
        if snapshot_extra is not None:
            extra = snapshot_extra()
            if type(extra) is dict:
                result.update(extra)
        return no_store(result, source)

    @app.post("/api/v1/supervisor/checkpoint")
    def checkpoint(request: Request, body: dict = Body(...)):
        guard(request)
        if not isinstance(body, dict) or set(body) != {"action_id", "proposal", "gate_reason"}:
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_CHECKPOINT"})
        try:
            active_session = get_session()
            item = active_session.checkpoint(
                body["action_id"], body["proposal"], body["gate_reason"]
            )
            return no_store(active_session.snapshot())
        except ValueError as exc:
            raise HTTPException(409, detail={"code": "INVALID_SUPERVISOR_STATE",
                                             "reason": str(exc)}) from None

    @app.post("/api/v1/supervisor/decision")
    def decide(request: Request, body: dict = Body(...)):
        guard(request)
        if not isinstance(body, dict):
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_DECISION"})
        required = {"action_id", "decision", "revision"}
        if not required.issubset(body) or set(body) - required - {"edited_proposal", "reason"}:
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_DECISION"})
        try:
            return no_store(get_session().decide(
                body["action_id"],
                body["decision"],
                body["revision"],
                edited_proposal=body.get("edited_proposal"),
                reason=body.get("reason", ""),
            ))
        except ValueError:
            raise HTTPException(409, detail={"code": "INVALID_SUPERVISOR_DECISION"}) from None
        except (OSError, RuntimeError):
            raise HTTPException(503, detail={"code": "DECISION_INTERRUPTED"}) from None

    @app.post("/api/v1/supervisor/resume")
    def resume(request: Request, body: dict = Body(...)):
        guard(request)
        if not isinstance(body, dict) or set(body) != {"revision"}:
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_RESUME"})
        try:
            return no_store(get_session().resume(body["revision"]))
        except ValueError as exc:
            raise HTTPException(409, detail={"code": "INVALID_SUPERVISOR_RESUME",
                                             "reason": str(exc)}) from None
