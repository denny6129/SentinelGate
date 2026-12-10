"""Phase 2 human-supervisor state machine.

This module is deliberately independent from HTTP execution.  It only records
and validates operator decisions; proposals still have to pass the gate again
before execution.
"""

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Condition, RLock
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
    status: str = "AWAITING_APPROVAL"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class SupervisorSession:
    def __init__(self, decision_callback=None) -> None:
        self.lock = RLock()
        self._changed = Condition(self.lock)
        self.state = "RUNNING"
        self.revision = secrets.token_urlsafe(32)
        self.pending: Dict[str, PendingAction] = {}
        self.history: list[dict[str, Any]] = []
        self.feedback: Optional[dict[str, Any]] = None
        self.decision_callback = decision_callback

    def checkpoint(
        self,
        action_id: str,
        proposal: Dict[str, Any],
        gate_reason: str = "",
    ) -> PendingAction:
        if self.state not in ("RUNNING", "PAUSED"):
            raise ValueError("Supervisor session is closed")
        if type(action_id) is not str or not action_id.strip():
            raise ValueError("Invalid action ID")
        if type(proposal) is not dict:
            raise ValueError("Invalid proposal")
        if action_id in self.pending:
            raise ValueError("Duplicate pending action")

        item = PendingAction(action_id=action_id, proposal=dict(proposal),
                             gate_reason=gate_reason)
        with self.lock:
            self.pending[action_id] = item
            self.state = "AWAITING_APPROVAL"
            self.revision = secrets.token_urlsafe(32)
            self._record("AWAITING_APPROVAL", action_id=action_id,
                         proposal=dict(proposal), reason=gate_reason)
            self._changed.notify_all()
        return item

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "state": self.state,
                "revision": self.revision,
                "pending": [
                    {
                        "action_id": item.action_id,
                        "proposal": dict(item.proposal),
                        "gate_reason": item.gate_reason,
                        "status": item.status,
                        "created_at": item.created_at,
                    }
                    for item in self.pending.values()
                ],
                "history": list(self.history),
                "feedback": dict(self.feedback) if self.feedback is not None else None,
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
        if type(revision) is not str or revision != self.revision:
            raise ValueError("Stale supervisor revision")
        if decision not in ("approve", "edit_approve", "reject", "pause", "kill"):
            raise ValueError("Invalid supervisor decision")
        if self.state not in ("RUNNING", "PAUSED", "AWAITING_APPROVAL"):
            raise ValueError("Supervisor session is closed")

        with self.lock:
            self.revision = secrets.token_urlsafe(32)
            if decision == "pause":
                self.state = "PAUSED"
                self.feedback = {"decision": "PAUSED", "reason": reason}
                self._record("PAUSE", reason=reason)
                self._changed.notify_all()
                return self.snapshot()
            if decision == "kill":
                self.state = "KILLED"
                self.feedback = {"decision": "KILLED", "reason": reason}
                self.pending.clear()
                self._record("KILL", reason=reason)
                self._changed.notify_all()
                return self.snapshot()
            if action_id not in self.pending:
                raise ValueError("Unknown pending action")

            item = self.pending[action_id]
            if decision == "approve":
                item.status = "APPROVED"
                result = dict(item.proposal)
                execution_result = None
                if callable(self.decision_callback):
                    execution_result = self.decision_callback(
                        action_id, result, "approve", reason=reason
                    )
                self.pending.pop(action_id)
                self.feedback = {"decision": "APPROVED", "reason": reason,
                                 "action_id": action_id,
                                 "execution_result": execution_result}
                self._record("APPROVED", action_id=action_id,
                             proposal=result, reason=reason)
            elif decision == "edit_approve":
                if type(edited_proposal) is not dict:
                    raise ValueError("Edited proposal required")
                item.status = "APPROVED"
                result = dict(edited_proposal)
                execution_result = None
                if callable(self.decision_callback):
                    execution_result = self.decision_callback(
                        action_id, result, "edit_approve", reason=reason
                    )
                self.pending.pop(action_id)
                self.feedback = {"decision": "EDIT_APPROVED", "reason": reason,
                                 "action_id": action_id,
                                 "execution_result": execution_result}
                self._record("EDIT_APPROVED", action_id=action_id,
                             proposal=result, reason=reason)
            else:
                item.status = "REJECTED"
                result = None
                self.pending.pop(action_id)
                self.feedback = {"decision": "REJECTED", "reason": reason,
                                 "action_id": action_id}
                self._record("REJECTED", action_id=action_id, reason=reason)

            self.state = "RUNNING" if not self.pending else "AWAITING_APPROVAL"
            self._changed.notify_all()
            return {
                "state": self.snapshot()["state"],
                "revision": self.revision,
                "approved_proposal": result,
                "feedback": dict(self.feedback),
            }

    def resume(self, revision: str) -> Dict[str, Any]:
        if type(revision) is not str or revision != self.revision:
            raise ValueError("Stale supervisor revision")
        with self.lock:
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
        with self._changed:
            self._changed.wait_for(
                lambda: self.revision != revision or self.state == "KILLED",
                timeout=timeout,
            )
            return self.snapshot()

    def _record(self, event: str, **fields: Any) -> None:
        self.history.append({
            "event": event,
            "time": datetime.now(timezone.utc).isoformat(),
            **fields,
        })


def mount_supervisor_api(app, session: SupervisorSession, guard, *, snapshot_extra=None):
    """Mount authenticated one-use operator decisions on a FastAPI application."""
    from fastapi import Body, HTTPException, Request
    from fastapi.responses import JSONResponse

    def no_store(value):
        return JSONResponse(
            value,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    get_session = session if callable(session) else lambda: session

    @app.get("/api/v1/supervisor")
    def snapshot(request: Request):
        guard(request)
        result = get_session().snapshot()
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
        return no_store(result)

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
        except ValueError as exc:
            raise HTTPException(409, detail={"code": "INVALID_SUPERVISOR_DECISION",
                                             "reason": str(exc)}) from None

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
