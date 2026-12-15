"""Read-only governance projections over durable session facts."""

from dataclasses import dataclass
from datetime import datetime, timezone

HUMAN_REJECTIONS = frozenset({"REJECTED", "HUMAN_REJECTED", "APPROVAL_REJECTED"})


@dataclass
class ProgressMonitor:
    limit: int = 6
    unsuccessful: int = 0
    last_progress: str | None = None

    def observe(self, before, after):
        fields = ("persisted_observations", "wstg_control_evaluations", "verified_findings")
        if any(after[key] > before[key] for key in fields):
            self.unsuccessful = 0
            self.last_progress = datetime.now(timezone.utc).isoformat()
            return None
        self.unsuccessful += 1
        if self.unsuccessful < self.limit:
            return None
        return {
            "classification": "REPEATED_POLICY_REJECTION" if
            after["policy_rejections"] > before["policy_rejections"] else "NO_NEW_EVIDENCE",
            "consecutive_unsuccessful": self.unsuccessful,
            "last_progress": self.last_progress,
            "reason": "No new evidence or reviews. Check model configuration and scope before resuming.",
            **{key: after[key] for key in (*fields, "model_attempts", "policy_rejections")},
        }


PHASES = (
    ("planning", "SESSION_CREATED", "Record the engagement"),
    ("authorization", "AUTHORIZATION_CONFIRMED", "Confirm authorized scope"),
    ("inventory_review", "APPLICATION_INVENTORY", "Review supplied inventory"),
    ("control_applicability", "CONTROL_EVALUATION", "Record an applicability decision"),
    ("evidence_evaluation", "CONTROL_EVALUATION", "Evaluate stored evidence"),
    ("operator_review", "REVIEW_COMPLETED", "Complete independent review"),
    ("reporting", "REPORT_GENERATED", "Record a report revision"),
    ("sign_off", "REVIEW_COMPLETED", "Record reviewer sign-off"),
    ("archival", "ARCHIVED", "Archive the engagement"),
)


def engagement(events):
    """Milestones may overlap. Never infer sign-off from runtime termination."""
    phases = []
    start = events[0]["timestamp"] if events else None
    for phase, name, requirement in PHASES:
        matched = None
        for event in events:
            data = event["data"]
            if name == "REVIEW_COMPLETED" and event["event"] in {"REVIEW_REOPENED", "SESSION_CONTINUED"}:
                matched = None
            if event["event"] != name:
                continue
            if phase == "inventory_review" and data["inventory"]["context_status"] not in {"evaluated", "excluded"}:
                continue
            if phase == "evidence_evaluation" and not data["evaluation"]["evidence_ids"]:
                continue
            matched = event
        data = matched["data"] if matched else {}
        review = data.get("evaluation") or data.get("inventory") or data
        phases.append({
            "phase_id": phase, "status": "RECORDED" if matched else "OUTSTANDING",
            "started_at": start if not matched else matched["timestamp"],
            "completed_at": matched["timestamp"] if matched else None,
            "requirement": requirement, "outstanding": [] if matched else [requirement],
            "operator": review.get("reviewer_id"), "evidence_ids": review.get("evidence_ids", []),
            "reason": review.get("reason") or (name if matched else None),
            "event_id": matched["event_id"] if matched else None,
        })
        start = matched["timestamp"] if matched else None
    return phases
