"""Read-only governance projections over durable session facts."""

import json
from hashlib import sha256
from dataclasses import dataclass
from datetime import datetime, timezone

HUMAN_REJECTIONS = frozenset({"REJECTED", "HUMAN_REJECTED", "APPROVAL_REJECTED"})


@dataclass
class ProgressMonitor:
    limit: int = 6
    unsuccessful: int = 0
    last_progress: str | None = None
    policy_streak: int = 0
    provider_failures: int = 0
    invalid_outputs: int = 0
    interventions: int = 0

    def observe(self, before, after):
        def increase(key):
            return max(0, after.get(key, 0) - before.get(key, 0))

        self.provider_failures += increase("provider_failures")
        self.invalid_outputs += increase("invalid_outputs")
        self.interventions += sum(increase(k) for k in ("human_approvals", "edited_approvals", "human_rejections"))
        fields = ("persisted_observations", "wstg_control_evaluations", "verified_findings")
        if any(after[key] > before[key] for key in fields):
            self.unsuccessful = self.policy_streak = 0
            self.last_progress = datetime.now(timezone.utc).isoformat()
            return None
        self.unsuccessful += 1
        self.policy_streak = (self.policy_streak + 1
                              if after["policy_rejections"] > before["policy_rejections"] else 0)
        if self.unsuccessful < self.limit:
            return None
        return {
            "classification": "REPEATED_POLICY_REJECTION" if
            self.policy_streak >= self.limit else "NO_NEW_EVIDENCE",
            "consecutive_policy_rejections": self.policy_streak,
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

class ReviewProjection:
    """Incrementally bind sign-off to an append-only sequence of persisted content."""

    def __init__(self):
        from reporting.control_catalog import REVISION
        self.catalog = REVISION
        self.digest = sha256(("review-v1:" + REVISION).encode())
        self.revision = self.position = 0
        self.signed = None

    def project(self, events):
        for index in range(self.position, len(events)):
            row = events[index]
            name = row["event"]
            if name == "REVIEW_COMPLETED":
                self.signed = row["data"]
            elif name == "REVIEW_REOPENED":
                self.signed = None
            elif name not in {"REPORT_GENERATED", "REPORT_GENERATION_REQUESTED",
                              "REPORT_PUBLICATION_COMPLETED", "REPORT_PUBLICATION_RECOVERED",
                              "REPORT_PUBLICATION_FAILED", "TERMINATED", "SESSION_ACTIVITY"}:
                self.revision = row["revision"]
                self.digest.update(json.dumps(row, sort_keys=True, separators=(",", ":"),
                                              ensure_ascii=False).encode("utf-8"))
            self.position += 1
        fields = {"review_digest": self.digest.hexdigest(), "content_revision": self.revision}
        valid = self.signed and all(self.signed.get(k) == v for k, v in fields.items())
        return {**fields, "review_state": "SIGNED_OFF" if valid else "OPEN",
                "reviewed_revision": self.revision if valid else None}
