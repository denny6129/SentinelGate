"""Read-only governance projections over durable session facts."""

import json
from copy import deepcopy
from contracts.schemas import AssessmentStage, ActionType, STAGE_ALLOWED_ACTIONS
from hashlib import sha256
from dataclasses import dataclass
from datetime import datetime, timezone

HUMAN_REJECTIONS = frozenset({"REJECTED", "HUMAN_REJECTED", "APPROVAL_REJECTED"})
OPERATOR_ROLE = "authenticated-supervisor-operator"

STAGE_FORWARD_TRANSITIONS = {
    AssessmentStage.PLANNING: AssessmentStage.DISCOVERY_BASELINE,
    AssessmentStage.DISCOVERY_BASELINE: AssessmentStage.SURFACE_INVENTORY,
    AssessmentStage.SURFACE_INVENTORY: AssessmentStage.CONTROL_VERIFICATION,
    AssessmentStage.CONTROL_VERIFICATION: AssessmentStage.REVIEW_AND_REPORTING,
    AssessmentStage.REVIEW_AND_REPORTING: AssessmentStage.SIGNED_OFF_AND_ARCHIVED,
}
STAGE_CONTROLLED_RETURNS = {
    AssessmentStage.CONTROL_VERIFICATION: frozenset({
        AssessmentStage.DISCOVERY_BASELINE,
        AssessmentStage.SURFACE_INVENTORY,
    }),
}


def assessment_completeness(outcome, accounting):
    """Review activity alone does not establish completion."""
    if (outcome.get("lifecycle") == "COMPLETED"
            and outcome.get("review_state") == "SIGNED_OFF"
            and accounting.get("coverage_resolved") is True
            and accounting.get("evaluated_controls") == accounting.get("wstg_total")
            and accounting.get("wstg_total", 0) > 0):
        return "COMPLETE"
    return "INCOMPLETE"


def allowed_next_stages(stage):
    """Journal graph only. Public requests additionally require a stopped worker."""
    try:
        stage = AssessmentStage(stage)
    except (TypeError, ValueError):
        return []
    targets = set()
    forward = STAGE_FORWARD_TRANSITIONS.get(stage)
    if forward is not None:
        targets.add(forward)
    targets.update(STAGE_CONTROLLED_RETURNS.get(stage, frozenset()))
    return [item.value for item in AssessmentStage if item in targets]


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
            if (phase == "archival" and event["event"] == "STAGE_TRANSITIONED"
                    and data.get("to_stage") == AssessmentStage.SIGNED_OFF_AND_ARCHIVED):
                matched = event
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
        self.stage = AssessmentStage.PLANNING
        self.history = []
        self.authorized_target = None
        self.archive_revision = None

    def can_archive(self):
        return bool(self.stage == AssessmentStage.REVIEW_AND_REPORTING
                    and self.authorized_target and self.signed
                    and self.signed.get("reviewer_id") == OPERATOR_ROLE
                    and self.signed.get("content_revision") == self.revision
                    and self.signed.get("review_digest") == self.digest.hexdigest())

    def accepts_stage_transition(self, row):
        """Validate a non-archive stage transition against the current stage."""
        data = row["data"]
        to_stage = data.get("to_stage")
        if not isinstance(to_stage, str):
            return False
        try:
            target = AssessmentStage(to_stage)
        except ValueError:
            return False
        if target == AssessmentStage.SIGNED_OFF_AND_ARCHIVED:
            return False
        if data.get("from_stage") != self.stage:
            return False
        if STAGE_FORWARD_TRANSITIONS.get(self.stage) == target:
            return True
        # Legacy journals that only knew the old single-step chain emitted
        # CONTROL_VERIFICATION directly after authorization.
        if (self.stage == AssessmentStage.DISCOVERY_BASELINE
                and target == AssessmentStage.CONTROL_VERIFICATION):
            return True
        return bool(
            self.stage == AssessmentStage.CONTROL_VERIFICATION
            and target in STAGE_CONTROLLED_RETURNS[AssessmentStage.CONTROL_VERIFICATION]
            and data.get("reviewer_id") == OPERATOR_ROLE
        )

    def accepts_archive(self, row):
        data = row["data"]
        return (self.can_archive() and data.get("from_stage") == self.stage
                and data.get("to_stage") == AssessmentStage.SIGNED_OFF_AND_ARCHIVED
                and data.get("source_revision") == row["revision"] - 1
                and data.get("target_id") == self.authorized_target
                and data.get("reviewer_id") == self.signed["reviewer_id"]
                and data.get("review_digest") == self.signed["review_digest"]
                and data.get("content_revision") == self.revision
                and isinstance(data.get("report_revision_id"), str)
                and bool(data["report_revision_id"].strip()))

    def _observe_stage(self, row):
        name, data = row["event"], row["data"]
        if self.stage == AssessmentStage.SIGNED_OFF_AND_ARCHIVED:
            # Unexpected content after closure must never reopen the session.
            self.signed = None
            return
        if name == "AUTHORIZATION_CONFIRMED":
            self.authorized_target = data.get("target_id")
            stage = (
                AssessmentStage.CONTROL_VERIFICATION
                if data.get("stage") == AssessmentStage.CONTROL_VERIFICATION.value
                else AssessmentStage.DISCOVERY_BASELINE
            )
        elif name == "SESSION_CONTINUED":
            stage = AssessmentStage.CONTROL_VERIFICATION
        elif name == "EXECUTION_OUTCOME" and not data.get("action_id") and data.get(
                "lifecycle") in {"STOPPED", "FAILED", "INTERRUPTED", "COMPLETED", "BUDGET_EXHAUSTED"}:
            stage = AssessmentStage.REVIEW_AND_REPORTING
        elif name == "STAGE_TRANSITIONED":
            to_stage = data.get("to_stage")
            if to_stage == AssessmentStage.SIGNED_OFF_AND_ARCHIVED:
                stage = AssessmentStage.SIGNED_OFF_AND_ARCHIVED
                if not self.accepts_archive(row):
                    self.signed = None
                else:
                    self.archive_revision = data["source_revision"]
            elif self.accepts_stage_transition(row):
                stage = AssessmentStage(to_stage)
            else:
                return
        else:
            return
        if stage != self.stage:
            self.history.append(dict(from_stage=self.stage.value, to_stage=stage.value,
                                     revision=row["revision"], event_id=row["event_id"],
                                     timestamp=row["timestamp"], event=name,
                                     reviewer_id=data.get("reviewer_id")))
            self.stage = stage

    def project(self, events):
        for index in range(self.position, len(events)):
            row = events[index]
            name = row["event"]
            self._observe_stage(row)
            if self.stage == AssessmentStage.SIGNED_OFF_AND_ARCHIVED:
                self.position += 1
                continue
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
        allowed = STAGE_ALLOWED_ACTIONS.get(self.stage, frozenset())
        return {**fields, "current_stage": self.stage.value,
                "stage_history": deepcopy(self.history),
                "stage_readiness": {
                    "can_archive": self.can_archive(),
                    "allowed_next_stages": allowed_next_stages(self.stage),
                },
                "allowed_action_types": [
                    item.value for item in ActionType if item in allowed
                ],
                "review_state": "SIGNED_OFF" if valid else "OPEN",
                "reviewed_revision": self.revision if valid else None}
