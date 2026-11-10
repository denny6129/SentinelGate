import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from contracts.schemas import (
    ActionProposal,
    FilterStepTrace,
    GateVerdict,
    IGateObserver,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("AuditObserver")


# Observer tracking both Verification Gate filter telemetry and Mediator execution events
class AuditObserver(IGateObserver):
    # initialize in-memory telemetry lists for runtime inspection and testing
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.filter_traces: List[FilterStepTrace] = []
        self.verdicts: List[GateVerdict] = []

    # log a mediator or pipeline lifecycle event
    def notify(self, event_type: str, details: Dict[str, Any]) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "details": details,
        }
        self.events.append(entry)
        logger.info(f"[AUDIT EVENT] {event_type} - Details: {details}")

    # record individual filter step traces from VerificationGatePipeline
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        self.filter_traces.append(trace)
        status = "PASS" if trace.passed else "FAIL"
        logger.info(
            f"[GATE FILTER] proposal={proposal.proposal_id} stage={trace.filter_name} "
            f"status={status} ({trace.duration_ms:.3f} ms) - {trace.detail}"
        )

    # record the final GateVerdict when the filter chain finishes
    def on_verdict_issued(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> None:
        self.verdicts.append(verdict)
        decision = "APPROVED" if verdict.approved else f"REJECTED@{verdict.failed_stage}"
        self.notify(
            "GATE_VERDICT_ISSUED",
            {
                "proposal_id": proposal.proposal_id,
                "decision": decision,
                "reason": verdict.reason,
                "stages_evaluated": len(verdict.filter_traces),
            },
        )
