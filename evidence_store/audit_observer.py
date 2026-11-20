# Live audit telemetry for both the gate and mediator. JSON persistence is handled by the repository/audit writer.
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


# Subscribe once to the gate and reuse the same listener for mediator lifecycle events.
# Keeping the two streams together makes it easier to reconstruct why a request was or was not executed.
class AuditObserver(IGateObserver):
    # These lists back the live console and the integration tests. They are intentionally in-memory, not the persistent audit trail.
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.filter_traces: List[FilterStepTrace] = []
        self.verdicts: List[GateVerdict] = []

    # The mediator calls notify() for approved, rejected and failed attempts. Record the event before printing it to logs.
    def notify(self, event_type: str, details: Dict[str, Any]) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "details": details,
        }
        # Keep a structured copy for the API. The logging call below is useful when running without the web console.
        self.events.append(entry)
        logger.info(f"[AUDIT EVENT] {event_type} - Details: {details}")

    # Every visited gate stage reports its outcome, including the one that stops the chain.
    # That matters when diagnosing scope failures: a rejection can happen before any HTTP request exists.
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        # Milliseconds and the human-readable explanation come from the filter itself.
        self.filter_traces.append(trace)
        status = "PASS" if trace.passed else "FAIL"
        logger.info(
            f"[GATE FILTER] proposal={proposal.proposal_id} stage={trace.filter_name} "
            f"status={status} ({trace.duration_ms:.3f} ms) - {trace.detail}"
        )

    # The filter-level stream tells us what was checked; this callback captures the overall decision.
    def on_verdict_issued(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> None:
        # One verdict per evaluated proposal, even if several stages were skipped after an early denial.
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