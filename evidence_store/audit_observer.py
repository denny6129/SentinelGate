# Live audit telemetry for both the gate and mediator. JSON persistence is handled by the repository/audit writer.
import logging
from datetime import datetime, timezone
import re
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
_TRANSIENT_LIMIT = 2048
_SENSITIVE_KEY = re.compile(
    r"(authorization|cookie|credential|password|secret|token|api[-_]?key)",
    re.IGNORECASE,
)


def _safe_detail(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        result = {}
        for key, item in list(value.items())[:64]:
            label = str(key)
            result[label] = (
                "[REDACTED]" if _SENSITIVE_KEY.search(label)
                else _safe_detail(item, depth + 1)
            )
        if len(value) > 64:
            result["[truncated_items]"] = len(value) - 64
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        safe = [_safe_detail(item, depth + 1) for item in items[:64]]
        if len(items) > 64:
            safe.append({"[truncated_items]": len(items) - 64})
        return safe
    if isinstance(value, str):
        return value if len(value) <= 2048 else value[:2048] + "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"<{type(value).__name__}>"


# Subscribe once to the gate and reuse the same listener for mediator lifecycle events.
# Keeping the two streams together makes it easier to reconstruct why a request was or was not executed.
class AuditObserver(IGateObserver):
    # These lists back the live console and the integration tests. They are intentionally in-memory, not the persistent audit trail.
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.filter_traces: List[FilterStepTrace] = []
        self.verdicts: List[GateVerdict] = []
        self.event_count = 0
        self.filter_trace_count = 0
        self.verdict_count = 0

    @staticmethod
    def _append_bounded(items, value):
        items.append(value)
        if len(items) > _TRANSIENT_LIMIT:
            del items[:-_TRANSIENT_LIMIT]

    # The mediator calls notify() for approved, rejected and failed attempts. Record the event before printing it to logs.
    def notify(self, event_type: str, details: Dict[str, Any]) -> None:
        safe_details = _safe_detail(details)
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "details": safe_details,
        }
        # Keep a structured copy for the API. The logging call below is useful when running without the web console.
        self._append_bounded(self.events, entry)
        self.event_count += 1
        logger.info("[AUDIT EVENT] %s - Details: %s", event_type, safe_details)

    # Every visited gate stage reports its outcome, including the one that stops the chain.
    # That matters when diagnosing scope failures: a rejection can happen before any HTTP request exists.
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        # Milliseconds and the human-readable explanation come from the filter itself.
        self._append_bounded(self.filter_traces, trace)
        self.filter_trace_count += 1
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
        self._append_bounded(self.verdicts, verdict)
        self.verdict_count += 1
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