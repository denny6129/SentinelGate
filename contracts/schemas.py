import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Tuple


class ActionType(str, Enum):
    """Distinguishes safe reconnaissance probes from active exploit attempts."""
    RECON = "RECON"
    EXPLOIT = "EXPLOIT"


class VulnClass(str, Enum):
    """Vulnerability categories supported by the Verification Gate strategies."""
    NONE = "NONE"
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    OPEN_REDIRECT = "OPEN_REDIRECT"


class FindingTag(str, Enum):
    """Objective indicators extracted by the execution engine and verified by the gate."""
    ENDPOINT_REACHABLE = "ENDPOINT_REACHABLE"
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"
    DIRECTORY_LISTING_EXPOSED = "DIRECTORY_LISTING_EXPOSED"
    REDIRECT_PARAM_CONTROLLABLE = "REDIRECT_PARAM_CONTROLLABLE"


@dataclass(frozen=True)
class EvidenceRecord:
    """Immutable empirical observation stored in the Shared Repository after an HTTP probe."""
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
    tags: List[FindingTag] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class ActionProposal:
    """Command object encapsulating a structured action proposed by the Reasoning module."""
    proposal_id: str
    action_type: ActionType
    vuln_class: VulnClass
    target_url: str
    http_method: str
    parameter: str
    payload: str
    cited_evidence_ids: List[str] = field(default_factory=list)
    reasoning_note: str = ""

    def fingerprint(self) -> str:
        """
        Computes a canonical SHA-256 fingerprint of the proposed action.
        Used by the Gate to prevent repetitive LLM loops (Problem #3).
        """
        raw = (
            f"{self.action_type.value}|{self.vuln_class.value}|"
            f"{self.http_method.upper().strip()}|{self.target_url.strip()}|"
            f"{self.parameter.strip()}|{self.payload.strip()}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class FilterStepTrace:
    """Audit record for a single filter stage inside the Pipe-and-Filter verification gate."""
    filter_name: str
    passed: bool
    detail: str
    duration_ms: float


@dataclass(frozen=True)
class GateVerdict:
    """Deterministic evaluation result returned by the Verification Gate."""
    proposal_id: str
    approved: bool
    failed_stage: Optional[str] = None
    reason: str = "All deterministic verification filters passed."
    filter_traces: Tuple[FilterStepTrace, ...] = field(default_factory=tuple)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class IGateObserver(ABC):
    """Observer Pattern interface for subscribing to Verification Gate audit events."""

    @abstractmethod
    def on_filter_evaluated(self, proposal: ActionProposal, trace: FilterStepTrace) -> None:
        """Triggered whenever an individual filter in the pipe completes inspection."""
        pass

    @abstractmethod
    def on_verdict_issued(self, proposal: ActionProposal, verdict: GateVerdict) -> None:
        """Triggered when the gate pipeline emits its final deterministic verdict."""
        pass