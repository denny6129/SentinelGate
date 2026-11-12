import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union


# High-level action categories: recon probes vs grounded exploit attempts
class ActionType(str, Enum):
    RECON = "RECON"
    EXPLOIT = "EXPLOIT"


# CWE vulnerability categories supported by the Verification Gate
class VulnClass(str, Enum):
    NONE = "NONE"
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    OPEN_REDIRECT = "OPEN_REDIRECT"


# Empirical indicators attached to EvidenceRecords by the HTTP response analyzer
class FindingTag(str, Enum):
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"
    DIRECTORY_LISTING_EXPOSED = "DIRECTORY_LISTING_EXPOSED"
    REDIRECT_PARAM_CONTROLLABLE = "REDIRECT_PARAM_CONTROLLABLE"
    AUTH_BYPASS_INDICATOR = "AUTH_BYPASS_INDICATOR"


# Immutable record stored in the Evidence Store after an HTTP request executes
@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
    tags: List[FindingTag] = field(default_factory=list)
    response_length: int = 0
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


"""
Candidate action proposed by the LLM reasoning module to be evaluated by the Gate.
Supports both the full Gate contract fields and shorthand aliases
(action_id, target_endpoint, method, target_parameter, vulnerability_class, rationale, and dict payloads).
"""
class ActionProposal:
    def __init__(
        self,
        proposal_id: Optional[str] = None,
        action_type: ActionType = ActionType.RECON,
        vuln_class: VulnClass = VulnClass.NONE,
        target_url: Optional[str] = None,
        http_method: Optional[str] = None,
        parameter: str = "",
        payload: Union[str, Dict[str, Any]] = "",
        cited_evidence_ids: Optional[List[str]] = None,
        reasoning_note: str = "",
        # Compatibility keyword arguments:
        action_id: Optional[str] = None,
        target_endpoint: Optional[str] = None,
        method: Optional[str] = None,
        target_parameter: Optional[str] = None,
        vulnerability_class: Optional[Union[VulnClass, str]] = None,
        rationale: Optional[str] = None,
    ):
        resolved_id = proposal_id or action_id or "prop-000"
        resolved_url = target_url or target_endpoint or "http://localhost:3000/"
        resolved_method = (http_method or method or "GET").upper()
        resolved_param = parameter if parameter else (target_parameter or "")
        resolved_vuln = vulnerability_class if (vuln_class == VulnClass.NONE and vulnerability_class) else vuln_class
        resolved_note = reasoning_note if reasoning_note else (rationale or "")

        # Keep raw_payload for dict bodies and serialize a string version for Gate regexes
        if isinstance(payload, dict):
            raw_payload = payload
            payload_str = json.dumps(payload, sort_keys=True) if payload else ""
        else:
            raw_payload = {}
            payload_str = str(payload) if payload is not None else ""

        object.__setattr__(self, "proposal_id", resolved_id)
        object.__setattr__(self, "action_type", ActionType(action_type))
        object.__setattr__(self, "vuln_class", VulnClass(resolved_vuln))
        object.__setattr__(self, "target_url", resolved_url)
        object.__setattr__(self, "http_method", resolved_method)
        object.__setattr__(self, "parameter", resolved_param)
        object.__setattr__(self, "payload", payload_str)
        object.__setattr__(self, "raw_payload", raw_payload)
        object.__setattr__(self, "cited_evidence_ids", list(cited_evidence_ids or []))
        object.__setattr__(self, "reasoning_note", resolved_note)

    # prevent accidental mutation after initialization (behaves like frozen dataclass)
    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("ActionProposal is immutable.")

    # Compatibility aliases
    @property
    def action_id(self) -> str:
        return self.proposal_id

    @property
    def target_endpoint(self) -> str:
        return self.target_url

    @property
    def method(self) -> str:
        return self.http_method

    # deterministic hash so DuplicateActionSuppressionFilter can spot repeated actions
    def fingerprint(self) -> str:
        canonical = (
            f"{self.http_method.upper()}|"
            f"{self.target_url.strip().rstrip('/')}|"
            f"{self.parameter.strip()}|"
            f"{self.payload}"
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


# Trace entry for a single filter stage inside the Verification Gate
@dataclass(frozen=True)
class FilterStepTrace:
    filter_name: str
    passed: bool
    detail: str
    duration_ms: float = 0.0


# Final decision returned by the Verification Gate pipeline
@dataclass(frozen=True)
class GateVerdict:
    approved: bool
    reason: Optional[str] = None
    proposal_id: str = "prop-000"
    failed_stage: Optional[str] = None
    filter_traces: Tuple[FilterStepTrace, ...] = field(default_factory=tuple)
    risk_score: float = 0.0


# Observer interface for audit logging / telemetry subscribers
class IGateObserver(ABC):
    @abstractmethod
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        pass

    @abstractmethod
    def on_verdict_issued(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> None:
        pass