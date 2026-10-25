from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class ActionType(str, Enum):
    """Distinguishes a safe reconnaissance probe from an active exploit attempt."""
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
    """Empirical observation stored after executing an HTTP probe."""
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
    tags: List[FindingTag] = field(default_factory=list)


@dataclass(frozen=True)
class ActionProposal:
    """Structured action proposed by the LLM reasoning module."""
    proposal_id: str
    action_type: ActionType
    vuln_class: VulnClass
    target_url: str
    http_method: str
    parameter: str
    payload: str
    cited_evidence_ids: List[str] = field(default_factory=list)
    reasoning_note: str = ""


@dataclass(frozen=True)
class GateVerdict:
    """Deterministic evaluation result returned by the Verification Gate."""
    proposal_id: str
    approved: bool
    failed_stage: Optional[str] = None
    reason: str = "All deterministic verification checks passed."