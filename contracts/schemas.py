from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class ActionType(str, Enum):
    """Distinguishes a reconnaissance probe from a real exploit attempt."""
    RECON = "RECON"
    EXPLOIT = "EXPLOIT"


class VulnClass(str, Enum):
    """Vulnerability classes supported by the Verification Gate strategies."""
    NONE = "NONE"   # Used when ActionType is RECON
    SQLI = "SQLI"   # SQL Injection
    XSS = "XSS"     # Cross-Site Scripting
    IDOR = "IDOR"   # Insecure Direct Object Reference


class FindingTag(str, Enum):
    """
    Objective indicators extracted by the Execution Engine and verified by the Gate.
    Using an Enum prevents typos between Member 1 and Member 2 modules.
    """
    ENDPOINT_REACHABLE = "ENDPOINT_REACHABLE"
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"


@dataclass(frozen=True)
class EvidenceRecord:
    """Empirical evidence saved in the Evidence Store after an execution."""
    evidence_id: str                 # e.g., "EV-001"
    endpoint: str                    # e.g., "http://localhost:3000/rest/products/search"
    http_method: str                 # e.g., "GET" or "POST"
    parameter: str                   # e.g., "q"
    payload_sent: str                # e.g., "test'"
    status_code: int                 # e.g., 500
    response_snippet: str            # First 300 characters of the HTTP response
    tags: List[FindingTag] = field(default_factory=list)


@dataclass(frozen=True)
class ActionProposal:
    """Command emitted by the Reasoning module and submitted to the Verification Gate."""
    proposal_id: str                 # e.g., "PROP-001"
    action_type: ActionType          # ActionType.RECON or ActionType.EXPLOIT
    vuln_class: VulnClass            # VulnClass.NONE (for recon) or SQLI / XSS / IDOR
    target_url: str                  # e.g., "http://localhost:3000/rest/products/search"
    http_method: str                 # e.g., "GET" or "POST"
    parameter: str                   # e.g., "q"
    payload: str                     # e.g., "' UNION SELECT 1,2,3--"
    cited_evidence_ids: List[str] = field(default_factory=list)
    reasoning_note: str = ""


@dataclass(frozen=True)
class GateVerdict:
    """Deterministic result returned by the Verification Gate to the Mediator."""
    proposal_id: str
    approved: bool
    failed_stage: Optional[str] = None
    reason: str = "All deterministic checks passed successfully."