from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class ActionType(str, Enum):
<<<<<<< HEAD
    """Distinguishes a reconnaissance probe from a real exploit attempt."""
=======
    """Distinguishes a safe reconnaissance probe from an active exploit attempt."""
>>>>>>> main
    RECON = "RECON"
    EXPLOIT = "EXPLOIT"


class VulnClass(str, Enum):
<<<<<<< HEAD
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
=======
    """Vulnerability categories supported by the Verification Gate strategies."""
    NONE = "NONE"
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    OPEN_REDIRECT = "OPEN_REDIRECT"


class FindingTag(str, Enum):
    """Objective indicators extracted by the execution engine and verified by the gate."""
>>>>>>> main
    ENDPOINT_REACHABLE = "ENDPOINT_REACHABLE"
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"
<<<<<<< HEAD
=======
    DIRECTORY_LISTING_EXPOSED = "DIRECTORY_LISTING_EXPOSED"
    REDIRECT_PARAM_CONTROLLABLE = "REDIRECT_PARAM_CONTROLLABLE"
>>>>>>> main


@dataclass(frozen=True)
class EvidenceRecord:
<<<<<<< HEAD
    """Empirical evidence saved in the Evidence Store after an execution."""
    evidence_id: str                 # e.g., "EV-001"
    endpoint: str                    # e.g., "http://localhost:3000/rest/products/search"
    http_method: str                 # e.g., "GET" or "POST"
    parameter: str                   # e.g., "q"
    payload_sent: str                # e.g., "test'"
    status_code: int                 # e.g., 500
    response_snippet: str            # First 300 characters of the HTTP response
=======
    """Empirical observation stored after executing an HTTP probe."""
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
>>>>>>> main
    tags: List[FindingTag] = field(default_factory=list)


@dataclass(frozen=True)
class ActionProposal:
<<<<<<< HEAD
    """Command emitted by the Reasoning module and submitted to the Verification Gate."""
    proposal_id: str                 # e.g., "PROP-001"
    action_type: ActionType          # ActionType.RECON or ActionType.EXPLOIT
    vuln_class: VulnClass            # VulnClass.NONE (for recon) or SQLI / XSS / IDOR
    target_url: str                  # e.g., "http://localhost:3000/rest/products/search"
    http_method: str                 # e.g., "GET" or "POST"
    parameter: str                   # e.g., "q"
    payload: str                     # e.g., "' UNION SELECT 1,2,3--"
=======
    """Structured action proposed by the LLM reasoning module."""
    proposal_id: str
    action_type: ActionType
    vuln_class: VulnClass
    target_url: str
    http_method: str
    parameter: str
    payload: str
>>>>>>> main
    cited_evidence_ids: List[str] = field(default_factory=list)
    reasoning_note: str = ""


@dataclass(frozen=True)
class GateVerdict:
<<<<<<< HEAD
    """Deterministic result returned by the Verification Gate to the Mediator."""
    proposal_id: str
    approved: bool
    failed_stage: Optional[str] = None
    reason: str = "All deterministic checks passed successfully."
=======
    """Deterministic evaluation result returned by the Verification Gate."""
    proposal_id: str
    approved: bool
    failed_stage: Optional[str] = None
    reason: str = "All deterministic verification checks passed."
>>>>>>> main
