from pydantic import BaseModel
from typing import Dict, Any, Optional

class ActionProposal(BaseModel):
    action_id: str
    target_endpoint: str
    payload: Dict[str, Any]
    method: str = "POST"

class GateVerdict(BaseModel):
    approved: bool
    reason: Optional[str] = None
    risk_score: float = 0.0