from pydantic import BaseModel
from typing import Dict, Any, Optional

class ActionProposal(BaseModel):
    """
    Rappresenta la proposta di azione generata o intercettata 
    che deve essere valutata dalla pipeline di sicurezza.
    """
    action_id: str                      # Identificativo univoco dell'azione
    target_endpoint: str                # Endpoint di destinazione sulla target-app (es. Juice Shop)
    payload: Dict[str, Any]             # Dati o parametri inviati con la richiesta
    method: str = "POST"                # Metodo HTTP da utilizzare (default: POST)

class GateVerdict(BaseModel):
    """
    Rappresenta il verdetto emesso dal Gate sulla proposta di azione,
    indicando se l'azione è autorizzata e il relativo livello di rischio.
    """
    approved: bool                      # Flag di approvazione (True = consentito, False = bloccato)
    reason: Optional[str] = None        # Eventuale motivazione del blocco o della decisione
    risk_score: float = 0.0             # Punteggio di rischio associato calcolato dal sistema (da 0.0 a 1.0)