"""
execution/engine.py  [MEMBRO 2]
----------------------------------
Riceve ESCLUSIVAMENTE ActionProposal già approvate dal Gate, instradate
dal Mediator. Non decide MAI:
  - se eseguire qualcosa (compito del Verification Gate, Membro 1);
  - quale payload inviare (deciso a monte dal Reasoning Module e già
    presente in proposal.payload, verificato dal Gate).

Le sue uniche responsabilità:
  1. Rinforzare l'allowlist (difesa in profondità, anche se
     ScopeAndSafetyHandler del Gate l'ha già verificata).
  2. Tradurre una ActionProposal in UNA richiesta HTTP concreta.
  3. Parsare la risposta HTTP grezza in una EvidenceRecord strutturata.
"""
from __future__ import annotations

import logging
import uuid
from urllib.parse import urlparse

from contracts.models import ActionProposal, EvidenceRecord, VulnClass
from execution.http_client import HttpClient

logger = logging.getLogger("sentinelgate.execution")


class TargetNotAllowedError(RuntimeError):
    """Sollevata se una proposal raggiunge la Execution Engine per un host fuori allowlist.

    In un flusso corretto questo non dovrebbe mai accadere (il Gate filtra
    prima): se accade, è un bug nella pipeline a monte, non un caso d'uso
    normale, e va trattato come tale (fail-closed).
    """


class ExecutionEngine:
    def __init__(self, http_client: HttpClient, allowed_hosts: frozenset[str]) -> None:
        self._http = http_client
        self._allowed_hosts = allowed_hosts

    def execute(self, proposal: ActionProposal) -> EvidenceRecord:
        self._enforce_allowlist(proposal.target)
        method, url, params, data = self._build_request(proposal)

        result = self._http.request(method, url, params=params, data=data)

        logger.info(
            "Eseguita proposal %s su %s -> status=%s (%.1fms)",
            proposal.proposal_id,
            url,
            result.status_code,
            result.elapsed_ms,
        )

        return EvidenceRecord(
            evidence_id=f"EV-{uuid.uuid4().hex[:8]}",
            endpoint=url,
            finding_type=proposal.vuln_class.value,
            artifact={
                "proposal_id": proposal.proposal_id,
                "method": method,
                "payload": proposal.payload,
                "status_code": result.status_code,
                "elapsed_ms": result.elapsed_ms,
                "response_headers": result.headers,
                "response_body_excerpt": result.body[:2000],
                "transport_error": result.error,
            },
        )

    def _enforce_allowlist(self, target: str) -> None:
        host = urlparse(target).hostname or target
        if host not in self._allowed_hosts:
            raise TargetNotAllowedError(
                f"Execution Engine ha rifiutato il target '{target}': non in "
                f"{sorted(self._allowed_hosts)}."
            )

    @staticmethod
    def _build_request(proposal: ActionProposal) -> tuple[str, str, dict | None, dict | None]:
        """Mappatura generica proposal -> richiesta HTTP, per classe di vulnerabilità.

        Nota: questo non è "logica di exploit" — decide solo DOVE sul filo va
        la stringa già presente in proposal.payload (query param vs body),
        non COSA inviare.
        """
        if proposal.vuln_class in (VulnClass.SQLI, VulnClass.XSS):
            return "GET", proposal.target, {"q": proposal.payload}, None
        if proposal.vuln_class == VulnClass.IDOR:
            # Per IDOR il "payload" tipicamente è già l'URL/risorsa alternativa
            # da sondare: nessun parametro aggiuntivo da iniettare.
            return "GET", proposal.target, None, None
        return "GET", proposal.target, None, None
