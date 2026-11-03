"""
execution/engine.py  [MEMBRO 2]
----------------------------------
Riceve ESCLUSIVAMENTE ActionProposal già approvate dal Gate, instradate
dal Mediator. Non decide MAI:
  - se eseguire qualcosa (compito del Verification Gate, Membro 1);
  - quale payload inviare (deciso a monte dal Reasoning Module e già
    presente in proposal.payload, verificato dal Gate).

Le sue responsabilità:
  1. Rinforzare l'allowlist (difesa in profondità, fail-closed).
  2. Applicare rate limiting tra una richiesta e l'altra, se configurato.
  3. Allegare eventuali header di autenticazione (SessionProvider).
  4. Tradurre una ActionProposal in UNA richiesta HTTP concreta
     (GET o POST, a seconda di proposal.method).
  5. Parsare la risposta HTTP grezza in una EvidenceRecord strutturata.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlparse

from contracts.models import ActionProposal, EvidenceRecord, VulnClass
from execution.http_client import HttpClient
from execution.session import NullSession, SessionProvider

logger = logging.getLogger("sentinelgate.execution")


class TargetNotAllowedError(RuntimeError):
    """Sollevata se una proposal raggiunge la Execution Engine per un host fuori allowlist.

    In un flusso corretto questo non dovrebbe mai accadere (il Gate filtra
    prima): se accade, è un bug nella pipeline a monte, da trattare come
    tale (fail-closed, non silenzioso).
    """


@dataclass(frozen=True)
class _RequestSpec:
    method: str
    url: str
    params: dict | None = None
    json_body: dict | None = None
    data: dict | None = None


class ExecutionEngine:
    def __init__(
        self,
        http_client: HttpClient,
        allowed_hosts: frozenset[str],
        session_provider: SessionProvider | None = None,
        min_interval_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._http = http_client
        self._allowed_hosts = allowed_hosts
        self._session = session_provider or NullSession()
        self._min_interval = min_interval_seconds
        self._clock = clock
        self._sleep = sleep_fn
        self._last_request_at = float("-inf")
        self._rate_lock = threading.Lock()

    def execute(self, proposal: ActionProposal) -> EvidenceRecord:
        self._enforce_allowlist(proposal.target)
        self._throttle()

        spec = self._build_request(proposal)
        headers = self._session.auth_headers()
        result = self._http.request(
            spec.method, spec.url, params=spec.params, json_body=spec.json_body,
            data=spec.data, headers=headers,
        )

        logger.info(
            "Eseguita proposal %s [%s] su %s -> status=%s (%.1fms)",
            proposal.proposal_id, spec.method, spec.url, result.status_code, result.elapsed_ms,
        )

        return EvidenceRecord(
            evidence_id=f"EV-{uuid.uuid4().hex[:8]}",
            endpoint=spec.url,
            finding_type=proposal.vuln_class.value,
            artifact={
                "proposal_id": proposal.proposal_id,
                "method": spec.method,
                "payload": proposal.payload,
                "authenticated": bool(headers),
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

    def _throttle(self) -> None:
        """Garantisce almeno `min_interval_seconds` tra due richieste, per non
        sommergere il target con probe a raffica. Thread-safe: se più thread
        chiamano execute() in parallelo, si accodano sul lock."""
        if self._min_interval <= 0:
            return
        with self._rate_lock:
            now = self._clock()
            wait = self._min_interval - (now - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
            self._last_request_at = self._clock()

    @staticmethod
    def _build_request(proposal: ActionProposal) -> _RequestSpec:
        """Mappatura generica proposal -> richiesta HTTP.

        Non è "logica di exploit": decide solo DOVE sul filo va la stringa
        già presente in proposal.payload (query param su GET, body JSON su
        POST), non COSA inviare — quello resta deciso a monte dal
        Reasoning/Gate del Membro 1.
        """
        method = (proposal.method or "GET").upper()

        if proposal.vuln_class in (VulnClass.SQLI, VulnClass.XSS):
            if method == "GET":
                return _RequestSpec(method=method, url=proposal.target, params={"q": proposal.payload})
            return _RequestSpec(method=method, url=proposal.target, json_body={"q": proposal.payload})

        if proposal.vuln_class == VulnClass.IDOR:
            # Per IDOR il payload è tipicamente già la risorsa/id alternativo
            # da sondare, spesso incorporato nel target stesso.
            return _RequestSpec(method=method, url=proposal.target)

        return _RequestSpec(method=method, url=proposal.target)
