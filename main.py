"""
main.py
---------
Entrypoint DEMO per il Membro 2: fa girare un ciclo end-to-end usando i
componenti REALI del Membro 2 (Mediator, ExecutionEngine, EvidenceStore,
AuditLogger) collegati a stand-in in `_demo/` per Reasoning e Gate
(i moduli del Membro 1, non ancora pronti).

Quando `reasoning/` e `gate/` del Membro 1 sono mergeati su main, questo
file va aggiornato per usare quelli reali al posto di `_demo.mock_*`
(l'interfaccia di Mediator non cambia: basta cambiare cosa gli passi
nel costruttore).

Uso:
    python main.py
"""
from __future__ import annotations

import logging
from pathlib import Path

from config import load_settings
from contracts.models import VulnClass
from evidence_store.audit_logger import AuditLogger
from evidence_store.store import EvidenceStore
from execution.engine import ExecutionEngine
from execution.http_client import HttpClient
from execution.session import NullSession, TokenLoginSession
from mediator.mediator import Mediator

from _demo.mock_gate import MockVerificationGate
from _demo.mock_reasoning import mock_action_proposals

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger("sentinelgate.main")


def build_session_provider(settings):
    if not settings.login_url:
        return NullSession()
    if not settings.login_token_json_path:
        logger.warning(
            "SENTINELGATE_LOGIN_URL impostato ma SENTINELGATE_LOGIN_TOKEN_PATH mancante — "
            "uso NullSession (nessuna autenticazione)."
        )
        return NullSession()
    return TokenLoginSession(
        login_url=settings.login_url,
        email=settings.login_email,
        password=settings.login_password,
        token_json_path=settings.login_token_json_path,
        timeout_seconds=settings.http_timeout_seconds,
    )


def build_mediator(settings) -> Mediator:
    http_client = HttpClient(timeout_seconds=settings.http_timeout_seconds)
    execution_engine = ExecutionEngine(
        http_client,
        allowed_hosts=settings.allowed_hosts,
        session_provider=build_session_provider(settings),
        min_interval_seconds=settings.min_request_interval_seconds,
    )
    evidence_store = EvidenceStore(persist_path=Path(settings.evidence_path))
    audit_logger = AuditLogger(Path(settings.audit_log_path))

    # NOTA: quando il Gate reale del Membro 1 è pronto, sostituire questa riga:
    gate = MockVerificationGate(allowed_hosts=settings.allowed_hosts)

    return Mediator(gate, execution_engine, evidence_store, audit_logger)


def run() -> None:
    settings = load_settings()
    logger.info("Avvio SentinelGate (demo) — target base: %s", settings.target_base_url)
    logger.warning(
        "Questo ciclo usa Reasoning e Gate FITTIZI (_demo/) — sostituire con i "
        "moduli reali del Membro 1 appena pronti."
    )

    mediator = build_mediator(settings)

    for proposal in mock_action_proposals(settings.target_base_url):
        result = mediator.handle(proposal)
        status = "APPROVATA" if result.verdict.approved else "RIFIUTATA"
        logger.info(
            "[%s] %s su %s (%s) -> %s",
            status,
            proposal.vuln_class.value,
            proposal.target,
            proposal.proposal_id[:8],
            result.verdict.reason,
        )
        if result.evidence:
            logger.info(
                "  Evidenza salvata: %s (status_code=%s)",
                result.evidence.evidence_id,
                result.evidence.artifact.get("status_code"),
            )


if __name__ == "__main__":
    run()
