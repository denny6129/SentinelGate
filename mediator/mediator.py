"""
mediator/mediator.py  [MEMBRO 2]
---------------------------------
Coordinatore centrale della pipeline (pattern Mediator).

Responsabilità, in base al diagramma:
  2. Intercetta ogni ActionProposal emessa dal Reasoning Module.
  3. Allega uno snapshot read-only delle EvidenceRecord citate.
  4. Instrada la proposta al Verification Gate e riceve un GateVerdict.
  5a. Logga SEMPRE il verdetto tramite l'Audit Logger (Observer).
  5b. Se approvato, instrada alla Execution Engine.
  6. Salva la nuova evidenza prodotta.

Il Mediator non contiene mai logica di validazione delle vulnerabilità
(quella è del Gate, Membro 1) né logica HTTP (quella è della Execution
Engine, Membro 2): orchestra soltanto le chiamate tra i componenti,
tramite le interfacce (Protocol) sotto — così può essere sviluppato e
testato in isolamento prima che il Gate del Membro 1 sia pronto.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Protocol

from contracts.models import ActionProposal, EvidenceRecord, GateVerdict

logger = logging.getLogger("sentinelgate.mediator")


class VerificationGate(Protocol):
    """Interfaccia verso il Gate del Membro 1 — il Mediator dipende solo da questo contratto."""

    def evaluate(
        self, proposal: ActionProposal, evidence_snapshot: tuple[EvidenceRecord, ...]
    ) -> GateVerdict: ...


class ExecutionEngine(Protocol):
    def execute(self, proposal: ActionProposal) -> EvidenceRecord: ...


class EvidenceRepository(Protocol):
    def get_many(self, evidence_ids: tuple[str, ...]) -> tuple[EvidenceRecord, ...]: ...
    def save(self, record: EvidenceRecord) -> None: ...


class AuditLogger(Protocol):
    def log_verdict(self, proposal: ActionProposal, verdict: GateVerdict) -> None: ...


@dataclass
class PipelineResult:
    proposal: ActionProposal
    verdict: GateVerdict
    evidence: EvidenceRecord | None


class Mediator:
    def __init__(
        self,
        gate: VerificationGate,
        execution_engine: ExecutionEngine,
        evidence_repo: EvidenceRepository,
        audit_logger: AuditLogger,
    ) -> None:
        self._gate = gate
        self._execution = execution_engine
        self._evidence_repo = evidence_repo
        self._audit = audit_logger

    def handle(self, proposal: ActionProposal) -> PipelineResult:
        """Esegue un ciclo completo: Validate -> Verdict -> (Execute | Stop)."""
        snapshot = self._evidence_repo.get_many(proposal.cited_evidence_ids)
        verdict = self._gate.evaluate(proposal, snapshot)

        # 5a. Log Verdict — sempre, approvato o rifiutato, per piena auditabilità.
        self._audit.log_verdict(proposal, verdict)

        if not verdict.approved:
            logger.info(
                "Proposal %s rifiutata a %s: %s",
                proposal.proposal_id,
                verdict.failed_stage,
                verdict.reason,
            )
            return PipelineResult(proposal=proposal, verdict=verdict, evidence=None)

        logger.info("Proposal %s approvata — instradata alla Execution Engine", proposal.proposal_id)
        evidence = self._execution.execute(proposal)  # 5b.
        self._evidence_repo.save(evidence)  # 6.
        return PipelineResult(proposal=proposal, verdict=verdict, evidence=evidence)
