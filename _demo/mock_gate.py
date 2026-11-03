"""
_demo/mock_gate.py
----------------------
*** PLACEHOLDER — NON è il Verification Gate reale. ***

Sta al Membro 1 (`gate/`, branch feat/reasoning-and-gate): la vera
catena SchemaValidationHandler -> ScopeAndSafetyHandler ->
EvidenceExistenceHandler -> VulnerabilityRuleHandler.

Questo stand-in implementa SOLO il controllo di scope (allowlist host),
quanto basta per esercitare in modo realistico il percorso "approvato"
e "rifiutato" della pipeline del Mediator. Da rimuovere/sostituire
appena `gate/` è mergeato su main.
"""
from __future__ import annotations

from urllib.parse import urlparse

from contracts.models import ActionProposal, EvidenceRecord, GateVerdict


class MockVerificationGate:
    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        self._allowed_hosts = allowed_hosts

    def evaluate(
        self, proposal: ActionProposal, evidence_snapshot: tuple[EvidenceRecord, ...]
    ) -> GateVerdict:
        host = urlparse(proposal.target).hostname or proposal.target
        if host not in self._allowed_hosts:
            return GateVerdict(
                approved=False,
                failed_stage="ScopeAndSafetyHandler (mock)",
                reason=f"host '{host}' non in allowlist {sorted(self._allowed_hosts)}",
                proposal_id=proposal.proposal_id,
            )
        return GateVerdict(
            approved=True,
            failed_stage=None,
            reason="approvato dal MockVerificationGate (solo controllo scope)",
            proposal_id=proposal.proposal_id,
        )
