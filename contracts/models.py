"""
contracts/models.py
--------------------
[SHARED] Contratti dati immutabili condivisi tra tutti i moduli di
SentinelGate (reasoning, gate, mediator, execution, evidence_store).

Questo file vive concettualmente sul branch `main` (baseline condivisa):
se il Membro 1 ha già una versione propria di questi modelli, va
sostituito con quella — qui è ricostruito in base ai campi mostrati nel
diagramma architetturale, in modo che il lavoro del Membro 2 sia da
subito compilabile e testabile.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class VulnClass(str, Enum):
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class ActionProposal:
    """Emessa dal Reasoning Module (Membro 1). Deve citare evidence_id reali.

    NOTA: il campo `method` è un'estensione proposta dal Membro 2 rispetto
    al diagramma originale (che non specificava il verbo HTTP). Ha un
    default retrocompatibile ("GET"), quindi non rompe nulla di esistente
    — ma va validata col Membro 1 e con la versione reale di questo file
    su `main` prima del merge finale.
    """

    target: str
    vuln_class: VulnClass
    payload: str
    cited_evidence_ids: tuple[str, ...]
    method: str = "GET"
    proposal_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=_now_iso)


@dataclass(frozen=True)
class EvidenceRecord:
    """Prodotta dall'Execution Engine (Membro 2), persistita nell'Evidence Store."""

    evidence_id: str
    endpoint: str
    finding_type: str
    artifact: dict
    created_at: str = field(default_factory=_now_iso)


@dataclass(frozen=True)
class GateVerdict:
    """Prodotta dal Verification Gate (Membro 1), consumata dal Mediator."""

    approved: bool
    failed_stage: Optional[str]
    reason: str
    proposal_id: str
    evaluated_at: str = field(default_factory=_now_iso)
