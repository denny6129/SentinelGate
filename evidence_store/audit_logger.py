"""
evidence_store/audit_logger.py  [MEMBRO 2]
----------------------------------------------
Osserva ogni GateVerdict prodotto dal Mediator (sia approvato che
rifiutato) e lo appende a un audit trail JSONL append-only per piena
tracciabilità. Espone anche le rejection reason più recenti per target,
cosi il prossimo ciclo di reasoning può autocorreggersi PRIMA di toccare
di nuovo la rete target (come indicato nel diagramma).
"""
from __future__ import annotations

import json
import threading
from dataclasses import asdict
from pathlib import Path

from contracts.models import ActionProposal, GateVerdict


class AuditLogger:
    def __init__(self, log_path: Path) -> None:
        self._log_path = log_path
        self._lock = threading.Lock()
        self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def log_verdict(self, proposal: ActionProposal, verdict: GateVerdict) -> None:
        proposal_dict = asdict(proposal)
        proposal_dict["vuln_class"] = proposal.vuln_class.value  # enum -> str per JSON
        entry = {"proposal": proposal_dict, "verdict": asdict(verdict)}
        with self._lock:
            with self._log_path.open("a") as fh:
                fh.write(json.dumps(entry) + "\n")

    def recent_rejections(self, target: str, limit: int = 5) -> list[dict]:
        if not self._log_path.exists():
            return []
        rejections = []
        with self._log_path.open() as fh:
            for line in fh:
                entry = json.loads(line)
                if entry["proposal"]["target"] == target and not entry["verdict"]["approved"]:
                    rejections.append(entry)
        return rejections[-limit:]
