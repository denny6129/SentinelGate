"""
evidence_store/store.py  [MEMBRO 2]
--------------------------------------
Unica fonte di verità per le EvidenceRecord (pattern Shared Repository).
Interrogata sia dal Reasoning Module (cosa indagare dopo) sia dal
Verification Gate (EvidenceExistenceHandler: verifica che gli
evidence_id citati nella proposal esistano davvero).

Persistenza su file JSON opzionale, pensata per debug/demo locali; in
produzione il backend può essere sostituito senza toccare il Mediator,
che dipende solo dal Protocol EvidenceRepository.
"""
from __future__ import annotations

import json
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Iterable

from contracts.models import EvidenceRecord


class EvidenceStore:
    def __init__(self, persist_path: Path | None = None) -> None:
        self._records: dict[str, EvidenceRecord] = {}
        self._lock = threading.Lock()
        self._persist_path = persist_path
        if persist_path and persist_path.exists():
            self._load()

    def save(self, record: EvidenceRecord) -> None:
        with self._lock:
            self._records[record.evidence_id] = record
            self._persist()

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        return self._records.get(evidence_id)

    def get_many(self, evidence_ids: Iterable[str]) -> tuple[EvidenceRecord, ...]:
        found = []
        for eid in evidence_ids:
            record = self._records.get(eid)
            if record is not None:
                found.append(record)
        return tuple(found)

    def all(self) -> tuple[EvidenceRecord, ...]:
        return tuple(self._records.values())

    def _persist(self) -> None:
        if not self._persist_path:
            return
        payload = [asdict(r) for r in self._records.values()]
        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        self._persist_path.write_text(json.dumps(payload, indent=2))

    def _load(self) -> None:
        data = json.loads(self._persist_path.read_text())
        for row in data:
            record = EvidenceRecord(**row)
            self._records[record.evidence_id] = record
