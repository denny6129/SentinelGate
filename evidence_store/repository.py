# SentinelGate
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
from typing import Any, Dict, List, Optional, Union

from contracts.schemas import EvidenceRecord, FindingTag


# Recursively convert dataclasses, enums, and domain objects into JSON-serializable primitives
def _to_serializable(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    if is_dataclass(obj):
        return {k: _to_serializable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, (list, tuple, set)):
        return [_to_serializable(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): _to_serializable(v) for k, v in obj.items()}
    return obj


# Repository managing both typed EvidenceRecords in memory and JSON audit logs on disk
class EvidenceRepository:
    # initialize storage folder and load any existing evidence records from disk
    def __init__(self, storage_dir: Optional[str] = None) -> None:
        resolved_dir = storage_dir or os.getenv("AUDIT_LOG_DIR", "audit_logs")
        if resolved_dir == "/app/audit_logs" and os.name == "nt" and not os.path.exists("/app"):
            resolved_dir = "audit_logs"
        self.storage_dir = resolved_dir
        os.makedirs(self.storage_dir, exist_ok=True)
        self._records: Dict[str, EvidenceRecord] = {}
        self._counter: int = 0
        self._load_existing_records()

    # rebuild in-memory EvidenceRecord objects from existing JSON files on startup
    def _load_existing_records(self) -> None:
        for item in self.get_all_evidences():
            record = self._dict_to_evidence_record(item)
            if record is not None:
                self._records[record.evidence_id] = record
                self._counter = max(self._counter, len(self._records))

    # convert a stored dictionary into a validated EvidenceRecord when execution data is present
    @staticmethod
    def _dict_to_evidence_record(data: Dict[str, Any]) -> Optional[EvidenceRecord]:
        if "evidence_id" in data and "endpoint" in data and "status_code" in data:
            try:
                raw_tags = data.get("tags", [])
                tags = [
                    t if isinstance(t, FindingTag) else FindingTag(t)
                    for t in raw_tags
                    if t in [e.value for e in FindingTag] or isinstance(t, FindingTag)
                ]
                return EvidenceRecord(
                    evidence_id=str(data["evidence_id"]),
                    endpoint=str(data["endpoint"]),
                    http_method=str(data.get("http_method", "GET")),
                    parameter=str(data.get("parameter", "")),
                    payload_sent=str(data.get("payload_sent", "")),
                    status_code=int(data["status_code"]),
                    response_snippet=str(data.get("response_snippet", "")),
                    tags=tags,
                )
            except Exception:
                return None

        if data.get("status") == "EXECUTED" and isinstance(data.get("execution_result"), dict):
            exec_res = data["execution_result"]
            raw_tags = data.get("tags") or exec_res.get("tags") or []
            valid_tags: List[FindingTag] = []
            for t in raw_tags:
                try:
                    valid_tags.append(FindingTag(t))
                except ValueError:
                    continue

            ev_id = str(data.get("evidence_id") or data.get("action_id") or "ev-unknown")
            return EvidenceRecord(
                evidence_id=ev_id,
                endpoint=str(data.get("endpoint", "/")),
                http_method=str(data.get("http_method", "GET")),
                parameter=str(data.get("parameter", "")),
                payload_sent=str(data.get("payload_sent", "")),
                status_code=int(exec_res.get("status_code", 200)),
                response_snippet=str(
                    exec_res.get("response_data", exec_res.get("error", ""))
                )[:500],
                tags=valid_tags,
            )
        return None

    # generate sequential evidence IDs (ev-001, ev-002, ...)
    def next_evidence_id(self) -> str:
        self._counter += 1
        return f"ev-{self._counter:03d}"

    # store a validated EvidenceRecord in memory and write it to disk
    def save_record(self, record: EvidenceRecord) -> EvidenceRecord:
        self._records[record.evidence_id] = record
        payload = _to_serializable(record)
        payload["status"] = "EXECUTED"
        self.save_evidence(payload)
        return record

    # save an evidence dictionary or EvidenceRecord as a timestamped JSON file
    def save_evidence(self, evidence: Union[EvidenceRecord, Dict[str, Any]]) -> str:
        if isinstance(evidence, EvidenceRecord):
            self._records[evidence.evidence_id] = evidence
            serialized = _to_serializable(evidence)
        else:
            serialized = _to_serializable(dict(evidence))
            if "timestamp" not in serialized:
                serialized["timestamp"] = datetime.now(timezone.utc).isoformat()
            parsed_record = self._dict_to_evidence_record(serialized)
            if parsed_record is not None:
                self._records[parsed_record.evidence_id] = parsed_record

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        action_key = str(
            serialized.get("evidence_id")
            or serialized.get("action_id")
            or serialized.get("proposal_id")
            or "trace"
        )
        safe_key = "".join(c for c in action_key if c.isalnum() or c in ("-", "_"))[:24]
        filename = f"evidence_{timestamp}_{safe_key}.json"
        filepath = os.path.join(self.storage_dir, filename)

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(serialized, f, indent=2)

        return filepath

    # return typed EvidenceRecord list for VerificationGatePipeline and ReasoningPromptBuilder
    def get_evidence_records(self) -> List[EvidenceRecord]:
        return list(self._records.values())

    # read and return all historical JSON audit logs from disk
    def get_all_evidences(self) -> List[Dict[str, Any]]:
        evidences: List[Dict[str, Any]] = []
        if not os.path.exists(self.storage_dir):
            return evidences

        for filename in sorted(os.listdir(self.storage_dir)):
            if filename.endswith(".json"):
                filepath = os.path.join(self.storage_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        evidences.append(json.load(f))
                except (OSError, json.JSONDecodeError):
                    continue
        return evidences 
