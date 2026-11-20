"""Persist compact evidence records and audit events for each test session."""

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
import re
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from contracts.schemas import EvidenceRecord, FindingTag, DEFAULT_TARGET_ID


def _to_serializable(obj: Any) -> Any:
    # FastAPI/Pydantic data may reach audit logging alongside ordinary dataclasses and enums.
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    # Convert nested dataclasses recursively so JSON output stays independent of Python object types.
    if is_dataclass(obj):
        return {k: _to_serializable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, (list, tuple, set)):
        return [_to_serializable(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): _to_serializable(v) for k, v in obj.items()}
    return obj


def _slugify(value: str, max_len: int = 48) -> str:
    # Labels end up in filenames. Strip separators and punctuation that would make paths unsafe or awkward.
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_.")
    return (cleaned or "session")[:max_len]


# Evidence stays typed in memory and is written as JSON for later inspection.
class EvidenceRepository:
    def __init__(
        self,
        storage_dir: Optional[str] = None,
        session_label: Optional[str] = None,
    ) -> None:
        # The storage directory is configurable, but a writable local path is the default in development.
        resolved_dir = storage_dir or os.getenv("AUDIT_LOG_DIR", "audit_logs")
        if resolved_dir == "/app/audit_logs" and os.name == "nt" and not os.path.exists("/app"):
            resolved_dir = "audit_logs"

        self._base_dir = resolved_dir
        # A caller-supplied directory is treated as persistent storage.
        # Ordinary runs create a session folder instead, so a previous campaign does not leak into the next one.
        self._explicit_custom_dir = (
            storage_dir is not None
            and os.path.basename(os.path.normpath(storage_dir)) != "audit_logs"
        )
        self._custom_label = session_label or os.getenv("AUDIT_RUN_LABEL", "")
        # A stable session timestamp groups the related files even when later events happen several seconds apart.
        self._session_timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self._active_context_key: Optional[str] = None
        self._context_dirs: Dict[str, str] = {}

        os.makedirs(self._base_dir, exist_ok=True)
        self.storage_dir = self._base_dir
        self._records: Dict[str, EvidenceRecord] = {}
        self._counter: int = 0

        if self._explicit_custom_dir:
            os.makedirs(self.storage_dir, exist_ok=True)
            self._load_existing_records()
        # Test runs should have a directory ready even if no request gets executed.
        elif os.getenv("PYTEST_CURRENT_TEST"):
            self._ensure_session_dir()

    def _build_subfolder_name(self, context_key: str) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        # Name test folders by their test node so separate test cases do not accidentally share findings.
        if context_key.startswith("pytest:"):
            raw_test = context_key.split("pytest:", 1)[1]
            node_part = raw_test.split(" ")[0]
            parts = node_part.replace("\\", "/").split("::")
            module_name = os.path.splitext(os.path.basename(parts[0]))[0]
            func_name = parts[-1] if len(parts) > 1 else "test"
            return f"{ts}_pytest_{_slugify(module_name, 24)}_{_slugify(func_name, 42)}"

        # Session names help distinguish offline mock runs from live provider experiments.
        has_api_key = bool(
            (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
        )
        llm_mode = "live-llm" if has_api_key else "mock-llm"
        target_raw = os.getenv("TARGET_BASE_URL", "http://localhost:3000")
        parsed_target = urlparse(target_raw)
        host_slug = _slugify(parsed_target.netloc or parsed_target.path or "localhost", 24)
        label_slug = _slugify(self._custom_label or "autonomous-campaign", 28)
        return f"{self._session_timestamp}_{llm_mode}_{label_slug}_{host_slug}"

    # Separate test sessions so one run cannot reuse another run’s findings.
    def _ensure_session_dir(self) -> str:
        if self._explicit_custom_dir:
            os.makedirs(self.storage_dir, exist_ok=True)
            return self.storage_dir

        pytest_current = os.getenv("PYTEST_CURRENT_TEST")
        # During pytest the environment identifies the active test; ordinary runs share one runtime context.
        context_key = f"pytest:{pytest_current}" if pytest_current else "runtime:default"

        # The active pytest case can change while this repository object is still alive.
        # Reset the counter and records whenever that happens, then read only the new context.
        # Otherwise one test could unknowingly cite findings from another.
        if context_key != self._active_context_key:
            self._active_context_key = context_key
            if context_key not in self._context_dirs:
                subfolder = self._build_subfolder_name(context_key)
                self._context_dirs[context_key] = os.path.join(self._base_dir, subfolder)
            self.storage_dir = self._context_dirs[context_key]
            os.makedirs(self.storage_dir, exist_ok=True)
            self._records = {}
            self._counter = 0
            self._load_existing_records()

        return self.storage_dir

    # Only executed responses become evidence records; other audit events stay on disk.
    def _load_existing_records(self) -> None:
        if not os.path.exists(self.storage_dir):
            return
        # Old sessions may include rejected proposals and partial files. Only valid executed records enter the evidence map.
        for filename in sorted(os.listdir(self.storage_dir)):
            if filename.endswith(".json"):
                filepath = os.path.join(self.storage_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        item = json.load(f)
                except (OSError, json.JSONDecodeError):
                    continue
                # Skip unusable JSON, including rejection events and incomplete response logs.
                record = self._dict_to_evidence_record(item)
                if record is not None:
                    self._records[record.evidence_id] = record
                    self._counter = max(self._counter, len(self._records))

    @staticmethod
    def _dict_to_evidence_record(data: Dict[str, Any]) -> Optional[EvidenceRecord]:
        # Handle a direct EvidenceRecord export first; this format is also convenient for fixtures.
        if "evidence_id" in data and "endpoint" in data and "status_code" in data:
            try:
                # Ignore tag names that this version of the shared schema does not recognize.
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
                    custom_tags=tuple(str(tag) for tag in data.get("custom_tags", [])),
                    response_length=int(data.get("response_length", 0)),
                    target_id=str(data.get("target_id") or DEFAULT_TARGET_ID),
                    route_template=str(data.get("route_template", "")),
                    param_location=str(data.get("param_location", "")),
                    timestamp=str(data.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                )
            # A damaged record is not usable proof. Leave it on disk for inspection, but do not feed it to the gate.
            except Exception:
                return None

        # Older audit entries stored the HTTP result inside an EXECUTED event.
        # Supporting that layout lets us inspect sessions created before the current typed record format.
        if data.get("status") == "EXECUTED" and isinstance(data.get("execution_result"), dict):
            exec_res = data["execution_result"]
            raw_tags = data.get("tags") or exec_res.get("tags") or []
            valid_tags: List[FindingTag] = []
            # Unrecognized or newly added tags should not prevent loading the rest of the response.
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
                custom_tags=tuple(str(tag) for tag in data.get("custom_tags", [])),
                response_length=int(data.get("response_length", exec_res.get("response_length", 0))),
                target_id=str(data.get("target_id") or DEFAULT_TARGET_ID),
                route_template=str(data.get("route_template", "")),
                param_location=str(data.get("param_location", "")),
                timestamp=str(data.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            )
        return None

    def next_evidence_id(self) -> str:
        self._ensure_session_dir()
        # IDs only need to be unique within the current session folder.
        self._counter += 1
        return f"ev-{self._counter:03d}"

    def save_record(self, record: EvidenceRecord) -> EvidenceRecord:
        self._ensure_session_dir()
        self._records[record.evidence_id] = record
        # Persist the typed record and also mark it as executed so later reloads can find it.
        payload = _to_serializable(record)
        payload["status"] = "EXECUTED"
        self.save_evidence(payload)
        return record

    # Keep this alias for the existing control console.
    def save_evidence_record(self, record: EvidenceRecord) -> EvidenceRecord:
        return self.save_record(record)

    def save_evidence(self, evidence: Union[EvidenceRecord, Dict[str, Any]]) -> str:
        target_dir = self._ensure_session_dir()

        # This method accepts both proper evidence and general audit events.
        # The distinction matters: a rejected proposal is useful history, but it must never become proof for a later exploit.
        if isinstance(evidence, EvidenceRecord):
            self._records[evidence.evidence_id] = evidence
            serialized = _to_serializable(evidence)
        else:
            serialized = _to_serializable(dict(evidence))
            if "timestamp" not in serialized:
                serialized["timestamp"] = datetime.now(timezone.utc).isoformat()
            # Do not add non-execution events to the in-memory evidence collection.
            parsed_record = self._dict_to_evidence_record(serialized)
            if parsed_record is not None:
                self._records[parsed_record.evidence_id] = parsed_record

        # Microseconds reduce collisions when several filter events are written almost together.
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        action_key = str(
            serialized.get("evidence_id")
            or serialized.get("action_id")
            or serialized.get("proposal_id")
            or "trace"
        )
        status_label = _slugify(str(serialized.get("status", "RECORD")), 12)
        # Short context in the filename is helpful while inspecting an audit directory by hand.
        detail_raw = (
            serialized.get("failed_stage")
            or serialized.get("endpoint")
            or (serialized.get("tags") or [""])[0]
            or "step"
        )
        detail_slug = _slugify(str(detail_raw), 24)
        safe_key = _slugify(action_key, 20)

        filename = f"evidence_{timestamp}_{safe_key}_{status_label}_{detail_slug}.json"
        filepath = os.path.join(target_dir, filename)

        # Keep one JSON object per file rather than a single growing log that is harder to inspect after a crash.
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(serialized, f, indent=2)

        return filepath

    def get_evidence_records(self, target_id: Optional[str] = None) -> List[EvidenceRecord]:
        self._ensure_session_dir()
        records = list(self._records.values())
        # The reasoning module only sees findings from the active target, not another campaign.
        if target_id:
            records = [record for record in records if record.target_id == target_id]
        return records

    def get_all_evidences(self) -> List[Dict[str, Any]]:
        target_dir = self._ensure_session_dir()
        evidences: List[Dict[str, Any]] = []
        if not os.path.exists(target_dir):
            return evidences

        # The control console needs the audit trail as well, including proposals the gate rejected.
        for filename in sorted(os.listdir(target_dir)):
            if filename.endswith(".json"):
                filepath = os.path.join(target_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        evidences.append(json.load(f))
                except (OSError, json.JSONDecodeError):
                    continue
        return evidences
