"""
Evidence store. Holds typed EvidenceRecord objects in memory and writes a
JSON audit entry per execution to disk. The on-disk file name encodes
timestamp, evidence id, status and a short detail slug so the folder is
scannable from a file browser.
"""
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
import re
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from contracts.schemas import EvidenceRecord, FindingTag


def _to_serializable(obj: Any) -> Any:
    # _to_serializable recursively converts dataclasses, enums, sets and
    # dict values into plain JSON primitives. Pydantic models that carry
    # a model_dump method use it. Everything else falls through unchanged.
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


def _slugify(value: str, max_len: int = 48) -> str:
    # _slugify turns an arbitrary string into a filesystem safe slug by
    # replacing anything that is not alnum, dot, underscore or dash with
    # an underscore, then collapsing repeats.
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_.")
    return (cleaned or "session")[:max_len]


class EvidenceRepository:
    # EvidenceRepository stores EvidenceRecords in a dict keyed by id and
    # writes a matching JSON file per record under the active session
    # folder. The session folder is derived from AUDIT_LOG_DIR and, when
    # pytest is running, from the current test id.
    def __init__(
        self,
        storage_dir: Optional[str] = None,
        session_label: Optional[str] = None,
    ) -> None:
        # __init__ resolves the base folder, decides whether the caller
        # passed an explicit custom directory, and builds the in-memory
        # record dict.
        resolved_dir = storage_dir or os.getenv("AUDIT_LOG_DIR", "audit_logs")
        if resolved_dir == "/app/audit_logs" and os.name == "nt" and not os.path.exists("/app"):
            resolved_dir = "audit_logs"

        self._base_dir = resolved_dir
        self._explicit_custom_dir = (
            storage_dir is not None
            and os.path.basename(os.path.normpath(storage_dir)) != "audit_logs"
        )
        self._custom_label = session_label or os.getenv("AUDIT_RUN_LABEL", "")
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
        elif os.getenv("PYTEST_CURRENT_TEST"):
            self._ensure_session_dir()

    def _build_subfolder_name(self, context_key: str) -> str:
        # _build_subfolder_name picks a folder name from the pytest node
        # id when running under pytest, otherwise from the live runtime
        # configuration.
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        if context_key.startswith("pytest:"):
            raw_test = context_key.split("pytest:", 1)[1]
            node_part = raw_test.split(" ")[0]
            parts = node_part.replace("\\", "/").split("::")
            module_name = os.path.splitext(os.path.basename(parts[0]))[0]
            func_name = parts[-1] if len(parts) > 1 else "test"
            return f"{ts}_pytest_{_slugify(module_name, 24)}_{_slugify(func_name, 42)}"

        has_api_key = bool(
            (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
        )
        llm_mode = "live-llm" if has_api_key else "mock-llm"
        target_raw = os.getenv("TARGET_BASE_URL", "http://localhost:3000")
        parsed_target = urlparse(target_raw)
        host_slug = _slugify(parsed_target.netloc or parsed_target.path or "localhost", 24)
        label_slug = _slugify(self._custom_label or "autonomous-campaign", 28)
        return f"{self._session_timestamp}_{llm_mode}_{label_slug}_{host_slug}"

    def _ensure_session_dir(self) -> str:
        # _ensure_session_dir returns the active session folder. When the
        # pytest id or runtime label changes it creates a new folder and
        # reloads the records that already exist on disk.
        if self._explicit_custom_dir:
            os.makedirs(self.storage_dir, exist_ok=True)
            return self.storage_dir

        pytest_current = os.getenv("PYTEST_CURRENT_TEST")
        context_key = f"pytest:{pytest_current}" if pytest_current else "runtime:default"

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

    def _load_existing_records(self) -> None:
        # _load_existing_records walks the active folder and rebuilds
        # EvidenceRecord objects from any JSON file that has the fields
        # needed to build one.
        if not os.path.exists(self.storage_dir):
            return
        for filename in sorted(os.listdir(self.storage_dir)):
            if filename.endswith(".json"):
                filepath = os.path.join(self.storage_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        item = json.load(f)
                except (OSError, json.JSONDecodeError):
                    continue
                record = self._dict_to_evidence_record(item)
                if record is not None:
                    self._records[record.evidence_id] = record
                    self._counter = max(self._counter, len(self._records))

    @staticmethod
    def _dict_to_evidence_record(data: Dict[str, Any]) -> Optional[EvidenceRecord]:
        # _dict_to_evidence_record accepts both the canonical EvidenceRecord
        # shape and the EXECUTED audit entry shape. Anything else returns
        # None and gets skipped by the caller.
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

    def next_evidence_id(self) -> str:
        # next_evidence_id returns the next sequential ev-NNN id. The
        # counter lives on the instance so two repositories in the same
        # process do not clash.
        self._ensure_session_dir()
        self._counter += 1
        return f"ev-{self._counter:03d}"

    def save_record(self, record: EvidenceRecord) -> EvidenceRecord:
        # save_record stores a typed EvidenceRecord in memory and writes
        # a matching audit JSON file. Returns the record so callers can
        # chain.
        self._ensure_session_dir()
        self._records[record.evidence_id] = record
        payload = _to_serializable(record)
        payload["status"] = "EXECUTED"
        self.save_evidence(payload)
        return record

    def save_evidence_record(self, record: EvidenceRecord) -> EvidenceRecord:
        # save_evidence_record is an alias for save_record. main.py calls
        # this name in the preset endpoint.
        return self.save_record(record)

    def save_evidence(self, evidence: Union[EvidenceRecord, Dict[str, Any]]) -> str:
        # save_evidence writes a single JSON file into the active session
        # folder. The filename is composed from timestamp, evidence id,
        # status and a short detail slug. Returns the full path.
        target_dir = self._ensure_session_dir()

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
        status_label = _slugify(str(serialized.get("status", "RECORD")), 12)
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

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(serialized, f, indent=2)

        return filepath

    def get_evidence_records(self) -> List[EvidenceRecord]:
        # get_evidence_records returns the in-memory list of typed
        # records. The gate reads from here when checking citations.
        self._ensure_session_dir()
        return list(self._records.values())

    def get_all_evidences(self) -> List[Dict[str, Any]]:
        # get_all_evidences reads every JSON file from the active folder
        # and returns them as plain dicts for the API.
        target_dir = self._ensure_session_dir()
        evidences: List[Dict[str, Any]] = []
        if not os.path.exists(target_dir):
            return evidences

        for filename in sorted(os.listdir(target_dir)):
            if filename.endswith(".json"):
                filepath = os.path.join(target_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        evidences.append(json.load(f))
                except (OSError, json.JSONDecodeError):
                    continue
        return evidences