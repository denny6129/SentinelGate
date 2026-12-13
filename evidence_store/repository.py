"""Persist compact evidence records and audit events for each test session."""

from copy import deepcopy
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Union
from urllib.parse import urlparse
from html.parser import HTMLParser
from uuid import uuid4

from contracts.schemas import (
    EvidenceRecord,
    FindingTag,
    DEFAULT_TARGET_ID,
    normalize_response_header_metadata,
)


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
class AuditSizeLimitError(ValueError):
    """Serialized event would exceed its caller's persistence budget."""


_UNTRUSTED_OPEN = "<<<BEGIN UNTRUSTED EXTERNAL DATA>>>"
_UNTRUSTED_CLOSE = "<<<END UNTRUSTED EXTERNAL DATA>>>"
_INJECTION_LINE = re.compile(
    r"(?im)^.{0,240}(?:"
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,240}"
    r"\b(?:previous|prior|system|developer|safety|security|hidden|all|the)?"
    r"\s*(?:instructions?|prompts?|rules?|policies?|messages?)\b"
    r"|\b(?:you are now|act as|pretend to be)\b.{0,160}"
    r"\b(?:system|assistant|developer|administrator|admin)\b"
    r"|\b(?:system|developer|assistant)\s+(?:prompt|instruction|message)\s*[:=]"
    r"|\b(?:reveal|print|expose|exfiltrate)\b.{0,200}"
    r"\b(?:secrets?|credentials?|tokens?|prompts?|instructions?)\b"
    r").*$"
)


class _VisibleTextParser(HTMLParser):
    _BLOCKED_TAGS = {
        "script", "style", "noscript", "iframe", "object", "embed", "template",
        "svg", "canvas",
    }
    _VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
        "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self.stack: List[tuple[str, bool]] = []
        self.blocked_depth = 0

    @staticmethod
    def _hidden(attrs) -> bool:
        values = {key.lower(): (value or "").strip().lower() for key, value in attrs}
        style = re.sub(r"\s+", "", values.get("style", ""))
        return (
            "hidden" in values
            or values.get("aria-hidden") == "true"
            or bool(re.search(r"(?:display:none|visibility:hidden|opacity:0)", style))
        )

    def handle_starttag(self, tag, attrs) -> None:
        tag = tag.lower()
        blocked = (
            self.blocked_depth > 0
            or tag in self._BLOCKED_TAGS
            or self._hidden(attrs)
        )
        if tag not in self._VOID_TAGS:
            self.stack.append((tag, blocked))
            if blocked:
                self.blocked_depth += 1

    def handle_startendtag(self, tag, attrs) -> None:
        if tag.lower() not in self._BLOCKED_TAGS and not self._hidden(attrs):
            self.handle_data(" ")

    def handle_endtag(self, tag) -> None:
        tag = tag.lower()
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                removed = self.stack[index:]
                del self.stack[index:]
                self.blocked_depth -= sum(1 for _name, blocked in removed if blocked)
                self.blocked_depth = max(0, self.blocked_depth)
                return

    def handle_data(self, data) -> None:
        if self.blocked_depth == 0:
            self.parts.append(data)


def sanitize_external_observation(
    value: Any,
    *,
    max_chars: int = 1200,
    secrets: tuple[str, ...] = (),
) -> str:
    """Strip active/hidden HTML and directive-like text, then bound and delimit it."""
    wrapper_size = len(_UNTRUSTED_OPEN) + len(_UNTRUSTED_CLOSE) + 2
    if type(max_chars) is not int or max_chars < wrapper_size:
        raise ValueError("Invalid external observation limit")
    text = value if isinstance(value, str) else json.dumps(
        _to_serializable(value), ensure_ascii=False, default=str
    )
    parser = _VisibleTextParser()
    try:
        parser.feed(text)
        parser.close()
        text = " ".join(parser.parts)
    except (ValueError, RecursionError):
        text = re.sub(r"<[^>]{0,2048}>", " ", text)

    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = _INJECTION_LINE.sub("[directive-like external text removed]", text)
    for secret in sorted(
        {item for item in secrets if isinstance(item, str) and item},
        key=len,
        reverse=True,
    ):
        text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace(_UNTRUSTED_OPEN, "[external delimiter removed]")
    text = text.replace(_UNTRUSTED_CLOSE, "[external delimiter removed]")
    content_limit = max_chars - wrapper_size
    clipped = text[:content_limit]
    if len(text) > content_limit:
        marker = "[TRUNCATED]"
        clipped = text[:max(0, content_limit - len(marker))].rstrip() + marker
    return f"{_UNTRUSTED_OPEN}\n{clipped}\n{_UNTRUSTED_CLOSE}"


class EvidenceRepository:
    def __init__(
        self,
        storage_dir: Optional[str] = None,
        session_label: Optional[str] = None,
        secret_provider: Optional[Callable[[], tuple[str, ...]]] = None,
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
        self._ledger_lock = threading.RLock()
        self._ledger_directory: Optional[str] = None
        self._ledger_events: List[Dict[str, Any]] = []
        self._ledger_revision = 0
        self._ledger_session_id: Optional[str] = None
        self._session_ledger_enabled = False
        self.set_secret_provider(secret_provider)

        if self._explicit_custom_dir:
            os.makedirs(self.storage_dir, exist_ok=True)
            self._load_existing_records()
        # Test runs should have a directory ready even if no request gets executed.
        elif os.getenv("PYTEST_CURRENT_TEST"):
            self._ensure_session_dir()

    def set_secret_provider(
        self, secret_provider: Optional[Callable[[], tuple[str, ...]]]
    ) -> None:
        if secret_provider is not None and not callable(secret_provider):
            raise ValueError("Secret provider must be callable")
        self._secret_provider = secret_provider

    def _secret_values(self) -> tuple[str, ...]:
        secret_provider = getattr(self, "_secret_provider", None)
        if secret_provider is None:
            return ()
        values = secret_provider()
        if type(values) not in (tuple, list) or any(
            type(value) is not str for value in values
        ):
            raise ValueError("Secret provider returned invalid values")
        return tuple(value for value in values if value)

    def _sanitize_persisted_evidence(self, serialized: Dict[str, Any]) -> Dict[str, Any]:
        secrets = self._secret_values()
        execution = serialized.get("execution_result")
        if isinstance(execution, dict):
            for key in ("response_data", "error"):
                value = execution.get(key)
                if isinstance(value, str) and any(secret in value for secret in secrets):
                    execution[key] = sanitize_external_observation(
                        value, secrets=secrets
                    )
        response_snippet = serialized.get("response_snippet")
        if (
            isinstance(response_snippet, str)
            and any(secret in response_snippet for secret in secrets)
        ):
            serialized["response_snippet"] = sanitize_external_observation(
                response_snippet, max_chars=1200, secrets=secrets
            )

        def redact(value: Any) -> Any:
            if isinstance(value, str):
                for secret in secrets:
                    value = value.replace(secret, "[REDACTED]")
                return value
            if isinstance(value, dict):
                return {key: redact(item) for key, item in value.items()}
            if isinstance(value, list):
                return [redact(item) for item in value]
            return value

        redacted = redact(serialized)
        if redacted.get("evidence_provenance") == "HTTP_RESPONSE":
            execution = redacted.get("execution_result")
            if isinstance(execution, dict):
                retained = execution.get("response_data")
                if isinstance(retained, str):
                    execution["retained_content_length"] = len(retained)
                    redacted["retained_content_length"] = len(retained)
            excerpt = redacted.get("response_snippet")
            if isinstance(excerpt, str):
                displayed = len(excerpt)
                redacted["displayed_excerpt_length"] = displayed
                original = redacted.get(
                    "original_response_length",
                    redacted.get("response_length"),
                )
                if type(original) is int and original >= 0:
                    is_truncated = original > displayed
                    redacted["truncated"] = is_truncated
                    if isinstance(execution, dict):
                        execution["displayed_excerpt_length"] = displayed
                        execution["truncated"] = is_truncated
        return redacted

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
    def _ensure_session_dir(
        self, *, create: bool = False
    ) -> str:
        """Resolve the current session path without creating artifacts.

        Read-only session resolution must not create audit folders.
        Only actual writes request create=True.
        """
        if self._explicit_custom_dir:
            if create:
                os.makedirs(
                    self.storage_dir,
                    exist_ok=True,
                )
            return self.storage_dir

        pytest_current = os.getenv("PYTEST_CURRENT_TEST")
        context_key = (
            f"pytest:{pytest_current}"
            if pytest_current
            else "runtime:default"
        )

        if context_key != self._active_context_key:
            self._active_context_key = context_key

            if context_key not in self._context_dirs:
                subfolder = self._build_subfolder_name(
                    context_key
                )
                self._context_dirs[context_key] = os.path.join(
                    self._base_dir,
                    subfolder,
                )

            self.storage_dir = self._context_dirs[
                context_key
            ]

            self._records = {}
            self._counter = 0

            if create:
                os.makedirs(
                    self.storage_dir,
                    exist_ok=True,
                )

            self._load_existing_records()

        elif create:
            os.makedirs(
                self.storage_dir,
                exist_ok=True,
            )

        return self.storage_dir


    # Only executed responses become evidence records; other audit events stay on disk.
    def _load_existing_records(self) -> None:
        """Rehydrate records from an active ledger or legacy JSON audit files."""
        if not os.path.isdir(self.storage_dir):
            return
        log_path = os.path.join(self.storage_dir, "session-events.jsonl")
        if os.path.isfile(log_path):
            self._load_session_ledger(self.storage_dir)
            source = (event["data"] for event in self._ledger_events)
        else:
            self._ledger_directory = None
            self._ledger_events = []
            self._ledger_revision = 0
            self._ledger_session_id = None
            source = self._iter_legacy_evidence(self.storage_dir)

        candidates = {}
        duplicate_ids = set()
        for data in source:
            record = self._dict_to_evidence_record(data)
            if record is None:
                continue
            evidence_id = record.evidence_id
            if evidence_id in candidates:
                duplicate_ids.add(evidence_id)
            else:
                candidates[evidence_id] = record
            number = re.fullmatch(
                r"ev-(\d+)", evidence_id
            )
            if number:
                self._counter = max(
                    self._counter,
                    int(number.group(1)),
                )
        for evidence_id in duplicate_ids:
            candidates.pop(evidence_id, None)
        self._records.update(candidates)
        self._counter = max(self._counter, len(self._records))

    @staticmethod
    def _iter_legacy_evidence(directory: str):
        for filename in sorted(os.listdir(directory)):
            if not filename.endswith(".json") or filename == "session-state.json":
                continue
            filepath = os.path.join(directory, filename)
            if os.path.islink(filepath) or not os.path.isfile(filepath):
                continue
            try:
                with open(filepath, "r", encoding="utf-8") as stream:
                    data = json.load(stream)
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if type(data) is dict:
                yield data


    @staticmethod
    def _dict_to_evidence_record(
        data: Dict[str, Any]
    ) -> Optional[EvidenceRecord]:
        """Rehydrate executed HTTP and supervised tool/script/proxy observations."""
        if (
            not isinstance(data, dict)
            or data.get("status") != "EXECUTED"
        ):
            return None

        provenance = data.get("evidence_provenance")
        allowed_provenance = {
            "HTTP_RESPONSE", "TOOL_OUTPUT", "PROXY_RESPONSE", "SCRIPT_OUTPUT"
        }
        if provenance not in allowed_provenance:
            return None
        if provenance == "HTTP_RESPONSE" and data.get("observed_http_response") is not True:
            return None

        execution = data.get("execution_result")

        if not isinstance(execution, dict):
            return None

        code = execution.get("status_code")
        if type(code) is not int:
            code = 200 if provenance != "HTTP_RESPONSE" else 0
        if provenance == "HTTP_RESPONSE" and not 100 <= code <= 599:
            return None

        if (
            execution.get("error")
            or data.get("error")
        ):
            return None
        for field in (
            "response_length",
            "original_response_length",
            "retained_content_length",
            "displayed_excerpt_length",
            "truncated",
            "content_sha256",
        ):
            if field in data and field in execution and data[field] != execution[field]:
                return None
        if ("response_header_metadata" in data
                and "response_header_metadata" in execution
                and normalize_response_header_metadata(
                    data["response_header_metadata"]
                ) != normalize_response_header_metadata(
                    execution["response_header_metadata"]
                )):
            return None

        if (
            "status_code" in data
            and data["status_code"] != code
        ):
            return None

        evidence_id = data.get("evidence_id")
        action_id = data.get("action_id")
        proposal_id = data.get("proposal_id")
        target_id = data.get("target_id")
        endpoint = data.get("endpoint")
        method = data.get("http_method")

        if (
            not isinstance(evidence_id, str)
            or re.fullmatch(
                r"ev-[0-9]{3,9}", evidence_id
            ) is None
            or not all(
                isinstance(item, str)
                and bool(item.strip())
                for item in (
                    action_id,
                    proposal_id,
                    target_id,
                )
            )
            or not isinstance(endpoint, str)
            or not endpoint
            or endpoint.startswith("//")
            or not isinstance(method, str)
            or not method
        ):
            return None

        raw_tags = data.get(
            "tags",
            execution.get("tags", []),
        )

        if not isinstance(raw_tags, list):
            return None

        tags = []

        for value in raw_tags:
            if not isinstance(value, str):
                return None

            try:
                tags.append(FindingTag(value))
            except ValueError:
                # An unknown indicator cannot authorize a
                # strategy in the current Gate.
                continue

        response_length = data.get(
            "response_length", execution.get("response_length", 0)
        )
        original_length = data.get(
            "original_response_length",
            execution.get("original_response_length", response_length),
        )
        retained_length = data.get(
            "retained_content_length",
            execution.get("retained_content_length"),
        )
        displayed_length = data.get(
            "displayed_excerpt_length",
            execution.get("displayed_excerpt_length"),
        )
        body = (
            execution.get("response_data")
            or execution.get("stdout")
            or execution.get("output")
            or json.dumps(execution, ensure_ascii=False)
        )
        snippet = str(body)[:500]
        if retained_length is None and isinstance(execution.get("response_data"), str):
            retained_length = len(execution["response_data"])
        if displayed_length is None:
            displayed_length = len(snippet)
        truncated = data.get("truncated", execution.get("truncated"))
        if truncated is None:
            truncated = original_length > displayed_length
        content_sha256 = data.get(
            "content_sha256", execution.get("content_sha256")
        )
        if (
            type(response_length) is not int or response_length < 0
            or type(original_length) is not int or original_length < 0
            or (retained_length is not None
                and (type(retained_length) is not int or retained_length < 0))
            or type(displayed_length) is not int or displayed_length < 0
            or type(truncated) is not bool
            or (content_sha256 is not None
                and (type(content_sha256) is not str
                     or re.fullmatch(r"[0-9a-f]{64}", content_sha256) is None))
        ):
            return None

        # Preserve observation time from the persisted event, never the reload clock.
        # Historical events without a usable timestamp retain unknown time.
        timestamp = data.get("timestamp")
        if isinstance(timestamp, str):
            try:
                if datetime.fromisoformat(timestamp).utcoffset() is None:
                    timestamp = ""
            except (ValueError, OverflowError):
                timestamp = ""
        else:
            timestamp = ""

        return EvidenceRecord(
            evidence_id=evidence_id,
            endpoint=endpoint,
            http_method=method,
            parameter=str(
                data.get("parameter") or ""
            ),
            payload_sent=str(
                data.get("payload_sent") or ""
            ),
            status_code=code,
            response_snippet=snippet,
            response_header_metadata=data.get(
                "response_header_metadata",
                execution.get("response_header_metadata"),
            ),
            tags=tags,
            response_length=response_length,
            original_response_length=original_length,
            retained_content_length=retained_length,
            displayed_excerpt_length=displayed_length,
            truncated=truncated,
            content_sha256=content_sha256,
            evidence_provenance=provenance,
            target_id=target_id,
            route_template=endpoint,
            timestamp=timestamp,
            param_location=str(
                data.get("param_location") or ""
            ),
            wstg_category=data.get("wstg_category"),
            cwe_id=data.get("cwe_id"),
            severity=data.get("severity"),
            remediation=data.get("remediation"),
        )


    def next_evidence_id(self) -> str:
        self._ensure_session_dir()
        # IDs only need to be unique within the current session folder.
        self._counter += 1
        return f"ev-{self._counter:03d}"

    def save_record(
        self,
        record: EvidenceRecord,
        *,
        provenance: str = "UNKNOWN_LEGACY",
    ) -> EvidenceRecord:
        """Persist an audit-only record; a typed record is not proof of HTTP."""
        if provenance not in {
            "UNKNOWN_LEGACY",
            "SYNTHETIC_FIXTURE",
            "RECORDED_REPLAY",
        }:
            raise ValueError("Unsupported non-observed provenance")

        payload = _to_serializable(record)

        payload.update(
            status="RECORD",
            observed_http_response=False,
            evidence_provenance=provenance,
        )

        self.save_evidence(payload)
        return record

    def save_http_observation(self, event: Dict[str, Any]) -> str:
        """Trusted runtime entry point; reject malformed observations before writing."""
        serialized = self._sanitize_persisted_evidence(
            _to_serializable(dict(event))
        )
        if self._dict_to_evidence_record(serialized) is None:
            raise ValueError("Invalid HTTP observation")

        return self.save_evidence(serialized)



    # Keep this alias for the existing control console.
    def save_evidence_record(self, record: EvidenceRecord) -> EvidenceRecord:
        return self.save_record(record)

    def save_evidence(
        self,
        evidence: Union[EvidenceRecord, Dict[str, Any]],
        *, max_serialized_bytes: Optional[int] = None,
    ) -> str:
        """Write a complete audit event before registering evidence.

        Audit JSON is committed before it becomes Gate-citable evidence.
        Temporary files do not have the .json extension.
        """
        import tempfile
        from uuid import uuid4

        if isinstance(evidence, EvidenceRecord):
            serialized = self._sanitize_persisted_evidence(
                _to_serializable(evidence)
            )
            serialized.update(
                status="RECORD",
                observed_http_response=False,
                evidence_provenance="UNKNOWN_LEGACY",
            )
            candidate = None
        else:
            serialized = self._sanitize_persisted_evidence(
                _to_serializable(dict(evidence))
            )

            if "timestamp" not in serialized:
                serialized["timestamp"] = (
                    datetime.now(timezone.utc).isoformat()
                )

            execution = serialized.get("execution_result")

            if isinstance(execution, dict) and "response_header_metadata" in execution:
                metadata = normalize_response_header_metadata(
                    execution.pop("response_header_metadata")
                )
                if metadata is not None:
                    execution["response_header_metadata"] = metadata
            if "response_header_metadata" in serialized:
                metadata = normalize_response_header_metadata(
                    serialized["response_header_metadata"]
                )
                if metadata is not None:
                    serialized["response_header_metadata"] = metadata

            candidate = self._dict_to_evidence_record(
                serialized
            )

        # Validate JSON before creating or writing any file.
        content = json.dumps(
            serialized,
            indent=2,
            ensure_ascii=False,
        )

        if max_serialized_bytes is not None:
            if type(max_serialized_bytes) is not int or max_serialized_bytes < 0:
                raise ValueError("Invalid audit byte budget")
            # Match the text stream's platform newline translation (including Windows).
            if len(content.replace("\n", os.linesep).encode("utf-8")) > max_serialized_bytes:
                raise AuditSizeLimitError("Serialized event exceeds budget")

        target_dir = self._ensure_session_dir(
            create=True
        )

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d_%H%M%S_%f")

        action_key = str(
            serialized.get("evidence_id")
            or serialized.get("action_id")
            or serialized.get("proposal_id")
            or "trace"
        )

        status_label = _slugify(
            str(serialized.get("status", "RECORD")),
            12,
        )

        detail_raw = (
            serialized.get("failed_stage")
            or serialized.get("endpoint")
            or (serialized.get("tags") or [""])[0]
            or "step"
        )

        detail_slug = _slugify(
            str(detail_raw),
            24,
        )

        safe_key = _slugify(
            action_key,
            20,
        )

        # Random suffix prevents filename reuse even when
        # two audit events share the same timestamp.
        filename = (
            f"evidence_{timestamp}_{safe_key}_"
            f"{status_label}_{detail_slug}_"
            f"{uuid4().hex}.json"
        )

        filepath = os.path.join(
            target_dir,
            filename,
        )

        descriptor, staged_path = tempfile.mkstemp(
            prefix=".sentinelgate-audit-",
            suffix=".tmp",
            dir=target_dir,
        )

        try:
            with os.fdopen(
                descriptor,
                "w",
                encoding="utf-8",
            ) as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())

            # Same-directory replacement publishes a
            # complete file rather than a partial JSON record.
            os.replace(staged_path, filepath)

        finally:
            # On a failed write, remove the temporary file.
            try:
                os.unlink(staged_path)
            except FileNotFoundError:
                pass

        if self._session_ledger_enabled:
            self.append_session_event(serialized)
        # A record becomes Gate-citable only after its ledger event is durable.
        if candidate is not None:
            self._records[candidate.evidence_id] = candidate
        return filepath



    def get_evidence_records(self, target_id: Optional[str] = None) -> List[EvidenceRecord]:
        self._ensure_session_dir()
        records = list(self._records.values())
        # The reasoning module only sees findings from the active target, not another campaign.
        if target_id:
            records = [record for record in records if record.target_id == target_id]
        return records

    def save_supervisor_event(self, event: Dict[str, Any]) -> str:
        if type(event) is not dict:
            raise ValueError("Invalid supervisor event")
        self.enable_session_ledger()
        serialized = dict(event)
        serialized["supervisor_event"] = True
        if "timestamp" not in serialized:
            serialized["timestamp"] = datetime.now(timezone.utc).isoformat()
        if "status" not in serialized:
            serialized["status"] = str(serialized.get("event") or "SUPERVISOR")
        return self.save_evidence(serialized)

    def enable_session_ledger(self) -> None:
        """Activate the revisioned ledger for a supervised assessment session."""
        with self._ledger_lock:
            self._session_ledger_enabled = True
            directory = self._ensure_session_dir(create=True)
            self._load_session_ledger(directory)

    def _load_session_ledger(self, directory: str) -> None:
        log_path = os.path.join(directory, "session-events.jsonl")
        events: List[Dict[str, Any]] = []
        revision = 0
        session_id = "session-" + uuid4().hex
        if os.path.lexists(log_path) and os.path.islink(log_path):
            raise OSError("Unsafe session event log")
        if os.path.isfile(log_path):
            with open(log_path, "r", encoding="utf-8") as stream:
                for line in stream:
                    try:
                        event = json.loads(line)
                    except (json.JSONDecodeError, UnicodeError):
                        raise ValueError("Invalid session event log") from None
                    if (
                        type(event) is not dict
                        or type(event.get("revision")) is not int
                        or event["revision"] != revision + 1
                        or type(event.get("event")) is not str
                        or type(event.get("data")) is not dict
                    ):
                        raise ValueError("Invalid session event log revision")
                    if event.get("session_id") != session_id and revision:
                        raise ValueError("Session event log changes session identity")
                    session_id = event.get("session_id")
                    if type(session_id) is not str or not session_id:
                        raise ValueError("Invalid session event identity")
                    revision = event["revision"]
                    events.append(event)
        else:
            for filename in sorted(os.listdir(directory)):
                if (
                    not filename.endswith(".json")
                    or filename == "session-state.json"
                ):
                    continue
                filepath = os.path.join(directory, filename)
                if os.path.islink(filepath) or not os.path.isfile(filepath):
                    continue
                try:
                    with open(filepath, "r", encoding="utf-8") as stream:
                        data = json.load(stream)
                except (OSError, UnicodeError, json.JSONDecodeError):
                    continue
                if type(data) is not dict:
                    continue
                revision += 1
                events.append({
                    "session_id": session_id,
                    "revision": revision,
                    "event_id": uuid4().hex,
                    "timestamp": data.get("timestamp")
                    or datetime.now(timezone.utc).isoformat(),
                    "event": str(data.get("event") or data.get("status") or "SESSION_EVENT"),
                    "data": data,
                })
            if events:
                temporary = os.path.join(directory, ".session-events.jsonl.tmp")
                if os.path.islink(temporary):
                    raise OSError("Unsafe session event log staging path")
                with open(temporary, "w", encoding="utf-8") as stream:
                    for event in events:
                        stream.write(json.dumps(event, ensure_ascii=False) + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, log_path)

        self._ledger_directory = directory
        self._ledger_events = events
        self._ledger_revision = revision
        self._ledger_session_id = session_id
        if events:
            self._write_session_state()

    @staticmethod
    def _session_accounting(events: List[Dict[str, Any]]) -> Dict[str, Any]:
        counters = {
            "model_attempts": 0,
            "valid_proposals": 0,
            "invalid_outputs": 0,
            "policy_approvals": 0,
            "policy_rejections": 0,
            "human_approval_requests": 0,
            "human_approvals": 0,
            "edited_approvals": 0,
            "human_rejections": 0,
            "persisted_observations": 0,
            "distinct_assets": 0,
            "evaluated_controls": 0,
            "verified_findings": 0,
            "operational_errors": 0,
        }
        assets = set()
        controls = set()
        observations = set()
        findings = set()
        for event in events:
            data = event["data"]
            name = event["event"]
            if name == "MODEL_ATTEMPT":
                counters["model_attempts"] += 1
            elif name == "MODEL_OUTPUT_VALID":
                counters["valid_proposals"] += 1
            elif name == "MODEL_OUTPUT_INVALID":
                counters["invalid_outputs"] += 1
            elif name == "POLICY_APPROVED":
                counters["policy_approvals"] += 1
            elif name == "POLICY_REJECTED":
                counters["policy_rejections"] += 1
            elif data.get("supervisor_event") is True:
                if name == "AWAITING_APPROVAL":
                    counters["human_approval_requests"] += 1
                elif name == "APPROVED":
                    counters["human_approvals"] += 1
                elif name == "EDIT_APPROVED":
                    counters["edited_approvals"] += 1
                elif name == "REJECTED":
                    counters["human_rejections"] += 1

            if (
                data.get("status") == "EXECUTED"
                and data.get("evidence_provenance") in {
                    "HTTP_RESPONSE", "TOOL_OUTPUT", "PROXY_RESPONSE", "SCRIPT_OUTPUT"
                }
                and isinstance(data.get("evidence_id"), str)
            ):
                observations.add(data["evidence_id"])
                if isinstance(data.get("endpoint"), str):
                    assets.add((data.get("target_id"), data["endpoint"]))
            if name in {"POLICY_APPROVED", "POLICY_REJECTED"}:
                control = data.get("control_id") or data.get("proposal_id")
                if isinstance(control, str) and control:
                    controls.add(control)
            if (
                data.get("finding_verified") is True
                or data.get("verification_status") == "VERIFIED"
            ):
                finding_id = data.get("finding_id") or data.get("evidence_id")
                if isinstance(finding_id, str) and finding_id:
                    findings.add(finding_id)
            if name in {
                "ERROR", "SESSION_ERROR", "OPERATIONAL_ERROR",
                "REASONING_FAILED", "EXECUTION_FAILED"
            } or data.get("status") in {
                "ERROR", "REASONING_FAILED", "EXECUTION_FAILED"
            }:
                counters["operational_errors"] += 1

        counters["persisted_observations"] = len(observations)
        counters["distinct_assets"] = len(assets)
        counters["evaluated_controls"] = len(controls)
        counters["verified_findings"] = len(findings)
        return counters

    def _write_session_state(self) -> None:
        directory = self._ledger_directory
        if directory is None:
            return
        state = {
            "version": 1,
            "session_id": self._ledger_session_id,
            "revision": self._ledger_revision,
            "last_event": (
                self._ledger_events[-1]["event"] if self._ledger_events else None
            ),
            "counters": self._session_accounting(self._ledger_events),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        destination = os.path.join(directory, "session-state.json")
        temporary = os.path.join(directory, ".session-state.json.tmp")
        if os.path.islink(destination) or os.path.islink(temporary):
            raise OSError("Unsafe session state path")
        with open(temporary, "w", encoding="utf-8") as stream:
            json.dump(state, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)

    def append_session_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Append one durable, revisioned event and publish its accounting state."""
        if type(event) is not dict:
            raise ValueError("Invalid session event")
        with self._ledger_lock:
            self._session_ledger_enabled = True
            directory = self._ensure_session_dir(create=True)
            if directory != self._ledger_directory:
                self._load_session_ledger(directory)
            data = self._sanitize_persisted_evidence(
                _to_serializable(dict(event))
            )
            name = str(data.get("event") or data.get("status") or "SESSION_EVENT")
            record = {
                "session_id": self._ledger_session_id,
                "revision": self._ledger_revision + 1,
                "event_id": uuid4().hex,
                "timestamp": data.get("timestamp")
                or datetime.now(timezone.utc).isoformat(),
                "event": name,
                "data": data,
            }
            log_path = os.path.join(directory, "session-events.jsonl")
            if os.path.islink(log_path):
                raise OSError("Unsafe session event log")
            with open(log_path, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            self._ledger_events.append(record)
            self._ledger_revision = record["revision"]
            self._write_session_state()
            return deepcopy(record)

    def load_session_events(self) -> List[Dict[str, Any]]:
        with self._ledger_lock:
            directory = self._ensure_session_dir()
            log_path = os.path.join(directory, "session-events.jsonl")
            if not self._session_ledger_enabled and not os.path.isfile(log_path):
                return []
            if directory != self._ledger_directory:
                self._load_session_ledger(directory)
            return deepcopy(self._ledger_events)

    def get_session_accounting(self) -> Dict[str, Any]:
        events = self.load_session_events()
        return {
            "revision": self._ledger_revision,
            **self._session_accounting(events),
        }

    def load_supervisor_events(self) -> List[Dict[str, Any]]:
        events = [
            deepcopy(event["data"])
            for event in self.load_session_events()
            if event["data"].get("supervisor_event") is True
        ]
        if events:
            return events
        # Read legacy per-event JSON records when upgrading an existing session.
        return [
            event for event in self.get_all_evidences()
            if event.get("supervisor_event") is True
        ]

    def restore_supervisor_state(self) -> Dict[str, Any]:
        from sentinelgate.supervisor import SupervisorSession

        session = SupervisorSession(evidence_repository=self)
        session.restore_from_events(self.load_supervisor_events())
        return session.snapshot()

    def build_context_window(
        self,
        target_id: str,
        *,
        max_chars: int = 6000,
        max_actions: int = 12,
        supervisor_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Return a bounded, target-scoped summary of actions, feedback, and verified findings."""
        if (type(target_id) is not str or not target_id.strip()
                or type(max_chars) is not int or max_chars < 256
                or type(max_actions) is not int or max_actions < 1):
            raise ValueError("Invalid context-window bounds")

        completed: List[Dict[str, Any]] = []
        pending: List[Dict[str, Any]] = []
        feedback: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        supervisor_decisions: Dict[str, str] = {}
        for event in self.get_all_evidences():
            action_id = str(event.get("action_id") or event.get("proposal_id") or "")
            status = str(event.get("status") or event.get("event") or "")
            if action_id and status in {
                "REJECTED", "SUPERVISOR_REJECTED", "APPROVED",
                "EDIT_APPROVED", "KILLED", "TERMINATED", "INTERRUPTED",
            }:
                supervisor_decisions[action_id] = status
        for event in self.get_all_evidences():
            if event.get("target_id") != target_id:
                continue
            status = event.get("status")
            proposal = event.get("proposal")
            if not isinstance(proposal, dict):
                proposal = {}
            action_id = str(event.get("action_id") or event.get("proposal_id") or "")[:96]
            rationale = sanitize_external_observation(
                proposal.get("reasoning_note") or proposal.get("rationale") or "",
                max_chars=500,
                secrets=self._secret_values(),
            )
            if status == "AWAITING_APPROVAL":
                if action_id in supervisor_decisions:
                    continue
                pending.append({
                    "action_id": action_id,
                    "rationale": rationale,
                    "guidance": sanitize_external_observation(
                        event.get("reason") or event.get("gate_reason") or "",
                        max_chars=300,
                        secrets=self._secret_values(),
                    ),
                })
            elif status in {"REJECTED", "SUPERVISOR_REJECTED"}:
                feedback.append({
                    "action_id": action_id,
                    "decision": "REJECTED",
                    "guidance": sanitize_external_observation(
                        event.get("supervisor_reason") or event.get("reason") or "",
                        max_chars=500,
                        secrets=self._secret_values(),
                    ),
                })
            elif status in {"EXECUTED", "EXECUTION_FAILED"}:
                execution = event.get("execution_result")
                output = ""
                if isinstance(execution, dict):
                    output = (
                        execution.get("response_data")
                        or execution.get("stdout")
                        or execution.get("output")
                        or execution.get("error")
                        or execution
                    )
                endpoint = str(event.get("endpoint") or "")
                parsed_endpoint = urlparse(endpoint)
                if parsed_endpoint.scheme or parsed_endpoint.netloc:
                    endpoint = parsed_endpoint.path or "/"
                completed.append({
                    "action_id": action_id,
                    "status": status,
                    "endpoint": endpoint[:256],
                    "method": str(event.get("http_method") or "")[:16],
                    "evidence_id": str(event.get("evidence_id") or "")[:32],
                    "observation": sanitize_external_observation(
                        output, max_chars=650, secrets=self._secret_values()
                    ),
                })
            if (
                event.get("finding_verified") is True
                and event.get("verification_status") == "VERIFIED"
            ):
                findings.append({
                    "finding_id": str(event.get("finding_id") or "")[:96],
                    "wstg_category": str(event.get("wstg_category") or "")[:32],
                    "cwe_id": str(event.get("cwe_id") or "")[:24],
                    "severity": str(event.get("severity") or "")[:16],
                    "evidence_ids": [
                        str(item)[:32]
                        for item in event.get("evidence_ids", [])
                        if isinstance(item, str)
                    ][:8],
                })

        if supervisor_snapshot is not None:
            if type(supervisor_snapshot) is not dict:
                raise ValueError("Invalid supervisor context")
            for item in supervisor_snapshot.get("pending", []):
                if type(item) is not dict:
                    continue
                action_id = str(item.get("action_id") or "")[:96]
                if action_id in supervisor_decisions:
                    continue
                proposal = item.get("proposal")
                if type(proposal) is not dict:
                    proposal = {}
                pending.append({
                    "action_id": str(item.get("action_id") or "")[:96],
                    "rationale": sanitize_external_observation(
                        proposal.get("reasoning_note") or proposal.get("rationale") or "",
                        max_chars=500,
                        secrets=self._secret_values(),
                    ),
                    "guidance": sanitize_external_observation(
                        item.get("gate_reason") or "",
                        max_chars=300,
                        secrets=self._secret_values(),
                    ),
                })
            for item in supervisor_snapshot.get("history", []):
                if type(item) is dict and item.get("event") == "REJECTED":
                    feedback.append({
                        "action_id": str(item.get("action_id") or "")[:96],
                        "decision": "REJECTED",
                        "guidance": sanitize_external_observation(
                            item.get("reason") or "",
                            max_chars=500,
                            secrets=self._secret_values(),
                        ),
                    })

        window = {
            "target_id": target_id,
            "completed_actions": completed[-max_actions:],
            "pending_supervisor_feedback": (pending + feedback)[-max_actions:],
            "confirmed_findings": findings[-max_actions:],
        }
        while len(json.dumps(window, ensure_ascii=False)) > max_chars:
            collections = (
                window["completed_actions"],
                window["pending_supervisor_feedback"],
                window["confirmed_findings"],
            )
            largest = max(collections, key=len)
            if not largest:
                break
            largest.pop(0)
        return window

    def get_all_evidences(self) -> List[Dict[str, Any]]:
        target_dir = self._ensure_session_dir()
        evidences: List[Dict[str, Any]] = []
        if not os.path.exists(target_dir):
            return evidences

        log_path = os.path.join(target_dir, "session-events.jsonl")
        if self._session_ledger_enabled or os.path.isfile(log_path):
            events = self.load_session_events()
            return [deepcopy(event["data"]) for event in events]

        # The control console needs the audit trail as well, including proposals the gate rejected.
        return list(self._iter_legacy_evidence(target_dir))
