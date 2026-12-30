"""Persist compact evidence records and audit events for each test session."""

from copy import deepcopy
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import os
import re
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Union
from urllib.parse import urlparse
from html.parser import HTMLParser
from uuid import uuid4
from pathlib import Path
from reporting.publication import EVENT_LIMIT, archive_lock, pending_delete


class JournalWriteError(OSError):
    """Storage failure before commit or during an uncertain append."""

    def __init__(self, outcome):
        self.outcome = outcome
        super().__init__(outcome)


def _writer_root(directory):
    folder = Path(directory).absolute()
    return folder.parent if folder.name == "evidence" else folder


from contracts.schemas import (
    AssessmentStage,
    EvidenceRecord,
    FindingTag,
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


def sanitize_response_preview(
    value: Any,
    max_chars: int = 500,
    secrets: tuple[str, ...] = (),
) -> str:
    """Return a safely bounded, printable preview without untrusted wrapper tags."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    if re.search(r"<\s*/?\s*think\b", text, re.I):
        text = re.sub(r"<\s*think\b[^>]*>.*?<\s*/\s*think\s*>", "", text, flags=re.I | re.S)
        if re.search(r"<\s*/?\s*think\b", text, re.I):
            return "[Private reasoning omitted]"
    for secret in secrets:
        if isinstance(secret, str) and len(secret) >= 4:
            text = text.replace(secret, "[REDACTED]")
    cleaned = "".join(
        ch if (ch.isprintable() or ch in "\n\t") else " "
        for ch in text
    )
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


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
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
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


def redact_values(value, secrets=()):
    secrets = sorted((v for v in secrets if v), key=len, reverse=True)

    def clean(item):
        if isinstance(item, BaseException):
            return type(item).__name__
        if isinstance(item, str):
            for secret in secrets:
                item = item.replace(secret, "[REDACTED]")
        elif isinstance(item, dict):
            private = {"password", "api_key", "authorization", "cookie", "set-cookie",
                       "access_token", "refresh_token", "client_secret", "x-api-key"}
            return {clean(k): "[REDACTED]" if str(k).lower() in private else clean(v)
                    for k, v in item.items()}
        elif isinstance(item, list):
            return [clean(v) for v in item]
        return item

    return clean(value)


class EvidenceRepository:
    def __init__(
        self,
        storage_dir: Optional[str] = None,
        session_label: Optional[str] = None,
        secret_provider: Optional[Callable[[], tuple[str, ...]]] = None,
        *, rebuild_projection: bool = True,
    ) -> None:
        self._rebuild_projection = rebuild_projection
        self._review = None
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
        self._proposal_counter: int = 0
        from sentinelgate.common import OrderedLock, LEDGER
        self._ledger_lock = OrderedLock(LEDGER)
        self._ledger_directory: Optional[str] = None
        self._ledger_events: List[Dict[str, Any]] = []
        self._ledger_revision = 0
        self._ledger_stamp = None
        self.commit_status = None
        self.projection_error = None
        self._ledger_session_id: Optional[str] = None
        self._session_ledger_enabled = False
        self._integrity_issues: List[str] = []
        self.set_secret_provider(secret_provider)

        if self._explicit_custom_dir:
            os.makedirs(self.storage_dir, exist_ok=True)
            self._load_existing_records()
        # Test runs should have a directory ready even if no request gets executed.
        elif os.getenv("PYTEST_CURRENT_TEST"):
            self._ensure_session_dir()

    @contextmanager
    def snapshot_lock(self):
        """Keep all projections of one revision consistent with concurrent writes."""
        with self._ledger_lock:
            yield

    def redact(self, value):
        return redact_values(value, self._secret_values())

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

        redacted = self.redact(serialized)
        from contracts.schemas import sanitize_content_type
        if "content_type" in redacted:
            redacted["content_type"] = sanitize_content_type(redacted.get("content_type"))
        exec_block = redacted.get("execution_result")
        if isinstance(exec_block, dict) and "content_type" in exec_block:
            exec_block["content_type"] = sanitize_content_type(exec_block.get("content_type"))
            if "content_type" not in redacted and exec_block["content_type"] is not None:
                redacted["content_type"] = exec_block["content_type"]
        if redacted.get("evidence_provenance") == "HTTP_RESPONSE":
            execution = redacted.get("execution_result")
            if isinstance(execution, dict):
                retained = execution.get("response_data")
                if isinstance(retained, str):
                    execution["retained_content_length"] = len(retained)
                    redacted["retained_content_length"] = len(retained)
                    retained_digest = hashlib.sha256(
                        retained.encode("utf-8")
                    ).hexdigest()
                    execution["retained_content_sha256"] = retained_digest
                    redacted["retained_content_sha256"] = retained_digest
                    excerpt = retained[:500]
                    preview = sanitize_response_preview(excerpt, max_chars=500, secrets=secrets)
                    original = redacted.get("original_response_length",
                        execution.get("original_response_length", execution.get("response_length")))
                    redacted["response_snippet"] = excerpt
                    redacted["response_preview"] = preview
                    execution["response_preview"] = preview
                    if type(original) is int and original >= 0:
                        for part in (execution, redacted):
                            part.update(
                                displayed_excerpt_length=len(excerpt),
                                retained_truncated=execution.get("retained_truncated", original > len(retained)),
                                excerpt_truncated=len(retained) > len(excerpt),
                                truncated=original > len(excerpt),
                            )
        elif isinstance(redacted.get("response_snippet"), str):
            redacted["response_preview"] = sanitize_response_preview(
                redacted["response_snippet"], max_chars=500, secrets=secrets
            )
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
            self._integrity_issues = []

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
            try:
                record = self._dict_to_evidence_record(data)
            except (TypeError, ValueError, OverflowError):
                record = None
            if record is None:
                if (
                    isinstance(data, dict)
                    and data.get("status") == "EXECUTED"
                    and data.get("evidence_provenance") in {
                        "HTTP_RESPONSE", "TOOL_OUTPUT", "PROXY_RESPONSE", "SCRIPT_OUTPUT"
                    }
                ):
                    self._integrity_issues.append("INVALID_EVIDENCE_RECORD")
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
            self._integrity_issues.append("DUPLICATE_EVIDENCE_ID")
        self._records.update(candidates)
        self._counter = max(self._counter, len(self._records))
        if self._rebuild_projection and self._ledger_events and not self._sealed() and not self.is_archived():
            projection = os.path.join(self.storage_dir, "session-state.json")
            if os.path.islink(projection):
                raise OSError("Unsafe session projection")
            try:
                with open(projection, "rb") as stream:
                    saved = json.loads(stream.read(1024 * 1024))
            except (OSError, ValueError, RecursionError):
                saved = None
            if (not isinstance(saved, dict) or saved.get("session_id") != self._ledger_session_id
                    or saved.get("projection_revision") != self._ledger_revision
                    or saved.get("revision") != self._ledger_revision):
                with self._ledger_lock, archive_lock(_writer_root(self.storage_dir)):
                    if self._ledger_stamp == self._log_stamp(log_path) and not self._sealed():
                        self._write_session_state()

    def _iter_legacy_evidence(self, directory: str):
        for filename in sorted(os.listdir(directory)):
            if not filename.endswith(".json") or filename == "session-state.json":
                continue
            filepath = os.path.join(directory, filename)
            if os.path.islink(filepath) or not os.path.isfile(filepath):
                self._integrity_issues.append("UNSAFE_EVIDENCE_PATH")
                continue
            try:
                with open(filepath, "r", encoding="utf-8") as stream:
                    data = json.load(stream)
            except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
                self._integrity_issues.append("CORRUPTED_EVIDENCE_RECORD")
                continue
            if type(data) is dict:
                yield data
            else:
                self._integrity_issues.append("INVALID_EVIDENCE_RECORD")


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
            "truncated", "retained_truncated", "excerpt_truncated",
            "content_sha256",
            "retained_content_sha256",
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
        if isinstance(execution.get("response_data"), str):
            body = execution["response_data"]
        snippet = str(body)[:500]
        if "excerpt_truncated" in data and (
            data.get("excerpt_truncated") is not (len(str(body)) > len(snippet))
            or type(data.get("retained_truncated")) is not bool
            or displayed_length != len(snippet)
            or data.get("response_snippet") != snippet
        ):
            return None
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
        retained_digest = data.get(
            "retained_content_sha256",
            execution.get("retained_content_sha256"),
        )
        response_data = execution.get("response_data")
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
            or (retained_digest is not None
                and (type(retained_digest) is not str
                     or re.fullmatch(r"[0-9a-f]{64}", retained_digest) is None))
            or (isinstance(response_data, str)
                and retained_length is not None
                and retained_length != len(response_data))
            or (isinstance(response_data, str)
                and retained_digest is not None
                and hashlib.sha256(response_data.encode("utf-8")).hexdigest()
                != retained_digest)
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
            auth_role=data.get("auth_role", execution.get("auth_role")),
            retained_content_sha256=retained_digest,
            content_type=data.get("content_type", execution.get("content_type")),
            action_type=data.get("action_type"),
        )


    def next_evidence_id(self) -> str:
        with self._ledger_lock:
            self._ensure_session_dir()
            self._counter += 1
            return f"ev-{self._counter:03d}"

    def next_proposal_id(self) -> str:
        """Allocate a strictly monotonic prop-NNN identifier across the session."""
        with self._ledger_lock:
            self._ensure_session_dir()
            highest = self._proposal_counter
            for event in self._ledger_events:
                data = event.get("data")
                if not isinstance(data, dict):
                    continue
                pid = data.get("proposal_id")
                if isinstance(pid, str):
                    match = re.fullmatch(r"prop-(\d+)", pid)
                    if match:
                        value = int(match.group(1))
                        if value > highest:
                            highest = value
            self._proposal_counter = highest + 1
            return f"prop-{self._proposal_counter:03d}"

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

        if candidate is not None and candidate.evidence_id in self._records:
            raise ValueError("Duplicate evidence record ID")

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

        if self._session_ledger_enabled:
            self.append_session_event(serialized)
            return os.path.join(target_dir, "session-events.jsonl")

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

        # Keep audit writes within MAX_PATH on Windows without long paths enabled.
        if os.name == "nt" and len(os.path.abspath(filepath)) >= 260:
            filepath = os.path.join(target_dir, f"evidence_{timestamp}_{uuid4().hex}.json")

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

        # Legacy per-file sessions register only after publication.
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
            if self._ledger_directory != directory:
                with archive_lock(_writer_root(directory)):
                    self._load_session_ledger(directory)

    @staticmethod
    def _log_stamp(path):
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            return None
        return stat.st_ino, stat.st_mtime_ns, stat.st_size

    def _load_session_ledger(self, directory: str) -> None:
        log_path = os.path.join(directory, "session-events.jsonl")
        self._session_ledger_enabled = True
        events: List[Dict[str, Any]] = []
        seen_ids = set()
        revision = 0
        session_id = "session-" + uuid4().hex
        if os.path.lexists(log_path) and os.path.islink(log_path):
            raise OSError("Unsafe session event log")
        if os.path.isfile(log_path):
            with open(log_path, "rb") as stream:
                while raw_line := stream.readline(EVENT_LIMIT + 1):
                    if len(raw_line) > EVENT_LIMIT:
                        raise ValueError("Oversized session event requires manual recovery")
                    try:
                        line = raw_line.decode("utf-8")
                        event = json.loads(line)
                    except (json.JSONDecodeError, UnicodeError, RecursionError):
                        self._integrity_issues.append("CORRUPTED_SESSION_EVENT")
                        continue
                    if (
                        type(event) is not dict
                        or type(event.get("revision")) is not int
                        or event["revision"] <= revision
                        or type(event.get("event")) is not str
                        or type(event.get("data")) is not dict
                    ):
                        self._integrity_issues.append("INVALID_SESSION_EVENT")
                        continue
                    event_id = event.get("event_id")
                    if type(event_id) is not str or not event_id or event_id in seen_ids:
                        self._integrity_issues.append("INVALID_OR_DUPLICATE_EVENT_ID")
                        continue
                    seen_ids.add(event_id)
                    if event.get("session_id") != session_id and events:
                        self._integrity_issues.append("SESSION_IDENTITY_MISMATCH")
                        continue
                    session_id = event.get("session_id")
                    if type(session_id) is not str or not session_id:
                        self._integrity_issues.append("INVALID_SESSION_IDENTITY")
                        continue
                    if event["revision"] != revision + 1:
                        self._integrity_issues.append("SESSION_REVISION_GAP")
                    revision = event["revision"]
                    events.append(event)
                    if event["event"] == "INTEGRITY_RECOVERY":
                        issue = event["data"].get("integrity_issue")
                        if isinstance(issue, str):
                            self._integrity_issues.append(issue)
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
                except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
                    self._integrity_issues.append("CORRUPTED_EVIDENCE_RECORD")
                    continue
                if type(data) is not dict:
                    self._integrity_issues.append("INVALID_EVIDENCE_RECORD")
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
                        line = json.dumps(event, ensure_ascii=False) + "\n"
                        if len(line.replace("\n", os.linesep).encode()) > EVENT_LIMIT:
                            raise ValueError("Oversized legacy session event")
                        stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, log_path)

        self._ledger_directory = directory
        self._ledger_events = events
        self._review = None
        self._ledger_revision = revision
        self._ledger_session_id = session_id
        self._ledger_stamp = self._log_stamp(log_path)

    @staticmethod
    def _decision_index(events):
        index = {}
        for event in events:
            data = event["data"]
            if event["event"] in {"POLICY_APPROVED", "POLICY_REJECTED", "POLICY_REVALIDATED"}:
                keys = [event["event_id"], data.get("decision_id")]
            elif (event["event"] == "FINDING_VERIFIED" and data.get("finding_verified") is True
                  and data.get("verification_status") == "VERIFIED"
                  and type(data.get("evidence_ids")) is list
                  and all(type(value) is str for value in data["evidence_ids"])):
                keys = [data.get("finding_id")]
            else:
                continue
            for key in keys:
                if isinstance(key, str) and key:
                    index[key] = None if key in index and index[key] is not event else event
        return index

    @staticmethod
    def _valid_decisions(entry, index, before):
        asset = entry["asset_identity"]
        role = asset.get("auth_role") if isinstance(asset, dict) else None
        route = asset["route"] if isinstance(asset, dict) else asset
        supported = set()
        for key in entry["decision_ids"]:
            event = index.get(key)
            if not event or event["revision"] >= before:
                return False
            data = event["data"]
            if data.get("target_id") != entry["target_id"]:
                return False
            if event["event"] == "FINDING_VERIFIED":
                if (data.get("wstg_category", entry["control_id"]) != entry["control_id"]
                        or not set(entry["evidence_ids"])
                        or not set(entry["evidence_ids"]) <= set(data["evidence_ids"])):
                    return False
                supported.add("VERIFIED")
            else:
                if data.get("auth_role") != role or data.get("asset_identity", route) != route:
                    return False
                if event["event"] == "POLICY_REJECTED" or data.get("decision") == "DENY":
                    supported.add("BLOCKED_BY_POLICY")
                else:
                    supported.add("NOT_OBSERVED")
        return (entry["status"] not in {"VERIFIED", "BLOCKED_BY_POLICY", "NOT_OBSERVED"}
                or entry["status"] in supported)

    def record_control_evaluation(
        self,
        *,
        target_id: str,
        asset_identity: Union[str, Dict[str, Any]],
        control_id: str,
        status: str,
        evidence_ids: Optional[List[str]] = None,
        decision_ids: Optional[List[str]] = None,
        reason: str,
        rule_version: str = "release-b-1",
        reviewer_id: Optional[str] = None,
        applicability_justification: Optional[str] = None,
        _finding: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a validated, target-scoped WSTG control evaluation."""
        from reporting.assessment_report import (
            WSTG_CONTROLS,
            WSTG_COVERAGE_STATUSES,
            WSTG_VERSION,
        )

        if (type(target_id) is not str or not target_id.strip()
                or type(control_id) is not str or control_id not in WSTG_CONTROLS
                or type(status) is not str or status not in WSTG_COVERAGE_STATUSES
                or type(reason) is not str or not reason.strip() or len(reason) > 2000
                or type(rule_version) is not str or not rule_version.strip()
                or len(rule_version) > 64):
            raise ValueError("Invalid control evaluation")
        if isinstance(asset_identity, str):
            asset = asset_identity.strip()
            if not asset or len(asset) > 512:
                raise ValueError("Invalid asset identity")
            asset_value: Union[str, Dict[str, Any]] = asset
        elif type(asset_identity) is dict:
            if (
                type(asset_identity.get("route")) is not str
                or not asset_identity["route"]
                or "auth_role" not in asset_identity
                or (
                    asset_identity["auth_role"] is not None
                    and (
                        type(asset_identity["auth_role"]) is not str
                        or not asset_identity["auth_role"].strip()
                    )
                )
                or len(json.dumps(
                    asset_identity, ensure_ascii=False, allow_nan=False
                )) > 2048
            ):
                raise ValueError("Invalid asset identity")
            if any(type(key) is not str for key in asset_identity):
                raise ValueError("Invalid asset identity")
            asset_value = deepcopy(asset_identity)
        else:
            raise ValueError("Invalid asset identity")

        evidence_ids = [] if evidence_ids is None else evidence_ids
        decision_ids = [] if decision_ids is None else decision_ids
        if (type(evidence_ids) is not list or len(evidence_ids) > 64
                or any(type(value) is not str or not value.strip() for value in evidence_ids)
                or len(set(evidence_ids)) != len(evidence_ids)
                or type(decision_ids) is not list or len(decision_ids) > 64
                or any(type(value) is not str or not value.strip() for value in decision_ids)
                or len(set(decision_ids)) != len(decision_ids)):
            raise ValueError("Invalid control evaluation references")
        if reviewer_id is not None and (
            type(reviewer_id) is not str or not reviewer_id.strip() or len(reviewer_id) > 128
        ):
            raise ValueError("Invalid reviewer identity")
        if applicability_justification is not None and (
            type(applicability_justification) is not str
            or not applicability_justification.strip()
            or len(applicability_justification) > 2000
        ):
            raise ValueError("Invalid applicability justification")
        if status == "NOT_APPLICABLE" and not applicability_justification:
            raise ValueError("NOT_APPLICABLE requires an applicability justification")
        if status == "NOT_ASSESSED" and (evidence_ids or decision_ids):
            raise ValueError("NOT_ASSESSED cannot cite evaluation evidence")
        if status in {"OBSERVED", "NOT_OBSERVED", "VERIFIED"} and not evidence_ids:
            raise ValueError(f"{status} requires supporting evidence")
        if status in {"NOT_OBSERVED", "BLOCKED_BY_POLICY", "VERIFIED"} and not decision_ids:
            raise ValueError(f"{status} requires a deterministic decision reference")
        if status in {"INCONCLUSIVE", "REVIEW_REQUIRED"} and not (
            evidence_ids or decision_ids
        ):
            raise ValueError(f"{status} requires supporting context")
        if status == "NOT_APPLICABLE" and not reviewer_id:
            raise ValueError("NOT_APPLICABLE requires a reviewer identity")
        if status == "VERIFIED" and not reviewer_id:
            raise ValueError("VERIFIED requires a reviewer identity")

        with self._ledger_lock:
            self.enable_session_ledger()
            existing = self.get_control_evaluations(
                target_id=target_id, control_id=control_id, asset_identity=asset_value
            )
            previous = existing[-1]["status"] if existing else "NOT_ASSESSED"
            records = {record.evidence_id: record for record in
                       self.get_evidence_records(target_id=target_id)}
            for evidence_id in evidence_ids:
                record = records.get(evidence_id)
                if record is None:
                    raise ValueError("Control evaluation references missing or foreign evidence")
                if record.evidence_provenance not in {
                    "HTTP_RESPONSE", "TOOL_OUTPUT", "PROXY_RESPONSE", "SCRIPT_OUTPUT"
                }:
                    raise ValueError("Control evaluation evidence is not observed evidence")
                if isinstance(asset_value, dict):
                    role = asset_value.get("auth_role")
                    evidence_role = record.auth_role
                    if role != evidence_role:
                        raise ValueError("Control evaluation crosses evidence roles")
                    route = asset_value.get("route")
                    if route is not None and route not in {
                        record.route_template, record.endpoint
                    }:
                        raise ValueError("Control evaluation crosses asset identity")
                elif record.auth_role is not None or asset_value not in {
                    record.route_template, record.endpoint
                }:
                    raise ValueError("Control evaluation crosses asset identity")

            entry = {
                "evaluation_id": "eval-" + uuid4().hex,
                "session_id": self._ledger_session_id,
                "target_id": target_id,
                "asset_identity": asset_value,
                "wstg_version": WSTG_VERSION,
                "control_id": control_id,
                "previous_status": previous,
                "status": status,
                "evidence_ids": list(evidence_ids),
                "decision_ids": list(decision_ids),
                "reason": reason.strip(),
                "rule_version": rule_version,
                "reviewer_id": reviewer_id.strip() if reviewer_id else "UNSPECIFIED",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "revision": (existing[-1]["revision"] + 1) if existing else 1,
                "applicability_justification": (
                    applicability_justification.strip()
                    if applicability_justification else None
                ),
            }
            preceding = []
            if _finding is not None:
                from reporting.assessment_report import map_verified_finding

                mapping = map_verified_finding(_finding.get("vuln_class"))
                if (status != "VERIFIED" or not mapping or mapping[0] != control_id
                        or _finding.get("target_id") != target_id
                        or _finding.get("evidence_ids") != evidence_ids
                        or _finding.get("finding_id") not in decision_ids):
                    raise ValueError("Invalid finding binding")
                preceding.append(self._new_event(_finding))
            if not self._valid_decisions(
                entry, self._decision_index([*self._ledger_events, *preceding]),
                self._ledger_revision + len(preceding) + 1,
            ):
                if status == "VERIFIED":
                    raise ValueError("VERIFIED requires a linked, independently recorded finding")
                raise ValueError("Missing or unrelated deterministic decision")
            persisted = self.append_session_event({
                "event": "CONTROL_EVALUATION",
                "target_id": target_id,
                "evaluation": entry,
            }, _preceding=preceding)
            return persisted["data"]["evaluation"]

    def get_control_evaluations(
        self,
        *,
        target_id: Optional[str] = None,
        control_id: Optional[str] = None,
        asset_identity: Optional[Union[str, Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Return independently checked control evaluations for this session."""
        from reporting.assessment_report import (
            WSTG_CONTROLS,
            WSTG_COVERAGE_STATUSES,
            WSTG_VERSION,
        )

        result = []
        latest = {}
        evaluation_ids = set()
        session_events = self.load_session_events()
        evidence_by_id = {
            record.evidence_id: record for record in self.get_evidence_records()
        }
        index = self._decision_index(session_events)
        evidence_revisions = {
            event["data"]["evidence_id"]: event["revision"] for event in session_events
            if event["data"].get("status") == "EXECUTED"
            and isinstance(event["data"].get("evidence_id"), str)
        }
        for event in session_events:
            if event["event"] != "CONTROL_EVALUATION":
                continue
            entry = event["data"].get("evaluation")
            if type(entry) is not dict:
                self._integrity_issues.append("INVALID_CONTROL_EVALUATION")
                continue
            required = {
                "evaluation_id", "session_id", "target_id", "asset_identity",
                "wstg_version", "control_id", "previous_status", "status",
                "evidence_ids", "decision_ids", "reason", "rule_version",
                "reviewer_id", "timestamp", "revision",
                "applicability_justification",
            }
            if (set(entry) != required
                    or entry.get("session_id") != event.get("session_id")
                    or entry.get("wstg_version") != WSTG_VERSION
                    or type(entry.get("target_id")) is not str
                    or not entry["target_id"].strip()
                    or entry["target_id"] != event["data"].get("target_id")
                    or type(entry.get("control_id")) is not str
                    or entry["control_id"] not in WSTG_CONTROLS
                    or type(entry.get("status")) is not str
                    or entry["status"] not in WSTG_COVERAGE_STATUSES
                    or type(entry.get("evaluation_id")) is not str
                    or not entry["evaluation_id"].startswith("eval-")
                    or type(entry.get("rule_version")) is not str
                    or not entry["rule_version"].strip()
                    or type(entry.get("timestamp")) is not str
                    or type(entry.get("revision")) is not int
                    or entry["revision"] < 1
                    or type(entry.get("evidence_ids")) is not list
                    or type(entry.get("decision_ids")) is not list
                    or any(type(value) is not str for value in entry["evidence_ids"])
                    or len(set(entry["evidence_ids"])) != len(entry["evidence_ids"])
                    or any(type(value) is not str for value in entry["decision_ids"])
                    or len(set(entry["decision_ids"])) != len(entry["decision_ids"])
                    or type(entry.get("reason")) is not str
                    or not entry["reason"].strip()
                    or (
                        entry.get("reviewer_id") is not None
                        and (
                            type(entry["reviewer_id"]) is not str
                            or not entry["reviewer_id"].strip()
                        )
                    )
                    or (
                        entry.get("applicability_justification") is not None
                        and (
                            type(entry["applicability_justification"]) is not str
                            or not entry["applicability_justification"].strip()
                        )
                    )
                    or type(entry.get("asset_identity")) not in (str, dict)
                    or (
                        type(entry.get("asset_identity")) is str
                        and not entry["asset_identity"].strip()
                    )
                    or (
                        type(entry.get("asset_identity")) is dict
                        and (
                            type(entry["asset_identity"].get("route")) is not str
                            or not entry["asset_identity"]["route"]
                            or "auth_role" not in entry["asset_identity"]
                            or (
                                entry["asset_identity"]["auth_role"] is not None
                                and (
                                    type(entry["asset_identity"]["auth_role"]) is not str
                                    or not entry["asset_identity"]["auth_role"].strip()
                                )
                            )
                        )
                    )):
                self._integrity_issues.append("INVALID_CONTROL_EVALUATION")
                continue
            try:
                evaluation_time = datetime.fromisoformat(entry["timestamp"])
                if evaluation_time.utcoffset() is None:
                    raise ValueError("Naive timestamp")
            except (ValueError, OverflowError):
                self._integrity_issues.append("INVALID_CONTROL_TIMESTAMP")
                continue
            if entry["evaluation_id"] in evaluation_ids:
                self._integrity_issues.append("DUPLICATE_CONTROL_EVALUATION_ID")
                continue
            evaluation_ids.add(entry["evaluation_id"])
            references_valid = (
                all(
                    type(value) is str
                    and value in evidence_by_id
                    and evidence_revisions.get(value, event["revision"]) < event["revision"]
                    and evidence_by_id[value].target_id == entry["target_id"]
                    and evidence_by_id[value].evidence_provenance in {
                        "HTTP_RESPONSE", "TOOL_OUTPUT", "PROXY_RESPONSE", "SCRIPT_OUTPUT"
                    }
                    and (
                        (
                            isinstance(entry["asset_identity"], dict)
                            and (
                                entry["asset_identity"].get("route") in {
                                    evidence_by_id[value].route_template,
                                    evidence_by_id[value].endpoint,
                                }
                            )
                            and (
                                entry["asset_identity"].get("auth_role")
                                == evidence_by_id[value].auth_role
                            )
                        )
                        or (
                            isinstance(entry["asset_identity"], str)
                            and evidence_by_id[value].auth_role is None
                            and entry["asset_identity"] in {
                                evidence_by_id[value].route_template,
                                evidence_by_id[value].endpoint,
                            }
                        )
                    )
                    for value in entry["evidence_ids"]
                )
                and self._valid_decisions(entry, index, event["revision"])
            )
            if not references_valid:
                self._integrity_issues.append("INVALID_CONTROL_REFERENCE")
                continue
            if (
                (entry["status"] == "NOT_ASSESSED"
                 and (entry["evidence_ids"] or entry["decision_ids"]))
                or (entry["status"] in {"OBSERVED", "NOT_OBSERVED", "VERIFIED"}
                    and not entry["evidence_ids"])
                or (entry["status"] in {"NOT_OBSERVED", "BLOCKED_BY_POLICY", "VERIFIED"}
                    and not entry["decision_ids"])
                or (entry["status"] in {"INCONCLUSIVE", "REVIEW_REQUIRED"}
                    and not (entry["evidence_ids"] or entry["decision_ids"]))
                or (entry["status"] == "NOT_APPLICABLE"
                    and (
                        not entry.get("applicability_justification")
                        or not entry.get("reviewer_id")
                    ))
            ):
                self._integrity_issues.append("INVALID_CONTROL_SEMANTICS")
                continue
            key = (
                entry["target_id"], entry["control_id"],
                json.dumps(entry["asset_identity"], sort_keys=True, ensure_ascii=False),
            )
            previous = latest.get(key)
            if (entry["revision"] != (previous["revision"] + 1 if previous else 1)
                    or entry["previous_status"] != (previous["status"] if previous else "NOT_ASSESSED")):
                self._integrity_issues.append("INVALID_CONTROL_TRANSITION")
                continue
            if entry["status"] == "VERIFIED" and not entry.get("reviewer_id"):
                self._integrity_issues.append("INVALID_CONTROL_REVIEWER")
                continue
            latest[key] = entry
            result.append(deepcopy(entry))

        return [
            entry for entry in result
            if (target_id is None or entry["target_id"] == target_id)
            and (control_id is None or entry["control_id"] == control_id)
            and (asset_identity is None or entry["asset_identity"] == asset_identity)
        ]

    def get_control_coverage_statuses(self, target_id: str) -> Dict[str, str]:
        """Return the latest status per WSTG control without inferring absence."""
        from reporting.assessment_report import combine_statuses, latest_reviews

        statuses = {}
        reviews = self.get_control_evaluations(target_id=target_id)
        for entry in latest_reviews(self.current_evaluations(reviews)):
            statuses.setdefault(entry["control_id"], set()).add(entry["status"])
        return {key: combine_statuses(values) for key, values in statuses.items()}

    def save_application_inventory(
        self,
        *,
        target_id: str,
        inventory_type: str,
        content: Union[str, Dict[str, Any], List[Any]],
        context_status: str = "known",
        redacted: bool = False,
        asset_identity: Optional[Union[str, Dict[str, Any]]] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Persist operator-supplied inventory metadata and bounded content."""
        allowed_types = {
            "route_manifest", "openapi_spec", "api_inventory",
            "redacted_http_capture", "qa_record", "frontend_route_definition",
            "approved_config_export",
        }
        allowed_statuses = {
            "known", "evaluated", "unevaluated",
            "incomplete_evidence", "unsupported_context", "excluded",
        }
        if (type(target_id) is not str or not target_id.strip()
                or type(inventory_type) is not str or inventory_type not in allowed_types
                or type(context_status) is not str or context_status not in allowed_statuses
                or type(redacted) is not bool
                or type(reason) is not str or len(reason) > 2000):
            raise ValueError("Invalid application inventory entry")
        if inventory_type == "redacted_http_capture" and not redacted:
            raise ValueError("HTTP captures must be explicitly redacted")
        if context_status in {"evaluated", "excluded"} and not reason.strip():
            raise ValueError("Evaluated inventory context requires a reason")
        if type(content) not in (str, dict, list):
            raise ValueError("Invalid application inventory content")
        try:
            text = content if isinstance(content, str) else json.dumps(
                content, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError, RecursionError):
            raise ValueError("Invalid application inventory content") from None
        if len(text.encode("utf-8")) > 1024 * 1024:
            raise ValueError("Application inventory entry exceeds size limit")
        safe_content = text
        for secret in sorted(self._secret_values(), key=len, reverse=True):
            safe_content = safe_content.replace(secret, "[REDACTED]")
        if asset_identity is not None:
            if type(asset_identity) not in (str, dict):
                raise ValueError("Invalid asset identity")
            try:
                asset_identity_size = len(json.dumps(
                    asset_identity, ensure_ascii=False, allow_nan=False
                ))
            except (TypeError, ValueError, RecursionError):
                raise ValueError("Invalid asset identity") from None
            if asset_identity_size > 2048:
                raise ValueError("Invalid asset identity")
        self.enable_session_ledger()
        retained = safe_content.encode("utf-8")
        entry = {
            "inventory_id": "inv-" + uuid4().hex,
            "session_id": self._ledger_session_id,
            "target_id": target_id,
            "asset_identity": deepcopy(asset_identity),
            "inventory_type": inventory_type,
            "context_status": context_status,
            "operator_supplied": True,
            "redacted": redacted,
            "reason": reason.strip(),
            "original_length": len(text.encode("utf-8")),
            "retained_length": len(retained),
            "content_sha256": hashlib.sha256(retained).hexdigest(),
            "content": safe_content,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.append_session_event({
            "event": "APPLICATION_INVENTORY",
            "target_id": target_id,
            "inventory": entry,
        })
        return deepcopy(entry)

    def get_application_inventory(
        self, *, target_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return only inventory records from the active repository session."""
        entries = []
        for event in self.load_session_events():
            if event["event"] != "APPLICATION_INVENTORY":
                continue
            entry = event["data"].get("inventory")
            if (type(entry) is not dict
                    or entry.get("session_id") != event.get("session_id")
                    or type(entry.get("target_id")) is not str
                    or type(entry.get("inventory_type")) is not str
                    or entry.get("inventory_type") not in {
                        "route_manifest", "openapi_spec", "api_inventory",
                        "redacted_http_capture", "qa_record",
                        "frontend_route_definition", "approved_config_export",
                    }
                    or type(entry.get("context_status")) is not str
                    or entry["context_status"] not in {
                        "known", "evaluated", "unevaluated",
                        "incomplete_evidence", "unsupported_context", "excluded",
                    }
                    or entry.get("operator_supplied") is not True
                    or type(entry.get("redacted")) is not bool
                    or (
                        entry.get("inventory_type") == "redacted_http_capture"
                        and entry.get("redacted") is not True
                    )
                    or type(entry.get("original_length")) is not int
                    or entry["original_length"] < 0
                    or type(entry.get("retained_length")) is not int
                    or entry["retained_length"] < 0
                    or type(entry.get("content")) is not str
                    or type(entry.get("content_sha256")) is not str
                    or (
                        entry.get("context_status") in {"evaluated", "excluded"}
                        and not entry.get("reason")
                    )
                    or type(entry.get("timestamp")) is not str
                    or hashlib.sha256(
                        entry["content"].encode("utf-8")
                    ).hexdigest() != entry.get("content_sha256")
                    or len(entry["content"].encode("utf-8"))
                    != entry.get("retained_length")):
                self._integrity_issues.append("INVALID_APPLICATION_INVENTORY")
                continue
            if target_id is None or entry.get("target_id") == target_id:
                entries.append(deepcopy(entry))
        return entries

    def get_evidence_integrity(self, target_id=None) -> Dict[str, Any]:
        """Summarize local consistency checks, not capture authenticity."""
        records = self.get_evidence_records(target_id=target_id)
        if self._ledger_events:
            self.get_control_evaluations(target_id=target_id)
            seen = set()
            approvals = {}
            decisions = {}
            for event in self._ledger_events:
                data = event["data"]
                name = event["event"]
                occurrence = data.get("occurrence_id")
                approval = data.get("approval_id")
                evidence = data.get("evidence_id")
                if name in {"POLICY_APPROVED", "POLICY_REVALIDATED"}:
                    if isinstance(data.get("decision_id"), str):
                        decisions[data["decision_id"]] = data
                if name in {"APPROVED", "EDIT_APPROVED"} and isinstance(approval, str):
                    approvals[approval] = data
                if name == "EXECUTED" and isinstance(evidence, str) and evidence in self._records:
                    seen.add(evidence)
                    if occurrence:
                        decision = decisions.get(str(data.get("revalidation_id") or data.get("policy_decision_id")))
                        if (not decision or decision.get("occurrence_id") != occurrence
                                or decision.get("decision") == "DENY"
                                or decision.get("auth_role") != data.get("auth_role")
                                or decision.get("target_id") != data.get("target_id")):
                            self._integrity_issues.append("INVALID_OBSERVATION_DECISION")
                    if approval:
                        authorized = approvals.get(str(approval))
                        if (not authorized or authorized.get("occurrence_id") != occurrence
                                or authorized.get("approved_proposal_revision") != data.get("approved_proposal_revision")):
                            self._integrity_issues.append("INVALID_OBSERVATION_APPROVAL")
                if (name == "OUTCOME_RECONCILED" and data.get("operation_status") == "success"
                        and evidence and str(evidence) not in seen):
                    self._integrity_issues.append("MISSING_OUTCOME_EVIDENCE")
        return {
            "evidence_records": len(records),
            "original_content_hashes_present": sum(
                1 for record in records if record.content_sha256 is not None
            ),
            "retained_content_hashes_checked": sum(
                1 for record in records
                if record.retained_content_sha256 is not None
            ),
            "integrity_issues": sorted(set(self._integrity_issues)),
            "hashes_prove_capture_authenticity": False,
            "interpretation": (
                "Retained-content hashes are checked against persisted UTF-8 bytes. "
                "Original response hashes may refer to bytes no longer retained; "
                "neither hash proves capture authenticity or origin."
            ),
        }

    def current_evaluations(self, evaluations):
        """Keep original reviews in the journal and flag withdrawn support in projections."""
        withdrawn = self._withdrawn_findings()
        projected = []
        for review in evaluations:
            ids = review["decision_ids"]
            if review["status"] == "VERIFIED" and ids and set(ids) <= withdrawn:
                review = dict(review, status="REVIEW_REQUIRED", original_status="VERIFIED",
                              verification_withdrawn=True)
            projected.append(review)
        return projected

    def _withdrawn_findings(self):
        return {row["data"]["subject_id"] for row in self._ledger_events
                if row["event"] == "FINDING_WITHDRAWN"
                and isinstance(row["data"].get("subject_id"), str)
                and row["data"].get("reviewer_id") and row["data"].get("reason")}

    def reviewed_findings(self, evaluations, target_id=None):
        """Only explicit verification records corroborated by a reviewed evaluation."""
        from reporting.assessment_report import map_verified_finding

        withdrawn = self._withdrawn_findings()
        linked = {decision: item for item in evaluations if item["status"] == "VERIFIED"
                  for decision in item["decision_ids"]}
        result = []
        for event in self._ledger_events:
            if event["event"] != "FINDING_VERIFIED":
                continue
            data = event["data"]
            if target_id is not None and data.get("target_id") != target_id:
                continue
            if type(data.get("finding_id")) is not str:
                self._integrity_issues.append("INVALID_FINDING_ID")
                continue
            item = linked.get(data.get("finding_id"))
            mapping = map_verified_finding(data.get("vuln_class") or data.get("weakness"))
            if (not item or not mapping or mapping[0] != item["control_id"]
                    or data.get("target_id") != item["target_id"]
                    or data.get("finding_verified") is not True
                    or data.get("verification_status") != "VERIFIED"
                    or set(data.get("evidence_ids", [])) != set(item["evidence_ids"])):
                self._integrity_issues.append("UNRECONCILED_FINDING")
                continue
            if data["finding_id"] not in withdrawn:
                result.append(deepcopy(data))
        return result

    def evidence_provenance(self, target_id=None):
        """Map evidence IDs to the initiator and task recorded when they were captured."""
        provenance = {}
        for event in self._ledger_events:
            data = event["data"]
            if event["event"] != "TURN_EVIDENCE_LINKED" or type(data.get("evidence_id")) is not str:
                continue
            if target_id is not None and data.get("target_id") != target_id:
                continue
            initiator = data.get("initiator")
            if initiator in {"human_prompt", "autonomous_planner"}:
                task_id = data.get("task_id")
                provenance[data["evidence_id"]] = {
                    "initiator": initiator,
                    "task_id": task_id if type(task_id) is str else None,
                }
        return provenance

    def driver_mode(self):
        """Latest recorded driver mode, or None for sessions that predate dual modes."""
        for event in reversed(self._ledger_events):
            if event["event"] == "DRIVER_MODE_CHANGED" and event["data"].get("driver_mode") in {
                    "human_driven", "autonomous"}:
                return event["data"]["driver_mode"]
        return None

    def candidate_signals(self, findings, target_id=None):
        """Bounded, unverified post-execution signals; they never count as findings."""
        from gate.taxonomy import classify_weakness

        known_evidence = {record.evidence_id for record in self._records.values()}
        promoted = {}
        for finding in findings:
            for evidence_id in finding.get("evidence_ids", []):
                promoted.setdefault(evidence_id, finding)
        dismissed: Dict[str, Dict[str, Any]] = {}
        for event in self._ledger_events:
            if event["event"] == "CANDIDATE_SIGNAL_DISMISSED":
                data = event["data"]
                sig_id = data.get("signal_id")
                if isinstance(sig_id, str) and sig_id:
                    dismissed[sig_id] = {
                        "dismissed_at": event["timestamp"],
                        "dismissed_by": data.get("reviewer_id")
                        if type(data.get("reviewer_id")) is str else None,
                        "dismissal_reason": str(data.get("reason") or "")[:500],
                    }
        rows = []
        for event in self._ledger_events:
            data = event["data"]
            if event["event"] != "CANDIDATE_SIGNAL_RECORDED":
                continue
            if target_id is not None and data.get("target_id") != target_id:
                continue
            evidence_ids = [item for item in data.get("evidence_ids", [])
                            if type(item) is str and item in known_evidence][:8]
            if type(data.get("signal_id")) is not str or not evidence_ids:
                continue
            vuln_class = data.get("suggested_vuln_class")
            if type(vuln_class) is not str:
                vuln_class = "OTHER"
            else:
                try:
                    known = classify_weakness(vuln_class.lower()).status == "known"
                except ValueError:
                    known = False
                vuln_class = vuln_class.upper() if known else "OTHER"
            severity = data.get("suggested_severity")
            if severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                severity = None
            wstg = data.get("wstg_category")
            match = next((promoted[item] for item in evidence_ids
                          if item in promoted and wstg and promoted[item].get("wstg_category") == wstg), None)
            dismiss_info = dismissed.get(data["signal_id"])
            status = "PROMOTED" if match else ("DISMISSED" if dismiss_info else "UNVERIFIED")
            task_id = data.get("task_id")
            primary_ev = data.get("evidence_id") if (
                type(data.get("evidence_id")) is str and data.get("evidence_id") in known_evidence
            ) else evidence_ids[0]
            http_status = data.get("http_status")
            if type(http_status) is not int or not 100 <= http_status <= 599:
                rec = self._records.get(primary_ev)
                http_status = rec.status_code if rec is not None else None
            raw_excerpt = data.get("response_excerpt")
            if not isinstance(raw_excerpt, str):
                rec = self._records.get(primary_ev)
                raw_excerpt = rec.response_snippet if rec is not None else ""
            indicators = [
                str(item)[:64]
                for item in (data.get("observation_indicators") or [])
                if isinstance(item, str) and item.strip()
            ][:16]
            rows.append({
                "signal_id": data["signal_id"],
                "status": status,
                "promoted_finding_id": match["finding_id"] if match else None,
                "dismissed_at": dismiss_info["dismissed_at"] if dismiss_info and not match else None,
                "dismissed_by": dismiss_info["dismissed_by"] if dismiss_info and not match else None,
                "dismissal_reason": dismiss_info["dismissal_reason"] if dismiss_info and not match else None,
                "suggested_vuln_class": vuln_class,
                "suggested_severity": severity,
                "severity_source": "llm_suggested" if severity else None,
                "wstg_category": wstg if type(wstg) is str else None,
                "owasp_top10_2025": data.get("owasp_top10_2025")
                if type(data.get("owasp_top10_2025")) is str else None,
                "rationale": str(data.get("rationale") or "")[:300],
                "evidence_id": primary_ev,
                "evidence_ids": evidence_ids,
                "http_status": http_status,
                "response_excerpt": sanitize_response_preview(raw_excerpt, max_chars=300, secrets=self._secret_values()),
                "observation_indicators": indicators,
                "source": data.get("source") if isinstance(data.get("source"), str) else "post_execution_analysis",
                "proposal_id": data.get("proposal_id") if isinstance(data.get("proposal_id"), str) else None,
                "occurrence_id": data.get("occurrence_id") if isinstance(data.get("occurrence_id"), str) else None,
                "stage": data.get("stage") if data.get("stage") in {
                    "RECON", "ENUMERATION", "VERIFICATION"} else None,
                "initiator": data.get("initiator") if data.get("initiator") in {
                    "human_prompt", "autonomous_planner"} else None,
                "task_id": task_id if type(task_id) is str else None,
                "recorded_at": event["timestamp"],
            })
        return rows[:64]

    def _session_accounting(self, events, target_id=None):
        from collections import Counter
        from reporting.assessment_report import coverage_summary

        counts = Counter(event["event"] for event in events)
        from sentinelgate.governance import HUMAN_REJECTIONS
        human = Counter("REJECTED" if event["event"] in HUMAN_REJECTIONS else event["event"]
                        for event in events
                        if event["data"].get("supervisor_event") is True)
        subjects = set()
        for event in events:
            if event["event"] not in {"POLICY_APPROVED", "POLICY_REJECTED"}:
                continue
            data = event["data"]
            subject = data.get("asset_identity")
            if subject:
                subjects.add(tuple(str(value) for value in (
                    data.get("target_id"), data.get("http_method"), subject, data.get("auth_role")
                )))
        observations = [r for r in self._records.values() if target_id is None or r.target_id == target_id]
        evaluations = self.get_control_evaluations(target_id=target_id) if counts["CONTROL_EVALUATION"] else []
        findings = self.reviewed_findings(evaluations, target_id) if counts["FINDING_VERIFIED"] else []
        return {
            "model_attempts": counts["MODEL_ATTEMPT"],
            "valid_proposals": counts["MODEL_OUTPUT_VALID"],
            "valid_model_outputs": counts["MODEL_OUTPUT_VALID"] + counts["MODEL_OUTPUT_EMPTY"],
            "invalid_outputs": counts["MODEL_OUTPUT_INVALID"],
            "provider_failures": sum(1 for row in events if row["event"] == "OPERATIONAL_ERROR"
                                     and row["data"].get("stage") == "MODEL_ATTEMPT"),
            "policy_decisions": counts["POLICY_APPROVED"] + counts["POLICY_REJECTED"],
            "policy_approvals": counts["POLICY_APPROVED"],
            "policy_rejections": counts["POLICY_REJECTED"],
            "policy_revalidations": counts["POLICY_REVALIDATED"],
            "distinct_policy_subjects": len(subjects),
            "human_approval_requests": human["AWAITING_APPROVAL"],
            "human_approvals": human["APPROVED"],
            "edited_approvals": human["EDIT_APPROVED"],
            "human_rejections": human["REJECTED"],
            "persisted_observations": len(observations),
            "distinct_assets": len({(r.target_id, r.route_template or r.endpoint)
                                    for r in observations}),
            **coverage_summary(self.current_evaluations(evaluations)),
            "verified_findings": len(findings),
            "operational_errors": sum(counts[name] for name in (
                "ERROR", "SESSION_ERROR", "OPERATIONAL_ERROR", "REASONING_FAILED", "EXECUTION_FAILED"
            )),
        }

    @property
    def session_id(self):
        with self._ledger_lock:
            return self._ledger_session_id

    def is_archived(self):
        with self._ledger_lock:
            return self.review_projection()["current_stage"] == AssessmentStage.SIGNED_OFF_AND_ARCHIVED

    def _sealed(self):
        directory = self._ledger_directory or self.storage_dir
        paths = [directory]
        if os.path.basename(directory) == "evidence":
            paths.append(os.path.dirname(directory))
        return any(os.path.lexists(os.path.join(root, ".sentinelgate-integrity.manifest"))
                   for root in paths)

    def review_projection(self):
        from sentinelgate.governance import ReviewProjection
        from reporting.control_catalog import REVISION
        with self._ledger_lock:
            if self._review is None or self._review.catalog != REVISION:
                self._review = ReviewProjection()
            result = self._review.project(self._ledger_events)
            if self._integrity_issues:
                result.update(
                    review_state="OPEN", reviewed_revision=None,
                    stage_readiness={"can_archive": False, "allowed_next_stages": []},
                )
            return result

    def _write_session_state(self) -> None:
        directory = self._ledger_directory
        if directory is None:
            return
        from sentinelgate.supervisor import session_outcome

        outcome = session_outcome([event["data"] for event in self._ledger_events
                                   if event["data"].get("supervisor_event")], "RUNNING")
        projection = self.review_projection()
        if projection["review_state"] == "OPEN" and outcome["termination_reason"] == "COMPLETED_REVIEW":
            from sentinelgate.supervisor import TERMINATION_REASONS
            outcome.update(termination_reason="INCOMPLETE_REVIEW",
                           termination_explanation=TERMINATION_REASONS["INCOMPLETE_REVIEW"])
        state = {
            **outcome, **projection,
            "projection_revision": self._ledger_revision,
            "version": 1,
            "session_id": self._ledger_session_id,
            "revision": self._ledger_revision,
            "last_event": (
                self._ledger_events[-1]["event"] if self._ledger_events else None
            ),
            "counters": self._session_accounting(self._ledger_events),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        from sentinelgate.governance import assessment_completeness
        state["assessment_completeness"] = assessment_completeness(state, state["counters"])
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

    def _new_event(self, event):
        data = self._sanitize_persisted_evidence(_to_serializable(dict(event)))
        name = str(data.get("event") or data.get("status") or "SESSION_EVENT")
        if name in {"POLICY_APPROVED", "POLICY_REJECTED", "POLICY_REVALIDATED"}:
            data.setdefault("decision_id", uuid4().hex)
            data.setdefault("occurrence_id", uuid4().hex)
        for key in ("decision_id", "finding_id"):
            if data.get(key) and any(
                existing["data"].get(key) == data[key] for existing in self._ledger_events
            ):
                raise ValueError("Duplicate decision identity")
        return {
            "session_id": self._ledger_session_id,
            "revision": self._ledger_revision + 1,
            "event_id": uuid4().hex,
            # Keep source observation time inside data. The envelope records ledger order.
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": name,
            "data": data,
        }

    def append_session_event(self, event: Dict[str, Any], *, _preceding=()) -> Dict[str, Any]:
        """Append one durable, revisioned event and publish its accounting state."""
        if type(event) is not dict:
            raise ValueError("Invalid session event")
        with self._ledger_lock:
            if self.commit_status == "APPEND_UNCERTAIN":
                raise JournalWriteError("APPEND_UNCERTAIN")
            self.commit_status = "PRECOMMIT"
            self._session_ledger_enabled = True
            try:
                directory = self._ensure_session_dir(create=True)
                root = _writer_root(directory)
                with archive_lock(root):
                    if pending_delete(root).exists():
                        raise ValueError("Incomplete archive deletion")
                    return self._append_locked(directory, event, _preceding)
            except JournalWriteError:
                raise
            except OSError as exc:
                self.commit_status = "PRECOMMIT_FAILED"
                raise JournalWriteError("PRECOMMIT_FAILED") from exc

    def _append_locked(self, directory, event, _preceding):
        if directory != self._ledger_directory:
            self._load_session_ledger(directory)
        if self._sealed() or self.is_archived():
            raise ValueError("Sealed session is read-only")
        if event.get("event") == "REVIEW_COMPLETED":
            projection = self.review_projection()
            event = dict(event, review_digest=projection["review_digest"],
                         content_revision=projection["content_revision"])
        record = self._new_event(event)
        data = record["data"]
        if record["event"] == "STAGE_TRANSITIONED":
            if _preceding or self._integrity_issues:
                raise ValueError("Invalid archive transition")
            self.review_projection()
            if data.get("to_stage") == AssessmentStage.SIGNED_OFF_AND_ARCHIVED:
                if not self._review.accepts_archive(record):
                    raise ValueError("Invalid archive transition")
            elif not self._review.accepts_stage_transition(record):
                raise ValueError("Invalid stage transition")
        log_path = os.path.join(directory, "session-events.jsonl")
        if os.path.islink(log_path):
            raise OSError("Unsafe session event log")
        if self._log_stamp(log_path) != self._ledger_stamp:
            raise OSError("Session changed outside this writer")
        candidate = self._dict_to_evidence_record(data)
        if candidate is not None and candidate.evidence_id in self._records:
            raise ValueError("Duplicate evidence record ID")
        records = []
        if (
            "CORRUPTED_SESSION_EVENT" in self._integrity_issues
            and not any(
                item["event"] == "INTEGRITY_RECOVERY"
                for item in self._ledger_events
            )
        ):
            recovery = {
                "session_id": self._ledger_session_id,
                "revision": record["revision"],
                "event_id": uuid4().hex,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "INTEGRITY_RECOVERY",
                "data": {"integrity_issue": "CORRUPTED_SESSION_EVENT"},
            }
            records.append(recovery)
        records.extend(_preceding)
        records.append(record)
        for offset, item in enumerate(records, 1):
            item["revision"] = self._ledger_revision + offset
        lines = [(json.dumps(item, ensure_ascii=False, allow_nan=False) + "\n").encode()
                 for item in records]
        if any(len(line) > EVENT_LIMIT for line in lines):
            raise ValueError("Oversized session event")
        payload = b"".join(lines)
        writing = False
        try:
            with open(log_path, "a+b") as stream:
                if stream.tell():
                    stream.seek(-1, os.SEEK_END)
                    if stream.read(1) != b"\n":
                        payload = b"\n" + payload
                writing = True
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
                self.commit_status = "COMMITTED"
        except OSError as exc:
            if not writing:
                raise
            if self.commit_status != "COMMITTED":
                self.commit_status = "APPEND_UNCERTAIN"
                self._records.clear()
                self._counter = 0
                rebuild, self._rebuild_projection = self._rebuild_projection, False
                try:
                    self._load_existing_records()
                except (OSError, ValueError) as reload_error:
                    raise JournalWriteError("APPEND_UNCERTAIN") from reload_error
                finally:
                    self._rebuild_projection = rebuild
                raise JournalWriteError("APPEND_UNCERTAIN") from exc
        if candidate is not None:
            self._records[candidate.evidence_id] = candidate
            self._counter = max(self._counter, int(candidate.evidence_id[3:]))
        self._ledger_events.extend(records)
        self._ledger_revision = record["revision"]
        try:
            self._ledger_stamp = self._log_stamp(log_path)
            self._write_session_state()
            self.projection_error = None
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            # The event is already committed. Never invite the caller to repeat it.
            self.commit_status = "COMMITTED_PROJECTION_PENDING"
            self.projection_error = type(exc).__name__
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

    def get_session_accounting(self, target_id=None) -> Dict[str, Any]:
        with self._ledger_lock:
            self._ensure_session_dir()
            events = self._ledger_events
            if target_id is not None:
                events = [event for event in events
                          if event["data"].get("target_id") in (None, target_id)]
            result = {"revision": self._ledger_revision, **self._session_accounting(events, target_id)}
            if (self.is_archived() and self._review.archive_revision == self._ledger_revision - 1
                    and self.review_projection()["review_state"] == "SIGNED_OFF"):
                result["archived_source_revision"] = self._review.archive_revision
            return result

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
        return session.snapshot()

    def build_context_window(
        self,
        target_id: str,
        *,
        max_chars: int = 6000,
        max_actions: int = 12,
        supervisor_snapshot: Optional[Dict[str, Any]] = None,
        diagnostics: Optional[Dict[str, bool]] = None,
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
            occurrence_key = str(event.get("occurrence_id") or "")
            legacy_key = str(event.get("action_id") or event.get("proposal_id") or "")
            status = str(event.get("status") or event.get("event") or "")
            if status in {
                "REJECTED", "SUPERVISOR_REJECTED", "APPROVED",
                "EDIT_APPROVED", "KILLED", "TERMINATED", "INTERRUPTED",
            }:
                if occurrence_key:
                    supervisor_decisions[occurrence_key] = status
                elif legacy_key:
                    supervisor_decisions[legacy_key] = status
        for event in self.get_all_evidences():
            if event.get("target_id") != target_id:
                continue
            status = event.get("status")
            proposal = event.get("proposal")
            if not isinstance(proposal, dict):
                proposal = {}
            occurrence_id = str(event.get("occurrence_id") or "")[:64]
            action_id = str(event.get("action_id") or event.get("proposal_id") or "")[:96]
            decision_key = occurrence_id or action_id
            rationale = sanitize_external_observation(
                proposal.get("reasoning_note") or proposal.get("rationale") or "",
                max_chars=500,
                secrets=self._secret_values(),
            )
            if status == "AWAITING_APPROVAL":
                if decision_key in supervisor_decisions:
                    continue
                pending.append({
                    "action_id": action_id,
                    **({"occurrence_id": occurrence_id} if occurrence_id else {}),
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
                    **({"occurrence_id": occurrence_id} if occurrence_id else {}),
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
                    **({"occurrence_id": occurrence_id} if occurrence_id else {}),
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
                occurrence_id = str(item.get("occurrence_id") or "")[:64]
                action_id = str(item.get("action_id") or "")[:96]
                decision_key = occurrence_id or action_id
                if decision_key in supervisor_decisions:
                    continue
                proposal = item.get("proposal")
                if type(proposal) is not dict:
                    proposal = {}
                pending.append({
                    "action_id": action_id,
                    **({"occurrence_id": occurrence_id} if occurrence_id else {}),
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
        if diagnostics is not None:
            diagnostics["memory_truncated"] = (
                sum(len(window[key]) for key in (
                    "completed_actions", "pending_supervisor_feedback", "confirmed_findings"
                )) < len(completed) + len(pending) + len(feedback) + len(findings)
                or "[TRUNCATED]" in json.dumps(window)
            )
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

# --- Merged from evidence_store/audit_observer.py ---
# Live audit telemetry for both the gate and mediator. JSON persistence is handled by the repository/audit writer.
import logging
from datetime import datetime, timezone
import re
from typing import Any, Dict, List

from contracts.schemas import (
    ActionProposal,
    FilterStepTrace,
    GateVerdict,
    IGateObserver,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("AuditObserver")
_TRANSIENT_LIMIT = 2048
_SENSITIVE_KEY = re.compile(
    r"(authorization|cookie|credential|password|secret|token|api[-_]?key)",
    re.IGNORECASE,
)


def _safe_detail(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        result = {}
        for key, item in list(value.items())[:64]:
            label = str(key)
            result[label] = (
                "[REDACTED]" if _SENSITIVE_KEY.search(label)
                else _safe_detail(item, depth + 1)
            )
        if len(value) > 64:
            result["[truncated_items]"] = len(value) - 64
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        safe = [_safe_detail(item, depth + 1) for item in items[:64]]
        if len(items) > 64:
            safe.append({"[truncated_items]": len(items) - 64})
        return safe
    if isinstance(value, str):
        return value if len(value) <= 2048 else value[:2048] + "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"<{type(value).__name__}>"


# Subscribe once to the gate and reuse the same listener for mediator lifecycle events.
# Keeping the two streams together makes it easier to reconstruct why a request was or was not executed.
class AuditObserver(IGateObserver):
    # These lists back the live console and the integration tests. They are intentionally in-memory, not the persistent audit trail.
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []
        self.filter_traces: List[FilterStepTrace] = []
        self.verdicts: List[GateVerdict] = []
        self.event_count = 0
        self.filter_trace_count = 0
        self.verdict_count = 0

    @staticmethod
    def _append_bounded(items, value):
        items.append(value)
        if len(items) > _TRANSIENT_LIMIT:
            del items[:-_TRANSIENT_LIMIT]

    # The mediator calls notify() for approved, rejected and failed attempts. Record the event before printing it to logs.
    def notify(self, event_type: str, details: Dict[str, Any]) -> None:
        safe_details = _safe_detail(details)
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "details": safe_details,
        }
        # Keep a structured copy for the API. The logging call below is useful when running without the web console.
        self._append_bounded(self.events, entry)
        self.event_count += 1
        logger.info("[AUDIT EVENT] %s - Details: %s", event_type, safe_details)

    # Every visited gate stage reports its outcome, including the one that stops the chain.
    # That matters when diagnosing scope failures: a rejection can happen before any HTTP request exists.
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        # Milliseconds and the human-readable explanation come from the filter itself.
        self._append_bounded(self.filter_traces, trace)
        self.filter_trace_count += 1
        status = "PASS" if trace.passed else "FAIL"
        logger.info(
            f"[GATE FILTER] proposal={proposal.proposal_id} stage={trace.filter_name} "
            f"status={status} ({trace.duration_ms:.3f} ms) - {trace.detail}"
        )

    # The filter-level stream tells us what was checked; this callback captures the overall decision.
    def on_verdict_issued(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> None:
        # One verdict per evaluated proposal, even if several stages were skipped after an early denial.
        self._append_bounded(self.verdicts, verdict)
        self.verdict_count += 1
        decision = "APPROVED" if verdict.approved else f"REJECTED@{verdict.failed_stage}"
        self.notify(
            "GATE_VERDICT_ISSUED",
            {
                "proposal_id": proposal.proposal_id,
                "decision": decision,
                "reason": verdict.reason,
                "stages_evaluated": len(verdict.filter_traces),
            },
        )
