"""Authenticated browser workflow for human-supervised assessments."""
import asyncio
from contextlib import nullcontext
import atexit
import copy
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import logging
import os
import secrets
import re
import shutil
import socket
import string
import subprocess
import threading
import tempfile
import inspect
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit
import urllib.error
import urllib.request

from fastapi import Body, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.background import BackgroundTask

from sentinelgate.common import FAVICON_LINK, LOGO_SVG
from contracts.schemas import ActionType, AssessmentStage, TargetProfile
from evidence_store.repository import sanitize_response_preview
from sentinelgate.governance import (
    OPERATOR_ROLE,
    ReviewProjection,
    STAGE_FORWARD_TRANSITIONS,
    STAGE_CONTROLLED_RETURNS,
)
from reasoning.llm_adapter import (
    ILLMProvider, build_configured_provider, provider_compatibility_metadata,
)
from sentinelgate.workbench import (
    _dashboard_context, _redacted_failure_reason, _supervised_observation_count,
    serializable_error_explainers,
)
from sentinelgate.client import _model_text, _provider_key
from sentinelgate.supervised import Assessment
from sentinelgate.supervisor import SupervisorSession, mount_supervisor_api
from sentinelgate.archive_service import (
    _supervisor_session_state, publication_status, supervisor_archive_reports,
)
from reporting.assessment_report import (
    audit_report_dir, check_report_path, is_report_link,
)
from reporting.session_catalog import (
    assessment_revisions, compare_assessment_reports, load_assessment_report_snapshot,
)
from sentinelgate.workspace_auth import runtime_cleanup_token

_LOGGER = logging.getLogger(__name__)
_REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
_SUPERVISOR_ARCHIVE_ID = re.compile(r"^[0-9a-f]{32}$")


def _turn_inspector_activity(turns, llm_inputs, history, evidence, secrets):
    def safe(value, limit=500):
        return sanitize_response_preview(value, max_chars=limit, secrets=secrets)

    by_occurrence = {turn.get("occurrence_id") for turn in turns}
    rows = list(turns)
    rows.extend(
        {"turn": item["turn"], "occurrence_id": occurrence_id, "outcome": {}}
        for occurrence_id, item in llm_inputs.items()
        if occurrence_id not in by_occurrence
    )
    activity = []
    for turn in sorted(rows, key=lambda row: row.get("turn") or 0):
        occurrence_id = turn.get("occurrence_id")
        outcome = turn.get("outcome") or {}
        feedback = (turn.get("supervisor") or {}).get("feedback") or {}
        execution = feedback.get("execution_result") or outcome
        verdict = execution.get("verdict") or outcome.get("verdict") or {}
        traces = verdict.get("filter_traces") or []
        failed = next((trace for trace in traces if isinstance(trace, dict)
                       and trace.get("passed") is False), {})
        decision = feedback.get("decision")
        if decision == "REJECTED":
            decision = "Human rejected"
        elif execution.get("result") == "rejected":
            decision = "Policy blocked"
        elif decision in {"APPROVED", "EDIT_APPROVED"}:
            pass
        elif outcome.get("result") == "awaiting_approval":
            decision = "Awaiting approval"
        elif turn.get("action_type") == "RESPOND":
            decision = "RESPOND"
        evidence_id = execution.get("evidence_id")
        record = evidence.get(evidence_id)
        details = execution.get("execution") or {}
        action = safe(turn.get("action"))
        method, separator, endpoint = action.partition(" ")
        invalid_event = next((event for event in reversed(history)
                              if event.get("event") == "MODEL_OUTPUT_INVALID"
                              and event.get("occurrence_id") == occurrence_id), None)
        invalid = invalid_event is not None
        finish = next((event for event in reversed(history)
                       if event.get("event") == "SESSION_ACTIVITY"
                       and event.get("decision") == "FINISH"
                       and event.get("occurrence_id") == occurrence_id), None)
        tags = execution.get("tags", [])
        activity.append({
            "turn": turn.get("turn"),
            "proposal_id": turn.get("proposal_id"),
            **({"occurrence_id": occurrence_id} if occurrence_id else {}),
            "auth_role": turn.get("auth_role", "anonymous"),
            "tags": [tag for tag in tags if isinstance(tag, str)],
            **({"action_type": turn["action_type"]} if "action_type" in turn else {}),
            **({"summary": safe(turn["summary"])} if turn.get("summary") else {}),
            **({"evidence_refs": list(turn["evidence_refs"])} if "evidence_refs" in turn else {}),
            "action": action,
            "method": method if separator else "",
            "endpoint": endpoint if separator else "",
            "reasoning_note": safe(turn.get("reasoning_note")),
            "finish_summary": safe(finish.get("message")) if finish else "",
            "result": execution.get("result"),
            "decision": decision,
            "approval_decision": feedback.get("decision"),
            "filter_name": safe(verdict.get("failed_stage") or failed.get("filter_name")
                                or execution.get("failed_stage") or outcome.get("failed_stage")),
            "reason": safe((feedback.get("reason") if feedback.get("decision") == "REJECTED" else None)
                           or verdict.get("reason") or failed.get("detail")
                           or execution.get("reason") or feedback.get("reason") or outcome.get("reason")),
            "evidence_id": evidence_id,
            "status_code": execution.get("status_code", getattr(record, "status_code", None)),
            "content_type": safe(execution.get("content_type") or getattr(record, "content_type", None)),
            "original_length": details.get("original_response_length",
                execution.get("original_response_length", getattr(record, "original_response_length", None))),
            "response_preview": safe(execution.get("response_preview")
                                     or getattr(record, "response_snippet", None)),
            "llm_input": llm_inputs.get(occurrence_id),
            "invalid_output": invalid,
            **({"error_code": safe(invalid_event.get("error_code"))} if invalid_event and invalid_event.get("error_code") else {}),
            **({"validation_detail": safe(invalid_event.get("validation_detail"))} if invalid_event and invalid_event.get("validation_detail") else {}),
            "initiator": turn.get("initiator"),
            "task_id": turn.get("task_id"),
        })
    return activity


_LOCAL_LLM_EXECUTABLE_DIRS = (
    Path(r"E:\LLM\bin"),
    Path(r"C:\LLM\bin"),
    Path(r"E:\LLM"),
)
_LOCAL_LLM_MODEL_DIRS = (
    Path(r"E:\LLM\models"),
    Path(r"C:\LLM\models"),
    Path(r"E:\LLM"),
)


class _LogoutShutdownCoordinator:
    """Coordinate one explicit logout-close request without tracking tabs."""

    def __init__(self, *, grace_seconds=6.0, enabled=None):
        self.enabled = (
            os.getenv("SENTINELGATE_EXIT_ON_CLOSE") == "1"
            if enabled is None else enabled is True
        )
        self.grace_seconds = grace_seconds
        self.shutdown_armed = False
        self._exit_token = None
        self._timer = None
        self._generation = 0
        self._lock = threading.Lock()

    def login(self):
        with self._lock:
            self._generation += 1
            timer = self._timer
            self._timer = None
            self.shutdown_armed = False
            self._exit_token = None
        if timer is not None:
            timer.cancel()

    def heartbeat(self):
        self.login()

    def logout(self):
        with self._lock:
            self._generation += 1
            timer = self._timer
            self._timer = None
            self.shutdown_armed = self.enabled
            self._exit_token = secrets.token_urlsafe(32) if self.enabled else None
            token = self._exit_token
        if timer is not None:
            timer.cancel()
        return token

    def disconnect(self, token, callback):
        supplied = token if type(token) is str and token.isascii() else ""
        with self._lock:
            current = self._exit_token
            if (
                not self.enabled
                or not self.shutdown_armed
                or type(current) is not str
                or not hmac.compare_digest(supplied, current)
            ):
                return False
            self._exit_token = None
            self._generation += 1
            generation = self._generation
            timer = threading.Timer(
                self.grace_seconds, self._after_grace, (generation, callback)
            )
            timer.daemon = True
            self._timer = timer
        timer.start()
        return True

    def _after_grace(self, generation, callback):
        with self._lock:
            if (
                generation != self._generation
                or not self.enabled
                or not self.shutdown_armed
            ):
                return
            self.shutdown_armed = False
            self._timer = None
        try:
            result = callback()
            if inspect.isawaitable(result):
                asyncio.run(result)
        except Exception as exc:
            _LOGGER.error("Logout-close shutdown failed (%s)", type(exc).__name__)


class _PublicationRevisionChanged(RuntimeError):
    pass


def _publish_revision_snapshot(lock, capture, writer, current_revision):
    """Keep revision capture atomic while allowing publication I/O outside the lock."""
    with lock:
        snapshot, revision = capture()
    writer(snapshot)
    with lock:
        published_revision = current_revision()
        if published_revision != revision:
            raise _PublicationRevisionChanged
    return revision


def _supervisor_ui_response():
    return HTMLResponse(
        (Path(__file__).parent / "assets" / "supervised.html").read_text(
            encoding="utf-8"
        )
        .replace("__SG_LOGO__", LOGO_SVG)
        .replace("__SG_FAVICON__", FAVICON_LINK)
        .replace("__SG_ERROR_EXPLAINERS__", json.dumps(
            serializable_error_explainers(), ensure_ascii=False, sort_keys=True
        )),
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
                "base-uri 'none'; frame-ancestors 'none'"
            ),
        },
    )


def _is_local_llm_executable(path, *, windows=None):
    suffix = Path(path).suffix.casefold()
    if suffix == ".dll":
        return False
    if windows is None:
        windows = os.name == "nt"
    return not windows or suffix == ".exe"


PREFS_PATH = Path(".sentinelgate") / "local_runtime_prefs.json"
_prefs_lock = threading.Lock()


def load_runtime_prefs(prefs_path: Path) -> dict:
    try:
        data = json.loads(Path(prefs_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_runtime_prefs(prefs_path: Path, data: dict) -> None:
    """Merge a partial selection and replace the file in the same directory."""
    path = Path(prefs_path)
    with _prefs_lock:
        prefs = load_runtime_prefs(path)
        prefs.update(data)
        path.parent.mkdir(parents=True, exist_ok=True)
        stream = tempfile.NamedTemporaryFile(
            dir=path.parent, mode="w", encoding="utf-8", delete=False
        )
        temporary = Path(stream.name)
        try:
            with stream:
                json.dump(prefs, stream, ensure_ascii=False)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def _windows_drives():
    for letter in string.ascii_uppercase:
        drive = Path(f"{letter}:/")
        try:
            if drive.is_dir():
                yield drive
        except OSError:
            continue


def _discover_local_llm_files(*, windows=None, base_dir=None):
    """Use host discovery by default, or just configured directories for a platform override."""
    native = windows is None
    if native:
        windows = os.name == "nt"
    binaries, models = {}, {}

    def add(candidate, destination):
        if not candidate or not isinstance(candidate, (Path, str)):
            return
        try:
            path = Path(candidate).expanduser().resolve(strict=True)
            if not path.is_file():
                return
            suffix = path.suffix.casefold()
            if destination is models:
                if suffix != ".gguf":
                    return
            elif (not path.stem.casefold().startswith("llama-server")
                  or not _is_local_llm_executable(path, windows=windows)):
                return
            destination[path] = str(path)
        except (OSError, RuntimeError, ValueError):
            return

    def scan(directory, recursive=True):
        for root, dirs, files in os.walk(directory):
            if not recursive:
                dirs.clear()
            dirs.sort(key=str.casefold)
            for name in sorted(files, key=str.casefold):
                if name.casefold().endswith(".gguf"):
                    add(Path(root) / name, models)
                elif name.casefold() in ("llama-server", "llama-server.exe"):
                    add(Path(root) / name, binaries)

    if native:
        add(os.getenv("SENTINELGATE_LLAMA_BIN"), binaries)
        add(os.getenv("SENTINELGATE_LLAMA_MODEL"), models)
        for name in ("llama-server", "llama-server.exe"):
            add(shutil.which(name), binaries)
        home = Path.home()
        for relative in ("LLM", "models", "Downloads", ".cache/lm-studio/models"):
            scan(home / relative)
        for directory in ("/usr/local/bin", "/opt/homebrew/bin"):
            scan(directory, recursive=False)
        if windows:
            for drive in _windows_drives():
                add(drive / "LLM/bin/llama-server.exe", binaries)
                add(drive / "llama.cpp/llama-server.exe", binaries)
                scan(drive / "LLM/models")
    directories = list(_LOCAL_LLM_EXECUTABLE_DIRS)
    directories.extend(Path(item) for item in os.getenv("PATH", "").split(os.pathsep) if item)
    for directory in directories:
        try:
            for path in directory.glob("llama-server*"):
                add(path, binaries)
        except (OSError, RuntimeError):
            continue
    for directory in _LOCAL_LLM_MODEL_DIRS:
        try:
            for path in directory.rglob("*.gguf"):
                add(path, models)
        except (OSError, RuntimeError):
            continue
    return list(binaries.values()), list(models.values())


def discover_local_llm_paths(base_dir: Path | None = None) -> dict:
    if base_dir is None:
        binaries, models = _discover_local_llm_files()
    else:
        binaries, models = _discover_local_llm_files(base_dir=base_dir)
    return {
        "binaries": binaries,
        "models": models,
        "default_binary": "",
        "default_model": "",
    }


async def browse_local_file(kind: Literal["binary", "model"]) -> str:
    def choose():
        try:
            import tkinter as tk
            from tkinter.filedialog import askopenfilename
        except (ImportError, OSError):
            return ""
        try:
            root = tk.Tk()
            try:
                root.withdraw()
                root.wm_attributes("-topmost", True)
                if kind == "model":
                    filters = [("GGUF model", "*.gguf")]
                else:
                    filters = [("llama-server", "*.exe" if os.name == "nt" else "llama-server*")]
                return askopenfilename(parent=root, filetypes=filters) or ""
            finally:
                root.destroy()
        except (tk.TclError, RuntimeError):
            return ""

    return await asyncio.to_thread(choose)


def _run_docker_command(*arguments, timeout):
    return subprocess.run(
        ["docker", *arguments],
        cwd=_REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _is_local_docker_endpoint(endpoint):
    if type(endpoint) is not str:
        return False
    if endpoint.startswith(("npipe://", "unix://")):
        return True
    try:
        parsed = urlsplit(endpoint)
        return (
            parsed.scheme in {"tcp", "http", "https"}
            and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        )
    except ValueError:
        return False


def _docker_context_is_local():
    context = os.environ.get("DOCKER_CONTEXT", "").strip()
    endpoint = os.environ.get("DOCKER_HOST", "").strip()
    if endpoint and not context:
        return _is_local_docker_endpoint(endpoint)

    arguments = ["context", "inspect", "--format", "{{json .Endpoints.docker}}"]
    if context:
        arguments.append(context)
    inspected = _run_docker_command(*arguments, timeout=8)
    if inspected.returncode != 0:
        return False
    try:
        details = json.loads(inspected.stdout)
    except (TypeError, ValueError):
        return False
    return type(details) is dict and _is_local_docker_endpoint(details.get("Host"))


def _docker_lab_result(
    code,
    message,
    *,
    ok=False,
    engine_ok=False,
    engine_version=None,
    target_state="unknown",
    target_health="unknown",
    target_ready=False,
):
    return {
        "ok": ok,
        "engine_ok": engine_ok,
        "engine_version": engine_version,
        "target_state": target_state,
        "target_health": target_health,
        "target_ready": target_ready,
        "code": code,
        "message": message,
    }


def _docker_lab_status():
    try:
        local_context = _docker_context_is_local()
    except FileNotFoundError:
        return _docker_lab_result(
            "DOCKER_CLI_MISSING",
            "Docker CLI not found. Install Docker Desktop and start it.",
        )
    except subprocess.TimeoutExpired:
        return _docker_lab_result("DOCKER_CHECK_TIMEOUT", "Docker status check timed out.")
    except OSError:
        return _docker_lab_result(
            "DOCKER_ENGINE_UNAVAILABLE", "Docker Desktop could not be checked."
        )
    if not local_context:
        return _docker_lab_result(
            "DOCKER_REMOTE_CONTEXT",
            "The selected Docker context is not local. Select Docker Desktop and try again.",
        )

    try:
        engine = _run_docker_command(
            "info", "--format", "{{.ServerVersion}}", timeout=8
        )
    except FileNotFoundError:
        return _docker_lab_result(
            "DOCKER_CLI_MISSING",
            "Docker CLI not found. Install Docker Desktop and start it.",
        )
    except subprocess.TimeoutExpired:
        return _docker_lab_result("DOCKER_CHECK_TIMEOUT", "Docker status check timed out.")
    except OSError:
        return _docker_lab_result(
            "DOCKER_ENGINE_UNAVAILABLE", "Docker Desktop could not be checked."
        )

    if engine.returncode != 0:
        return _docker_lab_result(
            "DOCKER_ENGINE_UNAVAILABLE",
            "Docker Desktop is installed, but its engine is not available.",
        )

    try:
        listing = _run_docker_command(
            "compose", "ps", "-q", "target-app", timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return _docker_lab_result(
            "DOCKER_COMPOSE_STATUS_FAILED",
            "Docker is available, but Compose target status could not be checked.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )
    if listing.returncode != 0:
        return _docker_lab_result(
            "DOCKER_COMPOSE_STATUS_FAILED",
            "Docker is available, but Compose target status could not be checked.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )

    container_id = listing.stdout.strip().splitlines()
    if not container_id:
        return _docker_lab_result(
            "TARGET_STOPPED",
            "Docker is ready. The target is stopped.",
            ok=True,
            engine_ok=True,
            engine_version=engine.stdout.strip(),
            target_state="stopped",
        )
    if len(container_id) != 1 or not re.fullmatch(r"[a-fA-F0-9]{12,64}", container_id[0]):
        return _docker_lab_result(
            "DOCKER_INVALID_CONTAINER_ID",
            "Docker returned an invalid target container ID.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )

    try:
        details = _run_docker_command(
            "inspect",
            "--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            container_id[0],
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return _docker_lab_result(
            "DOCKER_TARGET_CHECK_FAILED",
            "Docker target health could not be checked.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )
    if details.returncode != 0:
        return _docker_lab_result(
            "DOCKER_TARGET_CHECK_FAILED",
            "Docker target health could not be checked.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )

    state, separator, health = details.stdout.strip().partition(" ")
    valid_states = {"created", "dead", "exited", "paused", "removing", "restarting", "running"}
    if not separator or state not in valid_states:
        return _docker_lab_result(
            "DOCKER_TARGET_CHECK_FAILED",
            "Docker returned an invalid target health status.",
            engine_ok=True,
            engine_version=engine.stdout.strip(),
        )
    target_ready = state == "running" and health in {"healthy", "none"}
    if target_ready:
        message = "Docker and the target are ready."
    elif state == "running":
        message = "Docker is ready. The target is still starting or unhealthy."
    else:
        message = "Docker is ready. The target is stopped."
    return _docker_lab_result(
        (
            "TARGET_READY" if target_ready
            else "TARGET_STOPPED" if state in {"created", "dead", "exited"}
            else "DOCKER_TARGET_NOT_READY"
        ),
        message,
        ok=True,
        engine_ok=True,
        engine_version=engine.stdout.strip(),
        target_state=(
            "stopped" if state in {"created", "dead", "exited"} else state
        ),
        target_health=health or "unknown",
        target_ready=target_ready,
    )


def _runtime_target_is_healthy():
    connection = http.client.HTTPConnection("127.0.0.1", 3000, timeout=0.3)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        response.read(1024)
        return 200 <= response.status < 400
    except (http.client.HTTPException, OSError):
        return False
    finally:
        connection.close()


def _runtime_container_status(container):
    try:
        details = _run_docker_command(
            "inspect",
            "--format",
            '{{json .State}}|{{json (index .HostConfig.PortBindings "3000/tcp")}}',
            container,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    if details.returncode != 0:
        return "unavailable"
    try:
        state_json, bindings_json = details.stdout.strip().split("|", 1)
        state = json.loads(state_json)
        bindings = json.loads(bindings_json) or []
    except (ValueError, TypeError):
        return "unavailable"
    published_to_loopback = (
        type(bindings) is list
        and any(
            type(binding) is dict
            and binding.get("HostIp") == "127.0.0.1"
            and binding.get("HostPort") == "3000"
            for binding in bindings
        )
    )
    if not published_to_loopback:
        return None
    status = state.get("Status") if type(state) is dict else None
    if status == "running":
        health = state.get("Health")
        health_status = health.get("Status") if type(health) is dict else None
        if health_status == "healthy":
            return "healthy"
        if health_status in (None, "none") and _runtime_target_is_healthy():
            return "healthy"
        return "running"
    if status in {"created", "dead", "exited"}:
        return "stopped"
    return "unavailable"


def _runtime_docker_status():
    docker_result = _docker_lab_status()
    if not docker_result["engine_ok"]:
        return {
            "available": False,
            "target_app": "unavailable",
            "target_url": "http://127.0.0.1:3000",
            "engine_version": docker_result["engine_version"],
            "code": docker_result["code"],
            "message": docker_result["message"],
        }

    def result_for(target_state):
        messages = {
            "healthy": "Docker and the target are ready.",
            "running": "Docker is ready. The target is starting or unhealthy.",
            "stopped": "Docker is ready. The target is stopped.",
            "unavailable": "Docker target health could not be checked.",
        }
        codes = {
            "healthy": "TARGET_READY",
            "running": "DOCKER_TARGET_NOT_READY",
            "stopped": "TARGET_STOPPED",
            "unavailable": "DOCKER_TARGET_CHECK_FAILED",
        }
        return {
            "available": True,
            "target_app": target_state,
            "target_url": "http://127.0.0.1:3000",
            "engine_version": docker_result["engine_version"],
            "code": codes[target_state],
            "message": messages[target_state],
        }

    try:
        host_containers = _run_docker_command(
            "ps", "-a", "--filter", "name=sentinelgate-host-target",
            "--format", "{{.Names}}", timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        host_containers = None
    if host_containers is None or host_containers.returncode != 0:
        return {
            "available": True,
            "target_app": "unavailable",
            "target_url": "http://127.0.0.1:3000",
            "engine_version": docker_result["engine_version"],
            "code": "DOCKER_TARGET_CHECK_FAILED",
            "message": "Docker target health could not be checked.",
        }
    if "sentinelgate-host-target" in host_containers.stdout.splitlines():
        target_state = _runtime_container_status("sentinelgate-host-target")
        return result_for(target_state or "unavailable")

    try:
        compose_containers = _run_docker_command(
            "compose", "ps", "-a", "-q", "target-app", timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        compose_containers = None
    if compose_containers is None or compose_containers.returncode != 0:
        return {
            "available": True,
            "target_app": "unavailable",
            "target_url": "http://127.0.0.1:3000",
            "engine_version": docker_result["engine_version"],
            "code": "DOCKER_COMPOSE_STATUS_FAILED",
            "message": "Docker is available, but target status could not be checked.",
        }
    container_ids = compose_containers.stdout.strip().splitlines()
    if len(container_ids) == 1 and re.fullmatch(r"[a-fA-F0-9]{12,64}", container_ids[0]):
        target_state = _runtime_container_status(container_ids[0])
        if target_state is not None:
            return result_for(target_state)
    return result_for("stopped")


def _browser_target_profile(target_url):
    """Create an exact-origin, DNS-pinned profile for one read-only browser session."""
    if type(target_url) is not str or len(target_url) > 2048 or not target_url.isascii():
        raise ValueError("Invalid target URL")
    origin = TargetProfile._origin(target_url)
    if origin is None or any(ord(char) < 33 or ord(char) == 127 for char in target_url):
        raise ValueError("Invalid target URL")
    parsed = urlsplit(target_url)
    if ("?" in target_url or "#" in target_url or parsed.query or parsed.fragment
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("Target URLs cannot include credentials, query strings, or fragments")
    path = parsed.path or "/"
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path):
        raise ValueError("Target path contains unsupported characters")
    if any(part in {".", ".."} for part in path.split("/")):
        raise ValueError("Target path cannot contain dot segments")

    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if not 1 <= len(answers) <= 64:
                raise ValueError("Invalid DNS answer count")
            addresses = []
            for family, _, _, _, sockaddr in answers:
                if family not in (socket.AF_INET, socket.AF_INET6):
                    raise ValueError("Invalid DNS address family")
                address = ipaddress.ip_address(sockaddr[0])
                if (family == socket.AF_INET6 and sockaddr[3]) or getattr(address, "scope_id", None):
                    raise ValueError("Scoped target addresses are not supported")
                addresses.append(address)
        except (OSError, ValueError, TypeError, IndexError):
            raise ValueError("Target hostname could not be resolved safely") from None
    unique_addresses = sorted(set(addresses), key=lambda address: (address.version, int(address)))
    if not unique_addresses:
        raise ValueError("Target hostname did not resolve")
    blocked_ranges = (
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fe80::/10"),
    )
    if any(address.is_link_local or any(address in network for network in blocked_ranges)
           for address in unique_addresses):
        raise ValueError("Link-local and cloud metadata addresses are prohibited")
    ranges = frozenset(
        str(ipaddress.ip_network(
            f"{address}/{32 if address.version == 4 else 128}", strict=True
        ))
        for address in unique_addresses
    )
    target_id = "browser-" + hashlib.sha256(
        (origin + "\n" + "\n".join(sorted(ranges))).encode("ascii")
    ).hexdigest()[:24]
    profile = TargetProfile(
        target_id=target_id,
        base_url=origin,
        allowed_hosts=frozenset({host}),
        allowed_schemes=frozenset({parsed.scheme.lower()}),
        allowed_ports=frozenset({port}),
        allowed_methods=frozenset({"GET", "HEAD"}),
        authorized=True,
        allowed_origins=frozenset({origin}),
        scope_description="Operator-confirmed exact-origin browser session; read-only HEAD requests only.",
        allowed_ip_cidrs=ranges,
    )
    normalized_url = target_url if parsed.path else urlunsplit(
        (parsed.scheme, parsed.netloc, "/", "", "")
    )
    from sentinelgate.supervised import exact_request
    exact_request(profile, normalized_url)
    return profile, normalized_url


def _browser_supervisor_profile(target_url):
    """Create a pinned profile for an explicitly authorized interactive target."""
    profile, normalized_url = _browser_target_profile(target_url)
    profile = replace(
        profile,
        allowed_methods=frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}),
        max_payload_length=1024,
        scope_description="Operator-confirmed exact-origin authorized web assessment; active proposals require gate review.",
    )
    return profile, normalized_url


class _SupervisedScopeProvider(ILLMProvider):
    """Constrain browser-launched providers to supported supervised execution kinds."""

    def __init__(self, provider):
        self._provider = provider

    @property
    def last_prompt_truncated(self):
        return getattr(self._provider, "last_prompt_truncated", False) is True

    @property
    def last_prompt_diagnostics(self):
        return getattr(self._provider, "last_prompt_diagnostics", None)

    @property
    def handles_validation_retries(self):
        return getattr(self._provider, "handles_validation_retries", False) is True

    def model_identity(self):
        return self._provider.model_identity()

    def _checked(self, proposal):
        if proposal is not None and proposal.execution_kind not in {
            "http", "tool", "script", "proxy", "response"
        }:
            raise ValueError("Unsupported browser supervisor execution kind")
        return proposal

    def generate_proposal(self, context_evidence, rejection_history=None):
        return self._checked(
            self._provider.generate_proposal(context_evidence, rejection_history)
        )

    def generate_supervised_proposal(
        self, context_evidence, rejection_history=None, **kwargs
    ):
        return self._checked(
            self._provider.generate_supervised_proposal(
                context_evidence, rejection_history, **kwargs
            )
        )

    def generate_supervised_decision(
        self, context_evidence, rejection_history=None, **kwargs
    ):
        proposal, reason = self._provider.generate_supervised_decision(
            context_evidence, rejection_history, **kwargs
        )
        return self._checked(proposal), reason


_NON_CHAT_MODEL_MARKERS = (
    "whisper",
    "tts",
    "orpheus",
    "guard",
    "embed",
    "moderation",
    "rerank",
    "dall-e",
    "gpt-image",
    "transcribe",
    "realtime-translate",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect refused", headers, fp)


def _normalize_provider_models_url(kind, base_url):
    if kind == "groq":
        return "https://api.groq.com/openai/v1/models"
    if type(base_url) is not str or not base_url.strip() or len(base_url) > 2048:
        raise ValueError("A valid provider URL is required.")
    parsed = urlsplit(base_url.strip())
    if parsed.username or parsed.password:
        raise ValueError("Provider URL must not include embedded credentials.")
    if parsed.fragment or parsed.query:
        raise ValueError("Provider URL must not include query parameters or fragments.")
    hostname = (parsed.hostname or "").casefold().rstrip(".")
    if not hostname:
        raise ValueError("Provider URL must include a valid host.")
    scheme = parsed.scheme.casefold()
    is_loopback = hostname == "localhost"
    try:
        ip = ipaddress.ip_address(hostname)
        is_loopback = ip.is_loopback
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Provider URL host is not allowed.")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
    if hostname == "169.254.169.254":
        raise ValueError("Provider URL host is not allowed.")
    if scheme == "https":
        pass
    elif scheme == "http" and is_loopback:
        pass
    else:
        raise ValueError("Provider URL must use https:// (or http:// for loopback hosts only).")
    path = parsed.path.rstrip("/")
    if not path.endswith("/models"):
        path = f"{path}/models"
    return urlunsplit((scheme, parsed.netloc, path, "", ""))


def _parse_provider_models_payload(payload):
    if type(payload) is not dict or type(payload.get("data")) is not list:
        raise ValueError("Invalid models payload")
    items = []
    for item in payload["data"]:
        if not isinstance(item, dict):
            continue
        if item.get("active", True) is False:
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id.strip():
            continue
        model_id = model_id.strip()
        context_window = None
        for key in ("context_window", "context_length", "max_model_len"):
            val = item.get(key)
            if type(val) is int and val > 0:
                context_window = val
                break
        lowered = model_id.casefold()
        category = "other" if any(marker in lowered for marker in _NON_CHAT_MODEL_MARKERS) else "chat"
        items.append({
            "id": model_id,
            "context_window": context_window,
            "category": category,
        })
    items.sort(key=lambda m: (0 if m["category"] == "chat" else 1, m["id"].casefold()))
    return items


def _browser_provider_config(value):
    """Translate a browser selection into an in-memory trusted provider config."""
    if type(value) is not dict:
        raise ValueError("Invalid provider configuration")
    kind = value.get("kind")
    if kind not in {"ollama", "groq", "openai_compatible"}:
        raise ValueError("Unsupported provider kind")

    fields = {"kind", "model"}
    if kind in {"ollama", "openai_compatible"}:
        fields.add("base_url")
    if kind in {"groq", "openai_compatible"}:
        fields.add("api_key_env")
    fields.add("timeout_seconds")
    if set(value) - fields or not {"kind", "model"} <= set(value):
        raise ValueError("Invalid provider fields")
    model = value["model"]
    if (type(model) is not str or not model.strip() or len(model) > 256
            or any(ord(char) < 32 for char in model)):
        raise ValueError("Invalid model")
    is_loopback_url = False
    if isinstance(value.get("base_url"), str):
        try:
            _host = (urlsplit(value["base_url"].strip()).hostname or "").casefold().rstrip(".")
            is_loopback_url = _host == "localhost" or ipaddress.ip_address(_host).is_loopback
        except ValueError:
            is_loopback_url = False
    default_timeout = 90.0 if is_loopback_url else (30.0 if kind == "ollama" else 15.0)
    timeout = value.get("timeout_seconds", default_timeout)
    if (type(timeout) not in (int, float) or isinstance(timeout, bool)
            or not 0 < timeout <= 120):
        raise ValueError("Invalid provider timeout")

    if kind == "groq":
        api_key_env = value.get("api_key_env", "GROQ_API_KEY")
        if (type(api_key_env) is not str
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env)
                or api_key_env.casefold() in {
                    "sg_workspace_token", "sentinelgate_operator_token"
                }):
            raise ValueError("Invalid API key environment variable")
        return {
            "kind": "groq",
            "model": model.strip(),
            "credential_env": api_key_env,
            "timeout_seconds": float(timeout),
            "json_mode": True,
        }
    base_url = value.get("base_url")
    if type(base_url) is not str or not base_url.strip() or len(base_url) > 2048:
        raise ValueError("Provider endpoint is required")
    if kind == "ollama":
        return {
            "kind": "ollama",
            "model": model.strip(),
            "base_url": base_url.strip(),
            "timeout_seconds": float(timeout),
            "json_mode": True,
        }
    api_key_env = value.get("api_key_env")
    if api_key_env is not None and (
        type(api_key_env) is not str
        or not api_key_env.strip()
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", api_key_env)
        or api_key_env.casefold() in {
            "sg_workspace_token", "sentinelgate_operator_token"
        }
    ):
        raise ValueError("Invalid API key environment variable")
    config = {
        "kind": "api",
        "model": model.strip(),
        "base_url": base_url.strip(),
        "timeout_seconds": float(timeout),
        "json_mode": True,
    }
    if api_key_env:
        config["api_key_env"] = api_key_env
    return config


def _browser_provider_is_loopback(config):
    endpoint = config.get("base_url", "")
    try:
        hostname = (urlsplit(endpoint).hostname or "").casefold().rstrip(".")
        return hostname == "localhost" or ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _provider_prerequisite_context(value):
    if type(value) is not dict:
        raise ValueError("Invalid provider prerequisite context")
    if set(value) != {"provider_mode", "launcher"}:
        raise ValueError("Invalid provider prerequisite fields")
    mode = value["provider_mode"]
    if mode not in {"ollama", "local-compatible", "cloud"}:
        raise ValueError("Invalid provider mode")
    launcher = value["launcher"]
    if launcher is not None:
        if (
            type(launcher) is not dict
            or set(launcher) != {
                "executable_path", "model_path", "port", "context_size"
            }
            or type(launcher["executable_path"]) is not str
            or len(launcher["executable_path"]) > 4096
            or type(launcher["model_path"]) is not str
            or len(launcher["model_path"]) > 4096
            or type(launcher["port"]) is not int
            or not 1024 <= launcher["port"] <= 65535
            or type(launcher["context_size"]) is not int
            or not 2048 <= launcher["context_size"] <= 65536
        ):
            raise ValueError("Invalid managed local provider settings")
    return {"provider_mode": mode, "launcher": copy.deepcopy(launcher)}


def _provider_prerequisite_fingerprint(config, credential, context):
    credential_digest = (
        hashlib.sha256(credential.encode("utf-8")).hexdigest()
        if type(credential) is str and credential
        else None
    )
    value = {
        "config": config,
        "credential_digest": credential_digest,
        **context,
    }
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _persist_browser_provider_key(env_file, name, key):
    if env_file is None:
        return
    from io import StringIO
    from dotenv.parser import parse_stream

    path = Path(env_file)
    if path.is_symlink() or path.resolve(strict=True) != path or not path.is_file():
        raise OSError("Unsafe provider environment file")
    previous = path.read_bytes()
    if len(previous) > 65536:
        raise ValueError("Provider environment file exceeds limit")
    mappings = list(parse_stream(StringIO(previous.decode("utf-8-sig"))))
    if any(mapping.error for mapping in mappings):
        raise ValueError("Invalid provider environment file")
    content = "".join(
        mapping.original.string for mapping in mappings if mapping.key != name
    )
    if content and not content.endswith("\n"):
        content += "\n"
    escaped_key = key.replace("\\", "\\\\").replace("'", "\\'")
    content += f"{name}='{escaped_key}'\n"
    parsed = list(parse_stream(StringIO(content)))
    if any(mapping.error for mapping in parsed) or [
        mapping.value for mapping in parsed if mapping.key == name
    ] != [key]:
        raise ValueError("Provider credential did not validate")

    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".env.",
            suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            os.chmod(temporary, 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _remove_browser_provider_key(env_file, name):
    """Remove one explicitly selected credential from the configured env file."""
    if (
        type(name) is not str
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name) is None
    ):
        raise ValueError("Invalid credential environment variable")
    if env_file is None:
        os.environ.pop(name, None)
        return False
    from io import StringIO
    from dotenv.parser import parse_stream

    path = Path(env_file)
    if path.is_symlink() or not path.is_file() or path.resolve(strict=True) != path:
        raise OSError("Unsafe provider environment file")
    previous = path.read_bytes()
    if len(previous) > 65536:
        raise ValueError("Provider environment file exceeds limit")
    mappings = list(parse_stream(StringIO(previous.decode("utf-8-sig"))))
    if any(mapping.error for mapping in mappings):
        raise ValueError("Invalid provider environment file")
    retained = [
        mapping.original.string for mapping in mappings if mapping.key != name
    ]
    removed = len(retained) != len(mappings)
    if removed:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, prefix=".env.",
                suffix=".tmp", delete=False,
            ) as stream:
                temporary = Path(stream.name)
                os.chmod(temporary, 0o600)
                stream.write("".join(retained))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            temporary = None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    os.environ.pop(name, None)
    return removed


class _LocalProviderCredential(str):
    """Internal marker for a keyless loopback provider."""


def _is_local_provider_placeholder(credential):
    return type(credential) is _LocalProviderCredential


def _browser_provider_credential(
    config, submitted_key, broker, sensitive_values=(), *, persist_credentials=False
):
    if type(persist_credentials) is not bool:
        raise ValueError("persist_credentials must be a boolean")
    if submitted_key is not None and type(submitted_key) is not str:
        raise ValueError("Invalid provider credential")
    key = submitted_key.strip() if submitted_key else ""
    if (
        len(key) > 4096
        or any(ord(char) < 32 or ord(char) == 127 for char in key)
        or broker.token in key
        or any(key and key in value for value in sensitive_values)
    ):
        raise ValueError("Invalid provider credential")

    kind = config["kind"]
    if kind == "ollama":
        if key:
            raise ValueError("Ollama does not accept a browser credential")
        return None

    if key:
        name = config.get("credential_env", config.get("api_key_env"))
        if not name:
            name = "GROQ_API_KEY" if kind == "groq" else "LLM_API_KEY"
        if persist_credentials:
            _persist_browser_provider_key(broker.env_file, name, key)
        os.environ[name] = key
        return key

    if (
        kind in {"openai_compatible", "api"}
        and _browser_provider_is_loopback(config)
    ):
        return _LocalProviderCredential("local")

    references = [config.get("credential_env", config.get("api_key_env"))]
    if kind != "groq" and not references[0]:
        references.extend(("LLM_API_KEY", "OPENAI_API_KEY", "GROQ_API_KEY"))
    for reference in references:
        if reference:
            try:
                return _provider_key({"credential_env": reference}, broker.env_file)
            except ValueError:
                continue
    raise ValueError("Missing provider credential")


def _browser_provider_scope(target_profile, provider_config):
    """Keep the provider transport independent while allowing local Ollama on loopback."""
    endpoint = provider_config.get("base_url", "https://api.groq.com/openai/v1")
    provider_origin = TargetProfile._origin(endpoint)
    target_origin = TargetProfile._origin(target_profile.base_url)
    if provider_origin is None or target_origin is None or provider_origin == target_origin:
        raise ValueError("Provider and target must use different origins")
    provider_host = urlsplit(endpoint).hostname or ""
    target_host = urlsplit(target_profile.base_url).hostname or ""
    try:
        both_loopback = (
            (provider_host == "localhost" or ipaddress.ip_address(provider_host).is_loopback)
            and (target_host == "localhost" or ipaddress.ip_address(target_host).is_loopback)
        )
    except ValueError:
        both_loopback = provider_host == target_host == "localhost"
    if provider_host.casefold() == target_host.casefold() and not both_loopback:
        raise ValueError("Provider and target hostnames must be separate")
    return TargetProfile(
        target_id="provider-transport",
        base_url="https://provider-scope.invalid",
        allowed_hosts=frozenset({"provider-scope.invalid"}),
        allowed_schemes=frozenset({"https"}),
        allowed_ports=frozenset({443}),
        allowed_methods=frozenset({"GET"}),
        authorized=True,
        allowed_origins=frozenset({"https://provider-scope.invalid"}),
        allowed_ip_cidrs=frozenset({"192.0.2.1/32"}),
    )


def mount_supervisor_dashboard(app, supervisor, *, guard=None):
    """Mount the live supervisor API and dashboard on any FastAPI app."""
    if not isinstance(supervisor, SupervisorSession):
        raise ValueError("Expected a SupervisorSession")

    def local_guard(request):
        if guard is not None:
            guard(request)
        elif supervisor.decision_callback or supervisor.persistence_callback:
            raise HTTPException(403, detail={"code": "SUPERVISOR_GUARD_REQUIRED"})

    mount_supervisor_api(app, supervisor, local_guard)

    @app.get("/supervisor", response_class=HTMLResponse)
    @app.get("/supervised", response_class=HTMLResponse)
    def supervisor_ui():
        return _supervisor_ui_response()

    return supervisor


def mount_supervised_workspace(app, broker, guard, *, supervisor=None):
    if not callable(guard):
        raise ValueError("Workspace guard required")
    lock = broker.lock
    run = None
    provider = None
    from sentinelgate.common import OrderedLock, WORKSPACE
    supervisor_lock = OrderedLock(WORKSPACE)
    idle_runtime = {
        "started": False,
        "status": "idle",
        "turns": [],
        "policy_mode": None,
        "target_id": None,
        "resolved_ip": [],
        "allowed_cidr": [],
        "tools": [],
        "error": None,
        "failure_reason": None,
        "run_id": None,
        "observation_count": 0,
        "initial_observation": None,
    }
    supervisor_runtime = copy.deepcopy(idle_runtime)
    supervisor_runner = None
    supervisor_repository = None
    supervisor_profile = None
    supervisor_http_client = None
    supervisor_provider = None
    supervisor_auth_vault = None
    supervisor_tool_registry = None
    supervisor_thread = None
    closing = threading.Event()
    supervisor_run_dir = None
    from sentinelgate.archive_service import persist_supervisor_archive, recover_workspace
    recovery_errors = recover_workspace(getattr(broker, "root", None))
    supervisor_archive_metadata = None
    supervisor_archive_dirty: bool = False

    def save_archive_metadata():
        nonlocal supervisor_archive_dirty
        with supervisor_lock:
            supervisor_archive_dirty = True
            if supervisor_repository is not None:
                accounting = supervisor_repository.get_session_accounting()
                supervisor_archive_metadata["accounting"] = accounting
                if "persisted_observations" in accounting:
                    supervisor_archive_metadata["observation_count"] = accounting["persisted_observations"]
            flush_archive_metadata()

    def flush_archive_metadata():
        nonlocal supervisor_archive_dirty
        if supervisor_archive_dirty and supervisor_archive_metadata is not None:
            if persist_supervisor_archive(supervisor_run_dir, supervisor_archive_metadata) == "PERSISTED":
                supervisor_archive_dirty = False

    supervisor_worker = None
    invalid_archive_metadata_logged = set()
    origin = f"http://127.0.0.1:{broker.port}"
    logout_shutdown = _LogoutShutdownCoordinator()
    app.state.workspace_logout_shutdown = logout_shutdown

    from sentinelgate.workspace_auth import valid_workspace_origin, workspace_guard
    guard_change = workspace_guard(guard, origin, required=True)
    guard = workspace_guard(guard, origin)

    llm_lock = threading.RLock()
    managed_llm_process = None
    managed_docker_container_id = None
    managed_llm_info = {
        "status": "stopped",
        "pid": None,
        "port": None,
        "model_path": None,
        "model": None,
        "served_model_id": None,
        "endpoint_url": None,
        "error": None,
    }
    target_verification = None
    provider_verification = None
    llm_atexit_registered = False
    docker_atexit_registered = False
    supervisor = supervisor or getattr(broker, "supervisor_session", None)
    if supervisor is None:
        supervisor = SupervisorSession()
    if not isinstance(supervisor, SupervisorSession):
        raise ValueError("Expected a SupervisorSession")
    broker.supervisor_session = supervisor

    def managed_llm_snapshot():
        with llm_lock:
            process = managed_llm_process
            result = dict(managed_llm_info)
        if process is None:
            for port in (1235, 11434):
                for path in ("/v1/models", "/api/tags", "/health"):
                    connection = http.client.HTTPConnection(
                        "127.0.0.1", port, timeout=0.2
                    )
                    try:
                        connection.request("GET", path)
                        response = connection.getresponse()
                        if response.status != 200:
                            continue
                        body = response.read(65536)
                        data = json.loads(body) if path != "/health" else {}
                        models = (
                            data.get("data", [])
                            if type(data) is dict and path == "/v1/models"
                            else data.get("models", [])
                            if type(data) is dict and path == "/api/tags"
                            else []
                        )
                        served_model_id = next(
                            (
                                item["id"]
                                for item in models
                                if path == "/v1/models"
                                and type(item) is dict
                                and type(item.get("id")) is str
                                and item["id"]
                            ),
                            None,
                        )
                        model = next(
                            (
                                item.get("id", item.get("name"))
                                for item in models
                                if type(item) is dict
                                and type(item.get("id", item.get("name"))) is str
                                and item.get("id", item.get("name"))
                            ),
                            "local-model",
                        )
                        return {
                            "status": "ready",
                            "pid": None,
                            "port": port,
                            "model_path": None,
                            "model": model,
                            "served_model_id": served_model_id,
                            "endpoint_url": f"http://127.0.0.1:{port}/v1",
                            "error": None,
                        }
                    except (
                        http.client.HTTPException,
                        OSError,
                        ValueError,
                        TypeError,
                    ):
                        continue
                    finally:
                        connection.close()
            return result
        if process is not None:
            exit_code = process.poll()
            if exit_code is not None:
                result["status"] = "error"
                result["error"] = f"llama-server exited with code {exit_code}."
            else:
                connection = http.client.HTTPConnection(
                    "127.0.0.1", result["port"], timeout=0.2
                )
                try:
                    connection.request("GET", "/v1/models")
                    response = connection.getresponse()
                    data = json.loads(response.read(65536)) if response.status == 200 else {}
                    models = data.get("data", []) if type(data) is dict else []
                    served_model_id = next(
                        (
                            item["id"]
                            for item in models
                            if type(item) is dict
                            and type(item.get("id")) is str
                            and item["id"]
                        ),
                        None,
                    )
                    result["served_model_id"] = served_model_id
                    if served_model_id == result["model"]:
                        result["status"] = "ready"
                    else:
                        result["status"] = "starting"
                except (http.client.HTTPException, OSError, ValueError, TypeError):
                    result["status"] = "starting"
                finally:
                    connection.close()
        return result

    def runtime_snapshot():
        docker_result = _runtime_docker_status()
        paths = discover_local_llm_paths()
        return {
            "docker": {
                "available": docker_result["available"],
                "target_app": docker_result["target_app"],
                "target_url": docker_result["target_url"],
                "engine_version": docker_result["engine_version"],
                "code": docker_result["code"],
                "message": docker_result["message"],
            },
            "llama_server_executables": paths["binaries"],
            "models": paths["models"],
            "discovered_binaries": paths["binaries"],
            "discovered_models": paths["models"],
            "default_binary": paths["default_binary"],
            "default_model": paths["default_model"],
            "llm_server": managed_llm_snapshot(),
        }

    def runtime_guard(request):
        guard(request)
        tokens = (
            request.headers.getlist("x-sg-operator-token")
            + request.headers.getlist("x-sg-connected-token")
        )
        supplied = tokens[0] if len(tokens) == 1 else ""
        header_authenticated = (
            supplied.isascii()
            and hmac.compare_digest(supplied, broker.token)
        )
        cookie_authenticated = (
            getattr(request.state, "workspace_session_authenticated", False)
            is True
        )
        if (
            not (header_authenticated or cookie_authenticated)
            or request.headers.getlist("host") != [f"127.0.0.1:{broker.port}"]
            or not valid_workspace_origin(request.headers, origin)
        ):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})

    def stop_managed_llm():
        nonlocal managed_llm_process, llm_atexit_registered
        try:
            with llm_lock:
                process = managed_llm_process
                if process is None:
                    return
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                managed_llm_process = None
                managed_llm_info.update({
                    "status": "stopped",
                    "pid": None,
                    "port": None,
                    "model_path": None,
                    "model": None,
                    "served_model_id": None,
                    "endpoint_url": None,
                    "error": None,
                })
        finally:
            atexit.unregister(stop_managed_llm_at_exit)
            llm_atexit_registered = False

    def stop_managed_llm_at_exit():
        try:
            stop_managed_llm()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            _LOGGER.warning(
                "Managed local model cleanup failed at exit (%s)",
                type(exc).__name__,
            )

    def stop_managed_docker_target():
        nonlocal managed_docker_container_id
        container_id = managed_docker_container_id
        if container_id is None:
            return
        process = subprocess.run(
            ["docker", "rm", "-f", container_id],
            cwd=_REPOSITORY_ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            shell=False,
        )
        if process.returncode != 0:
            diagnostic = (process.stderr or process.stdout or "").strip()
            if "no such container" in diagnostic.casefold() or "no such object" in diagnostic.casefold():
                managed_docker_container_id = None
                return
            raise RuntimeError("Could not stop the managed Docker target")
        managed_docker_container_id = None

    def stop_managed_docker_at_exit():
        try:
            stop_managed_docker_target()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            _LOGGER.warning(
                "Could not stop managed Docker target during shutdown: %s", type(exc).__name__
            )

    def close_supervisor_resources():
        nonlocal supervisor_http_client, supervisor_provider
        for resource in (supervisor_http_client, supervisor_provider):
            close = getattr(getattr(resource, "_session", None), "close", None)
            if not callable(close):
                close = getattr(
                    getattr(resource, "client", None), "close", None
                )
            if callable(close):
                try:
                    close()
                except Exception as exc:
                    _LOGGER.error("Supervisor client cleanup failed (%s)", type(exc).__name__)
        supervisor_http_client = None
        supervisor_provider = None

    atexit.register(close_supervisor_resources)

    def reset_supervisor_session():
        nonlocal supervisor
        nonlocal supervisor_runner, supervisor_repository, supervisor_profile
        nonlocal supervisor_thread, supervisor_worker
        nonlocal supervisor_auth_vault, supervisor_tool_registry
        nonlocal supervisor_run_dir, supervisor_archive_metadata
        close_supervisor_resources()
        supervisor = SupervisorSession()
        broker.supervisor_session = supervisor
        supervisor_runner = None
        supervisor_repository = None
        supervisor_profile = None
        if supervisor_auth_vault is not None:
            supervisor_auth_vault.invalidate()
        supervisor_auth_vault = None
        supervisor_tool_registry = None
        supervisor_thread = None
        supervisor_worker = None
        supervisor_run_dir = None
        supervisor_archive_metadata = None
        supervisor_runtime.clear()
        supervisor_runtime.update(copy.deepcopy(idle_runtime))

    def supervisor_snapshot_extra():
        return capture_snapshot(include_base=False)[1]

    def capture_snapshot(include_base=True):
        # Pin the supervisor and all journal projections before doing report I/O.
        with (supervisor_lock,
              getattr(supervisor_runner, "_continuation_lock", nullcontext()),
              supervisor.lock,
              supervisor_repository.snapshot_lock() if supervisor_repository else nullcontext()):
            source_session = supervisor
            base = supervisor.snapshot()
            folder = supervisor_run_dir
            running = bool(supervisor_thread and supervisor_thread.is_alive())
            ready = supervisor_thread is not None and not running and supervisor_profile is not None
            runtime = copy.deepcopy(supervisor_runtime)
            if supervisor_profile is not None:
                target_origin = urlsplit(supervisor_profile.base_url)
                runtime["pinned_port"] = target_origin.port or (
                    443 if target_origin.scheme == "https" else 80
                )
            runtime["context"] = _dashboard_context(
                supervisor_runner, getattr(supervisor_runner, "llm_provider", None)
            )
            llm_inputs = {}
            inspector_evidence = {}
            inspector_secrets = ()
            if supervisor_runner is not None:
                llm_inputs = copy.deepcopy(getattr(supervisor_runner, "llm_inputs", {}))
                runtime["last_llm_input"] = copy.deepcopy(
                    getattr(supervisor_runner, "last_llm_input", None)
                )
                if supervisor_repository is not None:
                    inspector_secrets = supervisor_repository._secret_values()
                    inspector_evidence = {
                        record.evidence_id: record
                        for record in supervisor_repository.get_evidence_records(
                            target_id=supervisor_profile.target_id
                        )
                    }
                runtime["status"] = supervisor_runner.status
                runtime["turns"] = copy.deepcopy(supervisor_runner.turns)
                action_types = {}
                for event in base["history"]:
                    proposal = event.get("proposal") or event.get("proposal_metadata") or {}
                    action_type = proposal.get("action_type")
                    if action_type not in {value.value for value in ActionType}:
                        continue
                    for key in (event.get("action_id"), event.get("proposal_id")):
                        if isinstance(key, str) and key:
                            action_types[key] = action_type
                for turn in runtime["turns"]:
                    action_type = action_types.get(turn.get("proposal_id"))
                    if action_type:
                        turn["action_type"] = action_type
                runtime["max_turns"] = getattr(
                    supervisor_runner, "max_turns", 0
                )
                runtime["steps_completed"] = getattr(
                    supervisor_runner, "steps_completed", len(runtime["turns"])
                )
                runtime["operator_focus"] = getattr(
                    supervisor_runner, "operator_focus", ""
                )
                runtime["initial_observation"] = copy.deepcopy(
                    getattr(supervisor_runner, "initial_observation", None)
                )
            outcome = next(
                (
                    event for event in reversed(base["history"])
                    if event.get("event") == "EXECUTION_OUTCOME"
                ),
                None,
            )
            runtime["stop_reason"] = (
                outcome.get("termination_reason") if outcome is not None else None
            )
            if (
                supervisor_thread is not None
                and supervisor_thread.is_alive()
                and runtime["status"] not in {"starting", "running"}
            ):
                runtime["status"] = "running"
            runtime["turn_count"] = len(runtime["turns"])
            accounting = (
                supervisor_repository.get_session_accounting()
                if supervisor_repository is not None else {}
            )
            runtime["accounting"] = accounting
            runtime["journal_revision"] = accounting.get("revision")
            runtime["publication_error"] = getattr(supervisor_runner, "publication_error", None)
            if supervisor_repository is not None:
                runtime.update(supervisor_repository.review_projection())
                runtime["session_id"] = supervisor_repository.session_id
            else:
                runtime.update(ReviewProjection().project([]))
            if supervisor.state == "PAUSED":
                runtime["suspension"] = next((row for row in reversed(base["history"])
                                              if row["event"] == "PAUSE"), None)
            runtime["observation_count"] = accounting.get(
                "persisted_observations",
                _supervised_observation_count(
                    runtime["initial_observation"], runtime["turns"]
                ),
            )
            verified_evidence_ids = set()
            candidate_signals = []
            if supervisor_repository is not None:
                with supervisor_repository.snapshot_lock():
                    evaluations = supervisor_repository.get_control_evaluations()
                    reviewed = supervisor_repository.reviewed_findings(evaluations)
                    for finding in reviewed:
                        verified_evidence_ids.update(finding["evidence_ids"])
                    candidate_signals = supervisor_repository.candidate_signals(
                        reviewed, supervisor_profile.target_id if supervisor_profile else None)

            available = bool(runtime["started"] and ready and supervisor_repository is not None and folder)
            runtime["session_state"] = _supervisor_session_state(
                runtime["status"], running=running,
                awaiting_approval=base["state"] == "AWAITING_APPROVAL", paused=base["state"] == "PAUSED",
            )
            runtime["stage_readiness"]["allowed_next_stages"] = (
                runtime["stage_readiness"]["allowed_next_stages"] if ready else []
            )
        runtime["report_available"] = bool(available and (folder / "sentinelgate-wstg-report.json").is_file())
        saved = {}
        report_unavailable = False
        if runtime["report_available"]:
            try:
                saved = load_assessment_report_snapshot(
                    folder / "sentinelgate-wstg-report.json"
                )
                if saved.get("report_revision_id"):
                    source = saved.get("source_revision", saved["progress_accounting"]["revision"])
                    runtime["published_revision"] = source
                    if (
                        source == accounting.get(
                            "archived_source_revision", accounting.get("revision")
                        )
                    ):
                        for field in ("assessment_completeness", "termination_reason",
                                      "termination_explanation", "report_revision_id", "provider_model_metadata"):
                            runtime[field] = saved.get(field)
                        if not running:
                            runtime["session_state"] = saved["lifecycle"]
                    runtime["stop_reason"] = saved.get("termination_reason")
            except (OSError, ValueError):
                runtime["report_available"] = False
                report_unavailable = True
        receipt = None
        if runtime["publication_error"]:
            receipt = {
                "event": "REPORT_PUBLICATION_FAILED",
                "source_revision": accounting.get("revision"),
                "error": runtime["publication_error"],
            }
        runtime.update(publication_status(
            saved, accounting, report_unavailable, receipt,
            session_state=runtime["session_state"],
            editable=runtime["current_stage"] != AssessmentStage.SIGNED_OFF_AND_ARCHIVED.value,
        ))
        if runtime["report_available"]:
            try:
                runtime["audit_report_dir"] = str(audit_report_dir(folder))
            except (OSError, ValueError):
                _LOGGER.warning("Unsafe or inaccessible supervisor report mirror")
        runtime["stage_readiness"]["can_archive"] = (
            runtime["stage_readiness"]["can_archive"]
            and runtime["publication_status"] == "PUBLISHED"
            and saved.get("session_id") == runtime["session_id"]
            and saved.get("review_state") == "SIGNED_OFF"
            and saved.get("review_digest") == runtime["review_digest"]
        )
        activity = _turn_inspector_activity(
            runtime["turns"], llm_inputs, base["history"], inspector_evidence, inspector_secrets
        )
        return source_session, {
            **(base if include_base else {}),
            "provider_compatibility": provider_compatibility_metadata(),
            **{key: runtime[key] for key in ("current_stage", "allowed_action_types",
                                              "stage_history", "stage_readiness")},
            "runner": runtime,
            "runner_status": runtime["status"],
            "turn_count": runtime["turn_count"],
            "report_available": runtime["report_available"],
            "resolved_ip": list(runtime["resolved_ip"]),
            "allowed_cidr": list(runtime["allowed_cidr"]),
            "tools": copy.deepcopy(runtime["tools"]),
            "verified_evidence_ids": sorted(verified_evidence_ids),
            "candidate_signals": candidate_signals,
            "activity": activity,
        }

    mount_supervisor_api(
        app, lambda: supervisor, guard, snapshot_capture=capture_snapshot
    )

    @app.get("/supervisor", response_class=HTMLResponse)
    @app.get("/supervised", response_class=HTMLResponse)
    def supervisor_ui():
        return _supervisor_ui_response()

    @app.post("/api/v1/supervisor/auth/login")
    def workspace_login(request: Request, body: object = Body(...)):
        if (request.headers.getlist("host") != [f"127.0.0.1:{broker.port}"]
                or not valid_workspace_origin(request.headers, origin, required="sec-fetch-site" in request.headers)):
            raise HTTPException(403, detail="Workspace login must come from this local browser.")
        submitted = body.get("token") if type(body) is dict else None
        active_token = getattr(broker, "token", None)
        if (type(submitted) is not str or not submitted.isascii()
                or type(active_token) is not str
                or not hmac.compare_digest(submitted, active_token)):
            return JSONResponse(
                {"detail": "Invalid workspace token. Check the token printed in the terminal or copied to your clipboard."},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )
        response = JSONResponse(
            {"authenticated": True},
            headers={"Cache-Control": "no-store"},
        )
        session_manager = getattr(app.state, "workspace_session_manager", None)
        if session_manager is not None:
            logout_shutdown.login()
            issued = session_manager.issue()
            response.set_cookie(
                session_manager.cookie_name,
                issued,
                httponly=True,
                samesite="strict",
                path="/",
                max_age=session_manager.ttl_seconds,
            )
        return response

    @app.post("/api/v1/supervisor/auth/logout")
    def workspace_logout(request: Request):
        session_manager = getattr(app.state, "workspace_session_manager", None)
        exit_token = logout_shutdown.logout()
        response = JSONResponse(
            {"authenticated": False, **(
                {"exit_token": exit_token} if exit_token is not None else {}
            )},
            headers={"Cache-Control": "no-store"},
        )
        if session_manager is not None:
            session_manager.revoke(
                request.cookies.get(session_manager.cookie_name)
            )
            response.delete_cookie(
                session_manager.cookie_name,
                path="/",
                httponly=True,
                samesite="strict",
            )
        return response

    @app.post("/api/v1/supervisor/client-heartbeat")
    def workspace_client_heartbeat(request: Request, body: object = Body(...)):
        guard(request)
        if (
            type(body) is not dict
            or set(body) != {"client_id", "logged_out"}
            or type(body["client_id"]) is not str
            or not body["client_id"].isascii()
            or not 1 <= len(body["client_id"]) <= 128
            or type(body["logged_out"]) is not bool
        ):
            raise HTTPException(400, detail={"code": "INVALID_CLIENT_HEARTBEAT"})
        session_manager = getattr(app.state, "workspace_session_manager", None)
        cookie = request.cookies.get(
            session_manager.cookie_name
        ) if session_manager is not None else None
        expires_at = (
            session_manager.expires_at(cookie)
            if session_manager is not None else None
        )
        if expires_at is not None:
            logout_shutdown.heartbeat()
        return JSONResponse(
            {
                "enabled": logout_shutdown.enabled,
                "session_expires_at": expires_at,
                "session_ttl_seconds": (
                    session_manager.ttl_seconds
                    if session_manager is not None else None
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/client-disconnect")
    def workspace_client_disconnect(request: Request, body: object = Body(...)):
        if (
            request.headers.getlist("host") != [f"127.0.0.1:{broker.port}"]
            or not valid_workspace_origin(request.headers, origin, required=True)
            or type(body) is not dict
            or set(body) != {"client_id", "logged_out", "exit_token"}
            or type(body["client_id"]) is not str
            or not body["client_id"].isascii()
            or not 1 <= len(body["client_id"]) <= 128
            or body["logged_out"] is not True
            or type(body.get("exit_token")) is not str
        ):
            raise HTTPException(
                403, detail={"code": "CLIENT_DISCONNECT_REJECTED"}
            )
        server_shutdown = getattr(request.state, "shutdown_desktop_server", None)

        def close_after_logout():
            shutdown()
            callback = (
                getattr(app.state, "workspace_shutdown_callback", None)
                or server_shutdown
            )
            if callback is not None:
                result = callback()
                if inspect.isawaitable(result):
                    return result

        if not logout_shutdown.disconnect(
            body["exit_token"], close_after_logout
        ):
            raise HTTPException(
                403, detail={"code": "CLIENT_DISCONNECT_REJECTED"}
            )
        return JSONResponse(
            {"accepted": True, "grace_seconds": logout_shutdown.grace_seconds},
            headers={"Cache-Control": "no-store"},
        )

    @app.delete("/api/v1/supervisor/provider-credentials")
    def remove_provider_credential(
        request: Request, body: object = Body(...)
    ):
        guard_change(request)
        if type(body) is not dict or set(body) != {"credential_env"}:
            raise HTTPException(
                400, detail={"code": "INVALID_CREDENTIAL_REMOVAL"}
            )
        try:
            removed = _remove_browser_provider_key(
                getattr(broker, "env_file", None), body["credential_env"]
            )
        except (OSError, ValueError, TypeError, UnicodeError):
            raise HTTPException(
                400, detail={"code": "INVALID_CREDENTIAL_REMOVAL"}
            ) from None
        return JSONResponse(
            {"removed": removed}, headers={"Cache-Control": "no-store"}
        )

    @app.get("/api/v1/runtime/status")
    def runtime_status(request: Request):
        runtime_guard(request)
        return JSONResponse(runtime_snapshot(), headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/runtime/browse-file")
    async def runtime_browse_file(request: Request, body: object = Body(...)):
        runtime_guard(request)
        if (type(body) is not dict or set(body) != {"kind"}
                or body["kind"] not in ("binary", "model")):
            raise HTTPException(400, detail={"code": "INVALID_LOCAL_LLM_REQUEST"})
        kind = body["kind"]
        path = await browse_local_file(kind)
        return JSONResponse(
            {"path": path, "cancelled": not bool(path)},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/runtime/cleanup")
    def runtime_cleanup(request: Request, body: object = Body(...)):
        supplied = runtime_cleanup_token(body)
        active_token = getattr(broker, "token", None)
        if (
            type(supplied) is not str
            or not supplied.isascii()
            or type(active_token) is not str
            or not hmac.compare_digest(supplied, active_token)
            or request.headers.getlist("host") != [f"127.0.0.1:{broker.port}"]
            or not valid_workspace_origin(request.headers, origin, required=True)
        ):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        with supervisor_lock:
            if supervisor_runtime["status"] == "starting":
                raise HTTPException(
                    409, detail={"code": "SESSION_START_IN_PROGRESS"}
                )

        errors = []
        try:
            stop_managed_llm()
        except (OSError, subprocess.TimeoutExpired) as exc:
            _LOGGER.warning("Could not stop managed llama-server: %s", type(exc).__name__)
            errors.append("llm_server")
        try:
            stop_managed_docker_target()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            _LOGGER.warning("Could not stop managed Docker target: %s", type(exc).__name__)
            errors.append("docker_target")
        if errors:
            return JSONResponse(
                {"ok": False, "failed_resources": errors},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        shutdown = getattr(request.state, "shutdown_desktop_server", None)
        return JSONResponse(
            {"ok": True},
            headers={"Cache-Control": "no-store"},
            background=(
                BackgroundTask(shutdown)
                if body.get("shutdown_server") is True and shutdown is not None
                else None
            ),
        )

    @app.post("/api/v1/runtime/docker")
    def runtime_docker(request: Request, body: object = Body(...)):
        nonlocal managed_docker_container_id, docker_atexit_registered
        runtime_guard(request)
        if not valid_workspace_origin(request.headers, origin, required=True):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        if type(body) is not dict or set(body) != {"action"}:
            raise HTTPException(400, detail={"code": "INVALID_DOCKER_ACTION"})
        action = body["action"]
        if type(action) is not str or action not in {"start", "stop"}:
            raise HTTPException(400, detail={"code": "INVALID_DOCKER_ACTION"})
        commands = []
        if action == "start":
            commands.append(["docker", "compose", "stop", "target-app"])
        commands.append([
            "docker", "ps", "-a", "--filter",
            "name=sentinelgate-host-target", "--format", "{{.Names}} {{.State}}",
        ])
        try:
            for command in commands:
                process = subprocess.run(
                    command,
                    cwd=_REPOSITORY_ROOT,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                    shell=False,
                )
                if process.returncode != 0:
                    break
                if command[1:3] == ["ps", "-a"]:
                    container_found = any(
                        line.split(maxsplit=1)[0] == "sentinelgate-host-target"
                        for line in process.stdout.splitlines()
                        if line.strip()
                    )
                    if container_found:
                        remove = subprocess.run(
                            ["docker", "rm", "-f", "sentinelgate-host-target"],
                            cwd=_REPOSITORY_ROOT,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            timeout=60,
                            check=False,
                            shell=False,
                        )
                        if remove.returncode != 0:
                            process = remove
                            break
                        managed_docker_container_id = None
                if action == "start" and command[1:3] == ["ps", "-a"]:
                    process = subprocess.run(
                        [
                            "docker", "run", "-d", "--name", "sentinelgate-host-target",
                            "-p", "127.0.0.1:3000:3000", "--cap-drop", "ALL",
                            "--security-opt", "no-new-privileges:true",
                            "bkimminich/juice-shop@sha256:877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809",
                        ],
                        cwd=_REPOSITORY_ROOT,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=300,
                        check=False,
                        shell=False,
                    )
                    if process.returncode != 0:
                        break
                    container_id = (process.stdout or "").strip()
                    if not re.fullmatch(r"[0-9a-f]{12,64}", container_id, re.IGNORECASE):
                        remove = subprocess.run(
                            ["docker", "rm", "-f", "sentinelgate-host-target"],
                            cwd=_REPOSITORY_ROOT,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            timeout=60,
                            check=False,
                            shell=False,
                        )
                        process = subprocess.CompletedProcess(
                            ["docker", "run"],
                            1,
                            "",
                            "Docker did not return a valid managed container ID."
                            if remove.returncode == 0
                            else (remove.stderr or "Could not clean up the new target."),
                        )
                        break
                    managed_docker_container_id = container_id
                    if not docker_atexit_registered:
                        atexit.register(stop_managed_docker_at_exit)
                        docker_atexit_registered = True
                elif action == "stop" and command[1:3] == ["ps", "-a"]:
                    process = subprocess.run(
                        ["docker", "compose", "stop", "target-app"],
                        cwd=_REPOSITORY_ROOT,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                        shell=False,
                    )
                    if process.returncode != 0:
                        break
            if action == "stop" and process.returncode == 0:
                managed_docker_container_id = None
        except FileNotFoundError:
            result = runtime_snapshot()
            result["docker"].update({
                "ok": False,
                "error": "Docker CLI was not found. Install Docker Desktop and try again.",
                "diagnostic": "Docker executable is unavailable.",
            })
            return JSONResponse(result, status_code=503, headers={"Cache-Control": "no-store"})
        except subprocess.TimeoutExpired as exc:
            result = runtime_snapshot()
            result["docker"].update({
                "ok": False,
                "error": "The Docker operation timed out.",
                "diagnostic": type(exc).__name__,
            })
            return JSONResponse(result, status_code=504, headers={"Cache-Control": "no-store"})
        except OSError as exc:
            result = runtime_snapshot()
            result["docker"].update({
                "ok": False,
                "error": "Docker Desktop could not run the requested operation.",
                "diagnostic": type(exc).__name__,
            })
            return JSONResponse(result, status_code=503, headers={"Cache-Control": "no-store"})

        result = runtime_snapshot()
        diagnostic = "Cannot connect to the Docker engine." if not result["docker"]["available"] else ""
        if process.returncode != 0:
            docker_unavailable = not result["docker"]["available"]
            result["docker"].update({
                "ok": False,
                "error": (
                    "Docker Desktop is not running or its engine is unavailable."
                    if docker_unavailable
                    else (
                        "The local target could not be started."
                        if action == "start"
                        else "The local target could not be stopped."
                    )
                ),
                "diagnostic": diagnostic or result["docker"]["message"],
            })
            return JSONResponse(result, status_code=503, headers={"Cache-Control": "no-store"})
        result["docker"].update({"ok": True, "action": action, "diagnostic": diagnostic})
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/runtime/llm/start")
    def runtime_llm_start(request: Request, body: object = Body(...)):
        nonlocal managed_llm_process, llm_atexit_registered
        runtime_guard(request)
        if not valid_workspace_origin(request.headers, origin, required=True):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        if type(body) is not dict or set(body) - {
            "executable_path", "model_path", "port", "context_size", "gpu_layers",
            "disable_thinking",
        } or not {"executable_path", "model_path"}.issubset(body):
            raise HTTPException(400, detail={"code": "INVALID_LOCAL_LLM_REQUEST"})
        executable_path = body["executable_path"]
        model_path = body["model_path"]
        port = body.get("port", 1235)
        context_size = body.get("context_size", 20480)
        gpu_layers = body.get("gpu_layers", 99)
        disable_thinking = body.get("disable_thinking", True)
        if type(disable_thinking) is not bool:
            raise HTTPException(400, detail={"code": "INVALID_LOCAL_LLM_REQUEST"})
        if (
            type(executable_path) is not str
            or not executable_path
            or len(executable_path) > 4096
            or type(model_path) is not str
            or not model_path
            or len(model_path) > 4096
            or type(port) is not int
            or not 1024 <= port <= 65535
            or type(context_size) is not int
            or not 2048 <= context_size <= 65536
            or type(gpu_layers) is not int
            or not 0 <= gpu_layers <= 999
        ):
            raise HTTPException(400, detail={"code": "INVALID_LOCAL_LLM_REQUEST"})
        try:
            executable = Path(executable_path).resolve(strict=True)
            model = Path(model_path).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(400, detail={"code": "INVALID_LOCAL_LLM_PATH"}) from None
        if (
            not executable.is_file()
            or not executable.stem.casefold().startswith("llama-server")
            or not _is_local_llm_executable(executable)
        ):
            raise HTTPException(400, detail={"code": "INVALID_LLAMA_SERVER_EXECUTABLE"})
        if not model.is_file() or model.suffix.casefold() != ".gguf":
            raise HTTPException(400, detail={"code": "INVALID_GGUF_MODEL"})
        with llm_lock:
            if managed_llm_process is not None and managed_llm_process.poll() is None:
                raise HTTPException(409, detail={"code": "LOCAL_LLM_ALREADY_RUNNING"})
            alias = model.stem
            command = [
                str(executable),
                "-m", str(model),
                "--alias", alias,
                "--host", "127.0.0.1",
                "--port", str(port),
                "-ngl", str(gpu_layers),
                "-c", str(context_size),
                "-np", "1",
                "-fa", "on",
                "-ctk", "q8_0",
                "-ctv", "q8_0",
                "--temp", "0.2",
            ]
            if disable_thinking:
                try:
                    help_proc = subprocess.run(
                        [str(executable), "--help"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        shell=False,
                    )
                    help_text = (help_proc.stdout or "") + "\n" + (help_proc.stderr or "")
                    if "--reasoning" in help_text:
                        command.extend(["--reasoning", "off"])
                except (OSError, subprocess.TimeoutExpired):
                    pass
            creation_options = {}
            if os.name == "nt":
                creation_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            try:
                managed_llm_process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.STDOUT,
                    shell=False,
                    **creation_options,
                )
            except OSError as exc:
                managed_llm_process = None
                managed_llm_info.update({
                    "status": "error",
                    "pid": None,
                    "port": port,
                    "model_path": str(model),
                    "model": alias,
                    "served_model_id": None,
                    "endpoint_url": f"http://127.0.0.1:{port}/v1",
                    "error": type(exc).__name__,
                })
                return JSONResponse(
                    {"llm_server": dict(managed_llm_info)},
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )
            managed_llm_info.update({
                "status": "starting",
                "pid": managed_llm_process.pid,
                "port": port,
                "model_path": str(model),
                "model": alias,
                "served_model_id": None,
                "endpoint_url": f"http://127.0.0.1:{port}/v1",
                "error": None,
            })
            if not llm_atexit_registered:
                atexit.register(stop_managed_llm_at_exit)
                llm_atexit_registered = True
        return JSONResponse(
            {"llm_server": managed_llm_snapshot()},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/runtime/llm/stop")
    def runtime_llm_stop(request: Request):
        runtime_guard(request)
        if not valid_workspace_origin(request.headers, origin, required=True):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        try:
            stop_managed_llm()
        except (OSError, subprocess.TimeoutExpired) as exc:
            return JSONResponse(
                {
                    "llm_server": {
                        **managed_llm_snapshot(),
                        "status": "error",
                        "error": type(exc).__name__,
                    }
                },
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            {"llm_server": managed_llm_snapshot()},
            headers={"Cache-Control": "no-store"},
        )

    def snapshot():
        return JSONResponse({"run": run.state() if run else None,
                             "folder": str(run.folder) if run else None},
                            headers={"Cache-Control": "no-store"})

    # Legacy connected operations share the broker with profile management.
    # Reserve one mutation, releasing its state mutex for callbacks and DNS.
    header_busy = False
    header_idle = threading.Condition(lock)

    def check_headers_idle():
        if header_busy:
            raise HTTPException(409, detail={"code": "ASSESSMENT_BUSY"})

    @app.get("/api/v1/connected/headers/setup")
    def setup(request: Request):
        guard(request)
        profiles = []
        for context_id, profile in broker.profiles().items():
            if profile.authorized is True:
                profiles.append({
                    "context_id": context_id,
                    "target_id": profile.target_id,
                    "base_url": profile.base_url,
                    "allowed_origins": sorted(profile.allowed_origins),
                })
        providers = [
            {"provider_id": provider_id, "kind": config["kind"], "model": config["model"]}
            for provider_id, config in broker.providers.items()
        ]
        return JSONResponse({
            "profiles": profiles,
            "providers": providers,
            "provider_kinds": ["ollama", "groq", "openai_compatible"],
            "policy_modes": ["balanced", "double_check_all", "read_only"],
        }, headers={"Cache-Control": "no-store"})

    def _probe_local_provider(preferred: str = "any"):
        import urllib.request

        candidates = []
        if preferred in {"any", "ollama"}:
            candidates.append(("ollama", "ollama", "http://127.0.0.1:11434", "/api/tags"))
        if preferred in {"any", "local-compatible", "openai_compatible"}:
            candidates.append(("local-compatible", "openai_compatible", "http://127.0.0.1:1235", "/v1/models"))
            candidates.append(("local-compatible", "openai_compatible", "http://127.0.0.1:8080", "/v1/models"))
        for mode, kind, base_url, path in candidates:
            try:
                req = urllib.request.Request(base_url + path, method="GET")
                with urllib.request.urlopen(req, timeout=0.6) as resp:
                    if resp.status != 200:
                        continue
                    payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            except Exception:
                continue
            model = ""
            if kind == "ollama" and isinstance(payload, dict):
                models = payload.get("models")
                if isinstance(models, list) and models and isinstance(models[0], dict):
                    model = str(models[0].get("name") or models[0].get("model") or "").strip()
            elif kind == "openai_compatible" and isinstance(payload, dict):
                data = payload.get("data")
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    model = str(data[0].get("id") or "").strip()
            return {
                "detected": True,
                "mode": mode,
                "kind": kind,
                "base_url": base_url,
                "model": model,
                "message": f"Detected {mode} server at {base_url}.",
            }
        return {
            "detected": False,
            "mode": None,
            "kind": None,
            "base_url": "",
            "model": "",
            "message": "No running local LLM server detected on loopback (Ollama 11434, OpenAI-compatible 1235/8080). Enter details manually.",
        }

    @app.get("/api/v1/supervisor/provider/detect")
    def detect_local_provider(request: Request, preferred: str = "any"):
        guard(request)
        pref = preferred if preferred in {"any", "ollama", "local-compatible", "openai_compatible"} else "any"
        return JSONResponse(_probe_local_provider(pref), headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/headers/queue")
    def queue(request: Request):
        guard(request)
        with lock:
            check_headers_idle()
            if run is None:
                return JSONResponse({"pending": None, "state": None},
                                    headers={"Cache-Control": "no-store"})
            state = run.state()
            proposal = None
            if state["selection"] is not None:
                key = state["selection"]
                event = next((
                    item for item in reversed(state["history"])
                    if item.get("event") in {"PROPOSED", "OPERATOR_EDITED"}
                    and item.get("check") == key
                ), {})
                proposal = {
                    "check_id": key,
                    "what": "Review the registered observation at the selected target URL",
                    "why": event.get("rationale", "The AI selected this registered observation."),
                    "risk": "Read-only HEAD request",
                    "policy_mode": state["policy_mode"],
                    "parameters": {"method": "HEAD", "url": state["catalog"][key]},
                    "editable_checks": [
                        {"check_id": candidate, "url": state["catalog"][candidate]}
                        for candidate in state["pending"]
                    ],
                    "revision": state["revision"],
                }
            return JSONResponse({
                "state": "STOPPED" if state["closed"] else (
                    "PAUSED" if state["paused"] else "RUNNING"
                ),
                "pending": proposal,
                "feedback": run.feedback,
                "history": state["history"],
                "revision": state["revision"],
                "report_available": (run.folder / "report.json").is_file(),
            }, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/headers/report")
    def report(request: Request, format: str = "json"):
        guard(request)
        if format not in {"json", "html"}:
            raise HTTPException(400, detail={"code": "INVALID_REPORT_FORMAT"})
        with lock:
            check_headers_idle()
            if run is None or not run.closed:
                raise HTTPException(409, detail={"code": "REPORT_NOT_READY"})
            report_path = run.folder / "report.json"
            if report_path.is_symlink() or not report_path.is_file():
                raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
            headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
            if format == "json":
                return FileResponse(
                    report_path,
                    media_type="application/json",
                    filename="sentinelgate-wstg-report.json",
                    headers=headers,
                )
            try:
                report_data = json.loads(report_path.read_text(encoding="utf-8"))
                report_text = json.dumps(report_data, ensure_ascii=False, indent=2)
            except (OSError, ValueError, UnicodeError):
                raise HTTPException(503, detail={"code": "REPORT_UNAVAILABLE"}) from None
            return HTMLResponse(
                "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                "<title>SentinelGate assessment report</title>"
                "<style>body{font:16px/1.5 system-ui,sans-serif;max-width:70rem;"
                "margin:2rem auto;padding:0 1rem;color:#172b38}pre{white-space:pre-wrap;"
                "overflow-wrap:anywhere;background:#f3f6f7;padding:1rem;border-radius:.5rem}</style>"
                "<h1>SentinelGate assessment report</h1><p>Read-only registered observations.</p>"
                "<pre>" + html.escape(report_text) + "</pre></html>",
                headers={**headers, "Content-Disposition": 'attachment; filename="sentinelgate-wstg-report.html"'},
            )

    @app.post("/api/v1/supervisor/check-target")
    def check_target(request: Request, body: object = Body(...)):
        nonlocal target_verification
        guard_change(request)
        if (type(body) is not dict or set(body) != {"target_url", "authorized_scope"}
                or body.get("authorized_scope") is not True):
            with supervisor_lock:
                target_verification = None
            raise HTTPException(400, detail={"code": "TARGET_AUTHORIZATION_REQUIRED"})
        try:
            profile, target_url = _browser_target_profile(body["target_url"])
            from execution.http_client import HTTPClient

            client = HTTPClient(
                target_base_url=profile.base_url,
                profile=profile,
                timeout_seconds=5.0,
            )
        except (ValueError, OSError, TypeError):
            with supervisor_lock:
                target_verification = None
            return JSONResponse(
                {"ok": False, "message": "Target URL is invalid or could not be safely resolved."},
                headers={"Cache-Control": "no-store"},
            )
        try:
            result = client.send_request(target_url, method="HEAD")
            ok = "error" not in result
            verification_id = secrets.token_urlsafe(32) if ok else None
            with supervisor_lock:
                target_verification = (
                    {
                        "id": verification_id,
                        "target_url": target_url,
                    }
                    if ok else None
                )
            return JSONResponse(
                {
                    "ok": ok,
                    "http_status": result.get("status_code"),
                    "verification_id": verification_id,
                    "message": (
                        None if ok
                        else "The target could not be reached within its authorized scope."
                    ),
                },
                headers={"Cache-Control": "no-store"},
            )
        except (OSError, ValueError, RuntimeError):
            with supervisor_lock:
                target_verification = None
            return JSONResponse(
                {"ok": False, "message": "The target could not be reached within its authorized scope."},
                headers={"Cache-Control": "no-store"},
            )
        finally:
            client._session.close()

    @app.post("/api/providers/models")
    def list_provider_models(request: Request, body: object = Body(...)):
        guard_change(request)
        headers = {"Cache-Control": "no-store"}
        if type(body) is not dict:
            return JSONResponse({"error": "Invalid request body."}, status_code=400, headers=headers)
        kind = body.get("kind")
        if kind not in {"groq", "openai_compatible"}:
            return JSONResponse({"error": "Unsupported provider kind."}, status_code=400, headers=headers)

        base_url = body.get("base_url")
        try:
            models_url = _normalize_provider_models_url(kind, base_url)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400, headers=headers)

        raw_key = body.get("api_key")
        if raw_key is not None and type(raw_key) is not str:
            return JSONResponse({"error": "Invalid API key."}, status_code=400, headers=headers)
        api_key = raw_key.strip() if raw_key else ""
        if api_key and (len(api_key) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in api_key)):
            return JSONResponse({"error": "Invalid API key."}, status_code=400, headers=headers)

        if not api_key:
            env_name = body.get("api_key_env")
            if env_name is not None and (
                type(env_name) is not str
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_name)
                or env_name.casefold() in {"sg_workspace_token", "sentinelgate_operator_token"}
            ):
                return JSONResponse({"error": "Invalid API key environment variable."}, status_code=400, headers=headers)
            candidates = (
                [env_name or "GROQ_API_KEY"]
                if kind == "groq"
                else ([env_name] if env_name else ["LLM_API_KEY", "OPENAI_API_KEY"])
            )
            for ref in candidates:
                try:
                    resolved = _provider_key({"credential_env": ref}, broker.env_file)
                    if resolved:
                        api_key = resolved
                        break
                except ValueError:
                    continue

        if kind == "groq" and not api_key:
            return JSONResponse(
                {"error": "A Groq API key is required to load models."},
                status_code=400,
                headers=headers,
            )

        req_headers = {
            "Accept": "application/json",
            "User-Agent": "SentinelGate/1.0",
        }
        if api_key:
            req_headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(models_url, headers=req_headers, method="GET")
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=10.0) as resp:
                raw_payload = resp.read()
        except urllib.error.HTTPError as exc:
            status = getattr(exc, "code", 0)
            if status in {301, 302, 303, 307, 308}:
                return JSONResponse(
                    {"error": "Provider redirected the models request; redirects are refused."},
                    status_code=502,
                    headers=headers,
                )
            if status == 400:
                err_body = ""
                try:
                    raw_err = exc.read(1024) if exc.fp is not None else b""
                    err_body = raw_err.decode("utf-8", errors="ignore")
                except OSError:
                    err_body = ""
                lowered = err_body.lower()
                try:
                    err_json = json.loads(err_body)
                    err_obj = err_json.get("error") if isinstance(err_json, dict) else None
                    if isinstance(err_obj, dict):
                        lowered = " ".join(
                            str(err_obj.get(k) or "") for k in ("code", "type", "message")
                        ).lower()
                    elif isinstance(err_json, dict):
                        lowered = " ".join(
                            str(err_json.get(k) or "") for k in ("code", "type", "message")
                        ).lower()
                except (ValueError, TypeError):
                    pass
                if any(tok in lowered for tok in (
                    "invalid_api_key", "invalid api key", "authentication_error", "unauthorized"
                )):
                    return JSONResponse(
                        {"error": "Invalid API key — rejected by provider. Check your key and try again."},
                        status_code=400,
                        headers=headers,
                    )
            if status == 401:
                return JSONResponse(
                    {"error": "Invalid API key — rejected by provider (401). Check your key and try again."},
                    status_code=401,
                    headers=headers,
                )
            if status == 403:
                err_body = ""
                try:
                    raw_err = exc.read(512) if exc.fp is not None else b""
                    err_body = raw_err.decode("utf-8", errors="ignore")
                except OSError:
                    err_body = ""
                lowered_403 = err_body.lower()
                msg = (
                    "Request blocked by provider WAF/edge (HTTP 403 / code 1010)."
                    if ("1010" in lowered_403 or "cloudflare" in lowered_403)
                    else "API key rejected or lacks permission to list models (403)."
                )
                return JSONResponse(
                    {"error": msg},
                    status_code=403,
                    headers=headers,
                )
            if status == 404:
                return JSONResponse(
                    {"error": "Provider URL does not expose a /models endpoint (404). Enter the model name manually."},
                    status_code=404,
                    headers=headers,
                )
            if status == 429:
                return JSONResponse(
                    {"error": "Rate limited by provider (429). Wait a moment and try again."},
                    status_code=429,
                    headers=headers,
                )
            return JSONResponse(
                {"error": f"Provider returned HTTP {status} when listing models."},
                status_code=502,
                headers=headers,
            )
        except (TimeoutError, socket.timeout):
            return JSONResponse(
                {"error": "Timed out waiting for provider models."},
                status_code=504,
                headers=headers,
            )
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            return JSONResponse(
                {"error": "Could not reach the provider models endpoint."},
                status_code=502,
                headers=headers,
            )

        try:
            payload = json.loads(raw_payload.decode("utf-8"))
            models = _parse_provider_models_payload(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return JSONResponse(
                {"error": "Provider returned an invalid models response."},
                status_code=502,
                headers=headers,
            )

        return JSONResponse({"models": models, "provider": kind}, headers=headers)

    @app.post("/api/v1/supervisor/test-provider")
    def test_provider(request: Request, body: object = Body(...)):
        nonlocal provider_verification
        guard_change(request)
        try:
            if type(body) is not dict:
                raise ValueError("Invalid provider check")
            target_url = body.get("target_url")
            submitted_key = body.get("api_key")
            context = _provider_prerequisite_context({
                "provider_mode": body.get("provider_mode", "ollama"
                    if body.get("kind") == "ollama" else "cloud"
                    if body.get("kind") == "groq" else "local-compatible"),
                "launcher": body.get("launcher"),
            })
            provider_body = {
                key: value for key, value in body.items()
                if key not in {
                    "target_url", "api_key", "provider_mode", "launcher"
                }
            }
            config = _browser_provider_config(provider_body)
            target_profile = None
            if type(target_url) is str:
                target_profile, _ = _browser_target_profile(target_url)
            if target_profile is None:
                raise ValueError("Target URL is required for a provider check")
            provider_profile = _browser_provider_scope(target_profile, config)
            credential = _browser_provider_credential(
                config, submitted_key, broker,
                (target_url or "", config.get("model", ""),
                 config.get("base_url", "")),
            )
            client = build_configured_provider(
                config, profile=provider_profile, credential=credential
            )
        except (ValueError, OSError, RuntimeError, TypeError, UnicodeError):
            with supervisor_lock:
                provider_verification = None
            return JSONResponse(
                {"ok": False, "message": "Provider settings or credentials are incomplete or invalid."},
                headers={"Cache-Control": "no-store"},
            )
        warnings = []
        if config["kind"] == "api":
            path = urlsplit(config["base_url"]).path
            if not path.rstrip("/").endswith("/v1"):
                warnings.append("MISSING_V1")
            if path.endswith("/"):
                warnings.append("TRAILING_SLASH")
        try:
            client.client.models.list()
            verification_id = secrets.token_urlsafe(32)
            with supervisor_lock:
                provider_verification = {
                    "id": verification_id,
                    "fingerprint": _provider_prerequisite_fingerprint(
                        config, credential, context
                    ),
                }
            return JSONResponse(
                {"ok": True, "connectivity": "REACHABLE", "compatibility": "UNVERIFIED",
                 "generation_readiness": "UNVERIFIED", "warnings": warnings,
                 "diagnostic_classification": "MODELS_LIST_ACCEPTED",
                 "verification_id": verification_id,
                 "message": "Provider reachable. Model compatibility remains unverified."},
                headers={"Cache-Control": "no-store"},
            )
        except Exception as exc:
            with supervisor_lock:
                provider_verification = None
            from reasoning.llm_adapter import _classify_provider_exception
            failure = _classify_provider_exception(exc)
            messages = {
                "PROVIDER_AUTH": "The provider rejected the configured credentials.",
                "PROVIDER_TIMEOUT": "The provider did not respond before the connection check timed out.",
                "PROVIDER_CONNECTION": "Could not connect to the configured AI provider.",
                "PROVIDER_RATE_LIMIT": "The provider is reachable but is currently rate-limiting requests.",
                "PROVIDER_UNAVAILABLE": "The provider is temporarily unavailable.",
            }
            return JSONResponse(
                {"ok": False, "diagnostic_classification": failure.code,
                 "compatibility": "UNVERIFIED", "generation_readiness": "UNVERIFIED",
                 "warnings": warnings, "message": messages.get(
                    failure.code, "The AI provider connection check failed."
                )},
                headers={"Cache-Control": "no-store"},
            )
        finally:
            close = getattr(getattr(client, "client", None), "close", None)
            if callable(close):
                close()

    @app.post("/api/v1/supervisor/lab/docker")
    def control_lab_docker(request: Request, body: object = Body(...)):
        guard_change(request)
        if type(body) is not dict or set(body) != {"action"}:
            raise HTTPException(400, detail={"code": "INVALID_DOCKER_ACTION"})
        action = body.get("action")
        if type(action) is not str or action not in {"check", "start", "stop"}:
            raise HTTPException(400, detail={"code": "INVALID_DOCKER_ACTION"})

        if action == "check":
            result = _docker_lab_status()
            return JSONResponse(result, headers={"Cache-Control": "no-store"})

        preflight = _docker_lab_status()
        if not preflight["engine_ok"]:
            return JSONResponse(preflight, headers={"Cache-Control": "no-store"})

        command = (
            ("compose", "up", "-d", "--wait", "--wait-timeout", "420", "target-app")
            if action == "start"
            else ("compose", "stop", "target-app")
        )
        timeout = 450 if action == "start" else 60
        try:
            process = _run_docker_command(*command, timeout=timeout)
        except FileNotFoundError:
            result = _docker_lab_result(
                "DOCKER_CLI_MISSING",
                "Docker CLI not found. Install Docker Desktop and start it.",
            )
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except subprocess.TimeoutExpired:
            result = _docker_lab_result(
                "DOCKER_CHECK_TIMEOUT",
                "The Docker operation timed out. Check Docker Desktop and try again.",
            )
            return JSONResponse(result, headers={"Cache-Control": "no-store"})
        except OSError:
            result = _docker_lab_result(
                "DOCKER_ENGINE_UNAVAILABLE",
                "The Docker operation could not be completed.",
            )
            return JSONResponse(result, headers={"Cache-Control": "no-store"})

        if process.returncode != 0:
            result = _docker_lab_status()
            result.update({
                "ok": False,
                "code": (
                    "DOCKER_TARGET_START_FAILED"
                    if action == "start" else "DOCKER_TARGET_STOP_FAILED"
                ),
                "message": (
                    "The target could not be started. Check Docker Desktop."
                    if action == "start"
                    else "The target could not be stopped."
                ),
            })
            return JSONResponse(result, headers={"Cache-Control": "no-store"})

        result = _docker_lab_status()
        if action == "start" and not result["target_ready"]:
            result.update({
                "ok": False,
                "code": "DOCKER_TARGET_NOT_READY",
                "message": "Docker started, but the target is not healthy yet.",
            })
        elif action == "stop" and result["target_state"] != "stopped":
            result.update({
                "ok": False,
                "code": "DOCKER_TARGET_STOP_UNCONFIRMED",
                "message": "Docker did not confirm that the target stopped.",
            })
        else:
            result["ok"] = True
            result["message"] = (
                "Docker and the target are ready."
                if action == "start"
                else "The target is stopped."
            )
            result["code"] = "TARGET_READY" if action == "start" else "TARGET_STOPPED"
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/start")
    def start_supervisor(request: Request, body: object = Body(...)):
        nonlocal supervisor_runner, supervisor_repository, supervisor_profile
        nonlocal supervisor_http_client, supervisor_provider, supervisor_thread
        nonlocal supervisor_auth_vault, supervisor_tool_registry
        nonlocal supervisor_run_dir, supervisor_archive_metadata
        nonlocal supervisor_worker
        guard_change(request)
        required = {
            "target_url", "authorized_scope", "policy_mode", "provider",
            "max_steps", "prerequisites"
        }
        if (
            type(body) is not dict
            or not required.issubset(body)
            or set(body) - required - {
                "roles", "tool_manifests", "operator_focus", "driver_mode",
                "persist_credentials",
            }
        ):
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_START"})
        persist_credentials = body.get("persist_credentials", False)
        if type(persist_credentials) is not bool:
            raise HTTPException(400, detail={"code": "INVALID_CREDENTIAL_RETENTION"})
        driver_mode = body.get("driver_mode", "human_driven")
        if type(driver_mode) is not str or driver_mode not in {"human_driven", "autonomous"}:
            raise HTTPException(400, detail={"code": "INVALID_DRIVER_MODE"})
        if (
            "operator_focus" in body
            and (
                type(body["operator_focus"]) is not str
                or len(body["operator_focus"]) > 2000
            )
        ):
            raise HTTPException(400, detail={"code": "INVALID_OPERATOR_FOCUS"})
        if "roles" in body and type(body["roles"]) is not dict:
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_ROLES"})
        if "tool_manifests" in body and type(body["tool_manifests"]) is not list:
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_TOOL_MANIFESTS"})
        try:
            from execution.http_client import SessionAuthVault
            auth_vault = SessionAuthVault(roles=body.get("roles"))
        except (ValueError, TypeError):
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_ROLES"}) from None
        if body["authorized_scope"] is not True:
            raise HTTPException(400, detail={"code": "TARGET_AUTHORIZATION_REQUIRED"})
        policy_mode = body["policy_mode"]
        if (
            type(policy_mode) is not str
            or policy_mode not in {"balanced", "double_check_all", "read_only"}
        ):
            raise HTTPException(400, detail={"code": "INVALID_POLICY_MODE"})
        max_turns = body["max_steps"]
        if type(max_turns) is not int or not 1 <= max_turns <= 64:
            raise HTTPException(400, detail={"code": "INVALID_MAX_STEPS"})
        if type(body["provider"]) is dict:
            provider_input = dict(body["provider"])
            submitted_key = provider_input.pop("api_key", None)
        else:
            provider_input = body["provider"]
            submitted_key = None

        try:
            profile, target_url = _browser_supervisor_profile(body["target_url"])
        except (ValueError, OSError, TypeError):
            raise HTTPException(
                400, detail={"code": "TARGET_SCOPE_REJECTED"}
            ) from None

        prerequisites = body["prerequisites"]
        if (
            type(prerequisites) is not dict
            or set(prerequisites) != {
                "target_verification", "provider_verification",
                "provider_mode", "launcher"
            }
        ):
            raise HTTPException(
                400, detail={"code": "SUPERVISOR_PREREQUISITES_REQUIRED"}
            )
        try:
            provider_context = _provider_prerequisite_context({
                "provider_mode": prerequisites["provider_mode"],
                "launcher": prerequisites["launcher"],
            })
        except ValueError:
            raise HTTPException(
                400, detail={"code": "INVALID_SUPERVISOR_PREREQUISITES"}
            ) from None
        target_id = prerequisites["target_verification"]
        provider_id = prerequisites["provider_verification"]
        if (
            type(target_id) is not str
            or not target_id.isascii()
            or len(target_id) > 128
            or target_verification is None
            or target_verification["id"] != target_id
            or target_verification["target_url"] != target_url
        ):
            raise HTTPException(
                400, detail={"code": "TARGET_REACHABILITY_REQUIRED"}
            )

        if provider_input == {"kind": "mock"}:
            provider_config = {"kind": "mock"}
            provider_profile = profile
            credential = None
        else:
            try:
                provider_config = _browser_provider_config(provider_input)
                provider_profile = _browser_provider_scope(profile, provider_config)
                credential = _browser_provider_credential(
                    provider_config, submitted_key, broker,
                    (target_url, provider_config.get("model", ""),
                     provider_config.get("base_url", "")),
                    persist_credentials=persist_credentials,
                )
            except (ValueError, OSError, TypeError, UnicodeError):
                raise HTTPException(
                    400, detail={"code": "INVALID_PROVIDER_CONFIGURATION"}
                ) from None
        fingerprint = _provider_prerequisite_fingerprint(
            provider_config, credential, provider_context
        )
        if (
            type(provider_id) is not str
            or not provider_id.isascii()
            or len(provider_id) > 128
            or provider_verification is None
            or provider_verification["id"] != provider_id
            or not hmac.compare_digest(
                provider_verification["fingerprint"], fingerprint
            )
        ):
            raise HTTPException(
                400, detail={"code": "PROVIDER_CONNECTION_REQUIRED"}
            )

        with supervisor_lock:
            if supervisor_thread is not None:
                if supervisor_thread.is_alive():
                    raise HTTPException(
                        409, detail={"code": "SUPERVISOR_ALREADY_STARTED"}
                    )
                # Disposal must never advance a finalized predecessor's journal.
                reset_supervisor_session()
            else:
                current = supervisor.snapshot()
                if (
                    supervisor_runtime["started"]
                    or current["state"] != "RUNNING"
                    or current["pending"]
                    or current["history"]
                ):
                    raise HTTPException(
                        409, detail={"code": "SUPERVISOR_ALREADY_STARTED"}
                    )
            supervisor_runtime["started"] = True
            supervisor_runtime["status"] = "starting"
            supervisor_runtime["policy_mode"] = policy_mode
            supervisor_runtime["target_id"] = profile.target_id

        run_dir = broker.root / ("sg-" + secrets.token_hex(16))
        target_client = None
        model_provider = None
        try:
            if provider_config == {"kind": "mock"} and submitted_key:
                raise ValueError("Mock providers do not accept credentials")
            if any(
                broker.token and broker.token in value
                for value in auth_vault.secret_values()
            ):
                raise ValueError("Invalid role credentials")
            if not _is_local_provider_placeholder(credential) and any(
                credential and credential in value
                for value in auth_vault.secret_values()
            ):
                raise ValueError("Invalid role credentials")
            if credential and not _is_local_provider_placeholder(credential) and any(
                credential in value
                for value in (
                    target_url,
                    provider_config.get("model", ""),
                    provider_config.get("base_url", ""),
                )
            ):
                raise ValueError("Sensitive provider input")
            model_provider = build_configured_provider(
                provider_config,
                profile=provider_profile,
                credential=credential,
            )
            if hasattr(model_provider, "max_output_tokens"):
                model_provider.max_output_tokens = 2048

            from evidence_store.repository import AuditObserver
            from evidence_store.repository import EvidenceRepository
            from execution.http_client import HTTPClient
            from execution.tools import ToolRegistry
            from gate.handlers import GatePolicyConfig, VerificationGatePipeline
            from mediator.pipeline_mediator import PipelineMediator
            from sentinelgate.autonomous_runner import SupervisedAssessmentRunner

            with supervisor_lock:
                run_dir.mkdir(mode=0o700, exist_ok=False)
                if run_dir.is_symlink() or run_dir.resolve() != run_dir:
                    raise ValueError("Unsafe supervisor report directory")
                supervisor_run_dir = run_dir
            now = datetime.now(timezone.utc).isoformat()
            with supervisor_lock:
                supervisor_archive_metadata = {
                    "version": 1,
                    "run_id": run_dir.name[3:],
                    "target_id": profile.target_id,
                    "policy_mode": policy_mode,
                    "driver_mode": driver_mode,
                    "status": "starting",
                    "session_state": "READY",
                    "turn_count": 0,
                    "observation_count": 0,
                    "created_at": now,
                    "updated_at": now,
                }
                save_archive_metadata()
            repository = EvidenceRepository(storage_dir=str(run_dir / "evidence"))
            tool_directory = broker.root.parent / "tools"
            if tool_directory.is_symlink():
                raise ValueError("Unsafe workspace tools directory")
            tool_registry = ToolRegistry(include_defaults=False)
            if tool_directory.exists():
                if not tool_directory.is_dir():
                    raise ValueError("Workspace tools path must be a directory")
                tool_registry.load_directory(str(tool_directory))
            from contracts.schemas import ToolManifest
            for raw_manifest in body.get("tool_manifests", []):
                if type(raw_manifest) is not dict:
                    raise ValueError("Tool manifest must be a JSON object")
                manifest = ToolManifest.from_dict(raw_manifest)
                tool_registry.register(manifest)
            tool_catalog = [
                {
                    "name": manifest.name,
                    "manifest_id": manifest.manifest_id,
                    "kind": manifest.kind,
                    "read_only": manifest.read_only,
                }
                for manifest in tool_registry.manifests.values()
            ]
            allowed_cidrs = sorted(profile.allowed_ip_cidrs)
            resolved_ips = sorted(
                str(ipaddress.ip_network(cidr, strict=True).network_address)
                for cidr in allowed_cidrs
            )
            observer = AuditObserver()
            target_client = HTTPClient(
                profile=profile,
                target_base_url=profile.base_url,
                timeout_seconds=5.0,
                auth_vault=auth_vault,
                min_request_interval_seconds=0.25,
            )
            gate = VerificationGatePipeline(
                config=GatePolicyConfig.from_profile(
                    profile, policy_mode=policy_mode
                ),
                observers=[observer],
            )
            mediator = PipelineMediator(
                target_client,
                repository,
                observer,
                gate_pipeline=gate,
                llm_provider=model_provider,
                profile=profile,
                managed_execution=True,
                supervisor=supervisor,
                tool_registry=tool_registry,
            )
            if mediator.supervisor is not supervisor:
                raise RuntimeError(
                    "Supervised runtime must retain its operator authorization boundary"
                )
            restricted_provider = _SupervisedScopeProvider(model_provider)
            restricted_provider.provider_kind = provider_config["kind"]
            restricted_provider.configuration_source = "SUPERVISED_WORKSPACE"
            repository.set_secret_provider(lambda: tuple(
                value for value in (broker.token, *mediator._auth_secret_values(),
                                    None if _is_local_provider_placeholder(credential)
                                    else credential)
                if value
            ))
            mediator.llm_provider = restricted_provider
            runner = SupervisedAssessmentRunner(
                restricted_provider,
                mediator,
                supervisor,
                repository,
                context_profile="compact_local",
                tool_registry=tool_registry,
                max_turns=max_turns,
                report_out=run_dir / "sentinelgate-wstg-report.json",
            )
            supervisor.attach_evidence_repository(repository)
            supervisor.record_event(
                "SESSION_CREATED",
                target_id=profile.target_id,
                policy_mode=policy_mode,
                target_url=target_url,
            )
            supervisor.record_event(
                "AUTHORIZATION_CONFIRMED",
                target_id=profile.target_id,
                authorization_method="explicit_operator_scope_confirmation",
                scope=sorted(profile.allowed_origins),
            )
            supervisor.record_event(
                "POLICY_CONFIGURED",
                target_id=profile.target_id,
                policy_mode=policy_mode,
                allowed_methods=sorted(profile.allowed_methods),
                allowed_ip_cidrs=sorted(profile.allowed_ip_cidrs),
            )
            if body.get("operator_focus"):
                runner.set_operator_focus(body["operator_focus"])
            supervisor.set_driver_mode(driver_mode, reason="session_start", force=True)
            with supervisor_lock:
                supervisor_runner = runner
                supervisor_repository = repository
                supervisor_profile = profile
                supervisor_http_client = target_client
                supervisor_provider = model_provider
                supervisor_auth_vault = auth_vault
                supervisor_tool_registry = tool_registry
                supervisor_runtime["status"] = "running"
                supervisor_runtime["resolved_ip"] = resolved_ips
                supervisor_runtime["allowed_cidr"] = allowed_cidrs
                supervisor_runtime["tools"] = tool_catalog
                supervisor_runtime["run_id"] = run_dir.name[3:]
                supervisor_archive_metadata.update({
                    "status": "running",
                    "session_state": "RUNNING",
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                })
                save_archive_metadata()

            def run_supervised_assessment():
                try:
                    Path(repository.storage_dir).mkdir(
                        mode=0o700, parents=True, exist_ok=True
                    )
                    result = runner.run()
                    with supervisor_lock:
                        supervisor_runtime["status"] = result["status"]
                        supervisor_runtime["turns"] = copy.deepcopy(result["turns"])
                        supervisor_runtime["initial_observation"] = copy.deepcopy(
                            result.get("initial_observation")
                        )
                        supervisor_runtime["observation_count"] = (
                            _supervised_observation_count(
                                supervisor_runtime["initial_observation"],
                                result["turns"],
                            )
                        )
                        supervisor_archive_metadata.update({
                            "status": result["status"],
                            "session_state": _supervisor_session_state(
                                result["status"]
                            ),
                            "turn_count": len(result["turns"]),
                            "observation_count": supervisor_runtime[
                                "observation_count"
                            ],
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                        })
                        save_archive_metadata()
                except Exception as exc:
                    _LOGGER.error("Supervised assessment failed (%s)", type(exc).__name__)
                    runner.status = "failed"
                    if not any(item.get("event") == "EXECUTION_OUTCOME" and item.get("lifecycle") == "FAILED"
                               for item in supervisor.snapshot()["history"]):
                        supervisor.record_event(
                            "OPERATIONAL_ERROR", stage="SUPERVISED_RUNNER",
                            error_type=type(exc).__name__, target_id=profile.target_id,
                        )
                        supervisor.record_event(
                            "EXECUTION_OUTCOME", status="failed", lifecycle="FAILED",
                            termination_reason="INTERNAL_ERROR", target_id=profile.target_id,
                        )
                    approved_steps = sum(
                        1
                        for turn in runner.turns
                        if (
                            (turn.get("supervisor") or {}).get("feedback") or {}
                        ).get("decision") in {"APPROVED", "EDIT_APPROVED"}
                    )
                    failure_reason = _redacted_failure_reason(exc)
                    with supervisor_lock:
                        supervisor_runtime["status"] = "failed"
                        supervisor_runtime["error"] = type(exc).__name__
                        supervisor_runtime["failure_reason"] = failure_reason
                        supervisor_archive_metadata.update({
                            "status": "failed",
                            "session_state": "FAILED",
                            "turn_count": len(runner.turns),
                            "failure_reason": failure_reason,
                            "observation_count": _supervised_observation_count(
                                getattr(runner, "initial_observation", None),
                                runner.turns,
                            ),
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                        })
                        save_archive_metadata()
                    supervisor.record_event(
                        "SESSION_ACTIVITY",
                        category="assessment_progress",
                        phase="assessment_completed",
                        status="failed",
                        approved_steps=approved_steps,
                        message=(
                            f"Assessment ended with {approved_steps} approved "
                            f"{'step' if approved_steps == 1 else 'steps'} "
                            f"(status: failed). Failure reason: {failure_reason}"
                        ),
                        reason=failure_reason,
                    )
                    if callable(getattr(runner, "_export_report", None)):
                        supervisor.record_event("TERMINATED", target_id=profile.target_id)
                        try:
                            runner._export_report()
                        except (OSError, ValueError):
                            _LOGGER.error("Unable to publish failed session report")
                finally:
                    can_continue = (
                        callable(getattr(runner, "extend_step_budget", None))
                        and runner.status
                        in {"max_turns", "provider_complete", "completed"}
                    )
                    if not can_continue and not any(
                        event.get("event") == "TERMINATED"
                        for event in supervisor.snapshot()["history"]
                    ):
                        supervisor.record_event(
                            "TERMINATED",
                            status="TERMINATED",
                            target_id=profile.target_id,
                        )
                    if not can_continue or closing.is_set():
                        close_supervisor_resources()

            with supervisor_lock:
                supervisor_worker = run_supervised_assessment
                supervisor_thread = threading.Thread(
                    target=supervisor_worker,
                    name="sentinelgate-supervisor-runner",
                    daemon=True,
                )
                supervisor_thread.start()
        except (OSError, ValueError, RuntimeError, TypeError, UnicodeError) as exc:
            failure_reason = _redacted_failure_reason(exc)
            _LOGGER.error(
                "Supervisor start failed: %s: %s",
                type(exc).__name__,
                failure_reason,
            )
            if target_client is not None:
                close = getattr(getattr(target_client, "_session", None), "close", None)
                if callable(close):
                    close()
            if model_provider is not None:
                close = getattr(getattr(model_provider, "client", None), "close", None)
                if callable(close):
                    close()
            with supervisor_lock:
                supervisor_runtime["started"] = False
                supervisor_runtime["status"] = "failed"
                supervisor_runtime["error"] = type(exc).__name__
                supervisor_runtime["failure_reason"] = failure_reason
                if supervisor_run_dir is not None and supervisor_archive_metadata is not None:
                    supervisor.record_event(
                        "OPERATIONAL_ERROR",
                        stage="SUPERVISOR_START",
                        error_type=type(exc).__name__,
                        target_id=profile.target_id,
                    )
                    supervisor_archive_metadata.update({
                        "status": "failed",
                        "updated_at": datetime.now(timezone.utc).isoformat(),
                    })
                    save_archive_metadata()
            raise HTTPException(
                400, detail={
                    "code": "SUPERVISOR_START_FAILED",
                    "failure_reason": failure_reason,
                }
            ) from None

        _, result = capture_snapshot()
        return JSONResponse(repository.redact(result), headers={"Cache-Control": "no-store"})

    def require_mutable_session():
        if supervisor_repository and supervisor_repository.is_archived():
            raise HTTPException(409, detail={"code": "SESSION_ARCHIVED"})

    @app.post("/api/v1/supervisor/task")
    def submit_supervisor_task(request: Request, body: object = Body(...)):
        from sentinelgate.autonomous_runner import OperatorTaskError

        guard_change(request)
        allowed = {"prompt", "max_task_steps", "behavior", "recent_turns",
                   "evidence_ids", "include_path_observations"}
        if type(body) is not dict or "prompt" not in body or set(body) - allowed:
            raise HTTPException(400, detail={"code": "INVALID_OPERATOR_TASK"})
        with supervisor_lock:
            require_mutable_session()
            runner = supervisor_runner
            if runner is None or supervisor_thread is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            if not supervisor_thread.is_alive():
                raise HTTPException(409, detail={"code": "SUPERVISOR_NOT_RUNNING"})
            try:
                task = runner.submit_operator_task(**body)
            except OperatorTaskError as exc:
                raise HTTPException(exc.status, detail={"code": exc.code}) from None
            redact = supervisor_repository.redact
        return JSONResponse(
            redact({"ok": True, "task": task}), headers={"Cache-Control": "no-store"}
        )

    @app.post("/api/v1/supervisor/mode")
    def switch_supervisor_driver_mode(request: Request, body: object = Body(...)):
        guard_change(request)
        if (
            type(body) is not dict
            or set(body) != {"driver_mode"}
            or type(body["driver_mode"]) is not str
            or body["driver_mode"] not in {"human_driven", "autonomous"}
        ):
            raise HTTPException(400, detail={"code": "INVALID_DRIVER_MODE"})
        with supervisor_lock:
            require_mutable_session()
            if supervisor_runner is None or supervisor_thread is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            if not supervisor_thread.is_alive():
                raise HTTPException(409, detail={"code": "SUPERVISOR_NOT_RUNNING"})
            try:
                changed = supervisor.set_driver_mode(body["driver_mode"])
            except ValueError:
                raise HTTPException(409, detail={"code": "SUPERVISOR_NOT_RUNNING"}) from None
            result = supervisor.snapshot()
            redact = supervisor_repository.redact
        return JSONResponse(
            redact({"ok": True, "changed": changed, "driver_mode": result["driver_mode"],
                    "task_state": result["task_state"], "revision": result["revision"]}),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/operator-focus")
    def update_supervisor_operator_focus(request: Request, body: object = Body(...)):
        guard_change(request)
        if (
            type(body) is not dict
            or set(body) != {"operator_focus"}
            or type(body["operator_focus"]) is not str
            or len(body["operator_focus"]) > 2000
        ):
            raise HTTPException(400, detail={"code": "INVALID_OPERATOR_FOCUS"})
        with supervisor_lock:
            require_mutable_session()
            runner = supervisor_runner
            if runner is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            if (
                supervisor.snapshot()["state"] != "PAUSED"
                and runner.status not in {"max_turns", "provider_complete", "completed"}
            ):
                raise HTTPException(409, detail={"code": "SUPERVISOR_NOT_PAUSED"})
            runner.set_operator_focus(body["operator_focus"])
        return JSONResponse(
            {"ok": True},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/duplicate-action-suppression")
    def update_duplicate_action_suppression(request: Request, body: object = Body(...)):
        guard_change(request)
        if (
            type(body) is not dict
            or set(body) != {"enabled"}
            or type(body["enabled"]) is not bool
        ):
            raise HTTPException(400, detail={"code": "INVALID_DEDUP_SETTING"})
        with supervisor_lock:
            require_mutable_session()
            runner = supervisor_runner
            if runner is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            runner.set_duplicate_action_suppression(body["enabled"])
            gate_cfg = getattr(getattr(runner.mediator, "gate_pipeline", None), "config", None)
            max_reruns = int(getattr(gate_cfg, "max_duplicate_reruns", 2))
        return JSONResponse(
            {
                "ok": True,
                "duplicate_action_suppression": runner.duplicate_action_suppression,
                "max_duplicate_reruns": max_reruns,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/continue")
    def continue_supervisor(request: Request, body: object = Body(...)):
        nonlocal supervisor_thread
        guard_change(request)
        if (
            type(body) is not dict
            or set(body) - {"operator_focus", "continuation_id"}
            or (
                "operator_focus" in body
                and (
                    type(body["operator_focus"]) is not str
                    or len(body["operator_focus"]) > 2000
                )
            )
            or (
                "continuation_id" in body
                and (
                    type(body["continuation_id"]) is not str
                    or not body["continuation_id"].strip()
                    or len(body["continuation_id"]) > 128
                )
            )
        ):
            raise HTTPException(400, detail={"code": "INVALID_SUPERVISOR_CONTINUE"})
        with supervisor_lock:
            require_mutable_session()
            runner = supervisor_runner
            continuation_id = body.get("continuation_id")
            if (
                runner is not None
                and continuation_id is not None
                and runner.has_continuation(continuation_id)
            ):
                return JSONResponse(
                    supervisor_snapshot_extra(),
                    headers={"Cache-Control": "no-store"},
                )
            if (
                runner is None
                or supervisor_thread is None
                or supervisor_thread.is_alive()
                or supervisor_worker is None
                or runner.status
                not in {"max_turns", "provider_complete", "completed"}
            ):
                raise HTTPException(409, detail={"code": "SUPERVISOR_NOT_CONTINUABLE"})
            if "operator_focus" in body:
                runner.set_operator_focus(body["operator_focus"])
            try:
                runner.extend_step_budget(
                    continuation_id=continuation_id
                )
            except ValueError:
                raise HTTPException(
                    409, detail={"code": "SUPERVISOR_STEP_BUDGET_EXHAUSTED"}
                ) from None
            supervisor_runtime["status"] = "running"
            if supervisor_archive_metadata is not None:
                supervisor_archive_metadata.update({
                    "status": "running", "session_state": "RUNNING",
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                })
                save_archive_metadata()
            supervisor_thread = threading.Thread(
                target=supervisor_worker,
                name="sentinelgate-supervisor-runner",
                daemon=True,
            )
            supervisor_thread.start()
        return JSONResponse(
            supervisor_snapshot_extra(),
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/v1/supervisor/evidence/{evidence_id}")
    def evidence_detail(request: Request, evidence_id: str, session_id: str):
        guard(request)
        with supervisor_lock:
            repo = supervisor_repository
            if repo and supervisor_profile:
                events = repo.load_session_events()
                if events and events[0]["session_id"] == session_id:
                    for record in repo.get_evidence_records(target_id=supervisor_profile.target_id):
                        if record.evidence_id == evidence_id:
                            from evidence_store.repository import sanitize_response_preview
                            return JSONResponse(repo.redact({
                                "evidence_id": record.evidence_id,
                                "excerpt": record.response_snippet,
                                "response_preview": sanitize_response_preview(
                                    record.response_snippet, max_chars=500,
                                    secrets=repo._secret_values(),
                                ),
                                "status_code": record.status_code,
                                "content_type": record.content_type,
                                "original_length": record.original_response_length,
                                "retained_length": record.retained_content_length,
                                "displayed_excerpt_length": record.displayed_excerpt_length,
                                "truncated": record.truncated,
                                "content_sha256": record.content_sha256,
                                "retained_content_sha256": record.retained_content_sha256,
                                "hashes_prove_capture_authenticity": False,
                                "auth_role": record.auth_role,
                                "asset": record.endpoint,
                            }), headers={"Cache-Control": "no-store"})
        raise HTTPException(404, detail={"code": "EVIDENCE_NOT_FOUND"})

    def export_review():
        nonlocal supervisor_archive_dirty
        with supervisor_lock:
            runner = supervisor_runner
            repository = supervisor_repository
            if runner is None or repository is None:
                raise HTTPException(
                    503, detail={"code": "REVIEW_SAVED_REPORT_UNAVAILABLE"}
                )

        def capture():
            report = runner._prepare_report()
            return report, repository.get_session_accounting()["revision"]

        try:
            _publish_revision_snapshot(
                supervisor_lock,
                capture,
                runner._publish_report,
                lambda: (
                    repository.get_session_accounting()["revision"]
                    if supervisor_runner is runner
                    and supervisor_repository is repository
                    else None
                ),
            )
        except _PublicationRevisionChanged:
            raise HTTPException(
                409, detail={"code": "STALE_REVIEW_REFRESH_SESSION"}
            ) from None
        except ValueError:
            raise HTTPException(503, detail={"code": "REVIEW_SAVED_REPORT_UNAVAILABLE"}) from None
        except OSError:
            raise HTTPException(
                503, detail={"code": "REVIEW_SAVED_REPORT_UNAVAILABLE"}
            ) from None
        with supervisor_lock:
            if supervisor_runner is not runner or supervisor_repository is not repository:
                raise HTTPException(
                    409, detail={"code": "STALE_REVIEW_REFRESH_SESSION"}
                )
            current = repository.get_session_accounting()
            if supervisor_archive_metadata is not None:
                supervisor_archive_metadata["accounting"] = copy.deepcopy(current)
                if "persisted_observations" in current:
                    supervisor_archive_metadata["observation_count"] = (
                        current["persisted_observations"]
                    )
                supervisor_archive_dirty = True
        flush_archive_metadata()

    def publish_review():
        with supervisor_lock:
            if supervisor.snapshot()["review_state"] == "SIGNED_OFF":
                supervisor.record_event(
                    "REVIEW_REOPENED",
                    target_id=supervisor_profile.target_id,
                    reviewer_id="authenticated-supervisor-operator",
                    reason="Review records changed",
                )
        export_review()

    def require_review_revision(body):
        require_mutable_session()
        if (type(body) is not dict or type(body.get("revision")) is not int
                or not supervisor_repository or not supervisor_thread or supervisor_thread.is_alive()
                or not supervisor_profile or not supervisor_profile.authorized):
            raise HTTPException(409, detail={"code": "REVIEW_NOT_READY"})
        events = supervisor_repository.load_session_events()
        if (not events or events[-1]["session_id"] != body.get("session_id")
                or events[-1]["revision"] != body["revision"]):
            raise HTTPException(409, detail={"code": "STALE_REVIEW_REFRESH_SESSION"})
        if not any(row["event"] == "AUTHORIZATION_CONFIRMED"
                   and row["data"].get("target_id") == supervisor_profile.target_id for row in events):
            raise HTTPException(403, detail={"code": "AUTHORIZATION_REQUIRED"})

    @app.post("/api/v1/supervisor/stage")
    def archive_review(request: Request, body: object = Body(...)):
        guard_change(request)
        with supervisor_lock:
            require_review_revision(body)
            if supervisor.snapshot()["decision_in_progress"]:
                raise HTTPException(409, detail={"code": "APPROVAL_IN_PROGRESS"})
            if (type(body) is not dict
                    or set(body) not in (
                        {"session_id", "revision", "stage"},
                        {"session_id", "revision", "stage", "confirm"},
                    )
                    or type(body.get("stage")) is not str
                    or body["stage"] not in {item.value for item in AssessmentStage}
                    or ("confirm" in body and type(body["confirm"]) is not bool)):
                raise HTTPException(400, detail={"code": "INVALID_STAGE_TRANSITION"})
            archive = body["stage"] == AssessmentStage.SIGNED_OFF_AND_ARCHIVED.value
            if archive and body.get("confirm") is not True:
                raise HTTPException(400, detail={"code": "INVALID_STAGE_TRANSITION"})
            runtime = supervisor_snapshot_extra()["runner"]
            current = runtime["current_stage"]
            valid = False

            def record_stage(**fields):
                try:
                    supervisor.record_event("STAGE_TRANSITIONED", **fields)
                except ValueError as exc:
                    if str(exc) != "Cannot change stage during an approval decision":
                        raise
                    raise HTTPException(409, detail={"code": "APPROVAL_IN_PROGRESS"}) from None

            if current in {item.value for item in AssessmentStage}:
                if archive:
                    valid = STAGE_FORWARD_TRANSITIONS.get(AssessmentStage(current)) == AssessmentStage.SIGNED_OFF_AND_ARCHIVED
                else:
                    target = AssessmentStage(body["stage"])
                    valid = (
                        STAGE_FORWARD_TRANSITIONS.get(AssessmentStage(current)) == target
                        or target in STAGE_CONTROLLED_RETURNS.get(
                            AssessmentStage(current), frozenset()
                        )
                    )
            if not valid:
                raise HTTPException(400, detail={"code": "INVALID_STAGE_TRANSITION"})
            if archive:
                if not runtime["stage_readiness"]["can_archive"]:
                    raise HTTPException(409, detail={"code": "REVIEW_NOT_READY"})
                if (
                    runtime.get("publication_status") != "PUBLISHED"
                    or runtime.get("report_stale") is True
                    or runtime.get("published_revision") != (
                        runtime.get("accounting") or {}
                    ).get("archived_source_revision", body["revision"])
                    or not runtime["session_id"] == body["session_id"]
                ):
                    raise HTTPException(
                        409, detail={"code": "SIGNED_SOURCE_REVISION_REQUIRED"}
                    ) from None
                record_stage(
                    target_id=supervisor_profile.target_id,
                    from_stage=current, to_stage=body["stage"],
                    source_revision=body["revision"], content_revision=runtime["content_revision"],
                    review_digest=runtime["review_digest"], report_revision_id=runtime["report_revision_id"],
                    reviewer_id=OPERATOR_ROLE,
                )
            else:
                record_stage(
                    target_id=supervisor_profile.target_id,
                    from_stage=current, to_stage=body["stage"],
                    source_revision=body["revision"], reviewer_id=OPERATOR_ROLE,
                )
            return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/report/regenerate")
    def regenerate_report(request: Request, body: object = Body(...)):
        guard_change(request)
        with supervisor_lock:
            require_review_revision(body)
            if set(body) != {"session_id", "revision"}:
                raise HTTPException(400, detail={"code": "INVALID_REPORT_REQUEST"})
        export_review()
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/inventory")
    def inventory(request: Request, body: object = Body(...)):
        guard_change(request)
        with supervisor_lock:
            require_review_revision(body)
            routes = body.get("routes")
            source = body.get("source")
            role = body.get("auth_role", "anonymous")
            status = body.get("context_status", "unevaluated")
            reason = body.get("reason", "")
            if (set(body) - {"session_id", "revision", "source", "routes", "digest",
                             "auth_role", "context_status", "reason"}
                    or not isinstance(role, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", role)
                    or not isinstance(status, str) or status not in {
                        "known", "evaluated", "unevaluated", "excluded", "incomplete_evidence", "unsupported_context"}
                    or not isinstance(reason, str) or len(reason) > 1000
                    or (status not in {"known", "unevaluated"} and not reason.strip())
                    or not isinstance(source, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", source)
                    or not isinstance(routes, list) or not 1 <= len(routes) <= 256
                    or any(not isinstance(route, str) or not re.fullmatch(
                        r"/(?!/)[A-Za-z0-9/._{}-]{0,255}", route) for route in routes)
                    or len(routes) != len(set(routes))):
                raise HTTPException(400, detail={"code": "INVALID_ROUTE_MANIFEST"})
            manifest = supervisor_repository.redact({
                "source": source, "routes": routes, "auth_role": role,
                "context_status": status, "reason": reason.strip()})
            if manifest["auth_role"] != role or manifest["source"] != source or manifest["routes"] != routes:
                raise HTTPException(400, detail={"code": "REDACT_MANIFEST_IDENTIFIERS"})
            digest = hashlib.sha256(json.dumps(manifest, sort_keys=True, ensure_ascii=False,
                                               separators=(",", ":")).encode()).hexdigest()
            if "digest" not in body:
                return JSONResponse({**manifest, "digest": digest}, headers={"Cache-Control": "no-store"})
            if digest != body["digest"]:
                raise HTTPException(409, detail={"code": "STALE_PREVIEW"})
            entry = supervisor_repository.save_application_inventory(
                target_id=supervisor_profile.target_id, inventory_type="route_manifest",
                asset_identity={"source": source, "auth_role": role}, content=manifest, redacted=True,
                context_status=status, reason=manifest["reason"] or "Operator supplied route manifest")
        publish_review()
        return JSONResponse({"inventory_id": entry["inventory_id"]}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/review/complete")
    @app.post("/api/v1/supervisor/review/reopen")
    def complete_review(request: Request, body: object = Body(...)):
        guard_change(request)
        with supervisor_lock:
            require_review_revision(body)
            reopening = request.url.path.endswith("/reopen")
            partial = supervisor_runner.status == "max_turns"
            reason = body.get("reason", "" if partial or reopening else "Reviewed the recorded evaluations")
            if (set(body) - {"session_id", "revision", "reason"} or type(reason) is not str
                    or not reason.strip() or len(reason) > 1000):
                raise HTTPException(400, detail={"code": "REVIEW_REASON_REQUIRED"})
            if ((supervisor.snapshot()["review_state"] == "SIGNED_OFF") != reopening
                    or supervisor_runner.status not in {"provider_complete", "max_turns"}
                    or (not reopening and (supervisor_repository.get_evidence_integrity()["integrity_issues"]
                        or (not partial and not supervisor_repository.get_session_accounting()["evaluated_wstg_controls"])))):
                raise HTTPException(409, detail={"code": "REVIEW_NOT_READY"})
            supervisor.record_event("REVIEW_REOPENED" if reopening else "REVIEW_COMPLETED",
                                    target_id=supervisor_profile.target_id,
                                    reason=supervisor_repository.redact(reason.strip()),
                                    reviewer_id="authenticated-supervisor-operator")
        export_review()
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/evaluations")
    def review_control(request: Request, body: object = Body(...)):
        guard_change(request)
        required = {"session_id", "revision", "control_id", "status", "reason",
                    "asset_identity", "evidence_ids", "decision_ids"}
        if (type(body) is not dict or not required <= set(body)
                or set(body) - required - {"applicability_justification"}
                or type(body["revision"]) is not int
                or type(body["asset_identity"]) is not dict
                or set(body["asset_identity"]) != {"route", "auth_role"}
                or type(body["asset_identity"]["route"]) is not str
                or not re.fullmatch(r"/(?!/)[^?#\s]{0,511}", body["asset_identity"]["route"])):
            raise HTTPException(400, detail={"code": "INVALID_CONTROL_REVIEW"})
        with supervisor_lock:
            require_mutable_session()
            repo = supervisor_repository
            profile = supervisor_profile
            if (not repo or not profile or not profile.authorized or not supervisor_thread
                    or supervisor_thread.is_alive()):
                raise HTTPException(409, detail={"code": "REVIEW_REQUIRES_ENDED_SESSION"})
            events = repo.load_session_events()
            if (not events or events[0]["session_id"] != body["session_id"]
                    or events[-1]["revision"] != body["revision"]):
                raise HTTPException(409, detail={"code": "STALE_REVIEW_REFRESH_SESSION"})
            if not any(event["event"] == "AUTHORIZATION_CONFIRMED"
                       and event["data"].get("target_id") == profile.target_id for event in events):
                raise HTTPException(403, detail={"code": "AUTHORIZATION_REQUIRED"})
            try:
                entry = repo.record_control_evaluation(
                    target_id=profile.target_id, reviewer_id="authenticated-supervisor-operator",
                    **{k: v for k, v in body.items() if k not in {"session_id", "revision"}},
                )
            except ValueError as exc:
                raise HTTPException(400, detail={"code": "INVALID_CONTROL_REVIEW",
                                                "message": "Invalid control evaluation"}) from None
        publish_review()
        return JSONResponse(entry, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/signals/{signal_id}/dismiss")
    def dismiss_candidate_signal(request: Request, signal_id: str, body: object = Body(default=None)):
        guard_change(request)
        if not isinstance(signal_id, str) or re.fullmatch(r"signal-[0-9a-f]{16}", signal_id) is None:
            raise HTTPException(400, detail={"code": "INVALID_SIGNAL_DISMISSAL"})
        payload = {} if body is None else body
        if type(payload) is not dict or set(payload) - {"reason"}:
            raise HTTPException(400, detail={"code": "INVALID_SIGNAL_DISMISSAL"})
        reason = payload.get("reason", "")
        if type(reason) is not str or len(reason) > 500:
            raise HTTPException(400, detail={"code": "INVALID_SIGNAL_DISMISSAL"})
        clean_reason = reason.strip() or "Dismissed by operator as not a finding."
        with supervisor_lock:
            require_mutable_session()
            repository = supervisor_repository
            profile = supervisor_profile
            if repository is None or profile is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            evaluations = repository.get_control_evaluations(target_id=profile.target_id)
            reviewed = repository.reviewed_findings(evaluations, profile.target_id)
            signals = repository.candidate_signals(reviewed, profile.target_id)
            target_signal = next((row for row in signals if row["signal_id"] == signal_id), None)
            if target_signal is None:
                raise HTTPException(404, detail={"code": "SIGNAL_NOT_FOUND"})
            if target_signal["status"] == "PROMOTED":
                raise HTTPException(409, detail={"code": "SIGNAL_ALREADY_PROMOTED"})
            if target_signal["status"] != "DISMISSED":
                supervisor.record_event(
                    "CANDIDATE_SIGNAL_DISMISSED",
                    signal_id=signal_id,
                    target_id=profile.target_id,
                    evidence_id=target_signal.get("evidence_id"),
                    reviewer_id="authenticated-supervisor-operator",
                    reason=repository.redact(clean_reason),
                )
            updated_signals = repository.candidate_signals(reviewed, profile.target_id)
            updated_signal = next((row for row in updated_signals if row["signal_id"] == signal_id), None)
        return JSONResponse(
            {
                "ok": True,
                "signal": updated_signal,
                "candidate_signals": updated_signals,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/findings/remediation")
    def review_remediation(request: Request, body: object = Body(...)):
        guard_change(request)
        with supervisor_lock:
            require_review_revision(body)
            if (set(body) != {"session_id", "revision", "finding_id", "resolution", "reason"}
                    or type(body["resolution"]) is not str or body["resolution"] not in {
                        "ACCEPTED_RISK", "REMEDIATION_PENDING", "RESOLVED", "REVIEW_REQUIRED", "WITHDRAWN"}
                    or type(body["reason"]) is not str or not body["reason"].strip()
                    or len(body["reason"]) > 1000):
                raise HTTPException(400, detail={"code": "INVALID_REMEDIATION"})
            findings = supervisor_repository.reviewed_findings(
                supervisor_repository.get_control_evaluations(), supervisor_profile.target_id)
            if not any(row["finding_id"] == body["finding_id"] for row in findings):
                raise HTTPException(404, detail={"code": "UNKNOWN_FINDING"})
            event = "FINDING_WITHDRAWN" if body["resolution"] == "WITHDRAWN" else "REMEDIATION_REVIEWED"
            supervisor.record_event(event, subject_id=body["finding_id"], target_id=supervisor_profile.target_id,
                                    resolution=body["resolution"], reviewer_id="authenticated-supervisor-operator",
                                    reason=supervisor_repository.redact(body["reason"].strip()))
        publish_review()
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/supervisor/findings/verify")
    def verify_supervisor_finding(request: Request, body: object = Body(...)):
        guard_change(request)
        required_fields = {
            "evidence_id", "vuln_class", "severity", "remediation_note"
        }
        if type(body) is not dict or set(body) - {"run_id", "evidence_ids", "justification", "severity_reason", "suggested_severity"} != required_fields:
            raise HTTPException(400, detail={"code": "INVALID_FINDING_VERIFICATION"})

        evidence_id = body["evidence_id"]
        evidence_ids = body.get("evidence_ids", [evidence_id])
        justification = body.get("justification", "Verified by authenticated operator")
        severity_reason = body.get("severity_reason", "Operator severity assessment")
        suggested_severity = body.get("suggested_severity")
        if suggested_severity is not None and (
            type(suggested_severity) is not str
            or suggested_severity not in {"NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        ):
            raise HTTPException(400, detail={"code": "INVALID_FINDING_VERIFICATION"})
        if (type(evidence_ids) is not list or not 1 <= len(evidence_ids) <= 64
                or any(type(key) is not str for key in evidence_ids)
                or len(set(evidence_ids)) != len(evidence_ids) or evidence_id not in evidence_ids
                or any(type(value) is not str or not value.strip() or len(value) > 1000
                       for value in (justification, severity_reason))):
            raise HTTPException(400, detail={"code": "INVALID_FINDING_VERIFICATION"})
        vuln_class = body["vuln_class"]
        severity = body["severity"]
        remediation_note = body["remediation_note"]
        if (
            type(evidence_id) is not str
            or re.fullmatch(r"ev-[0-9]{3,9}", evidence_id) is None
            or type(vuln_class) is not str
            or not vuln_class.strip()
            or len(vuln_class) > 128
            or type(severity) is not str
            or severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
            or type(remediation_note) is not str
            or not remediation_note.strip()
            or len(remediation_note) > 2000
        ):
            raise HTTPException(400, detail={"code": "INVALID_FINDING_VERIFICATION"})

        from reporting.assessment_report import map_verified_finding

        with supervisor_lock:
            require_mutable_session()
            repository = supervisor_repository
            profile = supervisor_profile
            auth_vault = supervisor_auth_vault
            if repository is None or profile is None or auth_vault is None:
                raise HTTPException(404, detail={"code": "SUPERVISOR_NOT_STARTED"})
            if ("run_id" in body and body["run_id"] != supervisor_runtime["run_id"]):
                raise HTTPException(409, detail={"code": "STALE_REVIEW_REFRESH_SESSION"})
            if not profile.authorized or not any(
                event["event"] == "AUTHORIZATION_CONFIRMED"
                and event["data"].get("target_id") == profile.target_id
                for event in repository.load_session_events()
            ):
                raise HTTPException(403, detail={"code": "AUTHORIZATION_REQUIRED"})
            records = repository.get_evidence_records(target_id=profile.target_id)
            if not set(evidence_ids) <= {record.evidence_id for record in records}:
                raise HTTPException(404, detail={"code": "EXECUTED_EVIDENCE_NOT_FOUND"})
            mapped = map_verified_finding(vuln_class.strip())
            for event in repository.reviewed_findings(repository.get_control_evaluations(), profile.target_id):
                if (
                    event.get("finding_verified") is True
                    and set(evidence_ids) == set(event.get("evidence_ids", []))
                    and map_verified_finding(event.get("vuln_class")) == mapped
                ):
                    raise HTTPException(409, detail={"code": "EVIDENCE_ALREADY_VERIFIED"})

            if mapped is None:
                raise HTTPException(400, detail={"code": "UNSUPPORTED_VULN_CLASS"})
            safe_remediation = auth_vault.redact(remediation_note.strip())
            finding_id = "finding-" + secrets.token_urlsafe(16)
            finding = {
                "status": "FINDING_VERIFIED",
                "finding_id": finding_id,
                "finding_verified": True,
                "verified": True,
                "verification_status": "VERIFIED",
                "target_id": profile.target_id,
                "vuln_class": vuln_class.strip().upper(),
                "wstg_category": mapped[0],
                "cwe_id": mapped[1],
                "severity": severity,
                "confirmed_severity": severity,
                **({"suggested_severity": suggested_severity} if suggested_severity else {}),
                "remediation_note": safe_remediation,
                "evidence_id": evidence_id,
                "evidence_ids": evidence_ids,
                "reviewer_id": "authenticated-supervisor-operator",
                "justification": auth_vault.redact(justification),
                "severity_reason": auth_vault.redact(severity_reason),
            }
            record = next(
                item for item in records if item.evidence_id == evidence_id
            )
            if any(item.auth_role != record.auth_role or
                   (item.route_template or item.endpoint) != (record.route_template or record.endpoint)
                   for item in records if item.evidence_id in evidence_ids):
                raise HTTPException(400, detail={"code": "INCOMPATIBLE_EVIDENCE"})
            repository.record_control_evaluation(
                target_id=profile.target_id,
                asset_identity={
                    "route": record.route_template or record.endpoint,
                    "auth_role": record.auth_role,
                },
                control_id=mapped[0],
                status="VERIFIED",
                evidence_ids=evidence_ids,
                decision_ids=[finding_id],
                _finding=finding,
                reason=finding["justification"],
                reviewer_id="authenticated-supervisor-operator",
            )
        publish_review()

        return JSONResponse(
            {
                "ok": True,
                "finding_id": finding_id,
                "evidence_id": evidence_id,
                "wstg_category": mapped[0],
                "cwe_id": mapped[1],
                "severity": severity,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/v1/supervisor/reports")
    def supervisor_reports(
        request: Request, cursor: str | None = None, page_size: int = 100,
    ):
        guard(request)
        if not 1 <= page_size <= 100:
            raise HTTPException(
                400, detail={"code": "INVALID_REPORT_PAGE"}
            )
        try:
            with supervisor_lock:
                current_dir = supervisor_run_dir
                running = bool(supervisor_thread and supervisor_thread.is_alive())
                current_state = supervisor.snapshot()["state"]
            from sentinelgate.archive_service import supervisor_report_catalog
            catalog = supervisor_report_catalog(
                broker.root, current_dir, running, current_state,
                recovery_errors, invalid_archive_metadata_logged,
                cursor=cursor, page_size=page_size,
            )
            from evidence_store.repository import redact_values
            catalog = redact_values(catalog, (getattr(broker, "token", None),))
        except ValueError:
            raise HTTPException(
                400, detail={"code": "INVALID_REPORT_CURSOR"}
            ) from None
        except (OSError, RecursionError):
            _LOGGER.error("Could not list supervised assessment reports")
            raise HTTPException(
                503, detail={"code": "SUPERVISOR_REPORT_CATALOG_UNAVAILABLE"}
            ) from None
        return JSONResponse(
            catalog,
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/supervisor/reports/{run_id}/cleanup")
    def cleanup_orphan_supervisor_report(request: Request, run_id: str, body: object = Body(default=None)):
        guard_change(request)
        if _SUPERVISOR_ARCHIVE_ID.fullmatch(run_id) is None:
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
        payload = {} if body is None else body
        if type(payload) is not dict or set(payload) - {"action", "reason"}:
            raise HTTPException(400, detail={"code": "INVALID_CLEANUP_ACTION"})
        action = payload.get("action", "delete")
        reason = payload.get("reason", "")
        if type(action) is not str or action not in {"delete", "archive"} or type(reason) is not str or len(reason) > 500:
            raise HTTPException(400, detail={"code": "INVALID_CLEANUP_ACTION"})
        run_dir = Path(broker.root) / f"sg-{run_id}"
        with supervisor_lock:
            current = run_dir == supervisor_run_dir
            if current and (
                (supervisor_thread is not None and supervisor_thread.is_alive())
                or (supervisor_thread is None and supervisor_runtime["started"])
            ):
                raise HTTPException(409, detail={"code": "SESSION_ACTIVE"})
            from sentinelgate.archive_service import cleanup_orphan_run
            try:
                result = cleanup_orphan_run(
                    broker.root,
                    run_id,
                    recovery_errors=recovery_errors,
                    action=action,
                    reason=reason,
                )
            except FileNotFoundError:
                raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"}) from None
            except ValueError:
                raise HTTPException(400, detail={"code": "INVALID_CLEANUP_ACTION"}) from None
            except RuntimeError:
                raise HTTPException(409, detail={"code": "NOT_AN_ORPHAN_RUN"}) from None
            except PermissionError as exc:
                code = str(exc) if str(exc) in {"SESSION_ARCHIVED", "ARCHIVE_RECOVERY_REQUIRED"} else "ARCHIVE_RECOVERY_REQUIRED"
                raise HTTPException(409, detail={"code": code}) from None
            except OSError:
                _LOGGER.error("Could not clean up orphan report %s", run_id)
                raise HTTPException(503, detail={"code": "ORPHAN_CLEANUP_FAILED"}) from None
            if current:
                reset_supervisor_session()
            invalid_archive_metadata_logged.discard(run_id)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.delete("/api/v1/supervisor/reports/{run_id}")
    def delete_supervisor_report(request: Request, run_id: str, allow_orphan: bool = False):
        guard_change(request)
        if _SUPERVISOR_ARCHIVE_ID.fullmatch(run_id) is None:
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})

        run_dir = Path(broker.root) / f"sg-{run_id}"
        with supervisor_lock:
            current = run_dir == supervisor_run_dir
            if current and (
                (supervisor_thread is not None and supervisor_thread.is_alive())
                or (supervisor_thread is None and supervisor_runtime["started"])
            ):
                raise HTTPException(409, detail={"code": "SESSION_ACTIVE"})
            if allow_orphan:
                from sentinelgate.archive_service import cleanup_orphan_run
                try:
                    result = cleanup_orphan_run(
                        broker.root,
                        run_id,
                        recovery_errors=recovery_errors,
                        action="delete",
                    )
                except FileNotFoundError:
                    raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"}) from None
                except RuntimeError:
                    raise HTTPException(409, detail={"code": "NOT_AN_ORPHAN_RUN"}) from None
                except PermissionError as exc:
                    code = str(exc) if str(exc) in {"SESSION_ARCHIVED", "ARCHIVE_RECOVERY_REQUIRED"} else "ARCHIVE_RECOVERY_REQUIRED"
                    raise HTTPException(409, detail={"code": code}) from None
                except OSError:
                    _LOGGER.error("Could not delete orphan report %s", run_id)
                    raise HTTPException(503, detail={"code": "ORPHAN_CLEANUP_FAILED"}) from None
                if current:
                    reset_supervisor_session()
                invalid_archive_metadata_logged.discard(run_id)
                return JSONResponse(result, headers={"Cache-Control": "no-store"})
            try:
                # Check both trees before removing either. Delete the catalog entry last
                # so the operator can retry if removal of the mirror fails.
                check_report_path(run_dir)
                mirror = audit_report_dir(run_dir)
                folders = []
                for folder in dict.fromkeys((mirror, run_dir)):
                    if not folder.exists():
                        continue
                    if not folder.is_dir() or folder.resolve() != folder:
                        raise ValueError("Invalid archive folder")
                    if any(is_report_link(child) for child in folder.rglob("*")):
                        raise ValueError("Unsafe archive entry")
                    folders.append(folder)
                if not folders:
                    raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
                from reporting.publication import archive_lock, mutation_blocker, pending_delete, sync_directory
                from evidence_store.repository import EvidenceRepository
                journal = run_dir / "evidence" / "session-events.jsonl"
                stamp = EvidenceRepository._log_stamp(journal)
                if stamp:
                    stored = EvidenceRepository(storage_dir=str(journal.parent), rebuild_projection=False)
                    if stored.is_archived():
                        raise HTTPException(409, detail={"code": "SESSION_ARCHIVED"})
                    if stored.get_evidence_integrity()["integrity_issues"]:
                        raise HTTPException(409, detail={"code": "ARCHIVE_RECOVERY_REQUIRED"})
                with archive_lock(*folders):
                    if (run_dir.name in recovery_errors
                            or os.path.lexists(pending_delete(run_dir))
                            or mutation_blocker(folders)
                            or any(any(folder.rglob("*.stage")) for folder in folders)):
                        raise HTTPException(409, detail={"code": "ARCHIVE_RECOVERY_REQUIRED"})
                    if stamp != EvidenceRepository._log_stamp(journal):
                        raise HTTPException(409, detail={"code": "SESSION_CHANGED"})
                    from reporting.session_catalog import assessment_revisions, load_assessment_report_snapshot
                    from reporting.publication import REPORT
                    from sentinelgate.archive_service import _read_metadata, _validate_metadata
                    try:
                        snapshots = []
                        for folder in folders:
                            metadata = folder / "supervisor-session.json"
                            if metadata.exists():
                                _validate_metadata(folder, _read_metadata(metadata))
                            if (folder / REPORT).exists():
                                snapshots.append(load_assessment_report_snapshot(folder / REPORT))
                                assessment_revisions(folder / REPORT)
                        if run_dir not in folders or (len(snapshots) == 2 and snapshots[0] != snapshots[1]):
                            raise ValueError("Ambiguous archive")
                    except (ValueError, RecursionError):
                        raise HTTPException(409, detail={"code": "ARCHIVE_RECOVERY_REQUIRED"}) from None
                    marker = pending_delete(run_dir)
                    try:
                        marker.touch(exist_ok=False)
                        sync_directory(marker.parent)
                        for folder in folders:
                            shutil.rmtree(folder)
                            sync_directory(folder.parent)
                        marker.unlink()
                        sync_directory(marker.parent)
                    except OSError:
                        recovery_errors.add(run_dir.name)
                        raise HTTPException(503, detail={"code": "REPORT_DELETE_INCOMPLETE"}) from None
            except ValueError:
                raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"}) from None
            except OSError:
                _LOGGER.error("Could not delete supervised report %s", run_id)
                raise HTTPException(503, detail={"code": "REPORT_DELETE_FAILED"}) from None
            if current:
                reset_supervisor_session()
            invalid_archive_metadata_logged.discard(run_id)
        return JSONResponse({"ok": True, "run_id": run_id}, headers={"Cache-Control": "no-store"})

    def read_export(path):
        from evidence_store.repository import redact_values
        snapshot = load_assessment_report_snapshot(path)
        if supervisor_repository is not None:
            snapshot = supervisor_repository.redact(snapshot)
        return redact_values(snapshot, (getattr(broker, "token", None),))

    def report_download_name(run_id, report, format):
        source_revision = report.get(
            "source_revision",
            (report.get("progress_accounting") or {}).get("revision"),
        )
        revision = str(source_revision) if type(source_revision) is int else "unknown"
        return f'sentinelgate-wstg-report-{run_id}-r{revision}.{format}'

    @app.get("/api/v1/supervisor/reports/{run_id}")
    def historical_supervisor_report(
        request: Request, run_id: str, format: str = "json",
        revision: int | None = None, compare_to: int | None = None,
    ):
        guard(request)
        if format not in {"json", "html", "sarif"}:
            raise HTTPException(400, detail={"code": "INVALID_REPORT_FORMAT"})
        if _SUPERVISOR_ARCHIVE_ID.fullmatch(run_id) is None:
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
        root = Path(broker.root)
        if root.is_symlink() or not root.is_dir() or root.resolve() != root:
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
        run_dir = root / ("sg-" + run_id)
        if run_dir.name in recovery_errors:
            raise HTTPException(503, detail={"code": "REPORT_RECOVERY_REQUIRED"})
        report_path = run_dir / "sentinelgate-wstg-report.json"
        if (
            run_dir.is_symlink()
            or not run_dir.is_dir()
            or report_path.is_symlink()
            or not report_path.is_file()
        ):
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})
        try:
            revisions = assessment_revisions(report_path)
            if any(index is not None and not 1 <= index <= len(revisions)
                   for index in (revision, compare_to)):
                raise HTTPException(404, detail={"code": "REVISION_NOT_FOUND"})
            selected = revisions[revision - 1] if revision else report_path
            report_data = read_export(selected)
            from reporting.publication import verify_audit_directory
            integrity = verify_audit_directory(run_dir)
            coverage = integrity.get("coverage", "UNAVAILABLE")
            covered = (integrity["state"] == "VERIFIED"
                       and selected.relative_to(run_dir).as_posix() in integrity["covered_files"])
            if compare_to:
                return JSONResponse(compare_assessment_reports(
                    read_export(revisions[compare_to - 1]), report_data
                ), headers={"Cache-Control": "no-store"})
        except (OSError, ValueError):
            _LOGGER.error(
                "Could not read historical supervisor report %s", run_id
            )
            raise HTTPException(
                503, detail={"code": "REPORT_UNAVAILABLE"}
            ) from None
        if type(report_data) is not dict:
            raise HTTPException(503, detail={"code": "REPORT_UNAVAILABLE"})
        headers = {
            "X-Archive-Coverage": coverage,
            "X-Source-Verified": str(covered).lower(),
            "X-Artifact-Mode": "rendered" if format != "json" else "stored-json-projection",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": (
                'attachment; filename="' + report_download_name(
                    run_id, report_data, format
                ) + '"'
            ),
        }
        if format == "sarif":
            from reporting.control_catalog import render_sarif
            try:
                output = render_sarif(report_data)
            except (KeyError, ValueError, TypeError):
                raise HTTPException(503, detail={"code": "INVALID_REPORT_FINDINGS"}) from None
            return JSONResponse(output, headers={
                **headers,
                "Content-Disposition": 'attachment; filename="' + report_download_name(
                    run_id, report_data, "sarif"
                ) + '"',
            })
        if format == "json":
            return JSONResponse(report_data, headers=headers)
        from reporting.assessment_report import render_assessment_html

        return HTMLResponse(render_assessment_html(report_data), headers=headers)

    @app.get("/api/v1/supervisor/report")
    def supervisor_report(
        request: Request, format: str = "json", run_id: str | None = None
    ):
        guard(request)
        if format not in {"json", "html", "sarif"}:
            raise HTTPException(400, detail={"code": "INVALID_REPORT_FORMAT"})
        if run_id is not None:
            return historical_supervisor_report(request, run_id, format)
        with supervisor_lock:
            if supervisor_thread is None or supervisor_thread.is_alive():
                raise HTTPException(409, detail={"code": "REPORT_NOT_READY"})
            report_path = (
                supervisor_run_dir / "sentinelgate-wstg-report.json"
                if supervisor_run_dir is not None else None
            )
            accounting = (
                supervisor_repository.get_session_accounting()
                if supervisor_repository is not None else {}
            )
            session_id = (
                supervisor_repository.session_id
                if supervisor_repository is not None else None
            )
            runtime_state = supervisor_runtime.get("status")
            publication_error = getattr(
                supervisor_runner, "publication_error", None
            )
        if report_path is None or report_path.is_symlink() or not report_path.is_file():
            raise HTTPException(404, detail={"code": "REPORT_NOT_FOUND"})

        from reporting.assessment_report import render_assessment_html


        try:
            report_data = read_export(report_path)
            publication = publication_status(
                report_data, accounting,
                receipt=(
                    {
                        "event": "REPORT_PUBLICATION_FAILED",
                        "source_revision": accounting.get("revision"),
                        "error": publication_error,
                    }
                    if publication_error else None
                ),
                session_state=_supervisor_session_state(
                    runtime_state, running=False,
                ),
                editable=True,
            )
        except (OSError, ValueError, RecursionError):
            _LOGGER.error("Could not read current supervisor report")
            raise HTTPException(
                503, detail={"code": "REPORT_UNAVAILABLE"}
            ) from None
        if (
            publication["publication_status"] != "PUBLISHED"
            or publication["report_stale"] is True
            or report_data.get("session_id") != session_id
        ):
            raise HTTPException(
                409, detail={"code": "REPORT_NOT_FRESH"}
            )
        headers = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Report-Fresh": "true",
        }
        headers["X-Artifact-Mode"] = "rendered" if format != "json" else "stored-json-projection"
        if format == "sarif":
            from reporting.control_catalog import render_sarif
            try:
                output = render_sarif(report_data)
            except (KeyError, ValueError, TypeError):
                raise HTTPException(503, detail={"code": "INVALID_REPORT_FINDINGS"}) from None
            return JSONResponse(output, headers={
                **headers,
                "Content-Disposition": 'attachment; filename="' + report_download_name(
                    report_path.parent.name.removeprefix("sg-"), report_data, "sarif"
                ) + '"',
            })
        if format == "json":
            return JSONResponse(
                report_data,
                headers={
                    **headers,
                    "Content-Disposition": 'attachment; filename="' + report_download_name(
                        report_path.parent.name.removeprefix("sg-"), report_data, "json"
                    ) + '"',
                },
            )
        return HTMLResponse(
            render_assessment_html(report_data),
            headers={
                **headers,
                "Content-Disposition": 'attachment; filename="' + report_download_name(
                    report_path.parent.name.removeprefix("sg-"), report_data, "html"
                ) + '"',
            },
        )

    @app.get("/api/v1/connected/headers")
    def current(request: Request):
        guard(request)
        with lock:
            check_headers_idle()
            return snapshot()

    @app.post("/api/v1/connected/headers")
    def change(request: Request, body: dict = Body(...)):
        nonlocal header_busy
        guard_change(request)
        with lock:
            check_headers_idle()
            header_busy = True
        try:
            return apply_change(body)
        finally:
            with header_idle:
                header_busy = False
                header_idle.notify_all()

    def apply_change(body):
        nonlocal run, provider
        if body.get("command") == "start":
            if run and not run.closed:
                raise HTTPException(409, detail={"code": "ASSESSMENT_ALREADY_OPEN"})
            legacy_start = (
                {"command", "context_id", "provider_id", "urls"}
                <= set(body)
                and not set(body) - {
                    "command", "context_id", "provider_id", "urls",
                    "objective", "policy_mode",
                }
            )
            browser_start = (
                {"command", "provider", "target_url", "policy_mode"}
                <= set(body)
                and not set(body) - {
                    "command", "context_id", "provider", "target_url",
                    "objective", "policy_mode", "authorized_scope", "max_steps",
                }
            )
            if not legacy_start and not browser_start:
                raise HTTPException(400, detail={"code": "INVALID_START"})
            options = {}
            if "objective" in body:
                objective = body["objective"]
                if (not isinstance(objective, str) or not objective.strip() or len(objective) > 500
                        or broker.token in objective or not all(c.isprintable() or c in "\r\n" for c in objective)):
                    raise HTTPException(400, detail={"code": "INVALID_ASSESSMENT_OBJECTIVE"})
                options["objective"] = objective
            policy_mode = body.get("policy_mode", "balanced")
            if policy_mode not in {"balanced", "double_check_all", "read_only"}:
                raise HTTPException(400, detail={"code": "INVALID_POLICY_MODE"})
            credential = None
            if browser_start:
                url = body["target_url"]
                if type(url) is not str or broker.token in url:
                    raise HTTPException(400, detail={"code": "INVALID_TARGET_URL"})
                try:
                    config = _browser_provider_config(body["provider"])
                    if config.get("credential_env") or config.get("api_key_env"):
                        credential_config = dict(config)
                        credential_config["credential_env"] = config.get(
                            "credential_env", config.get("api_key_env")
                        )
                        credential = _provider_key(credential_config, broker.env_file)
                except (ValueError, TypeError, OSError):
                    raise HTTPException(400, detail={"code": "INVALID_PROVIDER_CONFIGURATION"}) from None
                persisted_values = [
                    url,
                    options.get("objective", ""),
                    config.get("model", ""),
                    config.get("base_url", ""),
                ]
                if any(
                    secret and any(secret in value for value in persisted_values)
                    for secret in (broker.token, credential)
                ):
                    raise HTTPException(400, detail={"code": "SENSITIVE_PROVIDER_INPUT"})
                profile = broker.profiles().get(str(body.get("context_id", "")))
                if body.get("authorized_scope") is True or not profile or not profile.authorized or not profile.is_url_allowed(url):
                    if body.get("authorized_scope") is not True:
                        raise HTTPException(400, detail={"code": "TARGET_AUTHORIZATION_REQUIRED"})
                    try:
                        requested_profile, url = _browser_target_profile(url)
                        profile = broker.profiles().get(requested_profile.target_id)
                        if profile is None:
                            registration = getattr(broker, "register_profile", None)
                            if registration is None:
                                raise ValueError("Target profile registration is disabled")
                            registered = registration({
                                "version": 1,
                                "target_id": requested_profile.target_id,
                                "base_url": requested_profile.base_url,
                                "authorized": True,
                                "allowed_origins": sorted(requested_profile.allowed_origins),
                                "allowed_methods": ["GET", "HEAD"],
                                "max_payload_length": 1,
                                "allowed_ip_cidrs": sorted(requested_profile.allowed_ip_cidrs),
                                "scope_description": requested_profile.scope_description,
                            })
                            profile = broker.profiles()[registered["profile"]["target_id"]]
                        elif (
                            profile.base_url != requested_profile.base_url
                            or profile.allowed_hosts != requested_profile.allowed_hosts
                            or profile.allowed_schemes != requested_profile.allowed_schemes
                            or profile.allowed_ports != requested_profile.allowed_ports
                            or profile.authorized is not True
                            or profile.allowed_origins != requested_profile.allowed_origins
                            or profile.allowed_ip_cidrs != requested_profile.allowed_ip_cidrs
                            or profile.allowed_methods != frozenset({"GET", "HEAD"})
                        ):
                            raise ValueError("Registered browser profile has changed")
                    except HTTPException:
                        raise
                    except (ValueError, OSError, RuntimeError, TypeError):
                        raise HTTPException(400, detail={"code": "TARGET_SCOPE_REGISTRATION_FAILED"}) from None
                urls = [url]
            else:
                profile = broker.profiles().get(str(body["context_id"]))
                if not profile or not profile.authorized:
                    raise HTTPException(400, detail={"code": "SELECT_AUTHORIZED_TARGET_AND_PROVIDER"})
                urls = body["urls"]
                config = broker.providers.get(str(body["provider_id"]))
            if type(urls) is not list or not 1 <= len(urls) <= 16 or any(
                    type(url) is not str or broker.token in url for url in urls):
                raise HTTPException(400, detail={"code": "INVALID_URL_LIST"})
            try:
                if credential is None and (config.get("credential_env") or config.get("api_key_env")):
                    credential_config = dict(config)
                    credential_config["credential_env"] = config.get(
                        "credential_env", config.get("api_key_env")
                    )
                    credential = _provider_key(credential_config, broker.env_file)
                elif config.get("kind") == "openai-compatible":
                    raise ValueError("Provider credential reference is required")
                provider_profile = _browser_provider_scope(profile, config)
                client = build_configured_provider(
                    config, profile=provider_profile, credential=credential
                )
                client.max_output_tokens = 2048
            except (ValueError, OSError, RuntimeError, TypeError):
                raise HTTPException(400, detail={"code": "CHECK_PROVIDER_CONFIG_AND_CREDENTIAL"}) from None
            try:
                max_steps = body.get("max_steps", 2 * len(urls) + 2)
                if type(max_steps) is not int or not 1 <= max_steps <= 16:
                    raise HTTPException(400, detail={"code": "INVALID_MAX_STEPS"})
                run = Assessment(profile, {f"check-{i}": u for i, u in enumerate(urls, 1)},
                                 broker.root / ("headers-" + secrets.token_hex(16)),
                                 lambda messages: _model_text(client, messages)[0],
                                 {"provider": config["kind"], "model": config["model"]},
                                 policy_mode=policy_mode, max_steps=max_steps, **options)
            except Exception as exc:
                client.client.close()
                if isinstance(exc, ValueError):
                    raise HTTPException(400, detail={"code": "CHECK_CANONICAL_HEAD_URLS_AND_SCOPE"}) from None
                raise
            provider = client
            with lock:
                broker.supervised_target = profile.target_id
        else:
            if (not run
                    or not {"command", "revision", "key"} <= set(body)
                    or set(body) - {"command", "revision", "key", "reason"}):
                raise HTTPException(400, detail={"code": "INVALID_OPERATOR_ACTION"})
            try:
                run.act(
                    body["command"], body["revision"], body["key"],
                    reason=body.get("reason", ""),
                )
            except (ValueError, TypeError):
                raise HTTPException(409, detail={"code": "INVALID_OR_STALE_ACTION"}) from None
            finally:
                if run.closed:
                    with lock:
                        broker.supervised_target = None
                if run.closed and provider:
                    provider.client.close()
                    provider = None
        return snapshot()

    def shutdown():
        def cleanup(callback):
            try:
                callback()
            except Exception as exc:
                _LOGGER.error("Workspace cleanup failed (%s)", type(exc).__name__)

        closing.set()
        worker = supervisor_thread
        if worker and worker.is_alive():
            if supervisor.lock.acquire(timeout=0.5):
                try:
                    if (
                        supervisor.state not in {"KILLED", "INTERRUPTED"}
                        and supervisor._decision_owner is None
                    ):
                        supervisor._interrupt()
                finally:
                    supervisor.lock.release()
            cleanup(lambda: worker.join(timeout=5))
        if worker and worker.is_alive():
            _LOGGER.error("Supervisor still active at shutdown")
        cleanup(close_supervisor_resources)
        cleanup(stop_managed_llm)
        cleanup(stop_managed_docker_target)
        acquired = header_idle.acquire(timeout=5)
        if acquired:
            try:
                if not header_idle.wait_for(lambda: not header_busy, timeout=5):
                    _LOGGER.error("Header worker still active at shutdown")
                elif run and not run.closed:
                    cleanup(lambda: run.finish("SERVICE_STOPPED"))
            finally:
                header_idle.release()
        else:
            _LOGGER.error("Header resources still busy at shutdown")
        if provider:
            cleanup(provider.client.close)
    app.state.supervised_workspace_shutdown = shutdown
    return shutdown
