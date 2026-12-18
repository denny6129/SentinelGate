"""Opt-in single-operator browser orchestration of the decision-only runner.

The default API does not mount these routes. The browser cannot supply a provider
endpoint, credential, filesystem path, command, or execution authorization.
"""

import asyncio
import hmac
import json
import logging
from pathlib import Path
from tempfile import NamedTemporaryFile
import os
from types import MappingProxyType
import re
import secrets
import subprocess
import sys
import threading
import uuid

from fastapi import Body, HTTPException, Request
from fastapi.responses import JSONResponse

from contracts.schemas import _read_contract_json, load_target_profile
from sentinelgate.workbench import describe_profile

_LOGGER = logging.getLogger(__name__)


class ProfileRegistration:
    """Manage workspace target policies independently of assessment records."""

    def __init__(self, directory, profiles, publish, reserved_ids):
        self.directory = directory
        self.profiles = profiles
        self.publish = publish
        self.reserved = {name.casefold() for name in reserved_ids}
        self.lock = threading.Lock()

    def __call__(self, body):
        path = None
        with self.lock:
            try:
                raw = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
                if len(raw) > 65536:
                    raise ValueError("Profile too large")
                if self.directory.is_symlink() or self.directory.resolve() != self.directory:
                    raise OSError("Unsafe profile directory")
                with NamedTemporaryFile(dir=self.directory, suffix=".tmp", delete=False) as stream:
                    path = Path(stream.name)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                profile = load_target_profile(path)
                current = dict(self.profiles())
                if profile.target_id.casefold() in self.reserved | {k.casefold() for k in current}:
                    raise HTTPException(409, detail={"code": "PROFILE_ID_CONFLICT"})
                if len(current) >= 64 or len(list(self.directory.glob("*.json"))) >= 64:
                    raise HTTPException(429, detail={"code": "PROFILE_LIMIT"})
                # Random filename avoids platform-dependent reserved names. Hard-link
                # publication is exclusive and atomic; unsupported filesystems fail closed.
                destination = self.directory / ("registered-" + uuid.uuid4().hex + ".json")
                os.link(path, destination)
                current[profile.target_id] = profile
                self.publish(MappingProxyType(current))
                return {"registered": True, "execution_authorized": False,
                        "profile": describe_profile(profile)}
            except (ValueError, TypeError, UnicodeError, RecursionError):
                raise HTTPException(400, detail={"code": "INVALID_PROFILE"}) from None
            except OSError:
                raise HTTPException(503, detail={"code": "PROFILE_REGISTRATION_UNAVAILABLE"}) from None
            finally:
                if path is not None:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass

    def remove(self, target_id):
        with self.lock:
            current = dict(self.profiles())
            if target_id not in current or target_id.casefold() in self.reserved:
                raise HTTPException(404, detail={"code": "UNKNOWN_WORKSPACE_PROFILE"})
            try:
                if self.directory.resolve(strict=True) != self.directory:
                    raise ValueError
                matches = []
                for path in self.directory.glob("*.json"):
                    if path.resolve(strict=True) != path or not path.is_file():
                        raise ValueError
                    profile = load_target_profile(path)
                    if profile.target_id == target_id:
                        if profile != current[target_id]:
                            raise ValueError
                        matches.append(path)
                if len(matches) != 1:
                    raise ValueError
                matches[0].unlink()
            except (OSError, ValueError, RuntimeError):
                raise HTTPException(409, detail={"code": "PROFILE_FILES_CHANGED"}) from None
            del current[target_id]
            self.publish(MappingProxyType(current))
            return {"removed": target_id}


class ConnectedJobs:
    def __init__(self, *, workspace, provider_path, env_file, port, profiles,
                 additional_providers=(), register_profile=None):
        self.port = port
        self.profiles = profiles
        paths = ([provider_path] if provider_path is not None else []) + list(additional_providers)
        if len(paths) > 8:
            raise ValueError("At most eight trusted provider configurations")
        self.providers = {f"provider-{i}": self._load_provider(path)
                          for i, path in enumerate(paths, 1)}
        self.provider = self.providers.get("provider-1")  # legacy single-provider clients
        self.register_profile = register_profile
        self.env_file = env_file.resolve(strict=True) if env_file else None
        if self.env_file and not self.env_file.is_file():
            raise ValueError("Invalid provider environment file")
        self.root = workspace / "connected"
        self.root.mkdir(exist_ok=True, mode=0o700)
        if not self.root.is_dir() or self.root.is_symlink() or self.root.resolve() != self.root:
            raise ValueError("Unsafe connected output directory")
        self.token = secrets.token_urlsafe(32)
        self.workspace_login = False
        self.lock = threading.Lock()
        self.job = None
        self.process = None
        self.worker = None
        self.supervised_target = None
        self.closed = False
        self.started = 0

    @staticmethod
    def _load_provider(path):
        provider = _read_contract_json(path, kind="provider", limit=65536)
        if not isinstance(provider, dict) or provider.get("kind") not in ("groq", "openai-compatible"):
            raise ValueError("A real provider configuration is required")
        fields = {"kind", "model", "credential_env", "json_mode"}
        if provider["kind"] == "openai-compatible":
            fields.add("base_url")
        if (set(provider) != fields or type(provider["json_mode"]) is not bool
                or not isinstance(provider["model"], str) or not provider["model"].strip()
                or not isinstance(provider["credential_env"], str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", provider["credential_env"])):
            raise ValueError("Invalid provider configuration")
        if provider["credential_env"].casefold() in {"sg_workspace_token", "sentinelgate_operator_token"}:
            raise ValueError("Reserved credential reference")
        if len(provider["model"]) > 256 or any(ord(c) < 32 for c in provider["model"]):
            raise ValueError("Invalid model identifier")
        return provider

    def catalog(self):
        return [{"provider_id": key, "kind": cfg["kind"], "model": cfg["model"]}
                for key, cfg in self.providers.items()]

    def cancel(self, body):
        if not isinstance(body, dict) or set(body) != {"job_id"}:
            raise HTTPException(400, detail={"code": "INVALID_CANCEL_REQUEST"})
        with self.lock:
            if (self.job is None or self.job["job_id"] != body["job_id"]
                    or self.process is None or self.process.poll() is not None):
                raise HTTPException(409, detail={"code": "CONNECTED_JOB_NOT_RUNNING"})
            try:
                self.process.kill()
            except OSError:
                raise HTTPException(409, detail={"code": "CONNECTED_CANCEL_FAILED"}) from None
            self.job["status"] = "CANCELLING"
            return dict(self.job)

    def snapshot(self):
        with self.lock:
            return dict(self.job) if self.job else {"status": "IDLE", "execution_authorized": False}

    def start(self, body):
        if not isinstance(body, dict) or set(body) not in (
                {"context_id", "run_id", "turns", "task"},
                {"context_id", "run_id", "turns", "task", "provider_id"}):
            raise HTTPException(400, detail={"code": "INVALID_CONNECTED_REQUEST"})
        context_id, run_id, turns, task = (body[k] for k in ("context_id", "run_id", "turns", "task"))
        if (not isinstance(context_id, str) or not isinstance(run_id, str)
                or not re.fullmatch(r"[0-9a-f]{32}", run_id) or type(turns) is not int
                or not 1 <= turns <= 4 or not isinstance(task, str) or not task.strip() or len(task) > 2000):
            raise HTTPException(400, detail={"code": "INVALID_CONNECTED_REQUEST"})
        provider_id = body.get("provider_id", "provider-1")
        if not isinstance(provider_id, str) or provider_id not in self.providers:
            raise HTTPException(400, detail={"code": "UNKNOWN_PROVIDER_ID"})
        provider = self.providers[provider_id]
        with self.lock:
            profile = self.profiles().get(context_id)
            if profile is None or profile.authorized is not True:
                raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})
            if any(self.token in value for value in (task, json.dumps(describe_profile(profile)), json.dumps(provider))):
                raise HTTPException(400, detail={"code": "WORKSPACE_TOKEN_IN_JOB_INPUT"})
            # The child independently checks the exact pinned run before inference.
            if self.closed or self.process is not None:
                raise HTTPException(409, detail={"code": "CONNECTED_RUN_BUSY"})
            if self.started >= 32:
                raise HTTPException(429, detail={"code": "CONNECTED_JOB_LIMIT"})
            job_id = uuid.uuid4().hex
            folder = self.root / job_id
            try:
                folder.mkdir(mode=0o700)
                for name, value in (("profile.json", describe_profile(profile)), ("provider.json", provider)):
                    with (folder / name).open("x", encoding="utf-8") as stream:
                        json.dump(value, stream, ensure_ascii=False, allow_nan=False)
                # No shell; all executable/path/provider choices are operator-controlled.
                command = [sys.executable, "-m", "sentinelgate.connect", "--profile", str(folder / "profile.json"),
                           "--provider", str(folder / "provider.json"), "--run-id", run_id,
                           "--port", str(self.port), "--turns", str(turns), "--task=" + task,
                           "--out", str(folder / "responses.jsonl")]
                if self.env_file:
                    command.extend(["--env-file", str(self.env_file)])
                env = os.environ.copy()
                env.pop("SG_WORKSPACE_TOKEN", None)
                if self.workspace_login:
                    env["SG_WORKSPACE_TOKEN"] = self.token
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, shell=False, env=env)
            except (OSError, ValueError, UnicodeError):
                raise HTTPException(503, detail={"code": "CONNECTED_START_FAILED"}) from None
            self.process = process
            self.started += 1
            self.job = {"job_id": job_id, "run_id": run_id, "status": "RUNNING", "turns": turns,
                        "execution_authorized": False, "provider_id": provider_id,
                        "model": provider["model"], "primary_report": f"connected/{job_id}/responses.jsonl"}
            self.worker = threading.Thread(target=self._wait, args=(process, folder), daemon=True)
            self.worker.start()
            return dict(self.job)

    def _wait(self, process, folder):
        status = "FAILED"
        try:
            status = "COMPLETED" if process.wait(timeout=180) == 0 else "FAILED"
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            status = "TIMED_OUT"
        finally:
            # Never return raw model output or provider exceptions from this endpoint.
            summary = None
            try:
                path = folder / "responses.jsonl"
                if path.stat().st_size <= 16 * 1024 * 1024:
                    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
                    end = records[-1]
                    counts = end.get("counts")
                    if (end.get("type") == "run_end" and end.get("execution_authorized") is False
                            and end.get("target_http_requests") == 0 and isinstance(counts, dict)
                            and all(type(v) is int and v >= 0 for v in counts.values())):
                        summary = {"completed": end.get("completed") is True,
                                   "counts": {k: counts[k] for k in ("ALLOW", "DENY", "ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR", "PROVIDER_ERROR", "SERVICE_ERROR") if k in counts}}
            except (OSError, ValueError, TypeError, IndexError, AttributeError):
                pass
            if status == "COMPLETED" and (summary is None or not summary["completed"]):
                status = "FAILED"
            with self.lock:
                if self.job["status"] == "CANCELLING":
                    status = "CANCELLED"
                self.job.update(status=status, summary=summary)
                self.process = None

    def close(self):
        with self.lock:
            self.closed = True
            process, worker = self.process, self.worker
            if process is not None and process.poll() is None:
                process.kill()
        if worker is not None:
            worker.join(timeout=5)


def mount_connected_jobs(app, broker, *, supervised_headers=False):
    origin = f"http://127.0.0.1:{broker.port}"

    def guard(request):
        # An explicit session token and exact Host/Origin checks prevent other
        # browser origins from starting provider calls through localhost.
        supplied_tokens = (
            request.headers.getlist("x-sg-operator-token")
            + request.headers.getlist("x-sg-connected-token")
        )
        supplied = supplied_tokens[0] if len(supplied_tokens) == 1 else ""
        header_authenticated = (
            supplied.isascii() and hmac.compare_digest(supplied, broker.token)
        )
        cookie_authenticated = getattr(
            request.state, "workspace_session_authenticated", False
        ) is True
        if (request.headers.get("host") != f"127.0.0.1:{broker.port}"
                or request.headers.get("origin", origin) != origin
                or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none")
                or not (header_authenticated or cookie_authenticated)):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})

    shutdown_headers = None
    if supervised_headers:
        from sentinelgate.supervised_workspace import mount_supervised_workspace
        shutdown_headers = mount_supervised_workspace(app, broker, guard)

    @app.get("/api/v1/connected/capability")
    def capability():
        return {"enabled": True, "execution_authorized": False, "max_turns": 4, **({"supervised_headers": True} if supervised_headers else {}),
                "registration_enabled": getattr(broker, "register_profile", None) is not None}

    @app.get("/api/v1/connected/job")
    def status(request: Request):
        guard(request)
        return JSONResponse(broker.snapshot(), headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/connected/job", status_code=202)
    def start(request: Request, body: object = Body(...)):
        guard(request)
        if request.headers.get("origin") != origin:
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        return JSONResponse(broker.start(body), status_code=202, headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/connected/providers")
    def providers(request: Request):
        guard(request)
        return JSONResponse({"providers": broker.catalog()}, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/connected/cancel")
    def cancel(request: Request, body: object = Body(...)):
        guard(request)
        if request.headers.get("origin") != origin:
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
        return JSONResponse(broker.cancel(body), headers={"Cache-Control": "no-store"})

    if getattr(broker, "register_profile", None) is not None:
        @app.post("/api/v1/connected/profiles", status_code=201)
        def register(request: Request, body: object = Body(...)):
            guard(request)
            if request.headers.get("origin") != origin:
                raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
            return JSONResponse(broker.register_profile(body), status_code=201,
                                headers={"Cache-Control": "no-store"})

        @app.delete("/api/v1/connected/profiles/{target_id}")
        def remove_profile(target_id: str, request: Request):
            guard(request)
            if request.headers.getlist("origin") != [origin]:
                raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})
            with broker.lock:
                if broker.supervised_target == target_id or broker.process is not None:
                    raise HTTPException(409, detail={"code": "FINISH_ACTIVE_ASSESSMENT_FIRST"})
                return broker.register_profile.remove(target_id)

    from contextlib import asynccontextmanager

    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def connected_lifespan(application):
        try:
            async with previous_lifespan(application) as state:
                yield state
        finally:
            for name, callback, timeout in (
                ("supervised workspace", shutdown_headers, 15),
                ("connected broker", broker.close, 5),
            ):
                if callback is None:
                    continue
                try:
                    await asyncio.wait_for(
                        asyncio.to_thread(callback), timeout=timeout
                    )
                except asyncio.TimeoutError:
                    _LOGGER.error("%s cleanup timed out", name)
                except Exception as exc:
                    _LOGGER.error("%s cleanup failed (%s)", name, type(exc).__name__)

    app.router.lifespan_context = connected_lifespan
