"""Opt-in single-operator browser orchestration of the decision-only runner.

The default API does not mount these routes. The browser cannot supply a provider
endpoint, credential, filesystem path, command, or execution authorization.
"""

import hmac
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import uuid

from fastapi import Body, HTTPException, Request
from fastapi.responses import JSONResponse

from contracts.schemas import _read_contract_json
from sentinelgate.workbench import describe_profile


class ConnectedJobs:
    def __init__(self, *, workspace, provider_path, env_file, port, profiles):
        self.port = port
        self.profiles = profiles
        self.provider = _read_contract_json(provider_path, kind="provider", limit=65536)
        if not isinstance(self.provider, dict) or self.provider.get("kind") not in ("groq", "openai-compatible"):
            raise ValueError("A real provider configuration is required")
        fields = {"kind", "model", "credential_env", "json_mode"}
        if self.provider["kind"] == "openai-compatible":
            fields.add("base_url")
        if (set(self.provider) != fields or type(self.provider["json_mode"]) is not bool
                or not isinstance(self.provider["model"], str) or not self.provider["model"].strip()
                or not isinstance(self.provider["credential_env"], str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.provider["credential_env"])):
            raise ValueError("Invalid provider configuration")
        self.env_file = env_file.resolve(strict=True) if env_file else None
        if self.env_file and not self.env_file.is_file():
            raise ValueError("Invalid provider environment file")
        self.root = workspace / "connected"
        self.root.mkdir(exist_ok=True, mode=0o700)
        if not self.root.is_dir() or self.root.is_symlink() or self.root.resolve() != self.root:
            raise ValueError("Unsafe connected output directory")
        self.token = secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.job = None
        self.process = None
        self.worker = None
        self.closed = False
        self.started = 0

    def snapshot(self):
        with self.lock:
            return dict(self.job) if self.job else {"status": "IDLE", "execution_authorized": False}

    def start(self, body):
        if not isinstance(body, dict) or set(body) != {"context_id", "run_id", "turns", "task"}:
            raise HTTPException(400, detail={"code": "INVALID_CONNECTED_REQUEST"})
        context_id, run_id, turns, task = (body[k] for k in ("context_id", "run_id", "turns", "task"))
        if (not isinstance(context_id, str) or not isinstance(run_id, str)
                or not re.fullmatch(r"[0-9a-f]{32}", run_id) or type(turns) is not int
                or not 1 <= turns <= 4 or not isinstance(task, str) or not task.strip() or len(task) > 2000):
            raise HTTPException(400, detail={"code": "INVALID_CONNECTED_REQUEST"})
        profile = self.profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})
        # The child independently checks the exact pinned run before inference.
        with self.lock:
            if self.closed or self.process is not None:
                raise HTTPException(409, detail={"code": "CONNECTED_RUN_BUSY"})
            if self.started >= 32:
                raise HTTPException(429, detail={"code": "CONNECTED_JOB_LIMIT"})
            job_id = uuid.uuid4().hex
            folder = self.root / job_id
            try:
                folder.mkdir(mode=0o700)
                for name, value in (("profile.json", describe_profile(profile)), ("provider.json", self.provider)):
                    with (folder / name).open("x", encoding="utf-8") as stream:
                        json.dump(value, stream, ensure_ascii=False, allow_nan=False)
                # No shell; all executable/path/provider choices are operator-controlled.
                command = [sys.executable, "-m", "sentinelgate.connect", "--profile", str(folder / "profile.json"),
                           "--provider", str(folder / "provider.json"), "--run-id", run_id,
                           "--port", str(self.port), "--turns", str(turns), "--task=" + task,
                           "--out", str(folder / "responses.jsonl")]
                if self.env_file:
                    command.extend(["--env-file", str(self.env_file)])
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, shell=False)
            except (OSError, ValueError, UnicodeError):
                raise HTTPException(503, detail={"code": "CONNECTED_START_FAILED"}) from None
            self.process = process
            self.started += 1
            self.job = {"job_id": job_id, "run_id": run_id, "status": "RUNNING", "turns": turns,
                        "execution_authorized": False, "primary_report": f"connected/{job_id}/responses.jsonl"}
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


def mount_connected_jobs(app, broker):
    origin = f"http://127.0.0.1:{broker.port}"

    def guard(request):
        # An explicit session token and exact Host/Origin checks prevent other
        # browser origins from starting provider calls through localhost.
        supplied = request.headers.get("x-sg-connected-token", "")
        if (request.headers.get("host") != f"127.0.0.1:{broker.port}"
                or request.headers.get("origin", origin) != origin
                or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none")
                or not supplied.isascii() or not hmac.compare_digest(supplied, broker.token)):
            raise HTTPException(403, detail={"code": "CONNECTED_ACCESS_DENIED"})

    @app.get("/api/v1/connected/capability")
    def capability():
        return {"enabled": True, "execution_authorized": False, "max_turns": 4}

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

    from contextlib import asynccontextmanager

    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def connected_lifespan(application):
        try:
            async with previous_lifespan(application) as state:
                yield state
        finally:
            broker.close()

    app.router.lifespan_context = connected_lifespan
