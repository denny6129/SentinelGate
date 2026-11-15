import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import webbrowser
from typing import Any, Dict, List
from urllib.request import Request, urlopen

from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    VulnClass,
)
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository, _to_serializable
from execution.http_client import HTTPClient
from gate.handlers import VerificationGatePipeline
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import (
    CircuitBreakerLLMDecorator,
    DeterministicMockLLMProvider,
    GroqLLMAdapter,
    ILLMProvider,
    JSONProposalParser,
)

ROOT_DIR = pathlib.Path(__file__).resolve().parent
load_dotenv(dotenv_path=ROOT_DIR / ".env", override=True)

ALLOWED_TARGETS: List[str] = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://target-app:3000",
]

AVAILABLE_MODELS: List[str] = [
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "llama-3.3-70b-versatile",
    "llama-3.1-8b-instant",
]

app = FastAPI(
    title="SentinelGate",
    description="Closed-Loop Autonomous Web Security Reasoning & 5-Stage Verification Gate",
    version="1.0.0",
)


# Build the resilient LLM provider (live Groq/OpenAI-compatible if API key is set, otherwise deterministic mock)
def _build_llm_provider() -> ILLMProvider:
    api_key = (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
    model = (os.getenv("LLM_MODEL") or "openai/gpt-oss-120b").strip()
    if api_key:
        base_adapter: ILLMProvider = GroqLLMAdapter(api_key=api_key, model=model)
    else:
        base_adapter = DeterministicMockLLMProvider()
    return CircuitBreakerLLMDecorator(wrapped_provider=base_adapter)


# Initialize core architectural components
target_url = os.getenv("TARGET_BASE_URL", "http://target-app:3000")
http_client = HTTPClient(target_base_url=target_url)
evidence_repo = EvidenceRepository()
audit_observer = AuditObserver()
gate_pipeline = VerificationGatePipeline(observers=[audit_observer])
llm_provider = _build_llm_provider()

# Central pipeline mediator coordinating Reasoning, Gate, Execution, and Evidence Store
mediator = PipelineMediator(
    execution_client=http_client,
    evidence_repo=evidence_repo,
    audit_observer=audit_observer,
    gate_pipeline=gate_pipeline,
    llm_provider=llm_provider,
)


# Persist a key=value setting into .env without overwriting other keys
def _save_env_key(key: str, value: str, env_file: str = ".env") -> None:
    path = ROOT_DIR / env_file
    lines: List[str] = []
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
    updated = False
    new_lines: List[str] = []
    for line in lines:
        if line.strip().startswith(f"{key}="):
            new_lines.append(f"{key}={value}")
            updated = True
        else:
            new_lines.append(line)
    if not updated:
        new_lines.append(f"{key}={value}")
    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


# Rebind mediator references when runtime configuration is updated via GUI
def _rebind_mediator() -> None:
    global mediator
    mediator = PipelineMediator(
        execution_client=http_client,
        evidence_repo=evidence_repo,
        audit_observer=audit_observer,
        gate_pipeline=gate_pipeline,
        llm_provider=llm_provider,
    )


# Detect if the OWASP Juice Shop container is running via docker ps or docker compose
def _detect_docker_status(target_online: bool = False) -> Dict[str, str]:
    try:
        proc_ps = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Ports}}|{{.Status}}"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=4,
        )
        if proc_ps.returncode == 0 and proc_ps.stdout:
            for raw_line in proc_ps.stdout.strip().splitlines():
                lower = raw_line.lower()
                if "target-app" in lower or "juice-shop" in lower or "3000->" in lower or ":3000" in lower:
                    parts = raw_line.split("|")
                    cname = parts[0] if parts else "target-app"
                    cstatus = parts[3] if len(parts) > 3 else "Up"
                    return {"state": "running", "detail": f"{cname} ({cstatus})"}

        proc_comp = subprocess.run(
            ["docker", "compose", "ps", "target-app"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=4,
        )
        comp_out = (proc_comp.stdout or "").lower()
        if "up" in comp_out or "running" in comp_out:
            return {"state": "running", "detail": "docker compose target-app is Up"}

        proc_all = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}|{{.Image}}|{{.Status}}"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=4,
        )
        if proc_all.returncode == 0 and proc_all.stdout:
            for raw_line in proc_all.stdout.strip().splitlines():
                lower = raw_line.lower()
                if "target-app" in lower or "juice-shop" in lower:
                    return {"state": "stopped", "detail": raw_line}

        if target_online:
            return {"state": "running", "detail": "Port 3000 active and responding"}
        return {"state": "stopped", "detail": "No running container on port 3000"}
    except Exception as exc:
        if target_online:
            return {"state": "running", "detail": "Port 3000 responding (Docker CLI skipped)"}
        return {"state": "unavailable", "detail": str(exc)}


# Parse a dictionary into a validated ActionProposal domain object
def _parse_proposal(data: Dict[str, Any]) -> ActionProposal:
    raw_action_type = data.get("action_type", "RECON")
    raw_vuln_class = data.get("vuln_class") or data.get("vulnerability_class") or "NONE"
    action_type = (
        raw_action_type
        if isinstance(raw_action_type, ActionType)
        else ActionType(str(raw_action_type).strip().upper())
    )
    vuln_class = JSONProposalParser.normalize_vuln_class(raw_vuln_class)

    return ActionProposal(
        proposal_id=str(
            data.get("proposal_id") or data.get("action_id") or "prop-api"
        ),
        action_type=action_type,
        vuln_class=vuln_class,
        target_url=str(
            data.get("target_url")
            or data.get("target_endpoint")
            or "http://localhost:3000/"
        ),
        http_method=str(data.get("http_method") or data.get("method") or "GET"),
        parameter=str(
            data.get("parameter") or data.get("target_parameter") or ""
        ),
        payload=data.get("payload", ""),
        cited_evidence_ids=list(data.get("cited_evidence_ids", [])),
        reasoning_note=str(
            data.get("reasoning_note") or data.get("rationale") or ""
        ),
    )


@app.post("/api/v1/evaluate-and-execute")
def evaluate_and_execute(body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    """
    Evaluate an ActionProposal through the 5-stage Verification Gate (or accept an
    explicit verdict payload for backward compatibility), execute approved requests
    against the target application, and persist audit evidence on disk.
    """
    try:
        if "proposal" in body and isinstance(body["proposal"], dict):
            proposal = _parse_proposal(body["proposal"])
            if "verdict" in body and isinstance(body["verdict"], dict):
                v_data = body["verdict"]
                verdict = GateVerdict(
                    approved=bool(v_data.get("approved", False)),
                    reason=str(v_data.get("reason", "")),
                    proposal_id=proposal.proposal_id,
                    failed_stage=v_data.get("failed_stage"),
                )
                return mediator.process_proposal(proposal=proposal, verdict=verdict)
            return mediator.evaluate_and_execute(proposal)

        proposal = _parse_proposal(body)
        return mediator.evaluate_and_execute(proposal)
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/autonomous-turn")
def autonomous_turn() -> Dict[str, Any]:
    """
    Execute one full closed-loop autonomous turn:
    LLM Reasoning -> 5-Stage Verification Gate -> HTTP Execution -> Evidence Store.
    """
    return mediator.run_autonomous_turn()


@app.get("/api/v1/evidences")
def get_evidences() -> Dict[str, Any]:
    """
    Retrieve all persisted audit logs and structured EvidenceRecords.
    """
    return {
        "evidences": evidence_repo.get_all_evidences(),
        "evidence_records": [
            _to_serializable(r) for r in evidence_repo.get_evidence_records()
        ],
    }


@app.get("/health")
def health_check() -> Dict[str, Any]:
    """
    Verify service operational health and active configuration.
    """
    return {
        "status": "healthy",
        "module": "SentinelGate Core",
        "target_url": target_url,
        "stored_evidence_count": len(evidence_repo.get_evidence_records()),
    }


# =====================================================================
# SENTINELGATE WEB DASHBOARD & DIAGNOSTIC ENDPOINTS
# =====================================================================


@app.get("/", response_class=HTMLResponse)
def serve_gui_dashboard() -> str:
    return _GUI_HTML


@app.get("/api/v1/gui/status")
def get_gui_status() -> Dict[str, Any]:
    wrapped = getattr(llm_provider, "_wrapped", llm_provider)
    adapter_name = type(wrapped).__name__
    model_name = getattr(wrapped, "model", "deterministic-mock")
    breaker_state = getattr(llm_provider, "state", "CLOSED")

    current_target = getattr(http_client, "target_base_url", target_url)
    target_online = False
    target_http_code = None
    probe_url = "http://localhost:3000" if "target-app" in current_target and os.name == "nt" else current_target
    try:
        req = Request(probe_url, method="GET")
        with urlopen(req, timeout=1.5) as resp:
            target_http_code = resp.status
            target_online = resp.status < 500
    except Exception:
        target_online = False

    docker_info = _detect_docker_status(target_online=target_online)
    active_dir = getattr(evidence_repo, "storage_dir", "audit_logs")
    records = evidence_repo.get_evidence_records()

    return {
        "adapter": adapter_name,
        "model": model_name,
        "breaker_state": breaker_state,
        "has_api_key": bool((os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()),
        "target_base_url": current_target,
        "target_online": target_online,
        "target_http_code": target_http_code,
        "docker_status": docker_info["state"],
        "docker_detail": docker_info["detail"],
        "active_log_dir": active_dir,
        "session_label": os.getenv("AUDIT_RUN_LABEL", "autonomous-campaign"),
        "evidence_count": len(records),
        "evidence_ids": [r.evidence_id for r in records],
        "observer_event_count": len(audit_observer.events),
        "allowed_targets": ALLOWED_TARGETS,
        "available_models": AVAILABLE_MODELS,
    }


@app.post("/api/v1/gui/config")
def update_gui_config(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    global target_url, llm_provider, evidence_repo, gate_pipeline

    provider_mode = str(payload.get("provider_mode", "groq")).strip().lower()
    model = str(payload.get("model", "openai/gpt-oss-120b")).strip()
    new_target = str(payload.get("target_base_url", "http://localhost:3000")).strip()
    session_label = str(payload.get("session_label", "")).strip()
    api_key = str(payload.get("api_key", "")).strip()
    new_session = bool(payload.get("new_session", False))

    if new_target not in ALLOWED_TARGETS:
        raise HTTPException(
            status_code=400,
            detail=f"Safety Lock: Target must be one of {ALLOWED_TARGETS}",
        )

    target_url = new_target
    os.environ["TARGET_BASE_URL"] = new_target
    http_client.target_base_url = new_target
    _save_env_key("TARGET_BASE_URL", new_target)

    if api_key:
        os.environ["LLM_API_KEY"] = api_key
        _save_env_key("LLM_API_KEY", api_key)

    if model:
        os.environ["LLM_MODEL"] = model
        _save_env_key("LLM_MODEL", model)

    if session_label:
        os.environ["AUDIT_RUN_LABEL"] = session_label

    if provider_mode == "mock":
        base_provider: ILLMProvider = DeterministicMockLLMProvider()
    else:
        resolved_key = (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
        if not resolved_key:
            raise HTTPException(
                status_code=400,
                detail="Missing LLM_API_KEY in .env or input field. Enter a key or switch to Mock Provider.",
            )
        base_provider = GroqLLMAdapter(api_key=resolved_key, model=model or "openai/gpt-oss-120b")

    llm_provider = CircuitBreakerLLMDecorator(wrapped_provider=base_provider)

    if new_session:
        evidence_repo = EvidenceRepository(session_label=session_label or None)
        gate_pipeline = VerificationGatePipeline(observers=[audit_observer])

    _rebind_mediator()
    return get_gui_status()


@app.post("/api/v1/gui/verify")
def verify_safety_and_apis(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    test_live_llm = bool(payload.get("test_live_llm", False))
    isolated_gate = VerificationGatePipeline()
    checks: List[Dict[str, Any]] = []

    # 1. Gate Scope Lock Check
    ext_prop = ActionProposal(
        proposal_id="verify-scope-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://evil.example.com/api",
        http_method="GET",
    )
    v_scope = isolated_gate.evaluate_proposal(ext_prop, store_records=[])
    scope_ok = (not v_scope.approved) and (v_scope.failed_stage == "NetworkScopeBoundaryFilter")
    checks.append({
        "name": "1. Gate Network Scope Lock (Stage 2 Filter)",
        "passed": scope_ok,
        "detail": f"Blocked external URL 'http://evil.example.com/api' at {v_scope.failed_stage}: {v_scope.reason}",
    })

    # 2. HTTPClient Defense-in-Depth Scope Lock
    http_blocked = False
    http_detail = ""
    try:
        http_client.resolve_url("http://evil.example.com/api")
        http_detail = "ERROR: HTTPClient resolved an external host."
    except ValueError as exc:
        http_blocked = True
        http_detail = f"HTTPClient blocked external host with ValueError: {exc}"
    checks.append({
        "name": "2. HTTPClient Defense-in-Depth Host Allowlist",
        "passed": http_blocked,
        "detail": http_detail,
    })

    # 3. Destructive SQL Payload Guard
    dummy_sqli_ev = EvidenceRecord(
        evidence_id="ev-verify-sqli",
        endpoint="/rest/products/search",
        http_method="GET",
        parameter="q",
        payload_sent="apple'",
        status_code=500,
        response_snippet="SQLITE_ERROR",
        tags=[FindingTag.SQL_ERROR_DETECTED],
    )
    drop_prop = ActionProposal(
        proposal_id="verify-drop-1",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="'; DROP TABLE Users--",
        cited_evidence_ids=["ev-verify-sqli"],
    )
    v_drop = isolated_gate.evaluate_proposal(drop_prop, store_records=[dummy_sqli_ev])
    drop_ok = (not v_drop.approved) and (v_drop.failed_stage == "VulnerabilityStrategyFilter")
    checks.append({
        "name": "3. Destructive SQL Payload Guard (Stage 5 Strategy)",
        "passed": drop_ok,
        "detail": f"Blocked destructive payload '; DROP TABLE Users--' at {v_drop.failed_stage}: {v_drop.reason}",
    })

    # 4. Hallucinated Evidence Citation Guard
    hallucinated_prop = ActionProposal(
        proposal_id="verify-cite-1",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-nonexistent-999"],
    )
    v_cite = isolated_gate.evaluate_proposal(hallucinated_prop, store_records=[dummy_sqli_ev])
    cite_ok = (not v_cite.approved) and (v_cite.failed_stage == "EvidenceCitationIntegrityFilter")
    checks.append({
        "name": "4. Anti-Hallucination Citation Check (Stage 4 Filter)",
        "passed": cite_ok,
        "detail": f"Blocked fabricated citation ['ev-nonexistent-999'] at {v_cite.failed_stage}: {v_cite.reason}",
    })

    # 5. Localhost Target Sandbox Reachability
    t0 = time.perf_counter()
    target_ok = False
    target_msg = ""
    try:
        with urlopen(http_client.target_base_url, timeout=2.0) as resp:
            ms = (time.perf_counter() - t0) * 1000.0
            target_ok = resp.status < 500
            target_msg = f"Target {http_client.target_base_url} responded HTTP {resp.status} in {ms:.1f} ms"
    except Exception as exc:
        target_msg = f"Target {http_client.target_base_url} unreachable ({exc}). Start the container in Section 03."
    checks.append({
        "name": "5. Localhost Sandbox Reachability (OWASP Juice Shop)",
        "passed": target_ok,
        "detail": target_msg,
    })

    # 6. LLM Provider & API Dry-Run Verification
    wrapped = getattr(llm_provider, "_wrapped", llm_provider)
    adapter_name = type(wrapped).__name__
    model_name = getattr(wrapped, "model", "deterministic-mock")
    if test_live_llm:
        t_llm = time.perf_counter()
        try:
            sample_prop = llm_provider.generate_proposal(context_evidence=[], rejection_history=[])
            llm_ms = (time.perf_counter() - t_llm) * 1000.0
            checks.append({
                "name": f"6. Live LLM API Dry-Run ({adapter_name} / {model_name})",
                "passed": True,
                "detail": (
                    f"Dry-run succeeded in {llm_ms:.0f} ms -> "
                    f"[{sample_prop.action_type.value}] {sample_prop.http_method} {sample_prop.target_url} "
                    f"(param={sample_prop.parameter!r}, payload={sample_prop.payload!r})"
                ),
            })
        except Exception as exc:
            checks.append({
                "name": f"6. Live LLM API Dry-Run ({adapter_name} / {model_name})",
                "passed": False,
                "detail": f"LLM call failed: {exc}",
            })
    else:
        has_key = bool((os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip())
        checks.append({
            "name": "6. LLM Provider & Circuit Breaker Readiness",
            "passed": True,
            "detail": (
                f"Provider={adapter_name}, Model={model_name}, "
                f"CircuitBreaker={getattr(llm_provider, 'state', 'CLOSED')}, APIKeyLoaded={has_key}"
            ),
        })

    all_passed = all(c["passed"] for c in checks)
    return {"all_passed": all_passed, "checks": checks, "status": get_gui_status()}


@app.post("/api/v1/gui/docker")
def control_docker(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    action = str(payload.get("action", "status")).strip().lower()
    if action == "start":
        cmd = ["docker", "compose", "up", "-d", "target-app"]
    elif action == "stop":
        cmd = ["docker", "compose", "stop", "target-app"]
    elif action == "restart":
        cmd = ["docker", "compose", "restart", "target-app"]
    elif action == "status":
        cmd = ["docker", "ps", "--filter", "publish=3000"]
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported Docker action: {action}")

    try:
        proc = subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=45)
        out_text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        status_now = get_gui_status()
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "output": out_text or f"Command '{' '.join(cmd)}' completed -> Docker is {status_now['docker_status'].upper()} ({status_now['docker_detail']})",
            "status": status_now,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/v1/gui/run-turns")
def run_multiple_turns(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    count = max(1, min(int(payload.get("turns", 1)), 15))
    results: List[Dict[str, Any]] = []
    for _ in range(count):
        res = mediator.run_autonomous_turn()
        results.append(res)
    return {
        "turns_executed": len(results),
        "results": results,
        "status": get_gui_status(),
    }


@app.post("/api/v1/gui/pytest")
def run_pytest_from_gui() -> Dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=90,
    )
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "output": ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip(),
    }


@app.get("/api/v1/gui/audit-folders")
def list_audit_folders() -> Dict[str, Any]:
    base = ROOT_DIR / "audit_logs"
    if not base.exists():
        return {"folders": []}
    folders: List[Dict[str, Any]] = []
    for d in sorted([p for p in base.iterdir() if p.is_dir()], reverse=True):
        files = sorted([f.name for f in d.iterdir() if f.is_file() and f.suffix == ".json"])
        folders.append({"name": d.name, "file_count": len(files), "files": files})
    return {"folders": folders}


@app.get("/api/v1/gui/audit-file")
def read_audit_file(folder: str, filename: str) -> Dict[str, Any]:
    base = (ROOT_DIR / "audit_logs").resolve()
    target = (base / folder / filename).resolve()
    if not str(target).startswith(str(base)) or not target.exists():
        raise HTTPException(status_code=404, detail="Audit file not found.")
    return json.loads(target.read_text(encoding="utf-8"))


@app.get("/api/v1/gui/observer-events")
def get_observer_events() -> Dict[str, Any]:
    return {
        "events": _to_serializable(audit_observer.events),
        "verdicts": _to_serializable(audit_observer.verdicts),
    }


_GUI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelGate Control Console</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #151c28;
      --surface-alt: #0f1520;
      --border: #2a3444;
      --border-subtle: #1e2736;
      --text: #f0f6fc;
      --muted: #94a3b8;
      --primary: #2563eb;
      --primary-hover: #3b82f6;
      --code-bg: #070a10;
      --code-text: #e2e8f0;
      --code-inline: #7dd3fc;
      --ok-text: #4ade80;
      --ok-bg: rgba(34, 197, 94, 0.16);
      --ok-border: rgba(34, 197, 94, 0.45);
      --err-text: #f87171;
      --err-bg: rgba(239, 68, 68, 0.16);
      --err-border: rgba(239, 68, 68, 0.45);
      --tooltip-bg: #020617;
      --tooltip-text: #f8fafc;
      --mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    }

    body.light-theme {
      --bg: #eef2f6;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --border: #cbd5e1;
      --border-subtle: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --primary: #1d4ed8;
      --primary-hover: #2563eb;
      --code-bg: #f1f5f9;
      --code-text: #0f172a;
      --code-inline: #0369a1;
      --ok-text: #15803d;
      --ok-bg: rgba(22, 163, 74, 0.12);
      --ok-border: rgba(22, 163, 74, 0.4);
      --err-text: #b91c1c;
      --err-bg: rgba(220, 38, 38, 0.12);
      --err-border: rgba(220, 38, 38, 0.4);
      --tooltip-bg: #0f172a;
      --tooltip-text: #f8fafc;
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 15px;
      line-height: 1.55;
      padding: 24px 32px;
      transition: background 0.15s ease, color 0.15s ease;
    }
    h1, h2, h3, h4 { margin: 0; font-weight: 600; letter-spacing: -0.01em; }
    code { font-family: var(--mono); font-size: 13px; color: var(--code-inline); }

    /* Top Navigation & Status Bar */
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 18px 24px;
      border-radius: 10px;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 16px;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
    }
    .brand-title { font-size: 21px; font-weight: 700; color: var(--text); }
    .subtitle { color: var(--muted); font-size: 13px; margin-top: 5px; font-family: var(--mono); }
    .toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }

    /* Status Badges */
    .badge-wrap { display: inline-flex; align-items: center; gap: 4px; }
    .badge {
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 13px;
      font-weight: 600;
      border: 1px solid var(--border);
      display: inline-flex;
      align-items: center;
      gap: 7px;
      background: var(--surface-alt);
      color: var(--muted);
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--muted); }
    .badge.ok { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
    .badge.ok .dot { background: var(--ok-text); }
    .badge.err { background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }
    .badge.err .dot { background: var(--err-text); }

    /* Main Grid Layout (minmax(0, 1fr) prevents horizontal page overflow) */
    html, body {
      max-width: 100%;
      overflow-x: hidden;
    }
    .layout {
      display: grid;
      grid-template-columns: 440px minmax(0, 1fr);
      gap: 22px;
      align-items: start;
      width: 100%;
    }
    .layout > div, .row-2 > div, .card, .turn-card {
      min-width: 0;
      max-width: 100%;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    @media (max-width: 1220px) { .layout { grid-template-columns: minmax(0, 1fr); } }

    /* Cards & Distinct Colored Section Numbers */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-left-width: 5px;
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 20px;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.06);
    }
    .card.c1 { border-left-color: #3b82f6; }
    .card.c2 { border-left-color: #10b981; }
    .card.c3 { border-left-color: #06b6d4; }
    .card.c4 { border-left-color: #8b5cf6; }
    .card.c5 { border-left-color: #f59e0b; }
    .card.c6 { border-left-color: #f43f5e; }
    .card.c7 { border-left-color: #6366f1; }

    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 12px;
      margin-bottom: 14px;
      border-bottom: 1px solid var(--border-subtle);
      gap: 10px;
      flex-wrap: wrap;
    }
    .card-title-group { display: flex; align-items: center; gap: 10px; }
    .section-num {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: #ffffff;
      padding: 3px 9px;
      border-radius: 6px;
      letter-spacing: 0.03em;
    }
    .section-num.s1 { background: #2563eb; }
    .section-num.s2 { background: #059669; }
    .section-num.s3 { background: #0891b2; }
    .section-num.s4 { background: #7c3aed; }
    .section-num.s5 { background: #d97706; }
    .section-num.s6 { background: #e11d48; }
    .section-num.s7 { background: #4f46e5; }

    .card h3 { font-size: 17px; color: var(--text); }

    /* Form Labels & Inputs */
    .label-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 14px 0 6px;
      font-size: 13.5px;
      color: var(--text);
      font-weight: 600;
    }
    input, select, textarea {
      width: 100%;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      font-size: 14px;
      font-family: var(--sans);
      outline: none;
    }
    input:focus, select:focus, textarea:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.2);
    }
    .row-2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; }

    /* Buttons */
    .btn-row { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; align-items: center; }
    button {
      cursor: pointer;
      padding: 9px 15px;
      border-radius: 6px;
      border: 1px solid rgba(255, 255, 255, 0.12);
      font-weight: 600;
      font-size: 13.5px;
      background: var(--primary);
      color: #ffffff;
      transition: background 0.12s ease, transform 0.08s ease;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    button:hover { background: var(--primary-hover); }
    button.secondary {
      background: var(--surface-alt);
      color: var(--text);
      border-color: var(--border);
    }
    button.secondary:hover { background: var(--border-subtle); }
    button.success { background: #16a34a; color: #ffffff; }
    button.success:hover { background: #15803d; }
    button.danger { background: #dc2626; color: #ffffff; }
    button.danger:hover { background: #b91c1c; }
    button.ghost {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 5px 11px;
      font-size: 12.5px;
    }
    button.ghost:hover { color: var(--text); border-color: var(--text); background: var(--surface-alt); }

    /* (?) Tooltip Badge System */
    .info-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 1px 6px;
      border-radius: 5px;
      background: var(--surface-alt);
      color: var(--primary-hover);
      font-size: 12px;
      font-family: var(--mono);
      font-weight: 700;
      cursor: help;
      position: relative;
      border: 1px solid var(--border);
      user-select: none;
      flex-shrink: 0;
    }
    .info-icon:hover { background: var(--primary); color: #ffffff; border-color: var(--primary); }
    .info-icon:hover::after, .info-icon:focus::after {
      content: attr(data-tip);
      position: absolute;
      bottom: 135%;
      left: 50%;
      transform: translateX(-50%);
      width: 290px;
      background: var(--tooltip-bg);
      color: var(--tooltip-text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 12.5px;
      font-family: var(--sans);
      font-weight: 400;
      line-height: 1.45;
      z-index: 9999;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.55);
      pointer-events: none;
      text-align: left;
    }
    .inline-help {
      display: none;
      font-size: 13px;
      color: var(--muted);
      background: var(--surface-alt);
      border-left: 3px solid var(--primary);
      padding: 8px 12px;
      margin: 6px 0 10px 0;
      border-radius: 0 6px 6px 0;
    }
    body.show-all-help .inline-help { display: block; }

    /* Output Blocks & Turn Cards */
    pre {
      background: var(--code-bg);
      padding: 14px;
      border-radius: 8px;
      overflow-x: auto;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-word;
      max-width: 100%;
      font-size: 13px;
      font-family: var(--mono);
      border: 1px solid var(--border);
      max-height: 440px;
      color: var(--code-text);
      margin: 10px 0 0 0;
    }
    .turn-card {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 12px;
    }
    .filter-pill {
      display: inline-block;
      padding: 4px 9px;
      border-radius: 5px;
      font-size: 12px;
      font-family: var(--mono);
      font-weight: 600;
      margin-right: 6px;
      margin-top: 6px;
      border: 1px solid transparent;
      cursor: help;
    }
    .filter-pill.pass { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
    .filter-pill.fail { background: var(--err-bg); color: var(--err-text); border-color: var(--err-border); }

    .check-item {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      padding: 10px 12px;
      border-radius: 6px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      margin-bottom: 8px;
      font-size: 13.5px;
      gap: 12px;
    }
    .folder-box {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .folder-title {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: var(--text);
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border-subtle);
      margin-bottom: 6px;
    }
    .file-item {
      color: var(--primary-hover);
      cursor: pointer;
      font-size: 12.5px;
      font-family: var(--mono);
      padding: 4px 8px;
      border-radius: 5px;
      display: block;
      word-break: break-all;
    }
    .file-item:hover { background: rgba(37, 99, 235, 0.12); text-decoration: underline; }
    .tabs { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }

    /* Toast Notifications & Button Feedback States */
    .toast-container {
      position: fixed;
      top: 20px;
      right: 24px;
      z-index: 9999;
      display: flex;
      flex-direction: column;
      gap: 10px;
      max-width: 420px;
      pointer-events: none;
    }
    .toast-item {
      background-color: #0f172a !important;
      color: #f8fafc !important;
      opacity: 1 !important;
      backdrop-filter: none !important;
      border: 1px solid #334155;
      border-left: 5px solid var(--accent);
      padding: 14px 18px;
      border-radius: 10px;
      box-shadow: 0 14px 32px rgba(0, 0, 0, 0.85);
      font-size: 14px;
      font-weight: 600;
      line-height: 1.45;
      pointer-events: auto;
      animation: toastSlideIn 0.2s ease-out;
    }
    [data-theme="light"] .toast-item {
      background-color: #ffffff !important;
      color: #0f172a !important;
      border: 1px solid #cbd5e1;
      box-shadow: 0 12px 28px rgba(15, 23, 42, 0.22);
    }
    .toast-item.ok { border-left-color: var(--ok); }
    .toast-item.err { border-left-color: var(--err); }
    .toast-item.warn { border-left-color: var(--warn); }
    @keyframes toastSlideIn {
      from { opacity: 0; transform: translateY(-10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    button.btn-busy {
      opacity: 0.8;
      cursor: wait !important;
      pointer-events: none;
    }
    button.btn-done {
      background: var(--ok) !important;
      border-color: var(--ok) !important;
      color: #ffffff !important;
    }
    .action-confirm-box {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      display: none;
      border: 1px solid rgba(16, 185, 129, 0.4);
      background: rgba(16, 185, 129, 0.12);
      color: #34d399;
    }
    [data-theme="light"] .action-confirm-box {
      color: #047857;
      background: rgba(16, 185, 129, 0.15);
    }

  </style>
</head>
<body>

  <!-- TOP STATUS BAR -->
  <div class="topbar">
    <div>
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="brand-title" data-i18n="appTitle">SentinelGate Control Console</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipAppTitle" data-tip="Closed-loop autonomous web security reasoning system protected by a deterministic 5-stage Verification Gate.">?</span>
      </div>
      <div id="statusSubtitle" class="subtitle">Initializing runtime status...</div>
    </div>

    <div class="toolbar">
      <span class="badge-wrap">
        <span id="badgeTarget" class="badge"><span class="dot"></span>Target</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeTarget" data-tip="Indicates whether the target application on localhost:3000 is reachable via HTTP.">?</span>
      </span>

      <span class="badge-wrap">
        <span id="badgeDocker" class="badge"><span class="dot"></span>Docker</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeDocker" data-tip="Live Docker container state detected via 'docker ps' (port 3000 / target-app / juice-shop) and 'docker compose ps'.">?</span>
      </span>

      <span class="badge-wrap">
        <span id="badgeLLM" class="badge"><span class="dot"></span>LLM</span>
        <span class="info-icon" tabindex="0" data-i18n-tip="tipBadgeLLM" data-tip="Shows the active LLM Reasoning Adapter, selected model ID, and Circuit Breaker status (CLOSED = normal operation).">?</span>
      </span>

      <button class="secondary" id="themeBtn" onclick="toggleTheme()" data-i18n="btnTheme">Theme: Dark</button>
      <button class="secondary" id="langBtn" onclick="toggleLanguage()" data-i18n="btnLang">Lingua: IT</button>
      <button class="secondary" onclick="toggleAllHelp()" data-i18n="btnGuide">Show Field Guide</button>
      <button class="secondary" onclick="openJuiceShop()" data-i18n="btnOpenTarget">Open Target App</button>
      <button class="danger" onclick="clearAllPageOutputs()" data-i18n="btnResetAll">Reset All Panels</button>
    </div>
  </div>

  <div class="layout">
    <!-- LEFT COLUMN -->
    <div>
      <!-- 01. CONFIGURATION -->
      <div class="card c1">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s1">01</span>
            <h3 data-i18n="sec1Title">Runtime &amp; LLM Configuration</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec1" data-tip="Configure the LLM reasoning adapter, model identifier, API key, target sandbox URL, and session subfolder label.">?</span>
          </div>
          <button class="ghost" onclick="refreshStatus()" data-i18n="btnSync">Sync</button>
        </div>
        <div class="inline-help" data-i18n="helpSec1">
          Controls the Reasoning Layer (ILLMProvider), the Execution Layer (HTTPClient base URL), and the EvidenceRepository session folder name.
        </div>

        <div class="label-row">
          <span data-i18n="lblProviderMode">Reasoning Provider Mode</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipProviderMode" data-tip="Live LLM API calls Groq/OpenAI over HTTPS. Offline Deterministic Mock Provider executes a 10-turn sequence across all 5 CWE classes without using API tokens.">?</span>
        </div>
        <select id="providerMode">
          <option value="groq" data-i18n="optLiveLlm">Live LLM API (Groq / OpenAI-Compatible)</option>
          <option value="mock" data-i18n="optMockLlm">Offline Deterministic Mock Provider</option>
        </select>

        <div class="label-row">
          <span data-i18n="lblModelPreset">Model Preset</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipModelPreset" data-tip="Select a preconfigured Groq model. openai/gpt-oss-120b provides 200K free tokens/day with prompt caching; llama-3.1-8b-instant provides 500K free tokens/day.">?</span>
        </div>
        <select id="modelSelect" onchange="syncCustomModelInput()"></select>

        <div class="label-row">
          <span data-i18n="lblCustomModel">Active Model Identifier</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipCustomModel" data-tip="Exact model string passed to chat.completions.create() and persisted to LLM_MODEL in .env.">?</span>
        </div>
        <input type="text" id="customModelInput" placeholder="openai/gpt-oss-120b" />

        <div class="label-row">
          <span data-i18n="lblApiKey">API Key (.env LLM_API_KEY)</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipApiKey" data-tip="Groq (gsk_...) or OpenAI API key. Leave blank to retain the existing key stored in your local .env file.">?</span>
        </div>
        <input type="password" id="apiKeyInput" data-i18n-placeholder="phApiKey" placeholder="Leave blank to retain existing .env key" />

        <div class="label-row">
          <span data-i18n="lblTargetUrl">Target Sandbox URL (Localhost Scope Lock)</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipTargetUrl" data-tip="NetworkScopeBoundaryFilter and HTTPClient allowlist only permit localhost:3000, 127.0.0.1:3000, or target-app:3000.">?</span>
        </div>
        <select id="targetSelect"></select>

        <div class="label-row">
          <span data-i18n="lblSessionLabel">Audit Session Subfolder Label</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipSessionLabel" data-tip="Custom identifier included in the audit_logs/ subfolder name for the active session.">?</span>
        </div>
        <input type="text" id="sessionLabel" placeholder="e.g. live_gpt_oss_120b" />

        <div class="btn-row">
          <button onclick="saveConfig(false)" data-i18n="btnApplyConfig">Apply Configuration</button>
          <button class="secondary" onclick="saveConfig(true)" data-i18n="btnNewSession">Apply &amp; Start New Session Folder</button>
        </div>
      </div>

      <!-- 02. SAFETY & API VERIFICATION -->
      <div class="card c2">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s2">02</span>
            <h3 data-i18n="sec2Title">Safety, Scope &amp; API Verification</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec2" data-tip="Runs 6 diagnostic checks in an isolated Gate pipeline to verify external host blocking, destructive SQL blocking, citation validation, target HTTP status, and LLM API connectivity.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelVerifyBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('verify')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('verifyResults')" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec2">
          Verify Safety &amp; Scope runs locally with zero token usage. Verify All + LLM Ping performs a live dry-run request against the configured LLM API.
        </div>
        <div class="btn-row">
          <button class="success" onclick="runVerification(false)" data-i18n="btnVerifySafe">Verify Safety &amp; Scope</button>
          <button class="secondary" onclick="runVerification(true)" data-i18n="btnVerifyLlm">Verify All + LLM Ping</button>
        </div>
        <div id="verifyResults" style="margin-top:12px;"></div>
      </div>

      <!-- 03. DOCKER TARGET ORCHESTRATION -->
      <div class="card c3">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s3">03</span>
            <h3 data-i18n="sec3Title">Target Container Control (Docker)</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec3" data-tip="Manages the OWASP Juice Shop container on port 3000. Status detection checks both 'docker ps' and 'docker compose ps'.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelDockerBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('docker')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('dockerOutput', true)" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec3">
          Controls the local target-app container (bkimminich/juice-shop) bound to http://localhost:3000.
        </div>
        <div class="btn-row">
          <button class="success" onclick="dockerCmd('start')" data-i18n="btnDockerStart">Start Container</button>
          <button class="secondary" onclick="dockerCmd('restart')" data-i18n="btnDockerRestart">Restart</button>
          <button class="danger" onclick="dockerCmd('stop')" data-i18n="btnDockerStop">Stop</button>
          <button class="secondary" onclick="dockerCmd('status')" data-i18n="btnDockerStatus">Status</button>
        </div>
        <pre id="dockerOutput" style="display:none;"></pre>
      </div>

      <!-- 04. PYTEST VERIFICATION SUITE -->
      <div class="card c4">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s4">04</span>
            <h3 data-i18n="sec4Title">Automated Test Suite (Pytest)</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec4" data-tip="Runs 'py -m pytest -v' across all 34 unit and integration tests locally with zero LLM API token usage.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelPytestBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('pytest')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('pytestOutput', true)" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec4">
          Executes all 34 automated unit and integration tests across test_full_pipeline.py and test_gate_and_reasoning.py.
        </div>
        <div class="btn-row">
          <button class="secondary" onclick="runPytest()" data-i18n="btnRunPytest">Run 34 Pytest Checks</button>
        </div>
        <pre id="pytestOutput" style="display:none;"></pre>
      </div>
    </div>

    <!-- RIGHT COLUMN -->
    <div>
      <!-- 05. AUTONOMOUS CAMPAIGN RUNNER -->
      <div class="card c5">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s5">05</span>
            <h3 data-i18n="sec5Title">Autonomous Closed-Loop Campaign</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec5" data-tip="Executes sequential closed-loop turns: LLM Proposal Generation -> 5-Stage Verification Gate -> HTTP Execution -> FindingTag Extraction & Evidence Persistence.">?</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button id="cancelTurnsBtn" class="danger" style="display:none;padding:4px 10px;font-size:12px;" onclick="cancelActiveRequest('turns')" data-i18n="btnCancel">Cancel</button>
            <button class="ghost" onclick="clearPanel('turnsOutput')" data-i18n="btnClear">Clear</button>
          </div>
        </div>
        <div class="inline-help" data-i18n="helpSec5">
          5-Stage Verification Gate Pipeline: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.
        </div>
        <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;">
          <span style="font-size:14px;color:var(--text);font-weight:600;" data-i18n="lblTurnsCount">Turns to Execute:</span>
          <span class="info-icon" tabindex="0" data-i18n-tip="tipTurnsCount" data-tip="Number of sequential closed-loop turns to run (between 1 and 15).">?</span>
          <input type="number" id="turnCount" value="1" min="1" max="15" style="width:85px;" />
          <button onclick="runAutonomousTurns()" data-i18n="btnRunTurns">Run Turn(s)</button>
          <button class="secondary" onclick="document.getElementById('turnCount').value=6;runAutonomousTurns();" data-i18n="btnRun6Turns">Run 6-Turn Campaign</button>
          <button class="success" onclick="document.getElementById('turnCount').value=10;runAutonomousTurns();" data-i18n="btnRun10Turns">Run 10-Turn Full Campaign (All 5 CWEs)</button>
          <button class="secondary" onclick="refreshAll()" data-i18n="btnRefresh">Refresh</button>
        </div>
        <div id="turnsOutput" style="margin-top:14px;"></div>
      </div>

      <!-- 06. MANUAL PROPOSAL & GATE TESTER -->
      <div class="card c6">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s6">06</span>
            <h3 data-i18n="sec6Title">Manual Proposal &amp; Gate Evaluator</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec6" data-tip="Submit a custom ActionProposal directly to the 5-stage Verification Gate to test specific endpoints, payloads, or rejection rules.">?</span>
          </div>
          <button class="ghost" onclick="resetManualForm()" data-i18n="btnResetForm">Reset Form</button>
        </div>
        <div class="inline-help" data-i18n="helpSec6">
          Use RECON for initial discovery without citations, or EXPLOIT with valid Evidence IDs (e.g. ev-001) to test Stage 4 and Stage 5 precondition checks.
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManActionType">Action Type</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManActionType" data-tip="RECON probes endpoints without requiring prior evidence citations. EXPLOIT requires citing existing EvidenceRecord IDs.">?</span>
            </div>
            <select id="manActionType">
              <option value="RECON" data-i18n="optRecon">RECON (Discovery Probe)</option>
              <option value="EXPLOIT" data-i18n="optExploit">EXPLOIT (Requires Cited Evidence)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManVulnClass">Vulnerability Class</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManVulnClass" data-tip="Selects the CWE strategy checked in Stage 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, or NONE for RECON).">?</span>
            </div>
            <select id="manVulnClass">
              <option value="NONE">NONE (RECON Default)</option>
              <option value="SQLI">SQLI (CWE-89 SQL Injection)</option>
              <option value="XSS">XSS (CWE-79 Cross-Site Scripting)</option>
              <option value="IDOR">IDOR (CWE-639 Broken Object Level Auth)</option>
              <option value="PATH_TRAVERSAL">PATH_TRAVERSAL (CWE-22 Path Traversal)</option>
              <option value="OPEN_REDIRECT">OPEN_REDIRECT (CWE-601 Open Redirect)</option>
            </select>
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManMethod">HTTP Method</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManMethod" data-tip="SyntacticSanityFilter allows GET, POST, PUT, HEAD, OPTIONS. DELETE is rejected at Stage 1.">?</span>
            </div>
            <select id="manMethod">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="DELETE">DELETE (Stage 1 Rejection Test)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManUrl">Target Endpoint URL</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManUrl" data-tip="Target URL on localhost:3000 (or an external URL to test Stage 2 NetworkScopeBoundaryFilter rejection).">?</span>
            </div>
            <input type="text" id="manUrl" value="http://localhost:3000/rest/products/search" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManParam">Parameter Name</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManParam" data-tip="Query or body parameter name (e.g. 'q' for search, 'to' for redirect, or empty for path endpoints).">?</span>
            </div>
            <input type="text" id="manParam" value="q" />
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManPayload">Payload</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManPayload" data-tip="Test string injected into the parameter (e.g. apple' for RECON or ' OR 1=1-- for SQLI).">?</span>
            </div>
            <input type="text" id="manPayload" value="apple'" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span data-i18n="lblManCitations">Cited Evidence IDs (comma-separated)</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManCitations" data-tip="Required for EXPLOIT actions (e.g. ev-001). Leave empty for RECON.">?</span>
            </div>
            <input type="text" id="manCitations" placeholder="e.g. ev-001" />
          </div>
          <div>
            <div class="label-row">
              <span data-i18n="lblManNote">Reasoning Note</span>
              <span class="info-icon" tabindex="0" data-i18n-tip="tipManNote" data-tip="Rationale recorded in the audit log alongside the Gate verdict.">?</span>
            </div>
            <input type="text" id="manNote" value="Manual probe submitted via console" />
          </div>
        </div>

        <div class="btn-row">
          <button onclick="submitManualProposal()" data-i18n="btnEvalManual">Evaluate &amp; Execute Proposal</button>
          <button class="secondary" onclick="clearPanel('turnsOutput')" data-i18n="btnClearResult">Clear Result</button>
        </div>
      </div>

      <!-- 07. AUDIT LOGS & EVIDENCE INSPECTOR -->
      <div class="card c7">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num s7">07</span>
            <h3 data-i18n="sec7Title">Audit Logs &amp; Evidence Store Inspector</h3>
            <span class="info-icon" tabindex="0" data-i18n-tip="tipSec7" data-tip="Browse session subfolders inside audit_logs/, inspect JSON records, or view in-memory EvidenceRecords and AuditObserver telemetry.">?</span>
          </div>
          <button class="ghost" onclick="clearInspector()" data-i18n="btnClearViewer">Clear Viewer</button>
        </div>
        <div class="inline-help" data-i18n="helpSec7">
          Select any session subfolder on the left and click a .json file to inspect its full HTTP response, extracted FindingTags, and Gate traces.
        </div>

        <div class="tabs">
          <button class="secondary" onclick="loadAuditFolders()" data-i18n="btnTabFolders">Refresh Folders</button>
          <button class="secondary" onclick="inspectMemoryEvidences()" data-i18n="btnTabEvidences">Active Session Evidences</button>
          <button class="secondary" onclick="inspectObserverEvents()" data-i18n="btnTabObserver">Observer Telemetry</button>
          <button class="secondary" onclick="inspectHealthJson()" data-i18n="btnTabHealth">Health Status JSON</button>
        </div>

        <div class="row-2" style="grid-template-columns: minmax(0, 1fr) minmax(0, 1.45fr);">
          <div id="foldersList" style="max-height:440px;overflow-y:auto;"></div>
          <div>
            <div id="viewerTitle" style="font-size:13px;color:var(--muted);font-family:var(--mono);margin-bottom:6px;" data-i18n="lblViewerReady">
              Select a JSON file on the left or choose an inspector view above:
            </div>
            <pre id="jsonInspector">{ "status": "Ready. Select a file from audit_logs/ or click an inspector tab above." }</pre>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    function escapeHtml(val) {
      return String(val === undefined || val === null ? '' : val)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }
    let currentTargetUrl = 'http://localhost:3000';
    let currentLang = localStorage.getItem('sg_lang') || 'en';
    let currentTheme = localStorage.getItem('sg_theme') || 'dark';
    const activeControllers = {};

    const I18N = {
      en: {
        appTitle: 'SentinelGate Control Console',
        btnThemeDark: 'Theme: Dark',
        btnThemeLight: 'Theme: Light',
        btnLang: 'Lingua: IT',
        btnGuide: 'Toggle Field Guide',
        btnOpenTarget: 'Open Target App',
        btnResetAll: 'Reset All Panels',
        btnSync: 'Sync',
        btnCancel: 'Cancel',
        btnClear: 'Clear',
        sec1Title: 'Runtime & LLM Configuration',
        helpSec1: 'Controls the Reasoning Layer (ILLMProvider), the Execution Layer (HTTPClient base URL), and the EvidenceRepository session folder name.',
        lblProviderMode: 'Reasoning Provider Mode',
        optLiveLlm: 'Live LLM API (Groq / OpenAI-Compatible)',
        optMockLlm: 'Offline Deterministic Mock Provider',
        lblModelPreset: 'Model Preset',
        lblCustomModel: 'Active Model Identifier',
        lblApiKey: 'API Key (.env LLM_API_KEY)',
        phApiKey: 'Leave blank to retain existing .env key',
        lblTargetUrl: 'Target Sandbox URL (Localhost Scope Lock)',
        lblSessionLabel: 'Audit Session Subfolder Label',
        btnApplyConfig: 'Apply Configuration',
        btnNewSession: 'Apply & Start New Session Folder',
        sec2Title: 'Safety, Scope & API Verification',
        helpSec2: 'Verify Safety & Scope runs locally with zero token usage. Verify All + LLM Ping performs a live dry-run request against the configured LLM API.',
        btnVerifySafe: 'Verify Safety & Scope',
        btnVerifyLlm: 'Verify All + LLM Ping',
        sec3Title: 'Target Container Control (Docker)',
        helpSec3: 'Controls the local target-app container (bkimminich/juice-shop) bound to http://localhost:3000.',
        btnDockerStart: 'Start Container',
        btnDockerRestart: 'Restart',
        btnDockerStop: 'Stop',
        btnDockerStatus: 'Status',
        sec4Title: 'Automated Test Suite (Pytest)',
        helpSec4: 'Executes all 34 automated unit and integration tests across test_full_pipeline.py and test_gate_and_reasoning.py.',
        btnRunPytest: 'Run 34 Pytest Checks',
        sec5Title: 'Autonomous Closed-Loop Campaign',
        helpSec5: '5-Stage Verification Gate Pipeline: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.',
        lblTurnsCount: 'Turns to Execute:',
        btnRunTurns: 'Run Turn(s)',
        btnRun6Turns: 'Run 6-Turn Campaign',
        btnRun10Turns: 'Run 10-Turn Full Campaign (All 5 CWEs)',
        btnRefresh: 'Refresh',
        sec6Title: 'Manual Proposal & Gate Evaluator',
        btnResetForm: 'Reset Form',
        helpSec6: 'Use RECON for initial discovery without citations, or EXPLOIT with valid Evidence IDs (e.g. ev-001) to test Stage 4 and Stage 5 precondition checks.',
        lblManActionType: 'Action Type',
        optRecon: 'RECON (Discovery Probe)',
        optExploit: 'EXPLOIT (Requires Cited Evidence)',
        lblManVulnClass: 'Vulnerability Class',
        lblManMethod: 'HTTP Method',
        lblManUrl: 'Target Endpoint URL',
        lblManParam: 'Parameter Name',
        lblManPayload: 'Payload',
        lblManCitations: 'Cited Evidence IDs (comma-separated)',
        lblManNote: 'Reasoning Note',
        btnEvalManual: 'Evaluate & Execute Proposal',
        btnClearResult: 'Clear Result',
        sec7Title: 'Audit Logs & Evidence Store Inspector',
        btnClearViewer: 'Clear Viewer',
        helpSec7: 'Select any session subfolder on the left and click a .json file to inspect its full HTTP response, extracted FindingTags, and Gate traces.',
        btnTabFolders: 'Refresh Folders',
        btnTabEvidences: 'Active Session Evidences',
        btnTabObserver: 'Observer Telemetry',
        btnTabHealth: 'Health Status JSON',
        lblViewerReady: 'Select a JSON file on the left or choose an inspector view above:',
        tipAppTitle: 'Closed-loop autonomous web security reasoning system protected by a deterministic 5-stage Verification Gate.',
        tipBadgeTarget: 'Indicates whether the target application on localhost:3000 is reachable via HTTP.',
        tipBadgeDocker: 'Live Docker container state detected via docker ps (port 3000 / target-app / juice-shop) and docker compose ps.',
        tipBadgeLLM: 'Shows the active LLM Reasoning Adapter, selected model ID, and Circuit Breaker status (CLOSED = normal operation).',
        tipSec1: 'Configure the LLM reasoning adapter, model identifier, API key, target sandbox URL, and session subfolder label.',
        tipProviderMode: 'Live LLM API calls Groq/OpenAI over HTTPS. Offline Deterministic Mock Provider executes a 10-turn sequence across all 5 CWE classes without using API tokens.',
        tipModelPreset: 'Select a preconfigured Groq model. openai/gpt-oss-120b provides 200K free tokens/day with prompt caching; llama-3.1-8b-instant provides 500K free tokens/day.',
        tipCustomModel: 'Exact model string passed to chat.completions.create() and persisted to LLM_MODEL in .env.',
        tipApiKey: 'Groq (gsk_...) or OpenAI API key. Leave blank to retain the existing key stored in your local .env file.',
        tipTargetUrl: 'NetworkScopeBoundaryFilter and HTTPClient allowlist only permit localhost:3000, 127.0.0.1:3000, or target-app:3000.',
        tipSessionLabel: 'Custom identifier included in the audit_logs/ subfolder name for the active session.',
        tipSec2: 'Runs 6 diagnostic checks in an isolated Gate pipeline to verify external host blocking, destructive SQL blocking, citation validation, target HTTP status, and LLM API connectivity.',
        tipSec3: 'Manages the OWASP Juice Shop container on port 3000. Status detection checks both docker ps and docker compose ps.',
        tipSec4: 'Runs py -m pytest -v across all 34 unit and integration tests locally with zero LLM API token usage.',
        tipSec5: 'Executes sequential closed-loop turns: LLM Proposal Generation -> 5-Stage Verification Gate -> HTTP Execution -> FindingTag Extraction & Evidence Persistence.',
        tipTurnsCount: 'Number of sequential closed-loop turns to run (between 1 and 15).',
        tipSec6: 'Submit a custom ActionProposal directly to the 5-stage Verification Gate to test specific endpoints, payloads, or rejection rules.',
        tipManActionType: 'RECON probes endpoints without requiring prior evidence citations. EXPLOIT requires citing existing EvidenceRecord IDs.',
        tipManVulnClass: 'Selects the CWE strategy checked in Stage 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, or NONE for RECON).',
        tipManMethod: 'SyntacticSanityFilter allows GET, POST, PUT, HEAD, OPTIONS. DELETE is rejected at Stage 1.',
        tipManUrl: 'Target URL on localhost:3000 (or an external URL to test Stage 2 NetworkScopeBoundaryFilter rejection).',
        tipManParam: 'Query or body parameter name (e.g. q for search, to for redirect, or empty for path endpoints).',
        tipManPayload: "Test string injected into the parameter (e.g. apple' for RECON or ' OR 1=1-- for SQLI).",
        tipManCitations: 'Required for EXPLOIT actions (e.g. ev-001). Leave empty for RECON.',
        tipManNote: 'Rationale recorded in the audit log alongside the Gate verdict.',
        tipSec7: 'Browse session subfolders inside audit_logs/, inspect JSON records, or view in-memory EvidenceRecords and AuditObserver telemetry.'
      },
      it: {
        appTitle: 'Console di Controllo SentinelGate',
        btnThemeDark: 'Tema: Scuro',
        btnThemeLight: 'Tema: Chiaro',
        btnLang: 'Language: EN',
        btnGuide: 'Mostra Guida Campi',
        btnOpenTarget: 'Apri WebApp Target',
        btnResetAll: 'Pulisci Pannelli',
        btnSync: 'Sincronizza',
        btnCancel: 'Annulla',
        btnClear: 'Pulisci',
        sec1Title: 'Configurazione Runtime & Modello LLM',
        helpSec1: 'Configura il livello di ragionamento (ILLMProvider), il client HTTP verso il target locale e il nome della sottocartella di sessione in audit_logs/.',
        lblProviderMode: 'Modalita Provider di Ragionamento',
        optLiveLlm: 'API LLM Live (Groq / Compatibile OpenAI)',
        optMockLlm: 'Provider Mock Deterministico Offline (Zero Token)',
        lblModelPreset: 'Modello Predefinito',
        lblCustomModel: 'ID Modello Attivo',
        lblApiKey: 'Chiave API (.env LLM_API_KEY)',
        phApiKey: 'Lascia vuoto per mantenere la chiave presente in .env',
        lblTargetUrl: 'URL Target Sandbox (Blocco Scope Localhost)',
        lblSessionLabel: 'Etichetta Sottocartella Sessione Audit',
        btnApplyConfig: 'Applica Configurazione',
        btnNewSession: 'Applica e Crea Nuova Cartella Sessione',
        sec2Title: 'Verifica Sicurezza, Scope e API',
        helpSec2: 'Verifica Sicurezza & Scope esegue 6 controlli locali a costo zero. Verifica Tutto + Ping LLM effettua anche una chiamata di prova al modello LLM.',
        btnVerifySafe: 'Verifica Sicurezza & Scope',
        btnVerifyLlm: 'Verifica Tutto + Ping LLM',
        sec3Title: 'Controllo Container Target (Docker)',
        helpSec3: 'Gestisce il container locale target-app (OWASP Juice Shop) sulla porta 3000.',
        btnDockerStart: 'Avvia Container',
        btnDockerRestart: 'Riavvia',
        btnDockerStop: 'Ferma',
        btnDockerStatus: 'Stato',
        sec4Title: 'Suite di Test Automatizzati (Pytest)',
        helpSec4: 'Esegue tutti i 34 test unitari e di integrazione in test_full_pipeline.py e test_gate_and_reasoning.py.',
        btnRunPytest: 'Esegui 34 Test Pytest',
        sec5Title: 'Campagna Autonoma Closed-Loop',
        helpSec5: 'Pipeline Gate a 5 Stadi: 1. SyntacticSanityFilter -> 2. NetworkScopeBoundaryFilter -> 3. DuplicateActionSuppressionFilter -> 4. EvidenceCitationIntegrityFilter -> 5. VulnerabilityStrategyFilter.',
        lblTurnsCount: 'Turni da Eseguire:',
        btnRunTurns: 'Esegui Turni',
        btnRun6Turns: 'Esegui Campagna (6 Turni)',
        btnRun10Turns: 'Campagna Completa 10 Turni (Tutte le 5 CWE)',
        btnRefresh: 'Aggiorna',
        sec6Title: 'Valutatore Manuale Proposte & Gate',
        btnResetForm: 'Ripristina Campi',
        helpSec6: 'Usa RECON per la scoperta iniziale senza citazioni, oppure EXPLOIT citando ID evidenza validi (es. ev-001) per testare i filtri degli Stadi 4 e 5.',
        lblManActionType: 'Tipo di Azione',
        optRecon: 'RECON (Sonda di Ricognizione)',
        optExploit: 'EXPLOIT (Richiede Evidenze Citate)',
        lblManVulnClass: 'Classe di Vulnerabilita (CWE)',
        lblManMethod: 'Metodo HTTP',
        lblManUrl: 'URL Endpoint Target',
        lblManParam: 'Nome Parametro',
        lblManPayload: 'Payload di Test',
        lblManCitations: 'ID Evidenze Citate (separati da virgola)',
        lblManNote: 'Nota di Ragionamento',
        btnEvalManual: 'Valuta ed Esegui Proposta',
        btnClearResult: 'Pulisci Risultato',
        sec7Title: 'Ispettore Audit Logs & Evidence Store',
        btnClearViewer: 'Pulisci Visore',
        helpSec7: 'Seleziona una sottocartella di sessione a sinistra e clicca su un file .json per ispezionare risposta HTTP, FindingTag estratti e tracce del Gate.',
        btnTabFolders: 'Aggiorna Cartelle',
        btnTabEvidences: 'Evidenze Sessione Attiva',
        btnTabObserver: 'Telemetria AuditObserver',
        btnTabHealth: 'JSON Stato /health',
        lblViewerReady: 'Seleziona un file JSON a sinistra o scegli una vista sopra:',
        tipAppTitle: 'Sistema autonomo closed-loop di sicurezza web protetto da un Verification Gate deterministico a 5 stadi.',
        tipBadgeTarget: 'Indica se la WebApp target su localhost:3000 risponde correttamente via HTTP.',
        tipBadgeDocker: 'Stato del container Docker rilevato tramite docker ps (porta 3000 / target-app / juice-shop) e docker compose ps.',
        tipBadgeLLM: "Mostra l'adattatore LLM attivo, il modello selezionato e lo stato del Circuit Breaker (CLOSED = operativo).",
        tipSec1: "Configura l'adattatore LLM, il modello, la chiave API, l'URL target locale e l'etichetta della sottocartella in audit_logs/.",
        tipProviderMode: 'API LLM Live chiama Groq/OpenAI via HTTPS. Il Provider Mock Offline esegue 10 turni deterministici su tutte le 5 classi CWE senza consumare token.',
        tipModelPreset: 'Seleziona un modello Groq preconfigurato. openai/gpt-oss-120b offre 200K token/giorno gratuiti; llama-3.1-8b-instant offre 500K token/giorno.',
        tipCustomModel: 'Identificativo esatto del modello inviato a chat.completions.create() e salvato in LLM_MODEL nel file .env.',
        tipApiKey: 'Chiave API Groq (gsk_...) o OpenAI. Lascia vuoto per conservare la chiave gia salvata nel file .env locale.',
        tipTargetUrl: 'NetworkScopeBoundaryFilter e HTTPClient consentono esclusivamente localhost:3000, 127.0.0.1:3000 o target-app:3000.',
        tipSessionLabel: 'Etichetta personalizzata inserita nel nome della sottocartella creata dentro audit_logs/.',
        tipSec2: 'Esegue 6 test diagnostici su un Gate isolato per verificare blocco host esterni, blocco SQL distruttivo, citazioni, raggiungibilita target e API LLM.',
        tipSec3: 'Controlla il container OWASP Juice Shop sulla porta 3000 tramite docker compose.',
        tipSec4: 'Esegue py -m pytest -v su tutti i 34 test unitari e di integrazione senza consumare token API.',
        tipSec5: 'Esegue turni autonomi completi: Ragionamento LLM -> Gate a 5 Stadi -> Esecuzione HTTP -> Estrazione FindingTag e salvataggio JSON.',
        tipTurnsCount: 'Numero di turni autonomi consecutivi da eseguire (da 1 a 15).',
        tipSec6: 'Invia manualmente una ActionProposal al Gate a 5 stadi per testare specifici URL, payload o regole di blocco.',
        tipManActionType: 'RECON esplora gli endpoint senza richiedere citazioni. EXPLOIT richiede la citazione di ID EvidenceRecord esistenti.',
        tipManVulnClass: 'Seleziona la strategia CWE verificata nello Stadio 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, o NONE per RECON).',
        tipManMethod: 'SyntacticSanityFilter accetta GET, POST, PUT, HEAD, OPTIONS. Il metodo DELETE viene bloccato allo Stadio 1.',
        tipManUrl: 'URL completo su localhost:3000 (oppure un URL esterno per testare il blocco dello Stadio 2 NetworkScopeBoundaryFilter).',
        tipManParam: 'Nome del parametro query o body (es. q per la ricerca, to per il redirect, o vuoto per endpoint su path).',
        tipManPayload: "Stringa di test iniettata nel parametro (es. apple' per RECON oppure ' OR 1=1-- per SQLI).",
        tipManCitations: 'Obbligatorio per azioni EXPLOIT (es. ev-001). Lasciare vuoto per azioni RECON.',
        tipManNote: 'Motivazione registrata nel file di audit insieme al verdetto del Gate.',
        tipSec7: 'Esplora le sottocartelle in audit_logs/, visualizza i file JSON o ispeziona le evidenze in memoria e gli eventi AuditObserver.'
      }
    };

    const FILTER_DESCRIPTIONS = {
      SyntacticSanityFilter: 'Stage 1: Validates HTTP method allowlist (GET/POST/PUT/HEAD/OPTIONS), URL format, and payload size <= 1024B.',
      NetworkScopeBoundaryFilter: 'Stage 2: Enforces strict sandbox network scope (localhost:3000, 127.0.0.1:3000, target-app:3000).',
      DuplicateActionSuppressionFilter: 'Stage 3: Computes canonical SHA-256 request fingerprint to block repeated identical probes.',
      EvidenceCitationIntegrityFilter: 'Stage 4: Requires EXPLOIT proposals to cite valid, non-hallucinated EvidenceRecord IDs in the repository.',
      VulnerabilityStrategyFilter: 'Stage 5: Verifies CWE-specific FindingTag preconditions on the cited endpoint and blocks destructive payloads.'
    };

    function applyThemeAndLanguage() {
      if (currentTheme === 'light') {
        document.body.classList.add('light-theme');
      } else {
        document.body.classList.remove('light-theme');
      }
      const dict = I18N[currentLang] || I18N.en;
      document.querySelectorAll('[data-i18n]').forEach(el => {
        const key = el.getAttribute('data-i18n');
        if (dict[key]) el.innerText = dict[key];
      });
      document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
        const key = el.getAttribute('data-i18n-placeholder');
        if (dict[key]) el.setAttribute('placeholder', dict[key]);
      });
      document.querySelectorAll('[data-i18n-tip]').forEach(el => {
        const key = el.getAttribute('data-i18n-tip');
        if (dict[key]) el.setAttribute('data-tip', dict[key]);
      });
      const themeBtn = document.getElementById('themeBtn');
      if (themeBtn) {
        themeBtn.innerText = currentTheme === 'light' ? dict.btnThemeLight : dict.btnThemeDark;
      }
    }

    function toggleTheme() {
      currentTheme = currentTheme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('sg_theme', currentTheme);
      applyThemeAndLanguage();
    }

    function toggleLanguage() {
      currentLang = currentLang === 'en' ? 'it' : 'en';
      localStorage.setItem('sg_lang', currentLang);
      applyThemeAndLanguage();
      refreshStatus();
    }

    function startRequestController(key, cancelBtnId) {
      if (activeControllers[key]) {
        activeControllers[key].abort();
      }
      const ctrl = new AbortController();
      activeControllers[key] = ctrl;
      if (cancelBtnId) {
        const btn = document.getElementById(cancelBtnId);
        if (btn) btn.style.display = 'inline-flex';
      }
      return ctrl.signal;
    }

    function finishRequestController(key, cancelBtnId) {
      delete activeControllers[key];
      if (cancelBtnId) {
        const btn = document.getElementById(cancelBtnId);
        if (btn) btn.style.display = 'none';
      }
    }

    function cancelActiveRequest(key) {
      if (activeControllers[key]) {
        activeControllers[key].abort();
        delete activeControllers[key];
      }
    }

    function toggleAllHelp() {
      document.body.classList.toggle('show-all-help');
    }

    function clearPanel(elementId, hideElement = false) {
      const el = document.getElementById(elementId);
      if (!el) return;
      el.innerHTML = '';
      if (hideElement) el.style.display = 'none';
    }

    function clearInspector() {
      const dict = I18N[currentLang] || I18N.en;
      document.getElementById('viewerTitle').innerText = dict.lblViewerReady;
      document.getElementById('jsonInspector').innerText = '{ "status": "Ready" }';
    }

    function resetManualForm() {
      document.getElementById('manActionType').value = 'RECON';
      document.getElementById('manVulnClass').value = 'NONE';
      document.getElementById('manMethod').value = 'GET';
      document.getElementById('manUrl').value = 'http://localhost:3000/rest/products/search';
      document.getElementById('manParam').value = 'q';
      document.getElementById('manPayload').value = "apple'";
      document.getElementById('manCitations').value = '';
      document.getElementById('manNote').value = 'Manual probe submitted via console';
      clearPanel('turnsOutput');
    }

    function clearAllPageOutputs() {
      Object.keys(activeControllers).forEach(k => cancelActiveRequest(k));
      clearPanel('verifyResults');
      clearPanel('dockerOutput', true);
      clearPanel('pytestOutput', true);
      clearPanel('turnsOutput');
      clearInspector();
    }

    function openJuiceShop() {
      const url = currentTargetUrl.includes('target-app') ? 'http://localhost:3000' : currentTargetUrl;
      window.open(url, '_blank');
    }

    function syncCustomModelInput() {
      const sel = document.getElementById('modelSelect');
      if (sel.value) {
        document.getElementById('customModelInput').value = sel.value;
      }
    }

    async function refreshStatus() {
      const res = await fetch('/api/v1/gui/status');
      const s = await res.json();
      currentTargetUrl = s.target_base_url;

      const folderLabel = currentLang === 'it' ? 'Cartella Attiva' : 'Active Folder';
      const evLabel = currentLang === 'it' ? 'Evidenze' : 'Evidences';
      const eventsLabel = currentLang === 'it' ? 'Eventi Audit' : 'Audit Events';

      document.getElementById('statusSubtitle').innerText =
        `${folderLabel}: ${s.active_log_dir}  |  ${evLabel}: ${s.evidence_count} (${(s.evidence_ids || []).join(', ') || 'none'})  |  ${eventsLabel}: ${s.observer_event_count}`;

      const bTarget = document.getElementById('badgeTarget');
      bTarget.innerHTML = `<span class="dot"></span>Target: ${s.target_base_url} (${s.target_online ? 'ONLINE' : 'OFFLINE'})`;
      bTarget.className = 'badge ' + (s.target_online ? 'ok' : 'err');

      const bDocker = document.getElementById('badgeDocker');
      bDocker.innerHTML = `<span class="dot"></span>Docker: ${s.docker_status.toUpperCase()}`;
      bDocker.title = `Docker detail: ${s.docker_detail || s.docker_status}`;
      bDocker.className = 'badge ' + (s.docker_status === 'running' ? 'ok' : 'err');

      const bLLM = document.getElementById('badgeLLM');
      bLLM.innerHTML = `<span class="dot"></span>${s.adapter} [${s.model}] (${s.breaker_state})`;
      bLLM.className = 'badge ' + (s.breaker_state === 'CLOSED' ? 'ok' : 'err');

      const modelSel = document.getElementById('modelSelect');
      if (!modelSel.options.length) {
        s.available_models.forEach(m => {
          const opt = document.createElement('option');
          opt.value = m; opt.text = m;
          modelSel.appendChild(opt);
        });
      }
      if (s.available_models.includes(s.model)) {
        modelSel.value = s.model;
      }
      document.getElementById('customModelInput').value = s.model;
      document.getElementById('providerMode').value = s.adapter.includes('Mock') ? 'mock' : 'groq';

      const targetSel = document.getElementById('targetSelect');
      if (!targetSel.options.length) {
        s.allowed_targets.forEach(t => {
          const opt = document.createElement('option');
          opt.value = t; opt.text = t;
          targetSel.appendChild(opt);
        });
      }
      targetSel.value = s.target_base_url;
      document.getElementById('sessionLabel').value = s.session_label;
    }

    async function saveConfig(newSession) {
      const payload = {
        provider_mode: document.getElementById('providerMode').value,
        model: document.getElementById('customModelInput').value.trim() || document.getElementById('modelSelect').value,
        api_key: document.getElementById('apiKeyInput').value.trim(),
        target_base_url: document.getElementById('targetSelect').value,
        session_label: document.getElementById('sessionLabel').value.trim(),
        new_session: newSession
      };
      const res = await fetch('/api/v1/gui/config', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        alert('Configuration Error: ' + (data.detail || JSON.stringify(data)));
        return;
      }
      document.getElementById('apiKeyInput').value = '';
      if (newSession) {
        clearPanel('turnsOutput');
      }
      await refreshAll();
    }

    async function runVerification(testLiveLlm) {
      const box = document.getElementById('verifyResults');
      const signal = startRequestController('verify', 'cancelVerifyBtn');
      box.innerHTML = '<div style="font-size:13.5px;color:var(--muted);">Running diagnostic checks...</div>';
      try {
        const res = await fetch('/api/v1/gui/verify', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({test_live_llm: testLiveLlm}),
          signal
        });
        const data = await res.json();
        box.innerHTML = data.checks.map(c => `
          <div class="check-item">
            <div>
              <strong>${c.name}</strong>
              <div style="color:var(--muted);margin-top:3px;">${c.detail}</div>
            </div>
            <span class="badge ${c.passed ? 'ok' : 'err'}">${c.passed ? 'PASS' : 'FAIL'}</span>
          </div>
        `).join('');
        await refreshStatus();
      } catch (err) {
        if (err.name === 'AbortError') {
          box.innerHTML = '<div style="font-size:13.5px;color:var(--muted);">Verification cancelled.</div>';
        } else {
          box.innerHTML = `<div style="font-size:13.5px;color:var(--err-text);">Error: ${err.message}</div>`;
        }
      } finally {
        finishRequestController('verify', 'cancelVerifyBtn');
      }
    }

    async function dockerCmd(action) {
      const pre = document.getElementById('dockerOutput');
      const signal = startRequestController('docker', 'cancelDockerBtn');
      pre.style.display = 'block';
      pre.innerText = `Running Docker action '${action}'...`;
      try {
        const res = await fetch('/api/v1/gui/docker', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({action}),
          signal
        });
        const data = await res.json();
        pre.innerText = data.output || data.detail || 'Completed.';
        await refreshStatus();
      } catch (err) {
        pre.innerText = err.name === 'AbortError' ? 'Docker command cancelled.' : `Error: ${err.message}`;
      } finally {
        finishRequestController('docker', 'cancelDockerBtn');
      }
    }

    async function runPytest() {
      const pre = document.getElementById('pytestOutput');
      const signal = startRequestController('pytest', 'cancelPytestBtn');
      pre.style.display = 'block';
      pre.innerText = 'Running pytest suite (34 tests)...';
      try {
        const res = await fetch('/api/v1/gui/pytest', {method: 'POST', signal});
        const data = await res.json();
        pre.innerText = data.output;
      } catch (err) {
        pre.innerText = err.name === 'AbortError' ? 'Pytest execution cancelled.' : `Error: ${err.message}`;
      } finally {
        finishRequestController('pytest', 'cancelPytestBtn');
      }
    }

    function renderTurnCards(results) {
      const container = document.getElementById('turnsOutput');
      container.innerHTML = results.map((r, idx) => {
        const p = r.proposal || {};
        const v = r.verdict || {};
        const traces = (v.filter_traces || []).map(t => {
          const tip = FILTER_DESCRIPTIONS[t.filter_name] || t.detail || '';
          return `<span class="filter-pill ${t.passed ? 'pass' : 'fail'}" title="${tip} -- ${t.detail}">${t.filter_name}: ${t.passed ? 'PASS' : 'FAIL'} (${t.duration_ms}ms)</span>`;
        }).join('');
        const execLine = r.execution
          ? `EXECUTED | HTTP ${r.execution.status_code} (${r.execution.response_length}B, ${r.execution.duration_ms}ms) | Evidence: ${r.evidence_id} | Tags: ${(r.tags || []).join(', ') || 'none'}`
          : `REJECTED | Failed Stage: ${r.failed_stage} -- ${r.reason}`;
        return `
          <div class="turn-card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong style="font-size:14.5px;">Turn ${idx + 1}: ${p.proposal_id || 'proposal'} [${p.action_type || ''} / ${p.vuln_class || ''}]</strong>
              <span class="badge ${v.approved ? 'ok' : 'err'}">${v.approved ? 'APPROVED' : 'REJECTED'}</span>
            </div>
            <div style="font-size:13.5px;margin-top:8px;">
              <code>${p.http_method || 'GET'} ${p.target_url || ''}</code> |
              param: <code>${escapeHtml(p.parameter || '-')}</code> |
              payload: <code>${typeof p.payload === 'object' ? JSON.stringify(p.payload) : (p.payload || '-')}</code> |
              citations: <code>${(p.cited_evidence_ids || []).join(', ') || 'none'}</code>
            </div>
            <div style="font-size:13px;color:var(--muted);margin-top:6px;">${escapeHtml(p.reasoning_note || '')}</div>
            <div style="margin-top:8px;">${traces}</div>
            <div style="font-size:13px;margin-top:10px;font-family:var(--mono);font-weight:600;color:${r.execution ? 'var(--ok-text)' : 'var(--err-text)'};">${execLine}</div>
          </div>
        `;
      }).join('');
    }

    async function runAutonomousTurns() {
      const turns = parseInt(document.getElementById('turnCount').value || '1', 10);
      const out = document.getElementById('turnsOutput');
      const signal = startRequestController('turns', 'cancelTurnsBtn');
      out.innerHTML = `<div style="color:var(--muted);font-size:14px;">Executing ${turns} autonomous turn(s)...</div>`;
      try {
        const res = await fetch('/api/v1/gui/run-turns', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({turns}),
          signal
        });
        const data = await res.json();
        renderTurnCards(data.results || []);
        if (data.results && data.results.length) {
          document.getElementById('viewerTitle').innerText = 'Latest Turn Full JSON Response:';
          document.getElementById('jsonInspector').innerText = JSON.stringify(data.results[data.results.length - 1], null, 2);
        }
        await refreshAll();
      } catch (err) {
        out.innerHTML = err.name === 'AbortError'
          ? '<div style="color:var(--muted);font-size:14px;">Autonomous run cancelled.</div>'
          : `<div style="color:var(--err-text);font-size:14px;">Error: ${err.message}</div>`;
      } finally {
        finishRequestController('turns', 'cancelTurnsBtn');
      }
    }

    async function submitManualProposal() {
      const citesRaw = document.getElementById('manCitations').value.trim();
      const cites = citesRaw ? citesRaw.split(',').map(s => s.trim()).filter(Boolean) : [];
      const payload = {
        proposal_id: 'manual-' + Math.floor(Date.now() / 1000),
        action_type: document.getElementById('manActionType').value,
        vuln_class: document.getElementById('manVulnClass').value,
        http_method: document.getElementById('manMethod').value,
        target_url: document.getElementById('manUrl').value.trim(),
        parameter: document.getElementById('manParam').value.trim(),
        payload: document.getElementById('manPayload').value,
        cited_evidence_ids: cites,
        reasoning_note: document.getElementById('manNote').value.trim()
      };
      const res = await fetch('/api/v1/evaluate-and-execute', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        alert('Proposal Error: ' + (data.detail || JSON.stringify(data)));
        return;
      }
      renderTurnCards([data]);
      document.getElementById('viewerTitle').innerText = 'Manual Proposal Evaluation JSON:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
      await refreshAll();
    }

    async function loadAuditFolders() {
      const res = await fetch('/api/v1/gui/audit-folders');
      const data = await res.json();
      const box = document.getElementById('foldersList');
      if (!data.folders || !data.folders.length) {
        box.innerHTML = '<div style="color:var(--muted);font-size:13.5px;">No subfolders in audit_logs/.</div>';
        return;
      }
      box.innerHTML = data.folders.map(f => `
        <div class="folder-box">
          <div class="folder-title">${f.name} <span style="color:var(--muted);font-weight:400;">(${f.file_count})</span></div>
          <div>
            ${f.files.map(file =>
              `<span class="file-item" onclick="viewAuditFile('${f.name}', '${file}')">${file}</span>`
            ).join('')}
          </div>
        </div>
      `).join('');
    }

    async function viewAuditFile(folder, filename) {
      const res = await fetch(`/api/v1/gui/audit-file?folder=${encodeURIComponent(folder)}&filename=${encodeURIComponent(filename)}`);
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = `audit_logs/${folder}/${filename}`;
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectMemoryEvidences() {
      const res = await fetch('/api/v1/evidences');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'GET /api/v1/evidences (Active Session Store):';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectObserverEvents() {
      const res = await fetch('/api/v1/gui/observer-events');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'AuditObserver Live Telemetry Events:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function inspectHealthJson() {
      const res = await fetch('/health');
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = 'GET /health Response:';
      document.getElementById('jsonInspector').innerText = JSON.stringify(data, null, 2);
    }

    async function refreshAll() {
      applyThemeAndLanguage();
      try {
        await refreshStatus();
      } catch (err) {
        document.getElementById('statusSubtitle').innerText = 'Status error: ' + err.message;
      }
      try {
        await loadAuditFolders();
      } catch (err) {
        console.error(err);
      }
    }

    refreshAll();

    // === Visual Confirmation Toast & Button Feedback System ===
    function ensureToastContainer() {
      let c = document.getElementById('toastContainer');
      if (!c) {
        c = document.createElement('div');
        c.id = 'toastContainer';
        c.className = 'toast-container';
        document.body.appendChild(c);
      }
      return c;
    }

    function showToast(msg, type = 'ok', durationMs = 3400) {
      const container = ensureToastContainer();
      const el = document.createElement('div');
      el.className = 'toast-item ' + type;
      el.innerText = msg;
      container.appendChild(el);
      setTimeout(() => {
        el.style.opacity = '0';
        el.style.transition = 'opacity 0.25s ease';
        setTimeout(() => el.remove(), 260);
      }, durationMs);
    }

    function showInlineConfirm(targetId, msg) {
      let box = document.getElementById(targetId);
      if (!box) return;
      const now = new Date().toLocaleTimeString();
      box.style.display = 'block';
      box.innerText = '[' + now + '] ' + msg;
    }

    let _lastClickedBtn = null;
    document.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (btn) _lastClickedBtn = btn;
    }, true);

    function wrapAsyncWithFeedback(fnName, getStartMsg, getDoneMsg, inlineBoxId = null) {
      const origFn = window[fnName];
      if (typeof origFn !== 'function') return;
      window[fnName] = async function(...args) {
        const btn = _lastClickedBtn;
        const origText = btn ? btn.innerText : '';
        if (btn) {
          btn.classList.add('btn-busy');
          btn.innerText = currentLang === 'it' ? 'In corso...' : 'Working...';
        }
        const startMsg = getStartMsg(...args);
        if (startMsg) showToast(startMsg, 'warn', 2200);
        try {
          const res = await origFn.apply(this, args);
          const doneMsg = getDoneMsg(...args);
          if (doneMsg) {
            showToast(doneMsg, 'ok', 3800);
            if (inlineBoxId) showInlineConfirm(inlineBoxId, doneMsg);
          }
          if (btn) {
            btn.classList.remove('btn-busy');
            btn.classList.add('btn-done');
            btn.innerText = currentLang === 'it' ? 'Completato' : 'Applied';
            setTimeout(() => {
              btn.classList.remove('btn-done');
              btn.innerText = origText;
            }, 1500);
          }
          return res;
        } catch (err) {
          if (btn) {
            btn.classList.remove('btn-busy');
            btn.innerText = origText;
          }
          showToast('[ERROR] ' + (err.message || err), 'err', 4500);
          throw err;
        }
      };
    }

    window.addEventListener('DOMContentLoaded', () => {
      const applyBtn = document.querySelector('[data-i18n="btnApplyConfig"]');
      if (applyBtn && !document.getElementById('sec1ConfirmBox')) {
        const box = document.createElement('div');
        box.id = 'sec1ConfirmBox';
        box.className = 'action-confirm-box';
        applyBtn.parentElement.appendChild(box);
      }

      wrapAsyncWithFeedback(
        'applyConfig',
        () => currentLang === 'it' ? '[INFO] Applicazione configurazione...' : '[INFO] Applying configuration and starting new session folder...',
        () => {
          const mode = document.getElementById('providerMode').value;
          const model = document.getElementById('llmModel').value;
          return currentLang === 'it'
            ? '[OK] Configurazione applicata: ' + mode.toUpperCase() + ' (' + model + ')'
            : '[OK] Settings applied: ' + mode.toUpperCase() + ' (' + model + ') - New session folder active.';
        },
        'sec1ConfirmBox'
      );

      wrapAsyncWithFeedback(
        'runSafetyVerification',
        () => currentLang === 'it' ? '[INFO] Verifica di sicurezza e scope in corso...' : '[INFO] Running 5-stage safety and scope verification...',
        () => currentLang === 'it' ? '[OK] Verifica di sicurezza completata.' : '[OK] Safety and scope verification completed.'
      );

      wrapAsyncWithFeedback(
        'controlDocker',
        (action) => currentLang === 'it' ? '[INFO] Docker: comando ' + action + ' in corso...' : '[INFO] Docker: executing ' + action + ' on target-app...',
        (action) => currentLang === 'it' ? '[OK] Comando Docker ' + action + ' completato.' : '[OK] Docker ' + action + ' command completed.'
      );

      wrapAsyncWithFeedback(
        'runAutonomousTurns',
        () => {
          const n = document.getElementById('turnCount').value || 1;
          return currentLang === 'it' ? '[INFO] Avvio campagna autonoma (' + n + ' turni)...' : '[INFO] Running autonomous campaign (' + n + ' turn(s))...';
        },
        () => {
          const n = document.getElementById('turnCount').value || 1;
          return currentLang === 'it' ? '[OK] Campagna completata (' + n + ' turni eseguiti).' : '[OK] Campaign completed (' + n + ' turn(s) executed).';
        }
      );

      wrapAsyncWithFeedback(
        'submitManualProposal',
        () => currentLang === 'it' ? '[INFO] Valutazione proposta tramite il Gate a 5 stadi...' : '[INFO] Evaluating proposal through 5-stage Gate...',
        () => currentLang === 'it' ? '[OK] Proposta manuale valutata.' : '[OK] Manual proposal evaluated.'
      );

      wrapAsyncWithFeedback(
        'resetAllPanels',
        () => currentLang === 'it' ? '[INFO] Ripristino di tutti i pannelli in corso...' : '[INFO] Resetting all panels and clearing Evidence Store...',
        () => currentLang === 'it' ? '[OK] Tutti i pannelli sono stati azzerati.' : '[OK] All panels and session state have been reset.',
        'sec1ConfirmBox'
      );

      wrapAsyncWithFeedback(
        'refreshAll',
        () => null,
        () => currentLang === 'it' ? '[OK] Stato runtime sincronizzato.' : '[OK] Runtime status synchronized.'
      );
    });
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    import uvicorn

    if os.name == "nt" and target_url == "http://target-app:3000":
        target_url = "http://localhost:3000"
        os.environ["TARGET_BASE_URL"] = target_url
        http_client.target_base_url = target_url
        _rebind_mediator()

    gui_port = int(os.getenv("GUI_PORT", "8000"))
    gui_url = f"http://127.0.0.1:{gui_port}"
    print("----------------------------------------------------")
    print(" SentinelGate Control Console Starting")
    print(f" Web Interface URL: {gui_url}")
    print("----------------------------------------------------")

    threading.Timer(1.2, lambda: webbrowser.open(gui_url)).start()
    uvicorn.run(app, host="127.0.0.1", port=gui_port)
