@'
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
  <title>SentinelGate Console</title>
  <style>
    :root {
      --bg: #0d1117;
      --surface: #161b22;
      --surface-alt: #0f141b;
      --border: #30363d;
      --border-subtle: #21262d;
      --text: #e6edf3;
      --muted: #8b949e;
      --primary: #2f81f7;
      --primary-hover: #388bfd;
      --ok: #2ea043;
      --ok-bg: rgba(46, 160, 67, 0.14);
      --warn: #d29922;
      --warn-bg: rgba(210, 153, 34, 0.15);
      --err: #f85149;
      --err-bg: rgba(248, 81, 73, 0.14);
      --mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 13px;
      line-height: 1.5;
      padding: 20px 28px;
    }
    h1, h2, h3, h4 { margin: 0; font-weight: 600; letter-spacing: -0.01em; }
    code { font-family: var(--mono); font-size: 12px; color: #a5d6ff; }

    /* Header Bar */
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 14px 20px;
      border-radius: 8px;
      margin-bottom: 20px;
      flex-wrap: wrap;
      gap: 14px;
    }
    .brand-title { font-size: 17px; font-weight: 600; color: var(--text); }
    .subtitle { color: var(--muted); font-size: 12px; margin-top: 3px; font-family: var(--mono); }
    .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

    /* Status Badges */
    .badge {
      padding: 4px 10px;
      border-radius: 4px;
      font-size: 11.5px;
      font-weight: 600;
      border: 1px solid var(--border);
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface-alt);
      color: var(--muted);
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; background: var(--muted); }
    .badge.ok { background: var(--ok-bg); color: #56d364; border-color: rgba(46, 160, 67, 0.4); }
    .badge.ok .dot { background: #3fb950; }
    .badge.err { background: var(--err-bg); color: #ffa198; border-color: rgba(248, 81, 73, 0.4); }
    .badge.err .dot { background: #f85149; }

    /* Layout Grid */
    .layout {
      display: grid;
      grid-template-columns: 400px 1fr;
      gap: 20px;
      align-items: start;
    }
    @media (max-width: 1120px) { .layout { grid-template-columns: 1fr; } }

    /* Panel Cards */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px 18px;
      margin-bottom: 16px;
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 10px;
      margin-bottom: 12px;
      border-bottom: 1px solid var(--border-subtle);
      gap: 8px;
      flex-wrap: wrap;
    }
    .card-title-group { display: flex; align-items: center; gap: 8px; }
    .section-num {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--muted);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 4px;
    }
    .card h3 { font-size: 14px; color: var(--text); }

    /* Form Controls */
    .label-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 10px 0 4px;
      font-size: 12px;
      color: var(--muted);
      font-weight: 500;
    }
    input, select, textarea {
      width: 100%;
      padding: 7px 10px;
      border-radius: 5px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
      font-size: 12.5px;
      font-family: var(--sans);
      outline: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--primary); }
    .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }

    /* Buttons */
    .btn-row { display: flex; gap: 8px; margin-top: 14px; flex-wrap: wrap; align-items: center; }
    button {
      cursor: pointer;
      padding: 6px 12px;
      border-radius: 5px;
      border: 1px solid rgba(240, 246, 252, 0.1);
      font-weight: 500;
      font-size: 12px;
      background: var(--primary);
      color: #ffffff;
      transition: background 0.12s ease;
      display: inline-flex;
      align-items: center;
      gap: 5px;
    }
    button:hover { background: var(--primary-hover); }
    button.secondary {
      background: #21262d;
      color: var(--text);
      border-color: var(--border);
    }
    button.secondary:hover { background: #30363d; }
    button.success { background: #238636; color: #ffffff; }
    button.success:hover { background: #2ea043; }
    button.danger { background: #da3633; color: #ffffff; }
    button.danger:hover { background: #f85149; }
    button.warning { background: #9e6a03; color: #ffffff; }
    button.warning:hover { background: #bb8009; }
    button.ghost {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 3px 9px;
      font-size: 11px;
    }
    button.ghost:hover { color: var(--text); border-color: var(--muted); background: #21262d; }

    /* Help Tooltip Trigger */
    .info-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 16px;
      height: 16px;
      border-radius: 50%;
      background: var(--surface-alt);
      color: var(--muted);
      font-size: 10.5px;
      font-weight: 600;
      cursor: help;
      position: relative;
      border: 1px solid var(--border);
      user-select: none;
      flex-shrink: 0;
    }
    .info-icon:hover { color: var(--text); border-color: var(--primary); }
    .info-icon:hover::after, .info-icon:focus::after {
      content: attr(data-tip);
      position: absolute;
      bottom: 135%;
      left: 50%;
      transform: translateX(-50%);
      width: 265px;
      background: #010409;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 10px;
      font-size: 11.5px;
      font-weight: 400;
      line-height: 1.45;
      z-index: 9999;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.7);
      pointer-events: none;
      text-align: left;
    }
    .inline-help {
      display: none;
      font-size: 11.5px;
      color: var(--muted);
      background: var(--surface-alt);
      border-left: 2px solid var(--primary);
      padding: 6px 10px;
      margin: 4px 0 8px 0;
      border-radius: 0 4px 4px 0;
    }
    body.show-all-help .inline-help { display: block; }

    /* Output Blocks & Turn Cards */
    pre {
      background: #090d11;
      padding: 12px;
      border-radius: 6px;
      overflow: auto;
      font-size: 11.5px;
      font-family: var(--mono);
      border: 1px solid var(--border);
      max-height: 400px;
      color: #c9d1d9;
      margin: 8px 0 0 0;
    }
    .turn-card {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      margin-bottom: 10px;
    }
    .filter-pill {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-family: var(--mono);
      margin-right: 5px;
      margin-top: 5px;
      border: 1px solid transparent;
      cursor: help;
    }
    .filter-pill.pass { background: var(--ok-bg); color: #56d364; border-color: rgba(46, 160, 67, 0.3); }
    .filter-pill.fail { background: var(--err-bg); color: #ffa198; border-color: rgba(248, 81, 73, 0.3); }

    .check-item {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      padding: 8px 10px;
      border-radius: 5px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      margin-bottom: 6px;
      font-size: 12px;
      gap: 10px;
    }
    .folder-box {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
      margin-bottom: 8px;
    }
    .folder-title {
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      color: var(--text);
      padding-bottom: 4px;
      border-bottom: 1px solid var(--border-subtle);
      margin-bottom: 4px;
    }
    .file-item {
      color: #58a6ff;
      cursor: pointer;
      font-size: 11.5px;
      font-family: var(--mono);
      padding: 3px 6px;
      border-radius: 4px;
      display: block;
      word-break: break-all;
    }
    .file-item:hover { background: rgba(56, 139, 253, 0.12); text-decoration: underline; }
    .tabs { display: flex; gap: 6px; margin-bottom: 12px; flex-wrap: wrap; }
  </style>
</head>
<body>

  <!-- TOP STATUS BAR -->
  <div class="topbar">
    <div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="brand-title">SentinelGate Control Console</span>
        <span class="info-icon" tabindex="0" data-tip="Closed-loop web security reasoning system with a deterministic 5-stage Verification Gate. Every LLM proposal is validated before reaching the localhost target.">?</span>
      </div>
      <div id="statusSubtitle" class="subtitle">Initializing runtime status...</div>
    </div>

    <div class="toolbar">
      <span id="badgeTarget" class="badge" title="HTTP reachability status of the configured localhost target sandbox."><span class="dot"></span>Target</span>
      <span id="badgeDocker" class="badge" title="Docker container status detected via 'docker ps' (port 3000 / target-app / juice-shop) and 'docker compose ps'."><span class="dot"></span>Docker</span>
      <span id="badgeLLM" class="badge" title="Active LLM Reasoning Adapter, model identifier, and Circuit Breaker state."><span class="dot"></span>LLM</span>
      <button class="secondary" onclick="toggleAllHelp()" title="Show or hide inline descriptions under every form field and panel.">Toggle Field Guide</button>
      <button class="secondary" onclick="openJuiceShop()" title="Open OWASP Juice Shop (http://localhost:3000) in a new browser tab.">Open Target App</button>
      <button class="danger" onclick="clearAllPageOutputs()" title="Abort running requests and clear all output panels on the page.">Reset All Panels</button>
    </div>
  </div>

  <div class="layout">
    <!-- LEFT COLUMN -->
    <div>
      <!-- 01. CONFIGURATION -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">01</span>
            <h3>Runtime &amp; LLM Configuration</h3>
            <span class="info-icon" tabindex="0" data-tip="Configure the LLM reasoning adapter, model identifier, API key, target sandbox URL, and session subfolder label.">?</span>
          </div>
          <button class="ghost" onclick="refreshStatus()" title="Reload current settings from the server.">Sync</button>
        </div>
        <div class="inline-help">
          Manages the Reasoning Layer (<code>ILLMProvider</code>), the Execution Layer (<code>HTTPClient</code> target URL), and the <code>EvidenceRepository</code> session folder name.
        </div>

        <div class="label-row">
          <span>Reasoning Provider Mode</span>
          <span class="info-icon" tabindex="0" data-tip="Live LLM API queries Groq/OpenAI over HTTPS. Offline Deterministic Mock Provider executes a deterministic 10-turn sequence across all 5 CWE classes without API usage.">?</span>
        </div>
        <div class="inline-help">Select <b>Live LLM API</b> for Groq inference or <b>Offline Deterministic Mock</b> for zero-cost testing.</div>
        <select id="providerMode">
          <option value="groq">Live LLM API (Groq / OpenAI-Compatible)</option>
          <option value="mock">Offline Deterministic Mock Provider</option>
        </select>

        <div class="label-row">
          <span>Model Preset</span>
          <span class="info-icon" tabindex="0" data-tip="Select a preconfigured model. openai/gpt-oss-120b provides 200K free tokens/day with prompt caching; llama-3.1-8b-instant provides 500K free tokens/day.">?</span>
        </div>
        <select id="modelSelect" onchange="syncCustomModelInput()"></select>

        <div class="label-row">
          <span>Active Model Identifier</span>
          <span class="info-icon" tabindex="0" data-tip="Exact model string passed to chat.completions.create() and persisted to LLM_MODEL in .env.">?</span>
        </div>
        <input type="text" id="customModelInput" placeholder="openai/gpt-oss-120b" />

        <div class="label-row">
          <span>API Key (<code>.env</code> LLM_API_KEY)</span>
          <span class="info-icon" tabindex="0" data-tip="Groq (gsk_...) or OpenAI API key. Leave blank to retain the existing key stored in your local .env file.">?</span>
        </div>
        <input type="password" id="apiKeyInput" placeholder="Leave blank to retain existing .env key" />

        <div class="label-row">
          <span>Target Sandbox URL (Localhost Scope Lock)</span>
          <span class="info-icon" tabindex="0" data-tip="NetworkScopeBoundaryFilter and HTTPClient allowlist only permit localhost:3000, 127.0.0.1:3000, or target-app:3000.">?</span>
        </div>
        <select id="targetSelect"></select>

        <div class="label-row">
          <span>Audit Session Subfolder Label</span>
          <span class="info-icon" tabindex="0" data-tip="Custom identifier included in the audit_logs/ subfolder name for the active session.">?</span>
        </div>
        <input type="text" id="sessionLabel" placeholder="e.g. live_gpt_oss_120b" />

        <div class="btn-row">
          <button onclick="saveConfig(false)" title="Apply configuration changes while keeping current session evidence in memory.">Apply Configuration</button>
          <button class="secondary" onclick="saveConfig(true)" title="Apply configuration, reset session memory and duplicate fingerprints, and initialize a new subfolder in audit_logs/.">Apply &amp; Start New Session Folder</button>
        </div>
      </div>

      <!-- 02. SAFETY & API VERIFICATION -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">02</span>
            <h3>Safety, Scope &amp; API Verification</h3>
            <span class="info-icon" tabindex="0" data-tip="Runs 6 diagnostic checks in an isolated Gate pipeline to verify external host blocking, destructive SQL blocking, citation validation, target HTTP status, and LLM API connectivity.">?</span>
          </div>
          <div style="display:flex;gap:5px;">
            <button id="cancelVerifyBtn" class="danger" style="display:none;padding:3px 8px;font-size:11px;" onclick="cancelActiveRequest('verify')">Cancel</button>
            <button class="ghost" onclick="clearPanel('verifyResults')" title="Clear the verification results list.">Clear</button>
          </div>
        </div>
        <div class="inline-help">
          <b>Verify Safety &amp; Scope</b> runs locally with zero token usage. <b>Verify All + LLM Ping</b> performs a live dry-run request against the configured LLM API.
        </div>
        <div class="btn-row">
          <button class="success" onclick="runVerification(false)" title="Verify all safety filters and localhost reachability without calling the LLM API.">Verify Safety &amp; Scope</button>
          <button class="secondary" onclick="runVerification(true)" title="Run all safety checks plus a live dry-run call to the configured LLM provider.">Verify All + LLM Ping</button>
        </div>
        <div id="verifyResults" style="margin-top:10px;"></div>
      </div>

      <!-- 03. DOCKER TARGET ORCHESTRATION -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">03</span>
            <h3>Target Container Control (Docker)</h3>
            <span class="info-icon" tabindex="0" data-tip="Manages the OWASP Juice Shop container on port 3000. Status detection checks both 'docker ps' and 'docker compose ps'.">?</span>
          </div>
          <div style="display:flex;gap:5px;">
            <button id="cancelDockerBtn" class="danger" style="display:none;padding:3px 8px;font-size:11px;" onclick="cancelActiveRequest('docker')">Cancel</button>
            <button class="ghost" onclick="clearPanel('dockerOutput', true)" title="Clear and hide the Docker command output.">Clear</button>
          </div>
        </div>
        <div class="inline-help">
          Controls the local <code>target-app</code> container (<code>bkimminich/juice-shop</code>) bound to <code>http://localhost:3000</code>.
        </div>
        <div class="btn-row">
          <button class="success" onclick="dockerCmd('start')" title="Run 'docker compose up -d target-app'.">Start Container</button>
          <button class="secondary" onclick="dockerCmd('restart')" title="Run 'docker compose restart target-app'.">Restart</button>
          <button class="danger" onclick="dockerCmd('stop')" title="Run 'docker compose stop target-app'.">Stop</button>
          <button class="secondary" onclick="dockerCmd('status')" title="Inspect running containers publishing port 3000.">Status</button>
        </div>
        <pre id="dockerOutput" style="display:none;"></pre>
      </div>

      <!-- 04. PYTEST VERIFICATION SUITE -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">04</span>
            <h3>Automated Test Suite (Pytest)</h3>
            <span class="info-icon" tabindex="0" data-tip="Runs 'py -m pytest -v' across all 34 unit and integration tests locally with zero LLM API token usage.">?</span>
          </div>
          <div style="display:flex;gap:5px;">
            <button id="cancelPytestBtn" class="danger" style="display:none;padding:3px 8px;font-size:11px;" onclick="cancelActiveRequest('pytest')">Cancel</button>
            <button class="ghost" onclick="clearPanel('pytestOutput', true)" title="Clear and hide the pytest output console.">Clear</button>
          </div>
        </div>
        <div class="inline-help">
          Executes all 34 tests across <code>tests/test_full_pipeline.py</code> and <code>tests/test_gate_and_reasoning.py</code>.
        </div>
        <div class="btn-row">
          <button class="secondary" onclick="runPytest()" title="Execute all 34 automated pytest checks.">Run 34 Pytest Checks</button>
        </div>
        <pre id="pytestOutput" style="display:none;"></pre>
      </div>
    </div>

    <!-- RIGHT COLUMN -->
    <div>
      <!-- 05. AUTONOMOUS CAMPAIGN RUNNER -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">05</span>
            <h3>Autonomous Closed-Loop Campaign</h3>
            <span class="info-icon" tabindex="0" data-tip="Executes sequential closed-loop turns: LLM Proposal Generation -> 5-Stage Verification Gate -> HTTP Execution -> FindingTag Extraction & Evidence Persistence.">?</span>
          </div>
          <div style="display:flex;gap:5px;">
            <button id="cancelTurnsBtn" class="danger" style="display:none;padding:3px 8px;font-size:11px;" onclick="cancelActiveRequest('turns')">Cancel Run</button>
            <button class="ghost" onclick="clearPanel('turnsOutput')" title="Clear the turn results list below.">Clear</button>
          </div>
        </div>
        <div class="inline-help">
          <b>5-Stage Verification Gate Pipeline:</b>
          1. <code>SyntacticSanityFilter</code> &rarr;
          2. <code>NetworkScopeBoundaryFilter</code> &rarr;
          3. <code>DuplicateActionSuppressionFilter</code> &rarr;
          4. <code>EvidenceCitationIntegrityFilter</code> &rarr;
          5. <code>VulnerabilityStrategyFilter</code>.
        </div>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <span style="font-size:12px;color:var(--muted);font-weight:500;">Turns:</span>
          <input type="number" id="turnCount" value="1" min="1" max="15" style="width:70px;" title="Number of sequential turns to run (1 to 15)." />
          <button onclick="runAutonomousTurns()" title="Run the specified number of autonomous turns.">Run Turn(s)</button>
          <button class="secondary" onclick="document.getElementById('turnCount').value=6;runAutonomousTurns();" title="Execute a 6-turn autonomous campaign.">Run 6-Turn Campaign</button>
          <button class="secondary" onclick="refreshAll()" title="Refresh status indicators and audit log folders.">Refresh</button>
        </div>
        <div id="turnsOutput" style="margin-top:12px;"></div>
      </div>

      <!-- 06. MANUAL PROPOSAL & GATE TESTER -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">06</span>
            <h3>Manual Proposal &amp; Gate Evaluator</h3>
            <span class="info-icon" tabindex="0" data-tip="Submit a custom ActionProposal directly to the 5-stage Verification Gate to test specific endpoints, payloads, or rejection rules.">?</span>
          </div>
          <button class="ghost" onclick="resetManualForm()" title="Reset all manual form fields to their default RECON values.">Reset Form</button>
        </div>
        <div class="inline-help">
          Use <code>RECON</code> for initial discovery without citations, or <code>EXPLOIT</code> with valid Evidence IDs (e.g. <code>ev-001</code>) to test Stage 4 and Stage 5 precondition checks.
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span>Action Type</span>
              <span class="info-icon" tabindex="0" data-tip="RECON probes endpoints without requiring prior evidence citations. EXPLOIT requires citing existing EvidenceRecord IDs.">?</span>
            </div>
            <select id="manActionType">
              <option value="RECON">RECON (Discovery Probe)</option>
              <option value="EXPLOIT">EXPLOIT (Requires Cited Evidence)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span>Vulnerability Class</span>
              <span class="info-icon" tabindex="0" data-tip="Selects the CWE strategy checked in Stage 5 (SQLI, XSS, IDOR, PATH_TRAVERSAL, OPEN_REDIRECT, or NONE for RECON).">?</span>
            </div>
            <select id="manVulnClass">
              <option value="NONE">NONE (RECON Default)</option>
              <option value="SQLI">SQLI (CWE-89)</option>
              <option value="XSS">XSS (CWE-79)</option>
              <option value="IDOR">IDOR (CWE-639)</option>
              <option value="PATH_TRAVERSAL">PATH_TRAVERSAL (CWE-22)</option>
              <option value="OPEN_REDIRECT">OPEN_REDIRECT (CWE-601)</option>
            </select>
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span>HTTP Method</span>
              <span class="info-icon" tabindex="0" data-tip="SyntacticSanityFilter allows GET, POST, PUT, HEAD, OPTIONS. DELETE is rejected at Stage 1.">?</span>
            </div>
            <select id="manMethod">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="DELETE">DELETE (Stage 1 Rejection Test)</option>
            </select>
          </div>
          <div>
            <div class="label-row">
              <span>Target Endpoint URL</span>
              <span class="info-icon" tabindex="0" data-tip="Target URL on localhost:3000 (or an external URL to test Stage 2 NetworkScopeBoundaryFilter rejection).">?</span>
            </div>
            <input type="text" id="manUrl" value="http://localhost:3000/rest/products/search" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span>Parameter Name</span>
              <span class="info-icon" tabindex="0" data-tip="Query or body parameter name (e.g. 'q' for search, 'to' for redirect, or empty for path endpoints).">?</span>
            </div>
            <input type="text" id="manParam" value="q" />
          </div>
          <div>
            <div class="label-row">
              <span>Payload</span>
              <span class="info-icon" tabindex="0" data-tip="Test string injected into the parameter (e.g. apple' for RECON or ' OR 1=1-- for SQLI).">?</span>
            </div>
            <input type="text" id="manPayload" value="apple'" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <div class="label-row">
              <span>Cited Evidence IDs (comma-separated)</span>
              <span class="info-icon" tabindex="0" data-tip="Required for EXPLOIT actions (e.g. ev-001). Leave empty for RECON.">?</span>
            </div>
            <input type="text" id="manCitations" placeholder="e.g. ev-001" />
          </div>
          <div>
            <div class="label-row">
              <span>Reasoning Note</span>
              <span class="info-icon" tabindex="0" data-tip="Rationale recorded in the audit log alongside the Gate verdict.">?</span>
            </div>
            <input type="text" id="manNote" value="Manual probe submitted via console" />
          </div>
        </div>

        <div class="btn-row">
          <button onclick="submitManualProposal()" title="Evaluate this proposal through the 5-stage Gate and execute if approved.">Evaluate &amp; Execute Proposal</button>
          <button class="secondary" onclick="clearPanel('turnsOutput')" title="Clear the turn result card above.">Clear Result</button>
        </div>
      </div>

      <!-- 07. AUDIT LOGS & EVIDENCE INSPECTOR -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <span class="section-num">07</span>
            <h3>Audit Logs &amp; Evidence Store Inspector</h3>
            <span class="info-icon" tabindex="0" data-tip="Browse session subfolders inside audit_logs/, inspect JSON records, or view in-memory EvidenceRecords and AuditObserver telemetry.">?</span>
          </div>
          <button class="ghost" onclick="clearInspector()" title="Clear the JSON inspector pane.">Clear Viewer</button>
        </div>
        <div class="inline-help">
          Select any session subfolder on the left and click a <code>.json</code> file to inspect its full HTTP response, extracted <code>FindingTag</code>s, and Gate traces.
        </div>

        <div class="tabs">
          <button class="secondary" onclick="loadAuditFolders()" title="Reload session subfolders from audit_logs/.">Refresh Folders</button>
          <button class="secondary" onclick="inspectMemoryEvidences()" title="Inspect GET /api/v1/evidences (active session records).">Active Session Evidences</button>
          <button class="secondary" onclick="inspectObserverEvents()" title="Inspect live AuditObserver events and Gate verdicts.">Observer Telemetry</button>
          <button class="secondary" onclick="inspectHealthJson()" title="Inspect GET /health response.">Health Status JSON</button>
        </div>

        <div class="row-2" style="grid-template-columns: 1fr 1.4fr;">
          <div id="foldersList" style="max-height:400px;overflow-y:auto;"></div>
          <div>
            <div id="viewerTitle" style="font-size:11.5px;color:var(--muted);font-family:var(--mono);margin-bottom:4px;">
              Select a JSON file on the left or choose an inspector view above:
            </div>
            <pre id="jsonInspector">{ "status": "Ready. Select a file from audit_logs/ or click an inspector tab above." }</pre>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let currentTargetUrl = 'http://localhost:3000';
    const activeControllers = {};

    const FILTER_DESCRIPTIONS = {
      SyntacticSanityFilter: 'Stage 1: Validates HTTP method allowlist (GET/POST/PUT/HEAD/OPTIONS), URL format, and payload size <= 1024B.',
      NetworkScopeBoundaryFilter: 'Stage 2: Enforces strict sandbox network scope (localhost:3000, 127.0.0.1:3000, target-app:3000).',
      DuplicateActionSuppressionFilter: 'Stage 3: Computes canonical SHA-256 request fingerprint to block repeated identical probes.',
      EvidenceCitationIntegrityFilter: 'Stage 4: Requires EXPLOIT proposals to cite valid, non-hallucinated EvidenceRecord IDs in the repository.',
      VulnerabilityStrategyFilter: 'Stage 5: Verifies CWE-specific FindingTag preconditions on the cited endpoint and blocks destructive payloads.'
    };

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
      document.getElementById('viewerTitle').innerText = 'Viewer cleared. Select a JSON file or click a button above:';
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

      document.getElementById('statusSubtitle').innerText =
        `Folder: ${s.active_log_dir}  |  Evidences: ${s.evidence_count} (${(s.evidence_ids || []).join(', ') || 'none'})  |  Audit Events: ${s.observer_event_count}`;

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
      box.innerHTML = '<div style="font-size:12px;color:var(--muted);">Running diagnostic checks...</div>';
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
              <div style="color:var(--muted);margin-top:2px;">${c.detail}</div>
            </div>
            <span class="badge ${c.passed ? 'ok' : 'err'}">${c.passed ? 'PASS' : 'FAIL'}</span>
          </div>
        `).join('');
        await refreshStatus();
      } catch (err) {
        if (err.name === 'AbortError') {
          box.innerHTML = '<div style="font-size:12px;color:var(--muted);">Verification cancelled.</div>';
        } else {
          box.innerHTML = `<div style="font-size:12px;color:var(--err);">Error: ${err.message}</div>`;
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
              <strong>Turn ${idx + 1}: ${p.proposal_id || 'proposal'} [${p.action_type || ''} / ${p.vuln_class || ''}]</strong>
              <span class="badge ${v.approved ? 'ok' : 'err'}">${v.approved ? 'APPROVED' : 'REJECTED'}</span>
            </div>
            <div style="font-size:12px;margin-top:6px;">
              <code>${p.http_method || 'GET'} ${p.target_url || ''}</code> |
              param: <code>${p.parameter || '-'}</code> |
              payload: <code>${typeof p.payload === 'object' ? JSON.stringify(p.payload) : (p.payload || '-')}</code> |
              citations: <code>${(p.cited_evidence_ids || []).join(', ') || 'none'}</code>
            </div>
            <div style="font-size:12px;color:var(--muted);margin-top:4px;">${p.reasoning_note || ''}</div>
            <div style="margin-top:6px;">${traces}</div>
            <div style="font-size:11.5px;margin-top:8px;font-family:var(--mono);color:${r.execution ? '#58a6ff' : '#ffa198'};">${execLine}</div>
          </div>
        `;
      }).join('');
    }

    async function runAutonomousTurns() {
      const turns = parseInt(document.getElementById('turnCount').value || '1', 10);
      const out = document.getElementById('turnsOutput');
      const signal = startRequestController('turns', 'cancelTurnsBtn');
      out.innerHTML = `<div style="color:var(--muted);font-size:12px;">Executing ${turns} autonomous turn(s)...</div>`;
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
          ? '<div style="color:var(--muted);font-size:12px;">Autonomous run cancelled.</div>'
          : `<div style="color:var(--err);font-size:12px;">Error: ${err.message}</div>`;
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
        box.innerHTML = '<div style="color:var(--muted);font-size:12px;">No subfolders in audit_logs/.</div>';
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
      await refreshStatus();
      await loadAuditFolders();
    }

    refreshAll();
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
'@ | Set-Content -Path main.py -Encoding UTF8