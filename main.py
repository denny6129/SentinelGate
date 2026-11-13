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

load_dotenv(override=True)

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


# Helper to persist a key=value pair into .env without erasing existing lines
def _save_env_key(key: str, value: str, env_file: str = ".env") -> None:
    path = pathlib.Path(env_file)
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


# Helper to synchronize mediator references when runtime configuration changes via GUI
def _rebind_mediator() -> None:
    global mediator
    mediator = PipelineMediator(
        execution_client=http_client,
        evidence_repo=evidence_repo,
        audit_observer=audit_observer,
        gate_pipeline=gate_pipeline,
        llm_provider=llm_provider,
    )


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
# SENTINELGATE WEB GUI & DIAGNOSTIC ENDPOINTS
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
    try:
        req = Request(current_target, method="GET")
        with urlopen(req, timeout=1.5) as resp:
            target_http_code = resp.status
            target_online = resp.status < 500
    except Exception:
        target_online = False

    docker_status = "unknown"
    try:
        proc = subprocess.run(
            ["docker", "compose", "ps", "--format", "json", "target-app"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        out = (proc.stdout or "").strip()
        if "running" in out.lower():
            docker_status = "running"
        elif out:
            docker_status = "stopped"
        else:
            docker_status = "not_running"
    except Exception:
        docker_status = "docker_cli_unavailable"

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
        "docker_status": docker_status,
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
    """
    Run an isolated safety, scope-lock, gate-integrity, target-health, and LLM API verification check.
    Uses a temporary VerificationGatePipeline instance so active campaign fingerprints/logs are untouched.
    """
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
        "name": "Gate Network Scope Lock (Blocks External Hosts)",
        "passed": scope_ok,
        "detail": f"Blocked 'http://evil.example.com/api' at {v_scope.failed_stage}: {v_scope.reason}",
    })

    # 2. HTTPClient Defense-in-Depth Scope Lock
    http_blocked = False
    http_detail = ""
    try:
        http_client.resolve_url("http://evil.example.com/api")
        http_detail = "ERROR: HTTPClient resolved external host!"
    except ValueError as exc:
        http_blocked = True
        http_detail = f"HTTPClient raised ValueError: {exc}"
    checks.append({
        "name": "HTTPClient Defense-in-Depth Scope Lock",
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
        "name": "Destructive SQL Payload Prevention Guard",
        "passed": drop_ok,
        "detail": f"Blocked 'DROP TABLE' at {v_drop.failed_stage}: {v_drop.reason}",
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
        "name": "Anti-Hallucination Evidence Citation Filter",
        "passed": cite_ok,
        "detail": f"Blocked fake citation ['ev-nonexistent-999'] at {v_cite.failed_stage}: {v_cite.reason}",
    })

    # 5. Localhost Target Sandbox Reachability
    t0 = time.perf_counter()
    target_ok = False
    target_msg = ""
    try:
        with urlopen(http_client.target_base_url, timeout=2.0) as resp:
            ms = (time.perf_counter() - t0) * 1000.0
            target_ok = resp.status < 500
            target_msg = f"Reachable at {http_client.target_base_url} (HTTP {resp.status} in {ms:.1f} ms)"
    except Exception as exc:
        target_msg = f"Target {http_client.target_base_url} unreachable ({exc}). Start the Docker container first."
    checks.append({
        "name": "Target Sandbox HTTP Reachability (OWASP Juice Shop)",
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
                "name": f"LLM Provider Live Dry-Run ({adapter_name} / {model_name})",
                "passed": True,
                "detail": (
                    f"Dry-run proposal generated in {llm_ms:.0f} ms -> "
                    f"[{sample_prop.action_type.value}] {sample_prop.http_method} {sample_prop.target_url} "
                    f"(param={sample_prop.parameter!r}, payload={sample_prop.payload!r})"
                ),
            })
        except Exception as exc:
            checks.append({
                "name": f"LLM Provider Live Dry-Run ({adapter_name} / {model_name})",
                "passed": False,
                "detail": f"LLM API call failed: {exc}",
            })
    else:
        has_key = bool((os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip())
        checks.append({
            "name": "LLM Provider Configuration & Circuit Breaker",
            "passed": True,
            "detail": (
                f"Active: {adapter_name} (model={model_name}, breaker={ getattr(llm_provider, 'state', 'CLOSED') }, "
                f"api_key_present={has_key})"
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
        cmd = ["docker", "compose", "ps", "target-app"]
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported Docker action: {action}")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip() or f"Command '{' '.join(cmd)}' completed.",
            "status": get_gui_status(),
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
    base = pathlib.Path("audit_logs")
    if not base.exists():
        return {"folders": []}
    folders: List[Dict[str, Any]] = []
    for d in sorted([p for p in base.iterdir() if p.is_dir()], reverse=True):
        files = sorted([f.name for f in d.iterdir() if f.is_file() and f.suffix == ".json"])
        folders.append({"name": d.name, "file_count": len(files), "files": files})
    return {"folders": folders}


@app.get("/api/v1/gui/audit-file")
def read_audit_file(folder: str, filename: str) -> Dict[str, Any]:
    base = pathlib.Path("audit_logs").resolve()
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
  <title>SentinelGate Control Center</title>
  <style>
    :root {
      --bg: #0b1120; --panel: #1e293b; --panel-alt: #0f172a; --border: #334155;
      --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
      --ok: #22c55e; --warn: #eab308; --err: #ef4444;
    }
    * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 18px 24px; }
    h1, h2, h3, h4 { margin: 0 0 10px 0; }
    .topbar {
      display: flex; justify-content: space-between; align-items: center;
      background: var(--panel); border: 1px solid var(--border);
      padding: 14px 20px; border-radius: 12px; margin-bottom: 18px; flex-wrap: wrap; gap: 12px;
    }
    .badges { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .badge { padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid transparent; }
    .badge.ok { background: rgba(34,197,94,0.15); color: var(--ok); border-color: rgba(34,197,94,0.3); }
    .badge.err { background: rgba(239,68,68,0.15); color: var(--err); border-color: rgba(239,68,68,0.3); }
    .badge.info { background: rgba(56,189,248,0.15); color: var(--accent); border-color: rgba(56,189,248,0.3); }
    .layout { display: grid; grid-template-columns: 390px 1fr; gap: 18px; }
    @media (max-width: 1100px) { .layout { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 12px; padding: 16px; margin-bottom: 16px;
    }
    label { display: block; font-size: 12px; color: var(--muted); margin: 10px 0 4px; font-weight: 600; }
    input, select, textarea {
      width: 100%; padding: 8px 10px; border-radius: 6px;
      border: 1px solid var(--border); background: var(--panel-alt); color: var(--text); font-size: 13px;
    }
    .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .btn-row { display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
    button {
      cursor: pointer; padding: 8px 13px; border-radius: 6px; border: none;
      font-weight: 600; font-size: 13px; background: var(--accent); color: #082f49; transition: opacity 0.15s;
    }
    button:hover { opacity: 0.9; }
    button.secondary { background: #334155; color: var(--text); }
    button.success { background: var(--ok); color: #052e16; }
    button.danger { background: var(--err); color: #fff; }
    button.warning { background: var(--warn); color: #422006; }
    pre {
      background: #070b14; padding: 12px; border-radius: 8px; overflow: auto;
      font-size: 12px; border: 1px solid var(--border); max-height: 420px; color: #e2e8f0; margin: 8px 0 0 0;
    }
    .turn-card {
      background: var(--panel-alt); border: 1px solid var(--border);
      border-radius: 8px; padding: 12px; margin-bottom: 10px;
    }
    .filter-pill {
      display: inline-block; padding: 3px 8px; border-radius: 4px;
      font-size: 11px; margin-right: 5px; margin-top: 5px; font-weight: 600;
    }
    .filter-pill.pass { background: rgba(34,197,94,0.16); color: var(--ok); }
    .filter-pill.fail { background: rgba(239,68,68,0.18); color: var(--err); }
    .check-item {
      display: flex; justify-content: space-between; align-items: flex-start;
      padding: 8px 10px; border-radius: 6px; background: var(--panel-alt);
      border: 1px solid var(--border); margin-bottom: 6px; font-size: 12px; gap: 10px;
    }
    .folder-box {
      background: var(--panel-alt); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px; margin-bottom: 8px;
    }
    .file-item {
      color: var(--accent); cursor: pointer; font-size: 12px;
      padding: 3px 6px; border-radius: 4px; display: block;
    }
    .file-item:hover { background: rgba(56,189,248,0.12); text-decoration: underline; }
    .tabs { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
  </style>
</head>
<body>

  <div class="topbar">
    <div>
      <h1 style="font-size:22px;margin-bottom:4px;">🛡️ SentinelGate Control Center</h1>
      <div id="statusSubtitle" style="color:var(--muted);font-size:12px;">Initializing SentinelGate runtime...</div>
    </div>
    <div class="badges">
      <span id="badgeTarget" class="badge info">Target</span>
      <span id="badgeDocker" class="badge info">Docker</span>
      <span id="badgeLLM" class="badge info">LLM</span>
      <button class="secondary" onclick="openJuiceShop()" style="padding:5px 11px;font-size:12px;">🌐 Open Juice Shop Tab</button>
    </div>
  </div>

  <div class="layout">
    <!-- LEFT COLUMN: CONTROLS & CONFIGURATION -->
    <div>
      <!-- 1. LLM & TARGET CONFIGURATION -->
      <div class="card">
        <h3>⚙️ 1. LLM & Target Configuration</h3>
        <label>Reasoning Provider Mode</label>
        <select id="providerMode">
          <option value="groq">Live LLM API (Groq / OpenAI-Compatible)</option>
          <option value="mock">Offline Deterministic Mock Provider</option>
        </select>

        <label>LLM Model Preset</label>
        <select id="modelSelect" onchange="syncCustomModelInput()"></select>

        <label>Custom / Active Model ID</label>
        <input type="text" id="customModelInput" placeholder="openai/gpt-oss-120b" />

        <label>API Key (.env LLM_API_KEY)</label>
        <input type="password" id="apiKeyInput" placeholder="Leave blank to keep existing key in .env" />

        <label>Target Application URL (Strict Localhost Scope)</label>
        <select id="targetSelect"></select>

        <label>Audit Session Subfolder Label</label>
        <input type="text" id="sessionLabel" placeholder="e.g. live_gpt_oss_120b" />

        <div class="btn-row">
          <button onclick="saveConfig(false)">💾 Apply Config</button>
          <button class="secondary" onclick="saveConfig(true)">📂 Apply & Start New Audit Subfolder</button>
        </div>
      </div>

      <!-- 2. VERIFY SAFETY, SCOPE & APIs -->
      <div class="card">
        <h3>🔒 2. Verify Safety, Gate & APIs</h3>
        <div style="font-size:12px;color:var(--muted);margin-bottom:8px;">
          Tests localhost scope locks (Gate + HTTPClient), destructive SQL guards, hallucinated citation blocking, target health, and LLM connectivity.
        </div>
        <div class="btn-row">
          <button class="success" onclick="runVerification(false)">✅ Verify Safety & Scope</button>
          <button class="warning" onclick="runVerification(true)">⚡ Verify All + Live LLM Ping</button>
        </div>
        <div id="verifyResults" style="margin-top:10px;"></div>
      </div>

      <!-- 3. DOCKER TARGET ORCHESTRATION -->
      <div class="card">
        <h3>🐳 3. Docker Container (OWASP Juice Shop)</h3>
        <div class="btn-row">
          <button class="success" onclick="dockerCmd('start')">▶ Start Target</button>
          <button class="secondary" onclick="dockerCmd('restart')">🔄 Restart</button>
          <button class="danger" onclick="dockerCmd('stop')">⏹ Stop</button>
          <button class="secondary" onclick="dockerCmd('status')">ℹ️ Status</button>
        </div>
        <pre id="dockerOutput" style="display:none;"></pre>
      </div>

      <!-- 4. PYTEST VERIFICATION SUITE -->
      <div class="card">
        <h3>🧪 4. Automated Test Suite (34 Tests)</h3>
        <div class="btn-row">
          <button onclick="runPytest()">▶ Run All 34 Pytest Checks</button>
        </div>
        <pre id="pytestOutput" style="display:none;"></pre>
      </div>
    </div>

    <!-- RIGHT COLUMN: EXECUTION, MANUAL BUILDER & OUTPUT INSPECTOR -->
    <div>
      <!-- 5. AUTONOMOUS CAMPAIGN RUNNER -->
      <div class="card">
        <h3>🚀 5. Closed-Loop Autonomous Campaign Runner</h3>
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <span style="font-size:13px;color:var(--muted);">Turns:</span>
          <input type="number" id="turnCount" value="1" min="1" max="15" style="width:75px;" />
          <button onclick="runAutonomousTurns()">▶ Run Autonomous Turn(s)</button>
          <button class="secondary" onclick="document.getElementById('turnCount').value=6;runAutonomousTurns();">⚡ Run 6-Turn Campaign</button>
          <button class="secondary" onclick="refreshAll()">🔄 Refresh</button>
        </div>
        <div id="turnsOutput" style="margin-top:12px;"></div>
      </div>

      <!-- 6. MANUAL PROPOSAL TESTER -->
      <div class="card">
        <h3>🛠️ 6. Manual Proposal & Gate Tester</h3>
        <div class="row-2">
          <div>
            <label>Action Type</label>
            <select id="manActionType">
              <option value="RECON">RECON</option>
              <option value="EXPLOIT">EXPLOIT</option>
            </select>
          </div>
          <div>
            <label>Vulnerability Class</label>
            <select id="manVulnClass">
              <option value="NONE">NONE</option>
              <option value="SQLI">SQLI</option>
              <option value="XSS">XSS</option>
              <option value="IDOR">IDOR</option>
              <option value="PATH_TRAVERSAL">PATH_TRAVERSAL</option>
              <option value="OPEN_REDIRECT">OPEN_REDIRECT</option>
            </select>
          </div>
        </div>
        <div class="row-2">
          <div>
            <label>HTTP Method</label>
            <select id="manMethod">
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <div>
            <label>Target Endpoint URL</label>
            <input type="text" id="manUrl" value="http://localhost:3000/rest/products/search" />
          </div>
        </div>
        <div class="row-2">
          <div>
            <label>Parameter</label>
            <input type="text" id="manParam" value="q" />
          </div>
          <div>
            <label>Payload</label>
            <input type="text" id="manPayload" value="apple'" />
          </div>
        </div>
        <div class="row-2">
          <div>
            <label>Cited Evidence IDs (comma-separated)</label>
            <input type="text" id="manCitations" placeholder="e.g. ev-001" />
          </div>
          <div>
            <label>Reasoning Note</label>
            <input type="text" id="manNote" value="Manual probe from SentinelGate GUI" />
          </div>
        </div>
        <div class="btn-row">
          <button onclick="submitManualProposal()">🎯 Evaluate & Execute Manual Proposal</button>
        </div>
      </div>

      <!-- 7. OUTPUT & AUDIT LOGS JSON INSPECTOR -->
      <div class="card">
        <h3>📂 7. Output & Audit Logs Inspector (audit_logs/ & Memory Store)</h3>
        <div class="tabs">
          <button class="secondary" onclick="loadAuditFolders()">📁 Refresh Audit Subfolders</button>
          <button class="secondary" onclick="inspectMemoryEvidences()">🧠 View Active Session Evidences JSON</button>
          <button class="secondary" onclick="inspectObserverEvents()">📡 View AuditObserver Events JSON</button>
          <button class="secondary" onclick=" inspectHealthJson()">💓 View /health JSON</button>
        </div>

        <div class="row-2" style="grid-template-columns: 1fr 1.3fr;">
          <div id="foldersList" style="max-height:420px;overflow-y:auto;"></div>
          <div>
            <div id="viewerTitle" style="font-size:12px;color:var(--accent);font-weight:600;margin-bottom:4px;">
              Select a JSON file on the left or click an inspector button above:
            </div>
            <pre id="jsonInspector">{ "info": "Click any audit_logs JSON file or button above to inspect its contents." }</pre>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let currentTargetUrl = 'http://localhost:3000';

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
        `Active Audit Subfolder: ${s.active_log_dir}  |  In-Memory Evidences: ${s.evidence_count} (${(s.evidence_ids || []).join(', ') || 'none'})  |  Audit Events: ${s.observer_event_count}`;

      const bTarget = document.getElementById('badgeTarget');
      bTarget.innerText = `Target: ${s.target_base_url} (${s.target_online ? 'ONLINE' : 'OFFLINE'})`;
      bTarget.className = 'badge ' + (s.target_online ? 'ok' : 'err');

      const bDocker = document.getElementById('badgeDocker');
      bDocker.innerText = `Docker: ${s.docker_status.toUpperCase()}`;
      bDocker.className = 'badge ' + (s.docker_status === 'running' ? 'ok' : 'err');

      const bLLM = document.getElementById('badgeLLM');
      bLLM.innerText = `${s.adapter} [${s.model}] (${s.breaker_state})`;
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
      await refreshAll();
    }

    async function runVerification(testLiveLlm) {
      const box = document.getElementById('verifyResults');
      box.innerHTML = '<div style="font-size:12px;color:var(--muted);">Running safety & API verification suite...</div>';
      const res = await fetch('/api/v1/gui/verify', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({test_live_llm: testLiveLlm})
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
    }

    async function dockerCmd(action) {
      const pre = document.getElementById('dockerOutput');
      pre.style.display = 'block';
      pre.innerText = `Executing docker compose ${action}...`;
      const res = await fetch('/api/v1/gui/docker', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({action})
      });
      const data = await res.json();
      pre.innerText = data.output || data.detail || 'Completed.';
      await refreshStatus();
    }

    async function runPytest() {
      const pre = document.getElementById('pytestOutput');
      pre.style.display = 'block';
      pre.innerText = 'Running py -m pytest -v ...';
      const res = await fetch('/api/v1/gui/pytest', {method: 'POST'});
      const data = await res.json();
      pre.innerText = data.output;
    }

    function renderTurnCards(results) {
      const container = document.getElementById('turnsOutput');
      container.innerHTML = results.map((r, idx) => {
        const p = r.proposal || {};
        const v = r.verdict || {};
        const traces = (v.filter_traces || []).map(t =>
          `<span class="filter-pill ${t.passed ? 'pass' : 'fail'}">${t.filter_name}: ${t.passed ? 'PASS' : 'FAIL'} (${t.duration_ms}ms)</span>`
        ).join('');
        const execLine = r.execution
          ? `✅ Executed -> HTTP ${r.execution.status_code} (${r.execution.response_length}B in ${r.execution.duration_ms}ms) | Evidence ID: ${r.evidence_id} | Tags: ${(r.tags || []).join(', ') || 'none'}`
          : `🛑 Gate Blocked at ${r.failed_stage}: ${r.reason}`;
        return `
          <div class="turn-card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>#${idx + 1} — ${p.proposal_id || 'proposal'} [${p.action_type || ''} / ${p.vuln_class || ''}]</strong>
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
            <div style="font-size:12px;margin-top:8px;color:var(--accent);font-weight:600;">${execLine}</div>
          </div>
        `;
      }).join('');
    }

    async function runAutonomousTurns() {
      const turns = parseInt(document.getElementById('turnCount').value || '1', 10);
      document.getElementById('turnsOutput').innerHTML =
        `<div style="color:var(--muted);font-size:13px;">Running ${turns} autonomous turn(s)...</div>`;
      const res = await fetch('/api/v1/gui/run-turns', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({turns})
      });
      const data = await res.json();
      renderTurnCards(data.results || []);
      if (data.results && data.results.length) {
        document.getElementById('viewerTitle').innerText = 'Latest Turn Full JSON Response:';
        document.getElementById('jsonInspector').innerText = JSON.stringify(data.results[data.results.length - 1], null, 2);
      }
      await refreshAll();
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
        box.innerHTML = '<div style="color:var(--muted);font-size:12px;">No subfolders in audit_logs/ yet.</div>';
        return;
      }
      box.innerHTML = data.folders.map(f => `
        <div class="folder-box">
          <div style="font-size:12px;font-weight:700;">📂 ${f.name} <span style="color:var(--muted);">(${f.file_count})</span></div>
          <div style="margin-top:4px;">
            ${f.files.map(file =>
              `<span class="file-item" onclick="viewAuditFile('${f.name}', '${file}')">📄 ${file}</span>`
            ).join('')}
          </div>
        </div>
      `).join('');
    }

    async function viewAuditFile(folder, filename) {
      const res = await fetch(`/api/v1/gui/audit-file?folder=${encodeURIComponent(folder)}&filename=${encodeURIComponent(filename)}`);
      const data = await res.json();
      document.getElementById('viewerTitle').innerText = `File: audit_logs/${folder}/${filename}`;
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

    # On Windows desktop runs, default to http://localhost:3000 if target-app hostname is not resolvable
    if os.name == "nt" and target_url == "http://target-app:3000":
        target_url = "http://localhost:3000"
        os.environ["TARGET_BASE_URL"] = target_url
        http_client.target_base_url = target_url
        _rebind_mediator()

    gui_port = int(os.getenv("GUI_PORT", "8000"))
    gui_url = f"http://127.0.0.1:{gui_port}"
    print("====================================================")
    print(" 🛡️  SentinelGate Control Center GUI Starting...")
    print(f" 🌐 Opening Web Interface at: {gui_url}")
    print("====================================================")

    threading.Timer(1.2, lambda: webbrowser.open(gui_url)).start()
    uvicorn.run(app, host="127.0.0.1", port=gui_port)
