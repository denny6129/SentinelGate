import os
from typing import Any, Dict
from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException

from contracts.schemas import (
    ActionProposal,
    ActionType,
    GateVerdict,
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

load_dotenv()

app = FastAPI(
    title="SentinelGate",
    description="Closed-Loop Autonomous Web Security Reasoning & 5-Stage Verification Gate",
    version="1.0.0",
)


# Build the resilient LLM provider (live Groq/OpenAI-compatible if API key is set, otherwise deterministic mock)
def _build_llm_provider() -> ILLMProvider:
    api_key = (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
    if api_key:
        base_adapter: ILLMProvider = GroqLLMAdapter(api_key=api_key)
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
