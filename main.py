from fastapi import FastAPI
from contracts.schemas import ActionProposal, GateVerdict
from execution.http_client import HTTPClient
from evidence_store.repository import EvidenceRepository
from evidence_store.audit_observer import AuditObserver
from mediator.pipeline_mediator import PipelineMediator

app = FastAPI(title="SentinelGate - Member 2 Environment")

# Inizializzazione dei componenti del Membro 2
# Nota: target-app è il nome del servizio docker-compose dell'applicazione isolata
target_url = "http://target-app:3000" 
http_client = HTTPClient(target_base_url=target_url)
evidence_repo = EvidenceRepository()
audit_observer = AuditObserver()

mediator = PipelineMediator(
    execution_client=http_client,
    evidence_repo=evidence_repo,
    audit_observer=audit_observer
)

@app.post("/api/v1/evaluate-and-execute")
def evaluate_and_execute(proposal: ActionProposal, verdict: GateVerdict):
    result = mediator.process_proposal(proposal, verdict)
    return result

@app.get("/api/v1/evidences")
def get_evidences():
    return {"evidences": evidence_repo.get_all_evidences()}

@app.get("/health")
def health_check():
    return {"status": "healthy", "module": "SentinelGate Member 2"}