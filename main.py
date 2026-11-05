from fastapi import FastAPI
from contracts.schemas import ActionProposal, GateVerdict
from execution.http_client import HTTPClient
from evidence_store.repository import EvidenceRepository
from evidence_store.audit_observer import AuditObserver
from mediator.pipeline_mediator import PipelineMediator

app = FastAPI(title="SentinelGate - Member 2 Environment", version="1.0.0")

# Inizializzazione dei componenti architetturali del Membro 2
# Nota: 'target-app' si collega al servizio isolato di Juice Shop nella rete Docker comune
target_url = "http://target-app:3000" 
http_client = HTTPClient(target_base_url=target_url)
evidence_repo = EvidenceRepository()
audit_observer = AuditObserver()

# Coordinatore centrale della pipeline di sicurezza
mediator = PipelineMediator(
    execution_client=http_client,
    evidence_repo=evidence_repo,
    audit_observer=audit_observer
)

@app.post("/api/v1/evaluate-and-execute")
def evaluate_and_execute(proposal: ActionProposal, verdict: GateVerdict):
    """
    Riceve la proposta di azione e il verdetto del gate, coordinando l'esecuzione
    verso la target-app e registrando l'evidenza persistente su file.
    """
    result = mediator.process_proposal(proposal, verdict)
    return result

@app.get("/api/v1/evidences")
def get_evidences():
    """
    Endpoint per il recupero di tutte le evidenze di audit registrate.
    """
    return {"evidences": evidence_repo.get_all_evidences()}

@app.get("/health")
def health_check():
    """
    Verifica lo stato di salute e l'operatività del modulo SentinelGate.
    """
    return {"status": "healthy", "module": "SentinelGate Member 2"}