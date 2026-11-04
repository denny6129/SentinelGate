# SentinelGatefrom contracts.schemas import ActionProposal, GateVerdict
from execution.http_client import HTTPClient
from evidence_store.repository import EvidenceRepository
from evidence_store.audit_observer import AuditObserver
from contracts.schemas import ActionProposal, GateVerdict
import datetime

class PipelineMediator:
    def __init__(self, execution_client: HTTPClient, evidence_repo: EvidenceRepository, audit_observer: AuditObserver):
        self.execution_client = execution_client
        self.evidence_repo = evidence_repo
        self.audit_observer = audit_observer

    def process_proposal(self, proposal: ActionProposal, verdict: GateVerdict) -> dict:
        # Traccia l'arrivo della proposta tramite l'Audit Observer
        self.audit_observer.notify("PROPOSAL_RECEIVED", {"action_id": proposal.action_id, "approved": verdict.approved})

        if not verdict.approved:
            reason = verdict.reason or "Bloccato dal Gate di sicurezza"
            self.evidence_repo.save_evidence({
                "action_id": proposal.action_id,
                "status": "REJECTED",
                "reason": reason,
                "timestamp": datetime.datetime.utcnow().isoformat()
            })
            return {"result": "rejected", "reason": reason}

        # Esegue la chiamata sicura verso la target-app tramite l'Execution Engine
        exec_result = self.execution_client.send_request(
            endpoint=proposal.target_endpoint,
            method=proposal.method,
            payload=proposal.payload
        )

        # Salva l'evidenza dell'operazione eseguita
        evidence = {
            "action_id": proposal.action_id,
            "status": "EXECUTED",
            "execution_result": exec_result,
            "timestamp": datetime.datetime.utcnow().isoformat()
        }
        self.evidence_repo.save_evidence(evidence)
        self.audit_observer.notify("ACTION_EXECUTED", evidence)

        return {"result": "success", "execution": exec_result}
