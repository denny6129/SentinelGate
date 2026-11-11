from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from contracts.schemas import (
    ActionProposal,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    VulnClass,
)
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository, _to_serializable
from execution.http_client import HTTPClient
from gate.handlers import VerificationGatePipeline
from reasoning.llm_adapter import ILLMProvider


# Convert an ActionProposal into a clean dictionary for JSON serialization
def _proposal_to_dict(proposal: ActionProposal) -> Dict[str, Any]:
    return {
        "proposal_id": proposal.proposal_id,
        "action_id": proposal.action_id,
        "action_type": (
            proposal.action_type.value
            if isinstance(proposal.action_type, Enum)
            else str(proposal.action_type)
        ),
        "vuln_class": (
            proposal.vuln_class.value
            if isinstance(proposal.vuln_class, Enum)
            else str(proposal.vuln_class)
        ),
        "target_url": proposal.target_url,
        "target_endpoint": proposal.target_endpoint,
        "http_method": proposal.http_method,
        "method": proposal.method,
        "parameter": proposal.parameter,
        "payload": proposal.payload,
        "cited_evidence_ids": list(proposal.cited_evidence_ids),
        "reasoning_note": getattr(proposal, "reasoning_note", ""),
    }


# Mediator coordinating Gate verification, HTTP execution, Evidence storage, and Audit logging
class PipelineMediator:
    # wire colleague components together and attach the AuditObserver to the Verification Gate
    def __init__(
        self,
        execution_client: HTTPClient,
        evidence_repo: EvidenceRepository,
        audit_observer: AuditObserver,
        gate_pipeline: Optional[VerificationGatePipeline] = None,
        llm_provider: Optional[ILLMProvider] = None,
    ) -> None:
        self.execution_client = execution_client
        self.evidence_repo = evidence_repo
        self.audit_observer = audit_observer
        self.gate_pipeline = gate_pipeline or VerificationGatePipeline(
            observers=[self.audit_observer]
        )
        existing_observers = getattr(
            self.gate_pipeline,
            "_observers",
            getattr(self.gate_pipeline, "observers", []),
        )
        if isinstance(existing_observers, list) and self.audit_observer not in existing_observers:
            existing_observers.append(self.audit_observer)
        self.llm_provider = llm_provider
        self.rejection_history: List[GateVerdict] = []

    # build the outbound request endpoint and payload dictionary from an ActionProposal
    @staticmethod
    def _prepare_execution_target(proposal: ActionProposal) -> tuple[str, Dict[str, Any]]:
        endpoint = proposal.target_endpoint
        parsed_path = urlparse(endpoint).path.rstrip("/") or "/"

        # 1. Explicit parameter + payload
        if proposal.parameter and proposal.payload:
            if proposal.http_method.upper() == "POST" and "/login" in parsed_path.lower():
                body = {proposal.parameter: proposal.payload}
                body.setdefault("password", "password123")
                return endpoint, body
            return endpoint, {proposal.parameter: proposal.payload}

        # 2. Dictionary payload (e.g. POST JSON body)
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            return endpoint, proposal.raw_payload

        # 3. Parameter is empty, payload is a string
        if proposal.payload:
            payload_str = proposal.payload.strip()
            # If payload is already part of the URL path (e.g. /ftp/file.bak%2500.md or /rest/basket/2), send no query params
            if payload_str in endpoint:
                return endpoint, {}
            # If this is a path-based endpoint (/ftp, /api/Products, /rest/basket) or PATH_TRAVERSAL/IDOR, append to path
            if (
                proposal.vuln_class in {VulnClass.PATH_TRAVERSAL, VulnClass.IDOR}
                or parsed_path.lower().startswith(("/ftp", "/api/", "/rest/basket"))
            ):
                clean_base = endpoint.rstrip("/")
                clean_seg = payload_str.lstrip("/")
                return f"{clean_base}/{clean_seg}", {}
            # Default fallback for search-like endpoints when parameter was omitted
            return endpoint, {"q": proposal.payload}

        return endpoint, {}

    # evaluate a proposal through the 5-stage Verification Gate and execute it if approved
    def evaluate_and_execute(self, proposal: ActionProposal) -> Dict[str, Any]:
        store_records = self.evidence_repo.get_evidence_records()
        verdict = self.gate_pipeline.evaluate_proposal(
            proposal=proposal,
            store_records=store_records,
        )
        return self.process_proposal(proposal=proposal, verdict=verdict)

    # process a proposal given its GateVerdict, executing approved actions and storing EvidenceRecords
    def process_proposal(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> Dict[str, Any]:
        self.audit_observer.notify(
            "PROPOSAL_RECEIVED",
            {
                "action_id": proposal.action_id,
                "action_type": proposal.action_type.value,
                "vuln_class": proposal.vuln_class.value,
                "approved": verdict.approved,
            },
        )

        if not verdict.approved:
            detailed_reason = (
                f"{verdict.reason or 'Blocked by the Security Verification Gate.'} "
                f"[Attempted: {proposal.http_method} {proposal.target_url} "
                f"param='{proposal.parameter}' payload='{proposal.payload}']"
            )
            enriched_verdict = GateVerdict(
                approved=False,
                reason=detailed_reason,
                proposal_id=proposal.proposal_id,
                failed_stage=verdict.failed_stage,
                filter_traces=verdict.filter_traces,
                risk_score=verdict.risk_score,
            )
            self.rejection_history.append(enriched_verdict)
            reason = verdict.reason or "Blocked by the Security Verification Gate."
            rejection_entry = {
                "action_id": proposal.action_id,
                "proposal_id": proposal.proposal_id,
                "status": "REJECTED",
                "failed_stage": verdict.failed_stage,
                "reason": reason,
                "filter_traces": [_to_serializable(t) for t in verdict.filter_traces],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            self.evidence_repo.save_evidence(rejection_entry)
            self.audit_observer.notify("ACTION_REJECTED", rejection_entry)
            return {
                "result": "rejected",
                "failed_stage": verdict.failed_stage,
                "reason": reason,
                "verdict": _to_serializable(verdict),
            }

        # Execute the approved proposal against the target application
        exec_endpoint, request_payload = self._prepare_execution_target(proposal)
        exec_result = self.execution_client.send_request(
            endpoint=exec_endpoint,
            method=proposal.method,
            payload=request_payload,
            parameter=proposal.parameter,
        )

        # Convert raw tag strings into validated FindingTag enums
        detected_tags: List[FindingTag] = []
        for raw_tag in exec_result.get("tags", []):
            try:
                detected_tags.append(FindingTag(raw_tag))
            except ValueError:
                continue

        parsed_path = urlparse(proposal.target_url).path or "/"
        evidence_id = self.evidence_repo.next_evidence_id()
        resp_text = str(
            exec_result.get("response_data") or exec_result.get("error") or ""
        )
        resp_len = int(exec_result.get("response_length", len(resp_text)))
        evidence_record = EvidenceRecord(
            evidence_id=evidence_id,
            endpoint=parsed_path,
            http_method=proposal.http_method,
            parameter=proposal.parameter,
            payload_sent=proposal.payload,
            status_code=int(exec_result.get("status_code", 200)),
            response_snippet=resp_text[:500],
            tags=detected_tags,
            response_length=resp_len,
        )

        # Save both the typed EvidenceRecord in memory and the JSON audit entry on disk
        self.evidence_repo._records[evidence_id] = evidence_record
        audit_record = {
            "evidence_id": evidence_id,
            "action_id": proposal.action_id,
            "proposal_id": proposal.proposal_id,
            "status": "EXECUTED",
            "endpoint": evidence_record.endpoint,
            "http_method": evidence_record.http_method,
            "parameter": evidence_record.parameter,
            "payload_sent": evidence_record.payload_sent,
            "tags": [t.value for t in detected_tags],
            "response_length": resp_len,
            "execution_result": exec_result,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.evidence_repo.save_evidence(audit_record)
        self.audit_observer.notify("ACTION_EXECUTED", audit_record)

        return {
            "result": "success",
            "evidence_id": evidence_id,
            "tags": [t.value for t in detected_tags],
            "execution": exec_result,
            "verdict": _to_serializable(verdict),
        }

    # run a single closed-loop autonomous turn: LLM Reasoning -> Gate -> Execution -> Evidence Store
    def run_autonomous_turn(self) -> Dict[str, Any]:
        if self.llm_provider is None:
            raise RuntimeError("No ILLMProvider configured on PipelineMediator.")

        context_records = self.evidence_repo.get_evidence_records()
        proposal = self.llm_provider.generate_proposal(
            context_evidence=context_records,
            rejection_history=self.rejection_history,
        )
        outcome = self.evaluate_and_execute(proposal)
        outcome["proposal"] = _proposal_to_dict(proposal)
        return outcome