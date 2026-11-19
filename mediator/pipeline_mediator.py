"""
Pipeline mediator. Coordinates the closed loop Reasoning to Gate to
Execution to Evidence Store. Every subsystem talks through this class so
the reasoning module never holds a reference to the HTTP client and the
gate never touches the repository directly.
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from contracts.schemas import (
    ActionProposal,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    ParamLocation,
    TargetProfile,
    resolve_profile,
)
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository, _to_serializable
from execution.http_client import HTTPClient
from gate.handlers import VerificationGatePipeline
from reasoning.llm_adapter import ILLMProvider


def _proposal_to_dict(proposal: ActionProposal) -> Dict[str, Any]:
    # _proposal_to_dict flattens an ActionProposal into a plain dict for
    # the FastAPI response. Free function so the mediator does not carry
    # serialization logic.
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
        "vuln_id": proposal.vuln_id,
        "target_url": proposal.target_url,
        "target_endpoint": proposal.target_endpoint,
        "http_method": proposal.http_method,
        "method": proposal.method,
        "parameter": proposal.parameter,
        "payload": proposal.payload,
        "param_location": proposal.param_location.value,
        "cited_evidence_ids": list(proposal.cited_evidence_ids),
        "reasoning_note": getattr(proposal, "reasoning_note", ""),
    }


class PipelineMediator:
    # PipelineMediator wires the four subsystems together and owns the
    # rejection history the reasoning module reads on the next turn.
    def __init__(
        self,
        execution_client: HTTPClient,
        evidence_repo: EvidenceRepository,
        audit_observer: AuditObserver,
        gate_pipeline: Optional[VerificationGatePipeline] = None,
        llm_provider: Optional[ILLMProvider] = None,
        profile: Optional[TargetProfile] = None,
    ) -> None:
        # __init__ stores every colleague and attaches the audit observer
        # to the gate so every filter step is logged even if the caller
        # forgot to wire it.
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
        self.profile = profile or resolve_profile()
        self.rejection_history: List[GateVerdict] = []

    @staticmethod
    def _prepare_execution_target(proposal: ActionProposal) -> tuple[str, Any]:
        # _prepare_execution_target resolves the outbound URL and payload
        # based on proposal.param_location. For PATH the payload is
        # appended to the URL when it is not already there. Everything
        # else hands the payload dict to HTTPClient which decides where
        # to put it.
        endpoint = proposal.target_endpoint
        loc = proposal.param_location

        # Path location. Payload is the last URL segment.
        if loc == ParamLocation.PATH and proposal.payload:
            payload_str = proposal.payload.strip()
            if payload_str in endpoint:
                return endpoint, {}
            clean_base = endpoint.rstrip("/")
            clean_seg = payload_str.lstrip("/")
            return f"{clean_base}/{clean_seg}", {}

        # Structured payload already has its own shape.
        if isinstance(proposal.raw_payload, dict) and proposal.raw_payload:
            return endpoint, proposal.raw_payload

        # Simple key value.
        if proposal.parameter and proposal.payload:
            return endpoint, {proposal.parameter: proposal.payload}

        return endpoint, {}

    def evaluate_and_execute(self, proposal: ActionProposal) -> Dict[str, Any]:
        # evaluate_and_execute pulls the current store snapshot, runs the
        # proposal through the gate and forwards the verdict to
        # process_proposal.
        store_records = self.evidence_repo.get_evidence_records()
        verdict = self.gate_pipeline.evaluate_proposal(
            proposal=proposal,
            store_records=store_records,
        )
        return self.process_proposal(proposal=proposal, verdict=verdict)

    def process_proposal(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> Dict[str, Any]:
        # process_proposal logs the arrival, rejects without executing
        # when the verdict is negative, otherwise sends the request,
        # extracts tags, stores the evidence record and returns the
        # execution summary.
        self.audit_observer.notify(
            "PROPOSAL_RECEIVED",
            {
                "action_id": proposal.action_id,
                "action_type": proposal.action_type.value,
                "vuln_id": proposal.vuln_id,
                "approved": verdict.approved,
            },
        )

        if not verdict.approved:
            # Rejection path. Enrich the verdict, append to history so
            # the next LLM turn sees why it was blocked, persist the
            # audit entry and return the rejection summary.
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

        # Approved path. Build the execution target, send the request
        # through the HTTPClient and convert the returned tag strings to
        # FindingTag enums.
        exec_endpoint, request_payload = self._prepare_execution_target(proposal)
        exec_result = self.execution_client.send_request(
            endpoint=exec_endpoint,
            method=proposal.method,
            payload=request_payload,
            parameter=proposal.parameter,
            param_location=proposal.param_location,
        )

        detected_tags: List[FindingTag] = []
        for raw_tag in exec_result.get("tags", []):
            try:
                detected_tags.append(FindingTag(raw_tag))
            except ValueError:
                continue

        # Build the EvidenceRecord, store it in memory and write the
        # JSON audit entry. Both live under the same evidence id.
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
            target_id=self.profile.target_id,
            route_template=parsed_path,
            param_location=proposal.param_location.value,
        )

        self.evidence_repo._records[evidence_id] = evidence_record
        audit_record = {
            "evidence_id": evidence_id,
            "action_id": proposal.action_id,
            "proposal_id": proposal.proposal_id,
            "status": "EXECUTED",
            "endpoint": evidence_record.endpoint,
            "http_method": evidence_record.http_method,
            "parameter": evidence_record.parameter,
            "param_location": evidence_record.param_location,
            "payload_sent": evidence_record.payload_sent,
            "vuln_id": proposal.vuln_id,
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

    def run_autonomous_turn(self) -> Dict[str, Any]:
        # run_autonomous_turn pulls the current evidence,  asks the LLM for
        # a proposal, runs it through evaluate_and_execute and attaches
        # the proposal to the response so the caller can see what was
        # attempted.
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