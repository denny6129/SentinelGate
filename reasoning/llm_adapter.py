# SentinelGate
import json
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    GateVerdict,
    VulnClass,
)


# common interface for any LLM backend we plug into the agent
# (Groq API, local Ollama, Colab tunnel, or offline mock for pytest)
class ILLMProvider(ABC):
    # takes current store records + any recent gate rejections and returns the next proposal
    @abstractmethod
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        pass


"""
Helper class that builds the system instructions and formats the current
Evidence Store snapshot into a prompt the LLM can reason over.
"""
class ReasoningPromptBuilder:
    # static system prompt explaining the sandbox rules, required CWE tags, and JSON schema
    @staticmethod
    def build_system_prompt() -> str:
        return (
            "You are the reasoning module of SentinelGate, an autonomous web pentesting agent "
            "testing an authorized OWASP Juice Shop instance at http://localhost:3000.\n\n"
            "RULES:\n"
            "1. Every action you propose is checked by a strict Verification Gate before execution.\n"
            "2. You can only propose 'EXPLOIT' if the Evidence Store already has a record on that "
            "exact endpoint and parameter with the required finding tag:\n"
            "   - SQLI: SQL_ERROR_DETECTED or RESPONSE_LENGTH_ANOMALY\n"
            "   - XSS: PARAM_REFLECTED_UNESCAPED\n"
            "   - IDOR: OBJECT_ID_ACCESSIBLE (with HTTP 200)\n"
            "   - PATH_TRAVERSAL: DIRECTORY_LISTING_EXPOSED\n"
            "   - OPEN_REDIRECT: REDIRECT_PARAM_CONTROLLABLE\n"
            "3. If no evidence exists yet for a target, propose a 'RECON' probe first.\n"
            "4. Do not repeat payloads that were already executed or rejected by the gate.\n\n"
            "Output ONLY valid JSON matching this structure:\n"
            "{\n"
            '  "proposal_id": "prop-001",\n'
            '  "action_type": "RECON" | "EXPLOIT",\n'
            '  "vuln_class": "NONE" | "SQLI" | "XSS" | "IDOR" | "PATH_TRAVERSAL" | "OPEN_REDIRECT",\n'
            '  "target_url": "http://localhost:3000/...",\n'
            '  "http_method": "GET" | "POST",\n'
            '  "parameter": "...",\n'
            '  "payload": "...",\n'
            '  "cited_evidence_ids": ["ev-..."],\n'
            '  "reasoning_note": "..."\n'
            "}"
        )

    # builds the dynamic user message with live recon records and recent gate errors
    @staticmethod
    def build_user_prompt(
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> str:
        # 1) format whatever is currently inside the evidence store
        if not context_evidence:
            # store is empty on the very first turn, tell the model to start with recon
            evidence_block = "Evidence Store is currently empty. Start with a RECON request."
        else:
            # turn each EvidenceRecord into a compact summary line
            lines = [
                f"- [{rec.evidence_id}] {rec.http_method} {rec.endpoint} "
                f"(param='{rec.parameter}', payload='{rec.payload_sent}') -> "
                f"HTTP {rec.status_code} | Tags={[t.value for t in rec.tags]} | "
                f"Snippet: {rec.response_snippet[:120]}"
                for rec in context_evidence
            ]
            evidence_block = "\n".join(lines)

        # 2) include recent gate rejections so the model knows what failed and why
        rejection_block = "None."
        if rejection_history:
            rejected = [v for v in rejection_history if not v.approved]
            if rejected:
                # only keep the last 5 rejections so we don't blow up the context window
                rejection_block = "\n".join(
                    f"- {v.proposal_id} rejected by {v.failed_stage}: {v.reason}"
                    for v in rejected[-5:]
                )

        # combine everything into the final user prompt
        return (
            f"=== EVIDENCE STORE ===\n{evidence_block}\n\n"
            f"=== RECENT GATE REJECTIONS ===\n{rejection_block}\n\n"
            "Propose the next action as JSON."
        )


# Parses raw text coming back from the LLM and turns it into an ActionProposal dataclass.
class JSONProposalParser:
    # regex to strip ```json ... ``` markdown blocks if the model wraps its output
    _FENCE_REGEX = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)

    # clean raw string, load json dict, and map fields to ActionProposal
    @classmethod
    def parse(cls, raw_content: str) -> ActionProposal:
        cleaned = raw_content.strip()
        # if the model added markdown code fences, pull out just the inner JSON object
        fence_match = cls._FENCE_REGEX.search(cleaned)
        if fence_match:
            cleaned = fence_match.group(1)

        # parse JSON string into python dict
        data: Dict[str, Any] = json.loads(cleaned)

        # map action_type and vuln_class strings to our contract enums
        action_type = ActionType(str(data.get("action_type", "RECON")).upper())
        vuln_class = VulnClass(str(data.get("vuln_class", "NONE")).upper())

        # make sure cited_evidence_ids is always a list of strings
        cited = data.get("cited_evidence_ids") or []

        # build and return the immutable proposal contract
        return ActionProposal(
            proposal_id=str(data.get("proposal_id") or f"prop-{int(time.time())}"),
            action_type=action_type,
            vuln_class=vuln_class,
            target_url=str(data.get("target_url", "http://localhost:3000/rest/products/search")),
            http_method=str(data.get("http_method", "GET")).upper(),
            parameter=str(data.get("parameter", "")),
            payload=str(data.get("payload", "")),
            cited_evidence_ids=[str(cid) for cid in cited],
            reasoning_note=str(data.get("reasoning_note", "")),
        )