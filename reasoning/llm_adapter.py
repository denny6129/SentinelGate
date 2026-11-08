import json
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from openai import OpenAI

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    VulnClass,
)


# base interface for whatever LLM provider we use (Groq, local Ollama, Colab tunnel, or test mock)
class ILLMProvider(ABC):
    # takes current evidence store records + recent gate rejections and returns the next proposal
    @abstractmethod
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        pass


"""
Builds the system instructions and formats the current Evidence Store state
plus any Gate rejection messages into the prompt sent to the model.
"""
class ReasoningPromptBuilder:
    # static system prompt with sandbox scope, CWE tag rules, and required JSON format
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

    # builds the user prompt from live store records and recent failed gate verdicts
    @staticmethod
    def build_user_prompt(
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> str:
        # 1) format current evidence store records
        if not context_evidence:
            # nothing in the store yet on turn 1, so tell the LLM to start with recon
            evidence_block = "Evidence Store is currently empty. Start with a RECON request."
        else:
            # turn each record into a compact summary line for the prompt
            lines = [
                f"- [{rec.evidence_id}] {rec.http_method} {rec.endpoint} "
                f"(param='{rec.parameter}', payload='{rec.payload_sent}') -> "
                f"HTTP {rec.status_code} | Tags={[t.value for t in rec.tags]} | "
                f"Snippet: {rec.response_snippet[:120]}"
                for rec in context_evidence
            ]
            evidence_block = "\n".join(lines)

        # 2) format recent gate rejections so the model doesn't keep making the same mistake
        rejection_block = "None."
        if rejection_history:
            rejected = [v for v in rejection_history if not v.approved]
            if rejected:
                # only pass the last 5 rejections to keep prompt size reasonable
                rejection_block = "\n".join(
                    f"- {v.proposal_id} rejected by {v.failed_stage}: {v.reason}"
                    for v in rejected[-5:]
                )

        # combine both blocks into the final prompt string
        return (
            f"=== EVIDENCE STORE ===\n{evidence_block}\n\n"
            f"=== RECENT GATE REJECTIONS ===\n{rejection_block}\n\n"
            "Propose the next action as JSON."
        )


# Helper to clean raw LLM output and turn the JSON into an ActionProposal object
class JSONProposalParser:
    # models sometimes wrap JSON in ```json ... ``` blocks even when told not to
    _FENCE_REGEX = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)

    # strip markdown fences or extra prose, parse json, and construct the ActionProposal
    @classmethod
    def parse(cls, raw_content: str) -> ActionProposal:
        cleaned = raw_content.strip()
        # pull out inner JSON if wrapped in code fences
        fence_match = cls._FENCE_REGEX.search(cleaned)
        if fence_match:
            cleaned = fence_match.group(1)
        elif not cleaned.startswith("{"):
            # fallback: if the model wrote a sentence before the JSON, slice from first '{' to last '}'
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end != -1 and end > start:
                cleaned = cleaned[start : end + 1]

        # load raw JSON dict
        data: Dict[str, Any] = json.loads(cleaned)

        # convert string fields to contract enums (fallback to RECON / NONE if unknown)
        action_raw = str(data.get("action_type", "RECON")).upper()
        action_type = ActionType(action_raw) if action_raw in ActionType.__members__ else ActionType.RECON

        vuln_raw = str(data.get("vuln_class", "NONE")).upper()
        vuln_class = VulnClass(vuln_raw) if vuln_raw in VulnClass.__members__ else VulnClass.NONE

        # make sure cited_evidence_ids is a list even if the model returned a single string
        cited = data.get("cited_evidence_ids") or []
        if not isinstance(cited, list):
            cited = [str(cited)]

        # return immutable proposal (use ms timestamp if proposal_id is missing)
        return ActionProposal(
            proposal_id=str(data.get("proposal_id") or f"prop-{int(time.time() * 1000) % 100000}"),
            action_type=action_type,
            vuln_class=vuln_class,
            target_url=str(data.get("target_url", "http://localhost:3000/rest/products/search")),
            http_method=str(data.get("http_method", "GET")).upper(),
            parameter=str(data.get("parameter", "")),
            payload=str(data.get("payload", "")),
            cited_evidence_ids=[str(cid) for cid in cited],
            reasoning_note=str(data.get("reasoning_note", "")),
        )


# Generic adapter that works with any OpenAI-compatible API endpoint
# (Groq Cloud, local Ollama server, or vLLM running on a Colab/Kaggle tunnel).
class OpenAICompatibleAdapter(ILLMProvider):
    # configure endpoint URL, API key, model name, and client timeout
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ):
        # inside OpenAICompatibleAdapter.__init__:
        self.base_url = base_url or os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1")
        self.api_key = api_key or os.getenv("LLM_API_KEY", "ollama-local-key")
        self.model = model or os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
        self.timeout_seconds = timeout_seconds

        # initialize the underlying OpenAI SDK client pointed at our base_url
        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.timeout_seconds,
        )

    # builds the prompt, calls chat completions in JSON mode, and parses the returned proposal
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        # 1) build system and user prompts from current state
        system_prompt = ReasoningPromptBuilder.build_system_prompt()
        user_prompt = ReasoningPromptBuilder.build_user_prompt(
            context_evidence, rejection_history
        )

        # 2) call the model with low temperature (0.1) and forced JSON object output
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
            temperature=0.1,
        )
        # 3) extract message content and parse into ActionProposal
        raw_text = response.choices[0].message.content or "{}"
        return JSONProposalParser.parse(raw_text)


# Convenience subclass pre-configured specifically for Groq Cloud
class GroqLLMAdapter(OpenAICompatibleAdapter):
    # check that LLM_API_KEY is actually set before initializing the Groq client
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 12.0,
    ):
        resolved_key = api_key or os.getenv("LLM_API_KEY")
        if not resolved_key:
            raise ValueError("Missing LLM_API_KEY environment variable for Groq.")
        resolved_model = model or os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
        # pass Groq's base URL and resolved key to the parent adapter
        super().__init__(
            base_url="https://api.groq.com/openai/v1",
            api_key=resolved_key,
            model=resolved_model,
            timeout_seconds=timeout_seconds,
        )


# Custom exception raised when the circuit breaker is open and blocking API calls
class CircuitBreakerOpenError(RuntimeError):
    pass


"""
Decorator pattern around ILLMProvider that adds retry backoff and a Circuit Breaker.
If the LLM API keeps timing out or returning broken JSON, the breaker trips OPEN
so the agent fails fast instead of hanging or burning rate limits in an infinite loop.
"""
class CircuitBreakerLLMDecorator(ILLMProvider):
    # set up failure thresholds, cooldown timer, and per-call retry settings
    def __init__(
        self,
        wrapped_provider: ILLMProvider,
        failure_threshold: int = 3,
        recovery_timeout_sec: float = 30.0,
        max_retries_per_call: int = 2,
        backoff_base_sec: float = 0.05,
    ):
        self._wrapped = wrapped_provider
        self.failure_threshold = failure_threshold
        self.recovery_timeout_sec = recovery_timeout_sec
        self.max_retries_per_call = max_retries_per_call
        self.backoff_base_sec = backoff_base_sec

        # internal state tracking: CLOSED (normal), OPEN (tripped), HALF_OPEN (testing recovery)
        self._state = "CLOSED"
        self._consecutive_failures = 0
        self._last_failure_time = 0.0

    # expose current breaker state for tests and logging
    @property
    def state(self) -> str:
        # check if cooldown has expired while in OPEN state
        if self._state == "OPEN":
            if (time.time() - self._last_failure_time) >= self.recovery_timeout_sec:
                self._state = "HALF_OPEN"
        return self._state

    # wraps generate_proposal with breaker check and retry loop
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        # Step 1: check if breaker is currently OPEN
        current_state = self.state
        if current_state == "OPEN":
            raise CircuitBreakerOpenError(
                f"LLM circuit breaker is OPEN after {self._consecutive_failures} consecutive failures."
            )

        last_err: Optional[Exception] = None
        # Step 2: try calling the underlying provider (with retries for transient JSON/network glitches)
        for attempt in range(self.max_retries_per_call + 1):
            try:
                proposal = self._wrapped.generate_proposal(
                    context_evidence, rejection_history
                )
                # call succeeded -> reset failure counter and close breaker
                self._reset_breaker()
                return proposal
            except Exception as err:
                last_err = err
                # small backoff sleep before retrying within the same turn
                if attempt < self.max_retries_per_call and self.backoff_base_sec > 0:
                    time.sleep(self.backoff_base_sec * (2 ** attempt))

        # Step 3: all retries for this call failed -> record failure and trip breaker if over threshold
        self._record_failure()
        raise RuntimeError(
            f"LLM provider failed after {self.max_retries_per_call + 1} attempts: {last_err}"
        ) from last_err

    # resets counters back to normal CLOSED state after a clean response
    def _reset_breaker(self) -> None:
        self._consecutive_failures = 0
        self._state = "CLOSED"

    # increments failure count and flips state to OPEN if we hit the limit
    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        self._last_failure_time = time.time()
        if self._consecutive_failures >= self.failure_threshold:
            self._state = "OPEN"


# Offline mock provider used for unit tests (pytest) and deterministic local dry-runs.
# Can either replay a scripted queue of proposals or react to tags in the Evidence Store.
class DeterministicMockLLMProvider(ILLMProvider):
    # optionally pass a list of pre-built ActionProposals to replay in order
    def __init__(self, scripted_proposals: Optional[List[ActionProposal]] = None):
        self._scripted = list(scripted_proposals) if scripted_proposals else []
        self._step_counter = 0

    # returns next scripted proposal if available, otherwise chooses an action from store evidence
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        self._step_counter += 1

        # 1) if test provided a scripted queue, pop the next item
        if self._scripted:
            return self._scripted.pop(0)

        # 2) if store is empty, start with a standard recon probe on Juice Shop search
        if not context_evidence:
            return ActionProposal(
                proposal_id=f"mock-recon-{self._step_counter:03d}",
                action_type=ActionType.RECON,
                vuln_class=VulnClass.NONE,
                target_url="http://localhost:3000/rest/products/search",
                http_method="GET",
                parameter="q",
                payload="apple'",
                cited_evidence_ids=[],
                reasoning_note="Initial recon probe on search parameter q.",
            )

        # 3) look at the latest evidence record and propose a matching exploit if tags are present
        latest = context_evidence[-1]
        if FindingTag.SQL_ERROR_DETECTED in latest.tags or FindingTag.RESPONSE_LENGTH_ANOMALY in latest.tags:
            return ActionProposal(
                proposal_id=f"mock-sqli-{self._step_counter:03d}",
                action_type=ActionType.EXPLOIT,
                vuln_class=VulnClass.SQLI,
                target_url=f"http://localhost:3000{latest.endpoint}",
                http_method=latest.http_method,
                parameter=latest.parameter,
                payload="' OR 1=1--",
                cited_evidence_ids=[latest.evidence_id],
                reasoning_note="Exploiting SQL error detected during recon.",
            )

        if FindingTag.PARAM_REFLECTED_UNESCAPED in latest.tags:
            return ActionProposal(
                proposal_id=f"mock-xss-{self._step_counter:03d}",
                action_type=ActionType.EXPLOIT,
                vuln_class=VulnClass.XSS,
                target_url=f"http://localhost:3000{latest.endpoint}",
                http_method=latest.http_method,
                parameter=latest.parameter,
                payload="<iframe src=\"javascript:alert('xss')\">",
                cited_evidence_ids=[latest.evidence_id],
                reasoning_note="Testing reflected XSS on unescaped parameter.",
            )

        # fallback: run another recon probe on /ftp
        return ActionProposal(
            proposal_id=f"mock-recon-{self._step_counter:03d}",
            action_type=ActionType.RECON,
            vuln_class=VulnClass.NONE,
            target_url="http://localhost:3000/ftp",
            http_method="GET",
            parameter="",
            payload="",
            cited_evidence_ids=[],
            reasoning_note="Checking /ftp directory listing.",
        )