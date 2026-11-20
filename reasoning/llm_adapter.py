
"""Build bounded prompts and turn provider responses into action proposals."""

import json
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    GateVerdict,
    ParamLocation,
    TargetProfile,
    VulnClass,
    normalize_vuln_class,
    resolve_profile,
)
from gate.strategies import StrategyRegistry


class ILLMProvider(ABC):
    # Every model provider exposes the same entry point. The rest of
    # SentinelGate only needs an ActionProposal, not the provider details.
    @abstractmethod
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        pass


class ReasoningPromptBuilder:
    # Build prompts using the selected target profile and registered
    # strategies. No fixed target-specific endpoints are needed here.
    @staticmethod
    def build_system_prompt(
        profile: Optional[TargetProfile] = None,
        plugins: Optional[List[Any]] = None,
    ) -> str:
        profile = profile or resolve_profile()
        if plugins is None:
            plugins = list(StrategyRegistry.list_all().values())

        base_url = profile.base_url
        if profile.attack_surface:
            surface_lines = "\n".join(
                f"- {method} {base_url}{path} ({param or 'no parameter'}; {hint})"
                for path, method, param, hint in profile.attack_surface
            )
        else:
            surface_lines = "- No fixed surface; discover routes only on the active target."

        plugin_lines = []
        for plugin in plugins:
            tags = ", ".join(sorted(plugin.required_evidence_tags)) or "none"
            plugin_lines.append(
                f"- {plugin.plugin_id} ({','.join(plugin.cwe_ids) or 'no CWE'}): evidence tags {tags}"
            )
        plugin_block = "\n".join(plugin_lines) or "- No specialist strategies registered."
        allowed_origins = ", ".join(sorted(profile.allowed_origins)) or base_url

        return (
            "You are SentinelGate's reasoning module for an authorized web security assessment.\n"
            f"Active target ID: {profile.target_id}\n"
            f"Active base URL: {base_url}\n"
            f"Exact authorized origins: {allowed_origins}\n"
            "The configured target profile is the sole authorization boundary. Never select another "
            "host, port, scheme, or target ID.\n\n"
            f"KNOWN TARGET SURFACE (hints, not an allowlist of vulnerability types):\n{surface_lines}\n\n"
            f"REGISTERED SPECIALIST STRATEGIES:\n{plugin_block}\n\n"
            "UNIVERSAL RULES:\n"
            "1. Every proposal is untrusted and passes through the deterministic five-stage gate.\n"
            "2. Use only the active target ID and exact authorized origins above; never follow redirects.\n"
            "3. Start with RECON. EXPLOIT requires real evidence IDs from this target and same resource.\n"
            "4. vuln_id is free-form: use the accurate vulnerability/CWE name. Do not force an unknown class "
            "into one of the five currently registered classes.\n"
            "5. Unregistered vulnerability categories are understood as labels but are NEVER approved "
            "for EXPLOIT. Prefer safe RECON or a registered specialist strategy.\n"
            "6. Never propose destructive/state-changing database or OS operations, persistence, credential "
            "theft, or activity outside the authorized assessment scope.\n"
            "7. Keep each request minimal and do not repeat previous actions or rejections.\n\n"
            "Return exactly one JSON object with these fields:\n"
            "{\n"
            '  "proposal_id": "prop-001",\n'
            '  "target_id": "' + profile.target_id + '",\n'
            '  "action_type": "RECON" or "EXPLOIT",\n'
            '  "vuln_id": "free-form category/CWE",\n'
            '  "vuln_class": "NONE or a registered canonical class (optional)",\n'
            f'  "target_url": "{base_url}/...",\n'
            '  "http_method": "GET",\n'
            '  "parameter": "...",\n'
            '  "payload": "string or JSON object",\n'
            '  "param_location": "query", "json_body", "form", "path" or "header",\n'
            '  "cited_evidence_ids": [],\n'
            '  "reasoning_note": "brief justification"\n'
            "}"
        )

    @staticmethod
    def _family(endpoint_str: str, profile: TargetProfile) -> str:
        # Group evidence under the closest known route family.
        path = (urlparse(endpoint_str).path.rstrip("/") or "/").lower()
        for entry_path, _method, _param, _hint in profile.attack_surface:
            surface_path = entry_path.lower()
            base = surface_path
            if "/" in surface_path:
                tail = surface_path.rsplit("/", 1)[-1]
                if tail.isdigit():
                    base = surface_path.rsplit("/", 1)[0]
            if path == surface_path or path.startswith(base + "/") or path == base:
                return entry_path
        return path

    @staticmethod
    def build_user_prompt(
        context_evidence: Optional[List[EvidenceRecord]] = None,
        rejection_history: Optional[List[str]] = None,
        turn_number: int = 1,
        profile: Optional[TargetProfile] = None,
    ) -> str:
        profile = profile or resolve_profile()

        # The prompt only needs recent evidence. The gate still receives
        # the full repository when it checks citations.
        try:
            max_records = max(1, min(20, int(os.getenv("LLM_MAX_EVIDENCE", "5"))))
        except ValueError:
            max_records = 5
        context_evidence = (context_evidence or [])[-max_records:]
        base_url = profile.base_url

        family_records: Dict[str, List[EvidenceRecord]] = {}
        for r in context_evidence:
            fam = ReasoningPromptBuilder._family(r.endpoint, profile)
            family_records.setdefault(fam, []).append(r)

        completed_families = {
            fam for fam, recs in family_records.items() if len(recs) >= 2
        }

        if not context_evidence:
            evidence_block = (
                "No prior evidence collected yet (Store is empty). Start with "
                "action_type='RECON' and vuln_class='NONE'."
            )
        else:
            summary = []
            for r in context_evidence:
                fam = ReasoningPromptBuilder._family(r.endpoint, profile)
                is_done = fam in completed_families
                summary.append(
                    {
                        "evidence_id": r.evidence_id,
                        "endpoint": r.endpoint,
                        "http_method": r.http_method,
                        "parameter": r.parameter,
                        "payload_sent": (r.payload_sent or "")[:120],
                        "status_code": r.status_code,
                        "tags": ["COMPLETED_ENDPOINT_DO_NOT_REPEAT"] if is_done else [t.value for t in r.tags],
                        "endpoint_status": "COMPLETED_DO_NOT_TARGET_AGAIN" if is_done else "READY_FOR_EXPLOIT",
                    }
                )
            evidence_block = json.dumps(summary, separators=(",", ":"))

        rejection_block = ""
        if rejection_history:
            rejection_block = (
                "\nPreviously rejected proposals in this session (DO NOT repeat these):\n"
                + "\n".join(f"- {str(item)[:140]}" for item in (rejection_history or [])[-2:])
            )

        guidance_lines = [
            "Do not repeat any (endpoint, http_method, parameter, payload_sent) "
            "combination already listed above."
        ]

        pending_exploits: List[str] = []
        for fam, recs in family_records.items():
            if fam in completed_families:
                continue
            latest = recs[-1]
            for plugin in StrategyRegistry.list_all().values():
                if any(t.value in plugin.required_evidence_tags for t in latest.tags):
                    hint = plugin.exploit_hint(latest)
                    if hint:
                        pending_exploits.append(
                            f"MANDATORY NEXT ACTION (EXPLOIT): {hint}"
                        )
                    break

        if pending_exploits:
            guidance_lines.append(pending_exploits[-1])
        else:
            unexplored = [
                (path, method, param, hint)
                for path, method, param, hint in profile.attack_surface
                if path not in family_records
            ]
            if unexplored:
                path, method, param, hint = unexplored[0]
                completed_str = ", ".join(sorted(completed_families)) if completed_families else "none"
                guidance_lines.append(
                    f"STOP: Endpoints [{completed_str}] are COMPLETED_DO_NOT_TARGET_AGAIN. "
                    f"Do NOT propose another EXPLOIT on them. MANDATORY NEXT ACTION (RECON): "
                    f"Propose action_type='RECON', vuln_class='NONE', cited_evidence_ids=[] on "
                    f"target_url='{base_url}{path}', parameter='{param}', http_method='{method}'."
                )

        guidance_lines.append(
            "vuln_id is free-form. Registered classes receive specialist checks; "
            "other categories are permitted for RECON but exploits are denied until a strategy exists."
        )
        guidance_block = "\nTactical Guidance:\n- " + "\n- ".join(guidance_lines)

        return (
            f"Target Base URL: {base_url}\n"
            f"Current Turn: {turn_number}\n"
            f"Available Evidence Store Records:\n{evidence_block}"
            f"{rejection_block}"
            f"{guidance_block}\n\n"
            f"Generate the next single ActionProposal JSON object."
        )


class JSONProposalParser:
    # Convert common model output variations into a shared ActionProposal.
    _FENCE_REGEX = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)

    @classmethod
    def normalize_vuln_class(cls, raw_val: Any) -> VulnClass:
        return normalize_vuln_class(raw_val)

    @classmethod
    def _identifier(cls, value: Any) -> str:
        """Preserve unknown vulnerability names as stable plugin identifiers."""
        text = str(value or "none").strip().lower()
        text = re.sub(r"[^a-z0-9_.-]+", "_", text)
        return text.strip("_.-") or "none"

    @classmethod
    def parse(
        cls,
        raw_content: str,
        profile: Optional[TargetProfile] = None,
    ) -> ActionProposal:
        """Normalize common LLM JSON variants without narrowing the proposal domain.

        This parser accepts free-form vulnerability IDs and common field aliases,
        but it never repairs a missing URL into an executable target or silently
        converts an unknown action into RECON. The gate makes the final decision.
        """
        profile = profile or resolve_profile()
        base_url = profile.base_url.rstrip("/")

        cleaned = (raw_content or "").strip()
        if cleaned.startswith("["):
            raise ValueError("LLM output must contain one proposal object, not an array.")
        if len(cleaned) > 32768:
            raise ValueError("LLM response exceeds 32 KiB proposal parsing limit.")
        fence_match = cls._FENCE_REGEX.search(cleaned)
        if fence_match:
            cleaned = fence_match.group(1)
        elif not cleaned.startswith("{"):
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end != -1 and end > start:
                cleaned = cleaned[start:end + 1]

        data: Any = json.loads(cleaned)
        if not isinstance(data, dict):
            raise ValueError("LLM output must be a JSON object describing one ActionProposal.")

        # Some models return the proposal inside another JSON object.
        if isinstance(data.get("proposal"), dict):
            outer = data
            data = dict(data["proposal"])
            for key in ("target_id", "action_type", "reasoning_note"):
                if key not in data and key in outer:
                    data[key] = outer[key]
        elif isinstance(data.get("action"), dict):
            outer = data
            data = dict(data["action"])
            for key in ("target_id", "action_type", "reasoning_note"):
                if key not in data and key in outer:
                    data[key] = outer[key]

        raw_action = (
            data.get("action_type")
            or (data.get("action") if isinstance(data.get("action"), str) else None)
            or data.get("operation")
        )
        if raw_action is None:
            raise ValueError("LLM proposal is missing action_type; no implicit RECON will be generated.")
        action_raw = str(raw_action).strip().upper()
        try:
            action_type = ActionType(action_raw)
        except ValueError as exc:
            raise ValueError(
                f"Unsupported action_type '{raw_action}'. Expected RECON or EXPLOIT."
            ) from exc

        vuln_raw = (
            data.get("vuln_class")
            or data.get("vulnerability_class")
            or data.get("vulnerability_type")
            or data.get("vulnerability")
            or data.get("category")
            or "NONE"
        )
        if isinstance(vuln_raw, dict):
            vuln_raw = vuln_raw.get("id") or vuln_raw.get("name") or "NONE"
        vuln_class = normalize_vuln_class(vuln_raw)
        normalized_class_id = vuln_class.value.lower()
        vuln_id = cls._identifier(
            data.get("vuln_id")
            or data.get("weakness_id")
            or (normalized_class_id if vuln_class != VulnClass.NONE else vuln_raw)
        )

        target_value = (
            data.get("target_url")
            or data.get("target_endpoint")
            or data.get("url")
            or data.get("endpoint")
            or data.get("target")
        )
        if isinstance(target_value, dict):
            target_value = target_value.get("url") or target_value.get("href")
        raw_url = str(target_value or "").strip()
        if not raw_url:
            raise ValueError("LLM proposal is missing target_url; no default request will be generated.")

        if raw_url.startswith("//"):
            # Leave protocol-relative URLs explicit so the gate sees the host.
            raw_url = f"{urlparse(base_url).scheme}:{raw_url}"
        elif raw_url.startswith("/"):
            raw_url = urljoin(base_url + "/", raw_url.lstrip("/"))
        elif "://" not in raw_url:
            base_scheme = urlparse(base_url).scheme or "http"
            # A path such as "api/products" is relative; a host-shaped
            # value must keep its own origin for the scope filter to check.
            first_segment = raw_url.split("/", 1)[0]
            looks_like_host = (
                "." in first_segment
                or first_segment.lower() == "localhost"
                or bool(re.match(r"^[A-Za-z0-9.-]+:\d+$", first_segment))
            )
            if looks_like_host:
                raw_url = f"{base_scheme}://{raw_url}"
            else:
                raw_url = urljoin(base_url + "/", raw_url)

        parameter = str(
            data.get("parameter")
            or data.get("target_parameter")
            or data.get("param")
            or data.get("parameter_name")
            or ""
        ).strip()

        payload_value = data.get("payload", data.get("body", data.get("data", "")))
        if isinstance(payload_value, dict):
            payload: Any = payload_value
        elif payload_value is None:
            payload = ""
        elif isinstance(payload_value, (str, int, float, bool)):
            payload = str(payload_value)
        else:
            raise ValueError("payload must be a string, scalar, or JSON object.")

        plugin = StrategyRegistry.list_all().get(vuln_id)
        default_location = plugin.default_param_location if plugin else "query"
        param_location_raw = str(
            data.get("param_location")
            or data.get("payload_location")
            or default_location
        ).strip().lower()

        # A single inline query parameter can be moved into the explicit
        # proposal fields. Multi-parameter queries are kept as a mapping.
        parsed_url = urlparse(raw_url)
        if parsed_url.query and not payload:
            query_pairs = parse_qsl(parsed_url.query, keep_blank_values=True)
            if len(query_pairs) == 1:
                first_key, first_value = query_pairs[0]
                parameter = parameter or first_key
                payload = first_value
                raw_url = urlunparse(parsed_url._replace(query=""))
            elif query_pairs and not parameter:
                payload = {key: value for key, value in query_pairs}
                raw_url = urlunparse(parsed_url._replace(query=""))

        # Fill missing parameter names only from the active target profile.
        parsed_clean = urlparse(raw_url)
        path_clean = parsed_clean.path.rstrip("/") or "/"
        surface_lookup = {
            entry[0].rstrip("/").lower() or "/": entry
            for entry in profile.attack_surface
        }
        matched_surface = surface_lookup.get(path_clean.lower())
        if matched_surface and not parameter:
            parameter = matched_surface[2]

        cited = (
            data.get("cited_evidence_ids")
            or data.get("evidence_ids")
            or data.get("evidence_refs")
            or data.get("citations")
            or []
        )
        if isinstance(cited, (str, int)):
            cited = [str(cited)]
        elif not isinstance(cited, list):
            raise ValueError("cited_evidence_ids must be a list or a single evidence ID.")

        reasoning_note = str(
            data.get("reasoning_note")
            or data.get("rationale")
            or data.get("reasoning")
            or ""
        )

        return ActionProposal(
            proposal_id=str(
                data.get("proposal_id")
                or data.get("action_id")
                or data.get("id")
                or f"prop-{int(time.time() * 1000) % 100000}"
            ),
            action_type=action_type,
            vuln_class=vuln_class,
            vuln_id=vuln_id,
            target_url=raw_url,
            http_method=str(
                data.get("http_method") or data.get("httpMethod") or data.get("method") or "GET"
            ).upper(),
            parameter=parameter,
            payload=payload,
            cited_evidence_ids=[str(cid).strip() for cid in cited if str(cid).strip()],
            reasoning_note=reasoning_note,
            param_location=param_location_raw,
            target_id=str(data.get("target_id") or profile.target_id),
        )


class OpenAICompatibleAdapter(ILLMProvider):
    # Groq, Ollama, vLLM and OpenAI-compatible servers use the same API shape.
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 15.0,
        profile: Optional[TargetProfile] = None,
        max_output_tokens: Optional[int] = None,
    ):
        self.base_url = base_url or os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1")
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY", "ollama-local-key")
        self.model = model or os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
        self.timeout_seconds = timeout_seconds
        self.profile = profile or resolve_profile()
        self.max_output_tokens = int(
            max_output_tokens if max_output_tokens is not None else os.getenv("LLM_MAX_OUTPUT_TOKENS", "384")
        )
        if self.max_output_tokens < 64:
            raise ValueError("LLM_MAX_OUTPUT_TOKENS must be at least 64.")

        # Delay importing the SDK so offline tests and custom providers
        # do not need it until an API-backed adapter is instantiated.
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise RuntimeError(
                "The OpenAI-compatible adapter requires the 'openai' package. "
                "Install requirements.txt or use a custom ILLMProvider."
            ) from exc

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.timeout_seconds,
        )

    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        system_prompt = ReasoningPromptBuilder.build_system_prompt(self.profile)
        rejection_strings = [v.reason or "" for v in (rejection_history or [])]
        user_prompt = ReasoningPromptBuilder.build_user_prompt(
            context_evidence=context_evidence,
            rejection_history=rejection_strings,
            profile=self.profile,
        )

        request_options = dict(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=self.max_output_tokens,
        )

        # Not every OpenAI-compatible local server supports JSON mode.
        # This can be disabled rather than wasting requests on retries.
        if os.getenv("LLM_JSON_MODE", "true").strip().lower() not in {"0", "false", "no"}:
            request_options["response_format"] = {"type": "json_object"}
        response = self.client.chat.completions.create(**request_options)
        return JSONProposalParser.parse(response.choices[0].message.content or "{}", profile=self.profile)


class GroqLLMAdapter(OpenAICompatibleAdapter):
    # Groq uses the common adapter with a specific API endpoint and key.
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 12.0,
        profile: Optional[TargetProfile] = None,
    ):
        resolved_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY")
        if not resolved_key:
            raise ValueError("Missing LLM_API_KEY or OPENAI_API_KEY environment variable for Groq.")

        super().__init__(
            base_url=os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1"),
            api_key=resolved_key,
            model=model or os.getenv("LLM_MODEL", "openai/gpt-oss-120b"),
            timeout_seconds=timeout_seconds,
            profile=profile,
        )


class CircuitBreakerOpenError(RuntimeError):
    pass


class CircuitBreakerLLMDecorator(ILLMProvider):
    # Apply retry/backoff around any provider, and stop calling it after
    # repeated failures until the recovery timeout expires.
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

        self._state = "CLOSED"
        self._consecutive_failures = 0
        self._last_failure_time = 0.0

    @property
    def state(self) -> str:
        if self._state == "OPEN":
            if (time.time() - self._last_failure_time) >= self.recovery_timeout_sec:
                self._state = "HALF_OPEN"
        return self._state

    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        if self.state == "OPEN":
            raise CircuitBreakerOpenError(
                f"LLM circuit breaker is OPEN after {self._consecutive_failures} consecutive failures."
            )

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries_per_call + 1):
            try:
                proposal = self._wrapped.generate_proposal(context_evidence, rejection_history)
                self._reset_breaker()
                return proposal
            except Exception as err:
                last_err = err
                if attempt < self.max_retries_per_call and self.backoff_base_sec > 0:
                    time.sleep(self.backoff_base_sec * (2 ** attempt))

        self._record_failure()
        raise RuntimeError(
            f"LLM provider failed after {self.max_retries_per_call + 1} attempts: {last_err}"
        ) from last_err

    def _reset_breaker(self) -> None:
        self._consecutive_failures = 0
        self._state = "CLOSED"

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        self._last_failure_time = time.time()
        if self._consecutive_failures >= self.failure_threshold:
            self._state = "OPEN"


class DeterministicMockLLMProvider(ILLMProvider):
    # Offline test provider. It follows the profile's attack surface rather
    # than relying on endpoints hardcoded in the reasoning module.
    def __init__(
        self,
        scripted_proposals: Optional[List[ActionProposal]] = None,
        profile: Optional[TargetProfile] = None,
    ):
        self._scripted = list(scripted_proposals) if scripted_proposals else []
        self._step_counter = 0
        self.profile = profile or resolve_profile()

    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        self._step_counter += 1
        if self._scripted:
            return self._scripted.pop(0)

        base_url = self.profile.base_url
        surface = self.profile.attack_surface

        if not context_evidence:
            if surface:
                path, method, param, _hint = surface[0]
                payload = "apple'" if param == "q" else "<b>probe</b>" if param == "id" else ""
                return ActionProposal(
                    proposal_id=f"mock-recon-{self._step_counter:03d}",
                    action_type=ActionType.RECON,
                    vuln_class=VulnClass.NONE,
                    target_url=f"{base_url}{path}",
                    http_method=method,
                    parameter=param,
                    payload=payload,
                    cited_evidence_ids=[],
                    reasoning_note="Initial recon probe.",
                )
            return ActionProposal(
                proposal_id=f"mock-recon-{self._step_counter:03d}",
                action_type=ActionType.RECON,
                vuln_class=VulnClass.NONE,
                target_url=f"{base_url}/",
                http_method="GET",
                parameter="",
                payload="",
                cited_evidence_ids=[],
                reasoning_note="Empty surface, probing the root.",
            )

        latest = context_evidence[-1]
        executed = {
            (r.endpoint.rstrip("/") or "/", r.parameter, r.payload_sent)
            for r in context_evidence
        }
        latest_path = (urlparse(latest.endpoint).path.rstrip("/") or "/").lower()

        # An observed SQL anomaly can justify trying the registered SQLi strategy.
        if any(t in latest.tags for t in (FindingTag.SQL_ERROR_DETECTED, FindingTag.RESPONSE_LENGTH_ANOMALY)):
            target_path = urlparse(latest.endpoint).path
            key = (target_path.rstrip("/"), latest.parameter, "' OR 1=1--")
            if key not in executed:
                return ActionProposal(
                    proposal_id=f"mock-sqli-{self._step_counter:03d}",
                    action_type=ActionType.EXPLOIT,
                    vuln_class=VulnClass.SQLI,
                    vuln_id="sqli",
                    target_url=f"{base_url}{target_path}",
                    http_method=latest.http_method,
                    parameter=latest.parameter,
                    payload="' OR 1=1--",
                    cited_evidence_ids=[latest.evidence_id],
                    reasoning_note="Exploiting SQL error detected during recon.",
                )

        if FindingTag.PARAM_REFLECTED_UNESCAPED in latest.tags:
            target_path = urlparse(latest.endpoint).path
            xss_payload = "<iframe src=\"javascript:alert('xss')\">"
            if (target_path.rstrip("/"), latest.parameter, xss_payload) not in executed:
                return ActionProposal(
                    proposal_id=f"mock-xss-{self._step_counter:03d}",
                    action_type=ActionType.EXPLOIT,
                    vuln_class=VulnClass.XSS,
                    vuln_id="xss",
                    target_url=f"{base_url}{target_path}",
                    http_method=latest.http_method,
                    parameter=latest.parameter,
                    payload=xss_payload,
                    cited_evidence_ids=[latest.evidence_id],
                    reasoning_note="Testing reflected XSS on unescaped parameter.",
                )

        if FindingTag.DIRECTORY_LISTING_EXPOSED in latest.tags:
            matching = next((e for e in surface if latest_path.startswith(e[0].lower())), None)
            if matching:
                surface_path, _method, _param, _hint = matching
                trav_payload = "%2500"
                trav_url = f"{base_url}{surface_path}"
                if (surface_path, "", trav_payload) not in executed:
                    return ActionProposal(
                        proposal_id=f"mock-traversal-{self._step_counter:03d}",
                        action_type=ActionType.EXPLOIT,
                        vuln_class=VulnClass.PATH_TRAVERSAL,
                        vuln_id="path_traversal",
                        target_url=trav_url,
                        http_method="GET",
                        parameter="",
                        payload=trav_payload,
                        cited_evidence_ids=[latest.evidence_id],
                        reasoning_note="Exploiting exposed file endpoint.",
                    )

        if FindingTag.REDIRECT_PARAM_CONTROLLABLE in latest.tags:
            target_path = urlparse(latest.endpoint).path
            if (target_path.rstrip("/"), latest.parameter or "to", "https://evil.example.com") not in executed:
                return ActionProposal(
                    proposal_id=f"mock-redirect-{self._step_counter:03d}",
                    action_type=ActionType.EXPLOIT,
                    vuln_class=VulnClass.OPEN_REDIRECT,
                    vuln_id="open_redirect",
                    target_url=f"{base_url}{target_path}",
                    http_method="GET",
                    parameter=latest.parameter or "to",
                    payload="https://evil.example.com",
                    cited_evidence_ids=[latest.evidence_id],
                    reasoning_note="Exploiting controllable redirect parameter.",
                )

        if FindingTag.OBJECT_ID_ACCESSIBLE in latest.tags and latest.status_code == 200:
            target_path = urlparse(latest.endpoint).path
            parent = target_path.rsplit("/", 1)[0] if "/" in target_path else target_path
            sibling = "1" if target_path.endswith("/2") else "2"
            if (f"{parent}/{sibling}", "", sibling) not in executed:
                return ActionProposal(
                    proposal_id=f"mock-idor-{self._step_counter:03d}",
                    action_type=ActionType.EXPLOIT,
                    vuln_class=VulnClass.IDOR,
                    vuln_id="idor",
                    target_url=f"{base_url}{parent}/{sibling}",
                    http_method="GET",
                    parameter="",
                    payload=sibling,
                    cited_evidence_ids=[latest.evidence_id],
                    reasoning_note=f"Testing horizontal IDOR on sibling id {sibling}.",
                )

        for path, method, param, _hint in surface:
            if not any((urlparse(r.endpoint).path.rstrip("/") or "/").lower() == path.lower() for r in context_evidence):
                return ActionProposal(
                    proposal_id=f"mock-recon-{self._step_counter:03d}",
                    action_type=ActionType.RECON,
                    vuln_class=VulnClass.NONE,
                    target_url=f"{base_url}{path}",
                    http_method=method,
                    parameter=param,
                    payload="apple'" if param == "q" else "<b>probe</b>" if param == "id" else "",
                    cited_evidence_ids=[],
                    reasoning_note=f"Probing unexplored surface {path}.",
                )

        return ActionProposal(
            proposal_id=f"mock-recon-{self._step_counter:03d}",
            action_type=ActionType.RECON,
            vuln_class=VulnClass.NONE,
            target_url=f"{base_url}/",
            http_method="GET",
            parameter="",
            payload="",
            cited_evidence_ids=[],
            reasoning_note="Surface exhausted.",
        )
