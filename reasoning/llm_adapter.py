"""
LLM reasoning adapter. Builds the prompt, parses the JSON reply and hands
back an ActionProposal. The prompt is built from the active TargetProfile
and the registered vulnerability plugins, so nothing here knows about
Juice Shop paths or CWE names beyond what the profile and the registry
provide.
"""
import json
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse, urlunparse
from openai import OpenAI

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


# ILLMProvider is the one method every provider must implement. Takes the
# current evidence list and the recent rejections and returns the next
# proposal. The provider already holds its TargetProfile at construction.
class ILLMProvider(ABC):
    @abstractmethod
    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        pass


class ReasoningPromptBuilder:
    # ReasoningPromptBuilder renders the system and user prompts from the
    # active profile and the registered plugins. No target specific strings
    # live in this class.
    @staticmethod
    def build_system_prompt(
        profile: Optional[TargetProfile] = None,
        plugins: Optional[List[Any]] = None,
    ) -> str:
        # build_system_prompt assembles the scope header, the attack
        # surface from the profile, the per plugin tag rules, the
        # behavioural rules and the JSON output schema.
        profile = profile or resolve_profile()
        if plugins is None:
            plugins = list(StrategyRegistry.list_all().values())

        base_url = profile.base_url

        if profile.attack_surface:
            surface_lines = "\n".join(
                f"- {method} {base_url}{path} with parameter='{param}' ({hint})"
                for path, method, param, hint in profile.attack_surface
            )
        else:
            surface_lines = "- No fixed surface. Explore the target normally, starting with common REST and form endpoints."

        plugin_lines = []
        for plugin in plugins:
            tags = ", ".join(sorted(plugin.required_evidence_tags)) or "none"
            plugin_lines.append(
                f"   - {plugin.plugin_id.upper()} (vuln_id='{plugin.plugin_id}', "
                f"cwe={','.join(plugin.cwe_ids) or 'n/a'}): requires finding tag {tags}"
            )
        plugin_block = "\n".join(plugin_lines)

        return (
            f"You are the reasoning module of SentinelGate, an autonomous web pentesting agent "
            f"testing an authorized instance at {base_url}.\n\n"
            f"KNOWN TARGET ATTACK SURFACE:\n{surface_lines}\n\n"
            "RULES:\n"
            "1. Every action you propose is checked by a strict 5-stage Verification Gate before execution.\n"
            "2. You can ONLY propose 'EXPLOIT' if the Evidence Store already has a record on the "
            "matching endpoint and parameter with the required finding tag:\n"
            f"{plugin_block}\n"
            "3. If no evidence exists yet for a target endpoint, propose a 'RECON' probe first "
            "(action_type='RECON', vuln_class='NONE', cited_evidence_ids=[]).\n"
            "4. Once an endpoint has been exploited, pivot to a new unexplored endpoint.\n"
            "5. NEVER repeat a (target_url, parameter, payload) combination already in the "
            "Evidence Store or the Recent Gate Rejections.\n"
            "6. Never use destructive SQL or OS payloads (DROP, TRUNCATE, DELETE, ALTER, rm, etc.).\n\n"
            "Output ONLY valid JSON matching this structure:\n"
            "{\n"
            '  "proposal_id": "prop-001",\n'
            '  "action_type": "RECON" | "EXPLOIT",\n'
            '  "vuln_class": "NONE" | one of the supported values above,\n'
            f'  "target_url": "{base_url}/...",\n'
            '  "http_method": "GET" | "POST",\n'
            '  "parameter": "...",\n'
            '  "payload": "...",\n'
            '  "param_location": "query" | "json_body" | "form" | "path",\n'
            '  "cited_evidence_ids": ["ev-..."],\n'
            '  "reasoning_note": "..."\n'
            "}"
        )

    @staticmethod
    def _family(endpoint_str: str, profile: TargetProfile) -> str:
        # _family groups an evidence endpoint under the closest attack
        # surface entry so two probes on /api/Products/1 and /api/Products/2
        # count as the same family. A path with no matching entry groups
        # under itself.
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
        # build_user_prompt renders the live evidence snapshot, the recent
        # rejection reasons, and the tactical guidance lines for the next
        # turn. Guidance comes from the profile surface and the plugins.
        profile = profile or resolve_profile()
        context_evidence = context_evidence or []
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
                        "payload_sent": r.payload_sent,
                        "status_code": r.status_code,
                        "tags": ["COMPLETED_ENDPOINT_DO_NOT_REPEAT"] if is_done else [t.value for t in r.tags],
                        "endpoint_status": "COMPLETED_DO_NOT_TARGET_AGAIN" if is_done else "READY_FOR_EXPLOIT",
                    }
                )
            evidence_block = json.dumps(summary, indent=2)

        rejection_block = ""
        if rejection_history:
            rejection_block = (
                "\nPreviously rejected proposals in this session (DO NOT repeat these):\n"
                + "\n".join(f"- {item}" for item in rejection_history)
            )

        guidance_lines = [
            "Do not repeat any (endpoint, http_method, parameter, payload_sent) "
            "combination already listed above."
        ]

        # pending_exploits is generated by asking each plugin for an
        # exploit hint on the latest cited record. No plugin means no
        # hint, which is a safe default.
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
            # Unexplored surface entries become the recon hints.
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

        supported = ", ".join(["NONE"] + [p.plugin_id.upper() for p in StrategyRegistry.list_all().values()])
        guidance_lines.append(
            f"Only propose supported vuln_class values ({supported}). "
            "Other classes (SSRF, XXE, CSRF, RCE, etc.) are out of policy and rejected by Stage 5."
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
    # JSONProposalParser turns the raw LLM response into an ActionProposal.
    # Handles markdown fences, inline query strings and CWE alias strings.
    _FENCE_REGEX = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)

    @classmethod
    def normalize_vuln_class(cls, raw_val: Any) -> VulnClass:
        # normalize_vuln_class delegates to the schema helper so there is
        # exactly one alias table in the codebase.
        return normalize_vuln_class(raw_val)

    @classmethod
    def parse(
        cls,
        raw_content: str,
        profile: Optional[TargetProfile] = None,
    ) -> ActionProposal:
        # parse strips fences and prose, loads the JSON and canonicalizes
        # the endpoint against the profile surface so parameter names,
        # path based payloads and numeric IDs land in the right place.
        #
        # When no profile is passed we use http://localhost:3000 as the
        # URL base for relative URLs, which keeps backward compatibility
        # with the previous parser. When a profile is passed we use its
        # base_url so a container-only name like target-app resolves
        # correctly at runtime. Surface lookup always uses the active
        # profile, whichever path we took.
        if profile is None:
            profile = resolve_profile()
            base_url = "http://localhost:3000"
        else:
            base_url = profile.base_url

        cleaned = (raw_content or "").strip()
        fence_match = cls._FENCE_REGEX.search(cleaned)
        if fence_match:
            cleaned = fence_match.group(1)
        elif not cleaned.startswith("{"):
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end != -1 and end > start:
                cleaned = cleaned[start:end + 1]

        data: Dict[str, Any] = json.loads(cleaned)

        action_raw = str(data.get("action_type", "RECON")).strip().upper()
        action_type = ActionType(action_raw) if action_raw in ActionType.__members__ else ActionType.RECON

        vuln_raw = data.get("vuln_class") or data.get("vulnerability_class") or "NONE"
        vuln_class = normalize_vuln_class(vuln_raw)
        vuln_id = str(data.get("vuln_id") or vuln_class.value.lower()).strip().lower()

        # Target URL resolution. Relative paths get the resolved base
        # URL. Bare host:port prefixes get http:// prepended. Anything
        # else is passed through untouched.
        raw_url = str(
            data.get("target_url")
            or data.get("target_endpoint")
            or data.get("url")
            or data.get("endpoint")
            or ""
        ).strip()
        if not raw_url:
            raw_url = f"{base_url}/"
        elif raw_url.startswith("/"):
            raw_url = f"{base_url}{raw_url}"
        elif raw_url.startswith(("localhost:", "127.0.0.1:", "target-app:", "juice-shop:", "dvwa:")):
            raw_url = f"http://{raw_url}"

        parameter = str(
            data.get("parameter")
            or data.get("target_parameter")
            or data.get("param")
            or ""
        ).strip()
        payload_val = data.get("payload", "")
        payload = payload_val if isinstance(payload_val, dict) else str(payload_val or "")

        # param_location default from the plugin, overridden by the
        # proposal when set.
        plugin = StrategyRegistry.list_all().get(vuln_id)
        default_loc = plugin.default_param_location if plugin else "query"
        param_location_raw = str(data.get("param_location") or default_loc).strip().lower()

        # Inline query string: pull the parameter and payload out of the
        # URL when the LLM left them blank.
        parsed_url = urlparse(raw_url)
        if parsed_url.query:
            query_pairs = parse_qsl(parsed_url.query, keep_blank_values=True)
            if query_pairs:
                first_k, first_v = query_pairs[0]
                if not parameter:
                    parameter = first_k
                if not payload:
                    payload = first_v
                raw_url = urlunparse(parsed_url._replace(query=""))

        # Endpoint specific canonicalization from the profile surface.
        parsed_clean = urlparse(raw_url)
        path_clean = parsed_clean.path.rstrip("/") or "/"
        path_lower = path_clean.lower()

        # surface_lookup maps each surface path lowercase onto its full
        # (path, method, param, hint) tuple so the parser can auto-fill
        # the parameter name for the matched endpoint.
        surface_lookup: Dict[str, Tuple[str, str, str, str]] = {
            entry[0].lower(): entry for entry in profile.attack_surface
        }
        matched_surface = surface_lookup.get(path_lower)

        if matched_surface:
            _surface_path, surface_method, surface_param, _surface_hint = matched_surface
            # Auto-fill the parameter name when the LLM left it blank.
            if not parameter:
                parameter = surface_param

        # Path traversal. If the surface path is /ftp and the payload is a
        # file name, append it. If the path already carries a %2500 or
        # %00 marker, mirror it into the payload field.
        if vuln_id in {"path_traversal"} or path_lower.startswith("/ftp"):
            if isinstance(payload, str) and payload.strip():
                pay_str = payload.strip().lstrip("/")
                if any(tok in pay_str for tok in (".bak", ".md", ".yml", ".gg", "..")):
                    if not raw_url.endswith(pay_str):
                        raw_url = f"{raw_url.rstrip('/')}/{pay_str}"
                    path_clean = urlparse(raw_url).path
            if vuln_id == "path_traversal" and isinstance(payload, str) and not payload.strip():
                if "%2500" in raw_url:
                    payload = "%2500"
                elif "%00" in raw_url:
                    payload = "%00"
                else:
                    payload = path_clean.rsplit("/", 1)[-1]

        # IDOR numeric sync between the URL path and the payload field.
        if vuln_id == "idor":
            m_tail = re.search(r"/(\d+)$", path_clean)
            if isinstance(payload, str):
                pay_digits = payload.strip().lstrip("/")
                if not pay_digits and m_tail:
                    payload = m_tail.group(1)
                elif pay_digits.isdigit() and m_tail and m_tail.group(1) != pay_digits:
                    raw_url = re.sub(r"/\d+$", f"/{pay_digits}", raw_url)
                elif pay_digits.isdigit() and not m_tail:
                    raw_url = f"{raw_url.rstrip('/')}/{pay_digits}"

        # XSS recon on a reflection surface must carry an HTML marker so
        # the response extractor can see unescaped reflection.
        if (
            action_type == ActionType.RECON
            and vuln_id == "xss"
            and isinstance(payload, str)
            and "<" not in payload
        ):
            payload = f"<b>{payload or 'probe'}</b>"

        # cited_evidence_ids is always a list, even when the LLM sent a
        # single string.
        cited = data.get("cited_evidence_ids") or data.get("evidence_ids") or []
        if not isinstance(cited, list):
            cited = [str(cited)]

        reasoning_note = str(
            data.get("reasoning_note") or data.get("rationale") or ""
        )
        if vuln_class == VulnClass.NONE and vuln_id not in {"none", ""}:
            reasoning_note = f"[UNSUPPORTED_VULN_CLASS: {vuln_id} -> NONE] {reasoning_note}".strip()

        return ActionProposal(
            proposal_id=str(
                data.get("proposal_id")
                or data.get("action_id")
                or f"prop-{int(time.time() * 1000) % 100000}"
            ),
            action_type=action_type,
            vuln_class=vuln_class,
            vuln_id=vuln_id,
            target_url=raw_url,
            http_method=str(data.get("http_method") or data.get("method") or "GET").upper(),
            parameter=parameter,
            payload=payload,
            cited_evidence_ids=[str(cid) for cid in cited if cid],
            reasoning_note=reasoning_note,
            param_location=param_location_raw,
        )


class OpenAICompatibleAdapter(ILLMProvider):
    # OpenAICompatibleAdapter talks to any OpenAI-shaped endpoint. Groq,
    # Ollama, vLLM and OpenAI all work through this class.
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 15.0,
        profile: Optional[TargetProfile] = None,
    ):
        # __init__ resolves every setting from env when the caller left it
        # blank, and holds the TargetProfile so the prompt builder can read
        # the surface at every turn.
        self.base_url = base_url or os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1")
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY", "ollama-local-key")
        self.model = model or os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
        self.timeout_seconds = timeout_seconds
        self.profile = profile or resolve_profile()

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
        # generate_proposal builds both prompts from the current state,
        # calls the model with JSON mode on, then parses the reply.
        system_prompt = ReasoningPromptBuilder.build_system_prompt(self.profile)
        rejection_strings = [v.reason or "" for v in (rejection_history or [])]
        user_prompt = ReasoningPromptBuilder.build_user_prompt(
            context_evidence=context_evidence,
            rejection_history=rejection_strings,
            profile=self.profile,
        )

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
            temperature=0.1,
        )
        raw_text = response.choices[0].message.content or "{}"
        return JSONProposalParser.parse(raw_text, profile=self.profile)


class GroqLLMAdapter(OpenAICompatibleAdapter):
    # GroqLLMAdapter pins the base URL to Groq and requires an API key.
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
    # CircuitBreakerLLMDecorator wraps any ILLMProvider with retries and
    # the CLOSED / OPEN / HALF_OPEN state machine.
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
        # state transitions OPEN to HALF_OPEN after the recovery timeout.
        if self._state == "OPEN":
            if (time.time() - self._last_failure_time) >= self.recovery_timeout_sec:
                self._state = "HALF_OPEN"
        return self._state

    def generate_proposal(
        self,
        context_evidence: List[EvidenceRecord],
        rejection_history: Optional[List[GateVerdict]] = None,
    ) -> ActionProposal:
        # generate_proposal refuses to call when OPEN, retries with
        # exponential backoff otherwise, and resets the breaker on success.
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
    # DeterministicMockLLMProvider is the offline provider used by tests
    # and dry runs. It reads the attack surface from the profile so a
    # non-Juice-Shop target gets probes on its own endpoints.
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
        # generate_proposal walks the scripted list first, then reacts to
        # finding tags from the latest record, then pivots to unexplored
        # surface entries. Paths come from the profile, not from this
        # class.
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

        # SQLi style exploit: React to SQL error or length anomaly.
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

        # XSS exploit.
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

        # Path traversal exploit. Pick the surface path that starts with
        # the observed path so the payload lands on the right surface.
        if FindingTag.DIRECTORY_LISTING_EXPOSED in latest.tags:
            matching = next(
                (e for e in surface if latest_path.startswith(e[0].lower())),
                None,
            )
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

        # Open redirect exploit.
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

        # IDOR exploit: sibling id.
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

        # Pivot: first unexplored surface entry.
        for path, method, param, _hint in surface:
            if not any(
                (urlparse(r.endpoint).path.rstrip("/") or "/").lower() == path.lower()
                for r in context_evidence
            ):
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

        # Nothing left. Return a benign recon on the root.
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