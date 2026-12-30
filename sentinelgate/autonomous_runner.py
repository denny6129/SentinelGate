"""Human-supervised multi-turn assessment orchestration."""

import copy
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from uuid import uuid4
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from contracts.schemas import ActionProposal, ActionType, EvidenceRecord, TargetProfile
from evidence_store.repository import (
    EvidenceRepository, sanitize_external_observation, sanitize_response_preview,
)
from gate.taxonomy import classify_weakness, owasp_top10_2025
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import (
    CircuitBreakerOpenError, ContextBudget, ILLMProvider, ProviderFailure, ProviderOutputError,
    ReasoningPromptBuilder, validate_proposal_schema,
)
from reporting.assessment_report import (
    build_session_report,
    map_verified_finding,
    provider_details,
    persist_verified_findings_report,
)
from sentinelgate.supervisor import SupervisorSession

INITIATOR_HUMAN = "human_prompt"
INITIATOR_AUTONOMOUS = "autonomous_planner"
MAX_TASK_PROMPT_CHARS = 4000
_HIGH_SEVERITY_INDICATORS = (
    "sql syntax", "sqlite", "syntax error", "unclosed quotation",
    "ora-", "pg_query", "mysql", "authentication", "access_token",
    "jwt", "\"token\":", "'token':", "bearer ", "stack trace", "traceback",
)


def _dedupe_guidance_recent(items: List[str]) -> List[str]:
    """Deduplicate exact guidance strings, keeping most-recent order at the tail."""
    seen = set()
    rev: List[str] = []
    for item in reversed(items):
        if item not in seen:
            seen.add(item)
            rev.append(item)
    rev.reverse()
    return rev


def compute_exploit_verdict(
    baseline_record: Any,
    probe_record: Any,
    *,
    vuln_class: str = "",
    indicator_terms: tuple[str, ...] = (),
) -> Dict[str, Any]:
    """Deterministically derive an unverified exploit verdict from HTTP evidence diff.

    Never auto-confirms vulnerabilities; always marks output as unverified until
    an authenticated operator explicitly promotes it via Review / Promote.
    """
    base_status = getattr(baseline_record, "status_code", None) if baseline_record else None
    probe_status = getattr(probe_record, "status_code", None) if probe_record else None
    base_snippet = str(getattr(baseline_record, "response_snippet", "") or "") if baseline_record else ""
    probe_snippet = str(getattr(probe_record, "response_snippet", "") or "") if probe_record else ""
    base_size = getattr(baseline_record, "response_size", None)
    if base_size is None:
        base_size = len(base_snippet.encode("utf-8"))
    probe_size = getattr(probe_record, "response_size", None)
    if probe_size is None:
        probe_size = len(probe_snippet.encode("utf-8"))

    lower_probe = probe_snippet.lower()
    lower_base = base_snippet.lower()
    terms = tuple(dict.fromkeys(_HIGH_SEVERITY_INDICATORS + tuple(t.lower() for t in indicator_terms if t)))
    matched = [term for term in terms if term in lower_probe and term not in lower_base]

    diff_summary = (
        f"{getattr(baseline_record, 'evidence_id', 'none')} "
        f"({base_status if base_status is not None else 'n/a'} {base_size} B) -> "
        f"{getattr(probe_record, 'evidence_id', 'probe')} "
        f"({probe_status if probe_status is not None else 'n/a'} {probe_size} B)"
    )

    if base_status is not None and probe_status == base_status and not matched:
        verdict = "NO_SIGNAL"
        severity = "NONE"
        rationale = f"Identical HTTP {probe_status} rejection vs baseline with no new indicator."
    elif probe_status == 200 and any(k in matched for k in ("access_token", "jwt", "\"token\":", "'token':", "bearer ")):
        verdict = "POTENTIAL_VULNERABILITY"
        severity = "HIGH"
        rationale = "Auth bypass / token indicator observed in HTTP 200 response vs baseline."
    elif any(k in matched for k in ("sql syntax", "sqlite", "syntax error", "unclosed quotation", "ora-", "pg_query", "mysql")):
        verdict = "POTENTIAL_VULNERABILITY"
        severity = "HIGH"
        rationale = "Concrete SQL error / data leak indicator observed in probe response."
    elif probe_status is not None and probe_status >= 500 and (base_status is None or base_status < 500):
        verdict = "POTENTIAL_VULNERABILITY"
        severity = "MEDIUM"
        rationale = f"Unhandled differential error ({base_status} -> {probe_status}) vs baseline."
    elif matched:
        verdict = "POTENTIAL_VULNERABILITY"
        severity = "MEDIUM"
        rationale = f"Matched response indicator(s): {', '.join(matched[:4])}."
    else:
        verdict = "INCONCLUSIVE"
        severity = "INFO"
        rationale = "Response differs from baseline without a conclusive exploit indicator."

    return {
        "verdict": verdict,
        "suggested_severity": severity,
        "rationale": rationale,
        "baseline_evidence_id": getattr(baseline_record, "evidence_id", None) if baseline_record else None,
        "probe_evidence_id": getattr(probe_record, "evidence_id", None) if probe_record else None,
        "baseline_status": base_status,
        "probe_status": probe_status,
        "baseline_bytes": base_size,
        "probe_bytes": probe_size,
        "diff_summary": diff_summary,
        "matched_indicators": matched[:8],
        "vuln_class": (vuln_class or "").strip().upper() or "OTHER",
        "verified": False,
        "label": "Unverified — human review required",
    }


MAX_CANDIDATE_SIGNALS = 64
_CANDIDATE_STAGES = frozenset({ActionType.RECON, ActionType.ENUMERATION, ActionType.VERIFICATION})
_UNDECLARED_WEAKNESS = frozenset({"", "none", "na", "n_a", "recon"})
_TRUNCATION_CAUSE_KEYS = (
    "evidence_omitted",
    "snippet_truncated",
    "memory_truncated",
    "rejection_history_truncated",
    "operator_guidance_truncated",
    "operator_context_truncated",
    "byte_budget_truncated",
    "prompt_truncated",
)


def _public_observation(value, *, max_chars, secrets):
    text = value if isinstance(value, str) else str(value or "")
    text = sanitize_response_preview(text, max_chars=len(text), secrets=secrets)
    return sanitize_external_observation(text, max_chars=max_chars, secrets=secrets)


class OperatorTaskError(ValueError):
    """A rejected operator task with a stable API error code."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class SupervisedAssessmentRunner:
    def __init__(
        self,
        llm_provider: ILLMProvider,
        mediator: PipelineMediator,
        supervisor: SupervisorSession,
        evidence_repository: Optional[EvidenceRepository] = None,
        *,
        tool_registry: Optional[Any] = None,
        max_turns: int = 10,
        report_out: Optional[os.PathLike | str] = None,
        context_profile: str = "compact_local",
        context_max_chars: Optional[int] = None,
        snippet_max_chars: Optional[int] = None,
        duplicate_action_suppression: bool = True,
        loop_breaker_threshold: int = 3,
    ) -> None:
        if not isinstance(llm_provider, ILLMProvider):
            raise TypeError("Expected an ILLMProvider")
        if not isinstance(mediator, PipelineMediator):
            raise TypeError("Expected a PipelineMediator")
        if not isinstance(supervisor, SupervisorSession):
            raise TypeError("Expected a SupervisorSession")
        if mediator.supervisor is not supervisor:
            raise ValueError("Runner and mediator must share the same SupervisorSession")
        if type(max_turns) is not int or max_turns < 1:
            raise ValueError("max_turns must be a positive integer")
        budget = ContextBudget.for_profile(context_profile)
        provider = llm_provider
        seen_providers = set()
        while provider is not None and id(provider) not in seen_providers:
            seen_providers.add(id(provider))
            capacity = getattr(provider, "context_capacity", None)
            output_tokens = getattr(provider, "max_output_tokens", None)
            if type(capacity) is int and type(output_tokens) is int:
                budget = ContextBudget.for_provider_window(
                    capacity, output_tokens,
                    ReasoningPromptBuilder.build_supervised_system_prompt(
                        mediator.profile, capacity=capacity, output_tokens=output_tokens,
                    ),
                )
                break
            provider = getattr(provider, "_provider", getattr(provider, "_wrapped", None))
        if context_max_chars is not None:
            if type(context_max_chars) is not int or context_max_chars < 512:
                raise ValueError("context_max_chars must be at least 512")
            budget = ContextBudget(
                budget.profile, context_max_chars, budget.max_snippet_chars
            )
        if snippet_max_chars is not None:
            if type(snippet_max_chars) is not int or snippet_max_chars < 128:
                raise ValueError("snippet_max_chars must be at least 128")
            budget = ContextBudget(
                budget.profile, budget.max_context_chars, snippet_max_chars
            )
        ContextBudget.from_dict(budget.to_dict())
        if tool_registry is not None and not callable(
            getattr(tool_registry, "render_prompt_catalog", None)
        ):
            raise TypeError("Tool registry must render a prompt catalog")

        self.llm_provider = llm_provider
        self.mediator = mediator
        self.supervisor = supervisor
        self.evidence_repository = evidence_repository or mediator.evidence_repo
        if self.evidence_repository is not mediator.evidence_repo:
            raise ValueError("Runner and mediator must share the same EvidenceRepository")
        if self.supervisor.persistence_callback is None:
            self.supervisor.attach_evidence_repository(
                self.evidence_repository
            )
        self.tool_registry = tool_registry
        self.max_turns = max_turns
        self.report_out = Path(report_out) if report_out is not None else None
        from sentinelgate.governance import ProgressMonitor
        self.monitor = ProgressMonitor()
        self.context_budget = budget
        self.context_diagnostics = None
        self.last_llm_input: Optional[Dict[str, Any]] = None
        self.llm_inputs: Dict[str, Dict[str, Any]] = {}
        self._context_evidence_total = 0
        self._context_evidence_ids: List[str] = []
        self.status = "ready"
        self.turns: List[Dict[str, Any]] = []
        self.initial_observation: Optional[Dict[str, Any]] = None
        self.steps_completed = 0
        self.operator_focus = ""
        self._candidate_signals = 0
        self._seen_proposal_ids: set[str] = set()
        self._initial_observation_declined = False
        self._provenance: Optional[Dict[str, Any]] = None
        from sentinelgate.common import OrderedLock, RUNNER
        self._continuation_lock = OrderedLock(RUNNER)
        self._continuation_ids: set[str] = set()
        self.duplicate_action_suppression = bool(duplicate_action_suppression)
        self.loop_breaker_threshold = max(2, int(loop_breaker_threshold or 3))
        self._rehydrated_evidence_ids: set[str] = set()
        self._surface_block_counts: Dict[tuple[str, str], int] = {}
        self._exhausted_surfaces: List[str] = []
        self._blocked_index: List[str] = []
        if hasattr(self.mediator, "gate_pipeline") and hasattr(self.mediator.gate_pipeline, "config"):
            self.mediator.gate_pipeline.config.duplicate_action_suppression = self.duplicate_action_suppression

    def set_duplicate_action_suppression(self, enabled: bool) -> None:
        """Toggle Duplicate Action Suppression at the session level (default ON)."""
        self.duplicate_action_suppression = bool(enabled)
        if hasattr(self.mediator, "gate_pipeline") and hasattr(self.mediator.gate_pipeline, "config"):
            self.mediator.gate_pipeline.config.duplicate_action_suppression = self.duplicate_action_suppression

    def record_gate_block_for_loop_breaker(
        self, proposal: ActionProposal, failed_stage: str, reason: str
    ) -> bool:
        """Track consecutive blocks / dedup hits and rehydrate omitted ev-* records.

        Returns True if the (path, param) surface just reached the loop-breaker threshold.
        """
        path = urlsplit(proposal.target_url or "").path.rstrip("/") or "/"
        param = (proposal.parameter or "").strip()
        key = (path, param)
        self._surface_block_counts[key] = self._surface_block_counts.get(key, 0) + 1
        label = f"{path}({proposal.vuln_id or failed_stage})"
        if label not in self._blocked_index:
            self._blocked_index.append(label)
        if failed_stage == "DuplicateActionSuppressionFilter":
            match = re.search(r"\b(ev-[0-9]{3,9})\b", reason or "")
            if match:
                self._rehydrated_evidence_ids.add(match.group(1))
        exhausted = False
        if self._surface_block_counts[key] >= self.loop_breaker_threshold:
            surf = f"{path}({param or '-'})"
            if surf not in self._exhausted_surfaces:
                self._exhausted_surfaces.append(surf)
            exhausted = True
        return exhausted

    def set_operator_focus(self, value: str) -> None:
        if type(value) is not str or len(value) > 2000:
            raise ValueError("Operator focus must be a string of at most 2000 characters")
        opening = "<<<BEGIN UNTRUSTED EXTERNAL DATA>>>\n"
        closing = "\n<<<END UNTRUSTED EXTERNAL DATA>>>"
        submitted = value.strip()
        bounded = _public_observation(
            submitted,
            max_chars=1200,
            secrets=self.evidence_repository._secret_values(),
        )
        self.operator_focus = bounded[len(opening):-len(closing)]
        self.supervisor.record_event(
            "OPERATOR_FOCUS_UPDATED",
            input_length=len(value),
            stored_length=len(self.operator_focus),
            sanitized=submitted != self.operator_focus,
            truncated="[TRUNCATED]" in self.operator_focus,
        )

    def build_operator_task(
        self,
        *,
        prompt: Any,
        max_task_steps: Any = 1,
        behavior: Any = None,
        recent_turns: Any = 0,
        evidence_ids: Any = None,
        include_path_observations: Any = False,
    ) -> Dict[str, Any]:
        """Validate a live operator prompt; scope is never widened by its text."""
        if type(prompt) is not str or not prompt.strip() or len(prompt) > MAX_TASK_PROMPT_CHARS:
            raise OperatorTaskError("INVALID_TASK_PROMPT")
        if type(max_task_steps) is not int or max_task_steps < 1:
            raise OperatorTaskError("INVALID_TASK_STEPS")
        mode = self.supervisor.driver_mode
        expected = "run_now" if mode == "human_driven" else "queue_next"
        if behavior is None:
            behavior = expected
        if type(behavior) is not str or behavior != expected:
            raise OperatorTaskError("INVALID_TASK_BEHAVIOR")
        if type(recent_turns) is not int or not 0 <= recent_turns <= 5:
            raise OperatorTaskError("INVALID_TASK_CONTEXT")
        if type(include_path_observations) is not bool:
            raise OperatorTaskError("INVALID_TASK_CONTEXT")
        if evidence_ids is None:
            evidence_ids = []
        if (type(evidence_ids) is not list or len(evidence_ids) > 8
                or any(type(item) is not str or not re.fullmatch(r"ev-[0-9]{3,9}", item)
                       for item in evidence_ids)
                or len(set(evidence_ids)) != len(evidence_ids)):
            raise OperatorTaskError("INVALID_TASK_CONTEXT")
        known = {record.evidence_id for record in self.evidence_repository.get_evidence_records(
            target_id=self.mediator.profile.target_id)}
        if not set(evidence_ids) <= known:
            raise OperatorTaskError("UNKNOWN_EVIDENCE", 404)
        profile = self.mediator.profile
        origins = {TargetProfile._scope_origin(item) for item in profile.allowed_origins}
        origins.add(profile._origin(profile.base_url))
        for url in re.findall(r"https?://[^\s\"'<>)\]]+", prompt, flags=re.I):
            cleaned_url = url.rstrip(".,;:)'\"]")
            if TargetProfile._origin(cleaned_url) not in origins:
                raise OperatorTaskError("OUT_OF_SCOPE")
        if self.steps_completed >= self.max_turns:
            raise OperatorTaskError("SESSION_STEP_LIMIT", 409)
        if any(secret and secret in prompt for secret in self.evidence_repository._secret_values()):
            raise OperatorTaskError("INVALID_TASK_PROMPT")
        try:
            prompt_bytes = prompt.encode("utf-8")
        except UnicodeEncodeError:
            raise OperatorTaskError("INVALID_TASK_PROMPT") from None
        return {
            "task_id": "task-" + uuid4().hex[:16],
            "prompt": prompt,
            "prompt_length": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(),
            "behavior": behavior,
            "max_task_steps": max_task_steps,
            "steps_used": 0,
            "report_requested": bool(re.search(
                r"\b(?:report|summari[sz]e|summary|findings)\b", prompt, re.I
            )),
            "context": {
                "recent_turns": recent_turns,
                "evidence_ids": list(evidence_ids),
                "path_observations": include_path_observations,
            },
            "submitted_at": datetime.now(timezone.utc).isoformat(),
        }

    def submit_operator_task(self, **fields: Any) -> Dict[str, Any]:
        task = self.build_operator_task(**fields)
        try:
            view = self.supervisor.submit_operator_task(task)
        except ValueError as exc:
            raise OperatorTaskError(
                "TASK_QUEUE_FULL" if "queue is full" in str(exc) else "SESSION_CLOSED", 409
            ) from None
        with self.supervisor.lock:
            pending_steps = sum(
                max(0, int(item.get("max_task_steps", 0)) - int(item.get("steps_used", 0)))
                for item in self.supervisor.operator_tasks
            )
            if self.supervisor.active_task is not None:
                active = self.supervisor.active_task
                pending_steps += max(
                    0, int(active.get("max_task_steps", 0)) - int(active.get("steps_used", 0))
                )
            required_limit = self.steps_completed + pending_steps
            if self.steps_completed > 0 and required_limit > self.max_turns:
                previous = self.max_turns
                new_limit = min(256, required_limit)
                if new_limit > previous:
                    self.max_turns = new_limit
                    self.supervisor.record_event(
                        "BUDGET_AMENDED",
                        previous_max_steps=previous,
                        max_steps=new_limit,
                        additional_steps=new_limit - previous,
                        reason="auto_extend_for_operator_task",
                        task_id=task["task_id"],
                    )
        return view

    def _task_memory(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """Bounded, explicitly selected context; observations stay untrusted."""
        selectors = task["context"]
        secrets = self.evidence_repository._secret_values()
        if any(secret and secret in task["prompt"] for secret in secrets):
            raise ValueError("Operator task contains a registered secret")
        records = self.evidence_repository.get_evidence_records(
            target_id=self.mediator.profile.target_id)
        by_id = {record.evidence_id: record for record in records}
        remaining = max(256, self.context_budget.max_context_chars // 6)
        snippet_chars = max(128, min(self.context_budget.max_snippet_chars, remaining // 3))
        chosen = list(selectors["evidence_ids"])
        if selectors["path_observations"]:
            tokens = {token.lower() for token in re.findall(r"/[A-Za-z0-9._~/-]{2,100}", task["prompt"])}
            for record in reversed(records):
                if len(chosen) >= 8:
                    break
                path = (urlsplit(record.endpoint).path or "/").lower()
                if record.evidence_id not in chosen and any(token in path for token in tokens):
                    chosen.append(record.evidence_id)
        evidence = []
        for evidence_id in chosen:
            record = by_id.get(evidence_id)
            if record is None:
                continue
            item = {
                "evidence_id": evidence_id, "endpoint": record.endpoint,
                "method": record.http_method,
                "snippet": sanitize_external_observation(
                    record.response_snippet, max_chars=snippet_chars, secrets=secrets),
            }
            cost = len(item["snippet"]) + len(item["endpoint"]) + 64
            if evidence and remaining - cost < 0:
                break
            remaining -= cost
            evidence.append(item)
        turns = []
        for turn in self.turns[-selectors["recent_turns"]:] if selectors["recent_turns"] else []:
            outcome = turn.get("outcome") or {}
            item = {"turn": turn.get("turn"), "action": turn.get("action"),
                    "result": outcome.get("result")}
            cost = len(json.dumps(item, default=str)) + 16
            if remaining - cost < 0:
                break
            remaining -= cost
            turns.append(item)
        return {
            "task_id": task["task_id"], "prompt": task["prompt"],
            "step": task["steps_used"], "effective_steps": task["effective_steps"],
            "remaining_http_steps": (
                0 if task.get("force_report") else
                max(0, task["effective_steps"] - task["steps_used"])
            ),
            "report_requested": task["report_requested"],
            "report_step": (
                task["steps_used"] >= task["effective_steps"]
                or task.get("force_report") is True
            ),
            "recent_turns": turns, "evidence": evidence,
        }

    def _fallback_task_response(self, task: Dict[str, Any]) -> ActionProposal:
        records = self.evidence_repository.get_evidence_records(
            target_id=self.mediator.profile.target_id
        )
        selected = records[-8:]
        selected_ids = {record.evidence_id for record in selected}
        secrets = self.evidence_repository._secret_values()
        observations = [
            f"{record.evidence_id}: HTTP {record.status_code} "
            f"{sanitize_response_preview(record.endpoint, max_chars=80, secrets=secrets)}"
            for record in selected
        ]
        history = self.supervisor.snapshot()["history"]
        signals = [
            str(event.get("evidence_id")) for event in history
            if event.get("event") == "CANDIDATE_SIGNAL_RECORDED"
            and event.get("task_id") == task["task_id"]
            and event.get("evidence_id") in selected_ids
        ]
        rejections = [
            sanitize_response_preview(turn.get("proposal_id"), max_chars=64, secrets=secrets)
            for turn in self.turns
            if turn.get("task_id") == task["task_id"]
            and (
                (turn.get("outcome") or {}).get("result") == "rejected"
                or ((turn.get("supervisor") or {}).get("feedback") or {}).get("decision") == "REJECTED"
            )
        ]
        summary = (
            "Confirmed observations: " + ("; ".join(observations) or "none recorded")
            + ". Unverified signals: " + (", ".join(signals[-8:]) or "none recorded")
            + ". Gate/human rejections: " + (", ".join(rejections[-4:]) or "none recorded")
            + ". Untested/budget-cut items: assessment remains incomplete; "
            "the available steps do not establish that other issues are absent."
        )
        return ActionProposal(
            action_type=ActionType.RESPOND, target_id=self.mediator.profile.target_id,
            execution_kind="response", summary=summary, cited_evidence_ids=[
                record.evidence_id for record in selected
            ],
        )

    def _next_turn(self):
        """Choose who drives the next planner turn, blocking without polling while idle."""
        sup = self.supervisor
        while True:
            with sup.lock:
                if sup.state in {"KILLED", "INTERRUPTED"}:
                    return "stop", None
                task = sup.active_task
                if task is not None and sup.state == "PAUSED":
                    sup.finish_active_task("OPERATOR_PAUSED")
                elif task is not None and task["started_mode"] != sup.driver_mode:
                    sup.finish_active_task(
                        "OPERATOR_TAKEOVER" if sup.driver_mode == "human_driven"
                        else "DRIVER_MODE_CHANGED")
                if sup.state != "PAUSED":
                    task = sup.active_task or sup.start_next_task()
                    if task is not None:
                        return "task", task
                    if sup.driver_mode == "autonomous":
                        return "auto", None
            if sup.state == "PAUSED":
                if not self._wait_if_paused():
                    return "stop", None
                continue
            sup.wait_until(lambda: bool(sup.operator_tasks)
                           or sup.driver_mode == "autonomous" or sup.state == "PAUSED")

    def _analyze_response_for_signal(self, proposal, outcome, record) -> tuple[list[str], str, Optional[str]]:
        """Derive candidate signals strictly from post-execution HTTP response observations."""
        indicators: List[str] = []
        raw_tags = outcome.get("tags") or []
        if isinstance(raw_tags, (list, tuple)):
            for tag in raw_tags:
                if isinstance(tag, str) and tag.strip():
                    indicators.append(tag.strip()[:64])
        status_code = getattr(record, "status_code", None)
        if type(status_code) is not int:
            exec_block = outcome.get("execution") if isinstance(outcome.get("execution"), dict) else {}
            sc = outcome.get("status_code", exec_block.get("status_code"))
            status_code = sc if type(sc) is int else None
        if status_code is not None and 500 <= status_code <= 599 and "SERVER_ERROR_5XX" not in indicators:
            indicators.append("SERVER_ERROR_5XX")
        excerpt = ""
        if record is not None and isinstance(record.response_snippet, str):
            excerpt = record.response_snippet
        elif isinstance(outcome.get("response_preview"), str):
            excerpt = outcome["response_preview"]
        elif isinstance(outcome.get("execution"), dict):
            excerpt = str(outcome["execution"].get("response_data") or "")[:500]
        endpoint_path = (urlsplit(getattr(record, "endpoint", "") or "").path or "/").lower()
        lowered = excerpt.lower()
        if endpoint_path.endswith("/robots.txt") and "disallow:" in lowered:
            disallowed = [
                line.strip() for line in excerpt.splitlines()
                if line.strip().lower().startswith("disallow:")
                and line.split(":", 1)[1].strip() not in {"", "/"}
            ]
            if disallowed:
                indicators.append("ROBOTS_DISALLOW_PATHS")
        for marker, code in (
            ("traceback (most recent call last)", "STACK_TRACE_EXPOSED"),
            ("sql syntax", "SQL_ERROR_SIGNATURE"),
            ("exception in thread", "STACK_TRACE_EXPOSED"),
            ("fatal error:", "SERVER_ERROR_SIGNATURE"),
        ):
            if marker in lowered and code not in indicators:
                indicators.append(code)
        indicators = list(dict.fromkeys(indicators))[:16]
        if not indicators:
            return [], "", None
        label = (proposal.vuln_id or "").strip().lower()
        if label in _UNDECLARED_WEAKNESS:
            tag_map = {
                "SQL_ERROR_DETECTED": "sqli",
                "SQL_ERROR_SIGNATURE": "sqli",
                "PARAM_REFLECTED_UNESCAPED": "xss",
                "DIRECTORY_LISTING_EXPOSED": "directory_listing",
                "REDIRECT_PARAM_CONTROLLABLE": "open_redirect",
                "AUTH_BYPASS_INDICATOR": "authentication_bypass",
                "OBJECT_ID_ACCESSIBLE": "idor",
                "ROBOTS_DISALLOW_PATHS": "information_disclosure",
                "STACK_TRACE_EXPOSED": "information_disclosure",
                "SERVER_ERROR_5XX": "information_disclosure",
                "SERVER_ERROR_SIGNATURE": "information_disclosure",
            }
            for item in indicators:
                if item in tag_map:
                    label = tag_map[item]
                    break
        summary = (
            f"Observed HTTP {status_code if status_code is not None else 'response'} on "
            f"{getattr(record, 'endpoint', '') or proposal.target_url} with indicator(s): "
            + ", ".join(indicators) + "."
        )
        return indicators, summary, (label if label not in _UNDECLARED_WEAKNESS else None)

    def _record_turn_provenance(self, proposal, outcome, provenance, *, occurrence_id=None) -> None:
        evidence_id = outcome.get("evidence_id")
        if not evidence_id or outcome.get("observed_http_response") is not True:
            return
        self.supervisor.record_event(
            "TURN_EVIDENCE_LINKED", proposal_id=proposal.proposal_id,
            **({"occurrence_id": occurrence_id} if occurrence_id else {}),
            evidence_id=evidence_id, target_id=self.mediator.profile.target_id, **provenance)
        if proposal.action_type not in _CANDIDATE_STAGES:
            return
        if self._candidate_signals >= MAX_CANDIDATE_SIGNALS:
            return
        records = self.evidence_repository.get_evidence_records(
            target_id=self.mediator.profile.target_id)
        by_id = {record.evidence_id: record for record in records}
        record = by_id.get(evidence_id)
        indicators, observation_summary, inferred_label = self._analyze_response_for_signal(
            proposal, outcome, record
        )
        if not indicators:
            return
        label = inferred_label or (proposal.vuln_id or "").strip().lower()
        cited = [item for item in proposal.cited_evidence_ids if item in by_id and item != evidence_id]
        try:
            classification = classify_weakness(label) if label and label not in _UNDECLARED_WEAKNESS else None
        except ValueError:
            classification = None
        known_class = classification is not None and classification.status == "known"
        mapped = map_verified_finding(label) if known_class else None
        from evidence_store.repository import sanitize_response_preview
        secrets = self.evidence_repository._secret_values()
        raw_excerpt = record.response_snippet if record is not None else str(
            outcome.get("response_preview") or ""
        )
        safe_excerpt = sanitize_response_preview(raw_excerpt, max_chars=300, secrets=secrets)
        safe_rationale = sanitize_response_preview(observation_summary, max_chars=300, secrets=secrets)
        http_status = record.status_code if record is not None else outcome.get("status_code")
        self._candidate_signals += 1
        self.supervisor.record_event(
            "CANDIDATE_SIGNAL_RECORDED",
            signal_id="signal-" + uuid4().hex[:16],
            target_id=self.mediator.profile.target_id,
            proposal_id=proposal.proposal_id,
            **({"occurrence_id": occurrence_id} if occurrence_id else {}),
            evidence_id=evidence_id,
            evidence_ids=[evidence_id, *cited[:7]],
            http_status=http_status if type(http_status) is int else None,
            response_excerpt=safe_excerpt,
            observation_indicators=indicators,
            source="post_execution_analysis",
            suggested_vuln_class=classification.identifier.upper() if known_class else "OTHER",
            suggested_severity=proposal.suggested_severity or None,
            severity_source="llm_suggested" if proposal.suggested_severity else None,
            wstg_category=mapped[0] if mapped else None,
            owasp_top10_2025=owasp_top10_2025(label) if known_class else None,
            rationale=safe_rationale,
            stage=proposal.action_type.value, **provenance)

    @property
    def lifecycle_state(self) -> str:
        state = self.supervisor.snapshot().get("state")
        if state == "PAUSED":
            return "PAUSED"
        if state == "AWAITING_APPROVAL":
            return "AWAITING_APPROVAL"
        return {
            "ready": "READY",
            "running": "RUNNING",
            "max_turns": "BUDGET_EXHAUSTED",
            "provider_complete": "COMPLETED",
            "completed": "COMPLETED",
            "failed": "FAILED",
            "interrupted": "INTERRUPTED",
            "killed": "STOPPED",
            "stopped": "STOPPED",
        }.get(self.status, "CREATED")

    def extend_step_budget(
        self, additional_steps: int = 8, *, continuation_id: Optional[str] = None
    ) -> bool:
        with self._continuation_lock:
            if type(additional_steps) is not int or additional_steps != 8:
                raise ValueError("Continuation must add exactly eight steps")
            if continuation_id is not None and (
                type(continuation_id) is not str
                or not continuation_id.strip()
                or len(continuation_id) > 128
            ):
                raise ValueError("Invalid continuation ID")
            if continuation_id is not None and continuation_id in self._continuation_ids:
                return False
            if self.status not in {"max_turns", "provider_complete", "completed"}:
                raise ValueError("Only a completed assessment can be continued")
            if self.max_turns + additional_steps > 256:
                raise ValueError("Assessment step budget cannot exceed 256")
            previous = self.max_turns
            self.supervisor.record_event(
                "BUDGET_AMENDED",
                previous_max_steps=previous,
                max_steps=previous + additional_steps,
                additional_steps=additional_steps,
                continuation_id=continuation_id,
            )
            self.supervisor.record_event("SESSION_CONTINUED", target_id=self.mediator.profile.target_id,
                                         max_steps=previous + additional_steps)
            self.max_turns += additional_steps
            if continuation_id is not None:
                self._continuation_ids.add(continuation_id)
            return True

    def has_continuation(self, continuation_id: str) -> bool:
        with self._continuation_lock:
            return continuation_id in self._continuation_ids

    def _record_activity(self, message: str, **fields: Any) -> None:
        opening = "<<<BEGIN UNTRUSTED EXTERNAL DATA>>>\n"
        closing = "\n<<<END UNTRUSTED EXTERNAL DATA>>>"

        def safe_text(value: str, max_chars: int = 1000) -> str:
            # Strip private reasoning before the HTML sanitizer discards its delimiters.
            if re.search(r"<\s*/?\s*think\b", value, re.I):
                value = re.sub(r"<\s*think\b[^>]*>.*?<\s*/\s*think\s*>", "", value,
                               flags=re.I | re.S)
                if re.search(r"<\s*/?\s*think\b", value, re.I):
                    return "Private reasoning omitted."
            bounded = sanitize_external_observation(
                value,
                max_chars=max_chars,
                secrets=self.evidence_repository._secret_values(),
            )
            return bounded[len(opening):-len(closing)]

        safe_message = safe_text(message)
        if self._provenance:
            fields.setdefault("initiator", self._provenance["initiator"])
            if self._provenance["task_id"]:
                fields.setdefault("task_id", self._provenance["task_id"])
        for key, value in fields.items():
            if isinstance(value, str):
                fields[key] = safe_text(value, max_chars=500)
        fields.setdefault("category", "assessment_progress")
        self.supervisor.record_event(
            "SESSION_ACTIVITY",
            message=safe_message,
            **fields,
        )

    def _context(self) -> tuple[List[EvidenceRecord], Dict[str, Any]]:
        profile = self.mediator.profile
        records = self.evidence_repository.get_evidence_records(
            target_id=profile.target_id
        )
        self._context_evidence_total = len(records)
        self._context_evidence_ids = [
            record.evidence_id for record in records[-64:]
            if isinstance(getattr(record, "evidence_id", None), str)
        ]
        bounded = []
        used_chars = 0
        secrets = self.evidence_repository._secret_values()
        for record in reversed(records):
            safe_snippet = _public_observation(
                record.response_snippet,
                max_chars=self.context_budget.max_snippet_chars,
                secrets=secrets,
            )
            cost = len(safe_snippet) + len(record.endpoint) + 128
            if bounded and used_chars + cost > self.context_budget.max_context_chars // 2:
                break
            if not bounded and cost > self.context_budget.max_context_chars // 2:
                safe_snippet = _public_observation(
                    record.response_snippet,
                    max_chars=max(
                        128,
                        self.context_budget.max_context_chars // 2
                        - len(record.endpoint) - 128,
                    ),
                    secrets=secrets,
                )
                cost = len(safe_snippet) + len(record.endpoint) + 128
            bounded.append(replace(record, response_snippet=safe_snippet))
            used_chars += cost
        bounded.reverse()

        diagnostics = {
            "evidence_omitted": len(bounded) < len(records),
            "snippet_truncated": any(
                "[TRUNCATED]" in record.response_snippet for record in bounded
            ),
            "memory_truncated": False,
            "rejection_history_truncated": False,
            "operator_guidance_truncated": False,
            "operator_context_truncated": False,
            "byte_budget_truncated": False,
            "prompt_truncated": False,
        }
        memory = self.evidence_repository.build_context_window(
            profile.target_id,
            max_chars=max(256, self.context_budget.max_context_chars // 3),
            supervisor_snapshot=self.supervisor.snapshot(),
            diagnostics=diagnostics,
        )
        diagnostics["original_input_units"] = sum(len(record.response_snippet) for record in records)
        diagnostics["sent_input_units"] = sum(len(record.response_snippet) for record in bounded)
        diagnostics["context_unit"] = "characters"
        self.context_diagnostics = diagnostics
        memory["_sentinelgate_budget"] = self.context_budget.to_dict()
        memory["_sentinelgate_active_target_profile"] = profile
        memory["_sentinelgate_known_evidence_ids"] = [
            record.evidence_id for record in records
            if isinstance(getattr(record, "evidence_id", None), str)
        ]
        memory["_sentinelgate_operator_focus"] = self.operator_focus
        stage_projection = self.evidence_repository.review_projection()
        memory["_sentinelgate_assessment"] = {
            "current_stage": stage_projection["current_stage"],
            "stage_history": stage_projection["stage_history"],
        }
        if self._rehydrated_evidence_ids:
            rehydrated = [
                replace(
                    record,
                    response_snippet=_public_observation(
                        record.response_snippet,
                        max_chars=self.context_budget.max_snippet_chars,
                        secrets=secrets,
                    ),
                )
                for record in records
                if record.evidence_id in self._rehydrated_evidence_ids
            ]
            if rehydrated:
                memory["_sentinelgate_rehydrated_evidence"] = rehydrated
        if self._blocked_index:
            memory["_sentinelgate_blocked_index"] = list(self._blocked_index[-12:])
        if self._exhausted_surfaces:
            memory["_sentinelgate_exhausted_surfaces"] = list(self._exhausted_surfaces[-8:])
        return bounded, memory

    def _record_llm_input(self, turn, occurrence_id, records, memory, rejections,
                          guidance, *, provider_diagnostics=None):
        secrets = self.evidence_repository._secret_values()

        def safe(value, limit=300):
            text = sanitize_response_preview(value, max_chars=limit, secrets=secrets)
            wrapped = sanitize_external_observation(text, max_chars=max(limit, 128), secrets=secrets)
            return wrapped.removeprefix("<<<BEGIN UNTRUSTED EXTERNAL DATA>>>\n").removesuffix(
                "\n<<<END UNTRUSTED EXTERNAL DATA>>>"
            )

        selected = None
        if isinstance(provider_diagnostics, dict):
            ids = provider_diagnostics.get("included_evidence_ids")
            if isinstance(ids, list):
                selected = {item for item in ids if isinstance(item, str)}
        included = [record for record in records
                    if selected is None or getattr(record, "evidence_id", None) in selected]
        included_ids = {record.evidence_id for record in included}
        if provider_diagnostics is None:
            diagnostics = self.context_diagnostics
            truncated = any(bool((diagnostics or {}).get(key)) for key in _TRUNCATION_CAUSE_KEYS)
        else:
            diagnostics, truncated = self._merged_context_diagnostics()
        diagnostics = diagnostics or {key: False for key in _TRUNCATION_CAUSE_KEYS}
        diagnostics = {
            **{key: bool(diagnostics.get(key)) for key in _TRUNCATION_CAUSE_KEYS},
            **{key: diagnostics.get(key) for key in (
                "original_input_units", "sent_input_units", "original_input_utf8_bytes",
                "sent_input_utf8_bytes", "context_unit",
            )},
            "truncated": truncated,
        }
        snapshot = {
            "turn": turn,
            "occurrence_id": occurrence_id,
            "included_evidence_ids": [safe(record.evidence_id, 100) for record in included],
            "omitted_evidence_count": max(0, self._context_evidence_total - len(included)),
            "omitted_evidence_ids": [
                safe(evidence_id, 100) for evidence_id in self._context_evidence_ids
                if evidence_id not in included_ids
            ][-32:],
            "selection_confirmed": selected is not None,
            "evidence_previews": [{
                "evidence_id": safe(record.evidence_id, 100),
                "endpoint": safe(record.endpoint),
                "status_code": record.status_code,
                "content_type": safe(record.content_type, 128),
                "snippet_preview": safe(record.response_snippet),
            } for record in included[-8:]],
            "rejection_history": [safe(item.reason) for item in rejections[-2:]],
            "operator_guidance": [safe(item) for item in _dedupe_guidance_recent(guidance)[-4:]],
            "operator_focus": safe(memory.get("_sentinelgate_operator_focus", "")),
            "operator_task": safe(
                (memory.get("_sentinelgate_operator_task") or {}).get("prompt", ""),
                max(MAX_TASK_PROMPT_CHARS + 200, 1200),
            ),
            "context_memory_summary": {
                safe(key, 100): len(value) if isinstance(value, (list, dict, tuple)) else None
                for key, value in list(memory.items())[:32] if isinstance(key, str)
            },
            "diagnostics": diagnostics,
        }
        with self.supervisor.lock:
            self.last_llm_input = snapshot
            self.llm_inputs[occurrence_id] = snapshot
            while len(self.llm_inputs) > 64:
                del self.llm_inputs[next(iter(self.llm_inputs))]

    def _merged_context_diagnostics(self) -> tuple[Optional[Dict[str, Any]], bool]:
        base = getattr(self, "context_diagnostics", None)
        provider_diag = getattr(self.llm_provider, "last_prompt_diagnostics", None)
        provider_flag = getattr(self.llm_provider, "last_prompt_truncated", False) is True
        if not isinstance(base, dict) and not isinstance(provider_diag, dict) and not provider_flag:
            return None, False
        merged: Dict[str, Any] = {key: False for key in _TRUNCATION_CAUSE_KEYS}
        if isinstance(base, dict):
            for key in _TRUNCATION_CAUSE_KEYS:
                merged[key] = bool(base.get(key, False))
            for meta_key in ("original_input_units", "sent_input_units", "original_input_utf8_bytes", "sent_input_utf8_bytes", "context_unit"):
                if meta_key in base:
                    merged[meta_key] = base[meta_key]
        if isinstance(provider_diag, dict):
            for key in _TRUNCATION_CAUSE_KEYS:
                if provider_diag.get(key):
                    merged[key] = True
            for meta_key in ("original_input_units", "sent_input_units", "original_input_utf8_bytes", "sent_input_utf8_bytes", "context_unit"):
                if meta_key in provider_diag:
                    merged[meta_key] = provider_diag[meta_key]
        merged.setdefault("context_unit", "characters")
        truncated = any(bool(merged[key]) for key in _TRUNCATION_CAUSE_KEYS)
        if provider_flag and not truncated:
            merged["prompt_truncated"] = True
            truncated = True
        return merged, truncated

    def _wait_until_resolved(self, action_id: str, *, occurrence_id: Optional[str] = None) -> Dict[str, Any]:
        while True:
            snapshot = self.supervisor.snapshot()
            if snapshot["state"] == "INTERRUPTED":
                return {"state": "INTERRUPTED", "feedback": None}
            if snapshot["state"] == "PAUSED":
                self.supervisor.wait_for_change(snapshot["revision"])
                continue
            for event in reversed(snapshot["history"]):
                matched = (
                    event.get("occurrence_id") == occurrence_id
                    if occurrence_id
                    else event.get("action_id") == action_id
                )
                if (
                    matched
                    and event.get("event")
                    in {"OUTCOME_RECONCILED", "REJECTED"}
                ):
                    decision = event.get("decision", event["event"])
                    return {
                        "state": snapshot["state"],
                        "feedback": {
                            "decision": decision,
                            "reason": event.get("reason", ""),
                            "action_id": event.get("action_id") or action_id,
                            "occurrence_id": event.get("occurrence_id") or occurrence_id,
                            "execution_result": event.get("execution_result"),
                        },
                    }
            if snapshot["state"] == "KILLED":
                return {"state": "KILLED", "feedback": snapshot.get("feedback")}
            if snapshot["state"] == "PAUSED" or any(
                (item.get("occurrence_id") == occurrence_id if occurrence_id else item["action_id"] == action_id)
                for item in snapshot["pending"]
            ):
                self.supervisor.wait_for_change(snapshot["revision"])
                continue
            return {"state": snapshot["state"], "feedback": snapshot.get("feedback")}

    def _wait_if_paused(self) -> bool:
        while True:
            snapshot = self.supervisor.snapshot()
            if snapshot["state"] in {"KILLED", "INTERRUPTED"}:
                return False
            if snapshot["state"] != "PAUSED":
                return True
            self.supervisor.wait_for_change(snapshot["revision"])

    def _export_report(self) -> Optional[Dict[str, Any]]:
        if self.report_out is None:
            return None
        prepare = getattr(self, "_prepare_report", None)
        publish = getattr(self, "_publish_report", None)
        report = (
            prepare()
            if prepare is not None
            else SupervisedAssessmentRunner._prepare_report(self)
        )
        if publish is not None:
            publish(report)
        else:
            SupervisedAssessmentRunner._publish_report(self, report)
        return report

    def _prepare_report(self) -> Dict[str, Any]:
        """Capture one immutable, revisioned report snapshot without publication I/O."""
        if self.report_out is None:
            raise ValueError("Report output is not configured")
        return copy.deepcopy(self._report_snapshot())

    def _publish_report(self, report) -> None:
        """Serialize a previously captured report snapshot."""
        if self.report_out is None:
            return
        from reporting.publication import archive_lock, publication_event
        self.publication_error = None
        try:
            persist_verified_findings_report(report, self.report_out)
        except (OSError, ValueError) as exc:
            self.publication_error = "STORAGE_ERROR" if isinstance(exc, OSError) else "INVALID_REPORT"
            try:
                revision = self.evidence_repository.get_session_accounting()["revision"]
                with archive_lock(self.report_out.parent):
                    publication_event(self.report_out.parent, "REPORT_PUBLICATION_FAILED",
                                      revision, self.publication_error)
            except (OSError, ValueError):
                self.publication_error = "RECEIPT_UNAVAILABLE"
            raise

    def _record_attempt_duration(self, started):
        from time import monotonic
        elapsed = (monotonic() - started) * 1000
        self.provider_latency_ms = round(elapsed, 2)
        self.cumulative_attempt_ms = getattr(self, "cumulative_attempt_ms", 0.0) + elapsed

    def _report_snapshot(self):
        # Review exports reuse the attribution captured when the worker finished.
        if getattr(self, "_report_attribution", None) is None:
            self._report_attribution = provider_details(
                self.llm_provider, self.context_budget, getattr(self, "provider_diagnostic", None))
        attribution = self._report_attribution
        with self.supervisor.lock, self.evidence_repository.snapshot_lock():
            self.supervisor.record_event("REPORT_GENERATION_REQUESTED",
                                         target_id=self.mediator.profile.target_id)
            self.supervisor.record_event(
                "REPORT_GENERATED", target_id=self.mediator.profile.target_id,
                assessment_state=self.lifecycle_state,
            )
            merged_diagnostics, input_truncated = self._merged_context_diagnostics()
            return build_session_report(
                self.evidence_repository, self.mediator.profile,
                self.mediator.gate_pipeline.config,
                {**attribution,
                 "context_diagnostics": merged_diagnostics,
                 "input_truncated": input_truncated,
                 "latency_ms": getattr(self, "provider_latency_ms", None),
                 "cumulative_attempt_ms": round(getattr(self, "cumulative_attempt_ms", 0.0), 2),
                 "output_contract": getattr(self, "output_contract", "UNKNOWN")},
                self.lifecycle_state,
                {"steps_completed": self.steps_completed, "max_steps": self.max_turns},
            )

    def run(self) -> Dict[str, Any]:
        from reasoning.llm_adapter import ProviderFailure

        stage = self.evidence_repository.review_projection()["current_stage"]
        if stage in {"REVIEW_AND_REPORTING", "SIGNED_OFF_AND_ARCHIVED"}:
            raise ValueError("Session is closed for execution")
        if stage == "PLANNING" and any(
                row["event"] == "SESSION_CREATED" for row in self.evidence_repository.load_session_events()):
            raise ValueError("Planning prohibits execution")
        self.provider_diagnostic = None
        self._report_attribution = None
        try:
            return self._run()
        except Exception as exc:
            self.status = "failed"
            history = self.supervisor.snapshot()["history"]
            last = history[-1] if history else {}
            reason = "INTERNAL_ERROR"
            if isinstance(exc, ProviderOutputError) or last.get("event") == "MODEL_OUTPUT_INVALID":
                reason = "INVALID_MODEL_OUTPUT"
            elif isinstance(exc, ProviderFailure) or last.get("stage") == "MODEL_ATTEMPT":
                reason = "PROVIDER_UNAVAILABLE"
            if reason != "INTERNAL_ERROR":
                self.provider_diagnostic = getattr(exc, "code", reason)
            if last.get("event") != "OPERATIONAL_ERROR":
                self.supervisor.record_event("OPERATIONAL_ERROR", stage="RUNNER",
                                             error_type=type(exc).__name__)
            self.supervisor.record_event(
                "EXECUTION_OUTCOME", status="failed", lifecycle="FAILED",
                termination_reason=reason, target_id=self.mediator.profile.target_id,
                steps_completed=self.steps_completed, max_steps=self.max_turns,
            )
            try:
                self.supervisor.finish_active_task("EXECUTION_ERROR")
            except Exception:
                pass
            raise

    def _run(self) -> Dict[str, Any]:
        turns = self.turns
        operator_guidance: List[str] = []
        secret_values = self.evidence_repository._secret_values()
        status = "max_turns"
        self.status = "running"

        if self.initial_observation is None and self._wait_if_paused():
            self._record_activity(
                "Fetching initial target observation...",
                phase="initial_observation",
            )
            seed_outcome = self.mediator.observe_initial_target()
            if seed_outcome.get("result") == "awaiting_approval":
                self._record_activity(
                    "Initial target observation queued for explicit operator approval.",
                    phase="initial_observation_queued",
                    proposal_id="initial-target-observation",
                )
                resolved = self._wait_until_resolved(
                    seed_outcome["action_id"],
                    occurrence_id=seed_outcome.get("occurrence_id"),
                )
                feedback = resolved.get("feedback") or {}
                if feedback.get("decision") in {"APPROVED", "EDIT_APPROVED"}:
                    seed_outcome = feedback.get("execution_result") or {
                        "result": "execution_failed",
                        "reason": "Approved initial observation returned no result.",
                    }
                elif feedback.get("decision") == "REJECTED":
                    self._initial_observation_declined = True
                    seed_outcome = {
                        "result": "authorization_rejected",
                        "reason": feedback.get("reason") or "Operator rejected initial observation.",
                    }
                elif resolved.get("state") in {"KILLED", "INTERRUPTED"}:
                    status = "killed"
                    seed_outcome = {
                        "result": "authorization_interrupted",
                        "reason": "Session stopped before initial observation authorization.",
                    }
                else:
                    seed_outcome = {
                        "result": "authorization_failed",
                        "reason": "Initial observation was not explicitly authorized.",
                    }
            self.initial_observation = {
                "result": seed_outcome.get("result"),
                "observed_http_response": (
                    seed_outcome.get("observed_http_response") is True
                ),
                "evidence_id": seed_outcome.get("evidence_id"),
            }
            if self.initial_observation["observed_http_response"]:
                self._record_activity(
                    "Initial target observation recorded as "
                    f"{self.initial_observation['evidence_id']}.",
                    phase="initial_observation",
                    evidence_id=self.initial_observation["evidence_id"],
                )
            else:
                self._record_activity(
                    "Initial target observation did not produce an HTTP response: "
                    + str(seed_outcome.get("reason") or
                          seed_outcome.get("result") or "unknown result"),
                    phase="initial_observation",
                )
                if status != "killed":
                    status = (
                        "stopped"
                        if seed_outcome.get("result") == "authorization_rejected"
                        else "failed"
                    )
        else:
            if self.initial_observation is None:
                status = "killed"

        last_decision = ""
        last_gate_rejection = ""
        while status == "max_turns" and self.steps_completed < self.max_turns:
            if not self._wait_if_paused():
                status = "killed"
                break
            turn_kind, task = self._next_turn()
            if turn_kind == "stop":
                status = "killed"
                break
            provenance = {
                "initiator": INITIATOR_HUMAN if task else INITIATOR_AUTONOMOUS,
                "task_id": task["task_id"] if task else None,
            }
            task_stop = None
            self._provenance = provenance
            before = self.evidence_repository.get_session_accounting()
            turn_number = self.steps_completed + 1
            if task is not None and "effective_steps" not in task:
                task["effective_steps"] = min(
                    task["max_task_steps"], self.max_turns - self.steps_completed
                )
            self.steps_completed = turn_number
            if task is not None:
                task["steps_used"] += 1
            self._record_activity(
                f"Waiting for AI proposal (Turn {turn_number})...",
                phase="waiting_for_proposal",
                turn=turn_number,
            )
            records, memory = self._context()
            if task is not None:
                memory["_sentinelgate_operator_task"] = self._task_memory(task)
            catalog = (
                sanitize_external_observation(
                    self.tool_registry.render_prompt_catalog(),
                    max_chars=4096,
                    secrets=secret_values,
                )
                if self.tool_registry is not None else ""
            )
            rejection_history = [
                replace(
                    verdict,
                    reason=_public_observation(
                        verdict.reason or "",
                        max_chars=500,
                        secrets=secret_values,
                    ),
                )
                for verdict in self.mediator.rejection_history[-8:]
            ]
            from contracts.schemas import GateVerdict
            for prev_turn in self.turns[-8:]:
                fb = (prev_turn.get("supervisor") or {}).get("feedback") or {}
                decision = fb.get("decision") or prev_turn.get("decision")
                if decision in {"REJECTED", "Human rejected"} or (
                    (prev_turn.get("outcome") or {}).get("result") == "authorization_rejected"
                ):
                    action_str = str(prev_turn.get("action") or "").strip()
                    if action_str:
                        rejection_history.append(
                            GateVerdict(
                                proposal_id=str(prev_turn.get("proposal_id") or "human-rejected"),
                                approved=False,
                                decision="DENY",
                                reason=f"HUMAN_REJECTED: {action_str}",
                            )
                        )
            auth_vault = getattr(
                self.mediator.execution_client, "auth_vault", None
            )
            available_roles = getattr(auth_vault, "available_roles", ())

            occurrence_id = uuid4().hex
            repair_used = False

            def generate(guidance):
                nonlocal repair_used
                self._record_llm_input(
                    turn_number, occurrence_id, records, memory, rejection_history, guidance
                )
                previous_diagnostics = getattr(
                    self.llm_provider, "last_prompt_diagnostics", None
                )

                def current_diagnostics():
                    diagnostics = getattr(self.llm_provider, "last_prompt_diagnostics", None)
                    return diagnostics if diagnostics is not previous_diagnostics else None

                self.supervisor.record_event(
                    "MODEL_ATTEMPT",
                    turn=turn_number,
                    target_id=self.mediator.profile.target_id,
                    occurrence_id=occurrence_id,
                    **provenance,
                )
                try:
                    from time import monotonic
                    started = monotonic()
                    self.output_contract = "UNKNOWN"
                    from sentinelgate.common import require_unlocked
                    require_unlocked()
                    result = self.llm_provider.generate_supervised_decision(
                        context_evidence=records,
                        rejection_history=rejection_history,
                        tool_catalog=catalog,
                        operator_guidance=_dedupe_guidance_recent(guidance)[-4:],
                        context_memory=memory,
                        available_roles=(
                            list(available_roles) if len(available_roles) > 1 else None
                        ),
                    )
                    if type(result) is not tuple or len(result) != 2:
                        raise ProviderOutputError("INVALID_MODEL_OUTPUT")
                    proposal_result, completion_reason = result
                    if completion_reason is not None:
                        if type(completion_reason) is not str:
                            raise ProviderOutputError("INVALID_MODEL_OUTPUT")
                        cleaned = "".join(ch if ch.isprintable() else " " for ch in completion_reason)
                        cleaned = " ".join(cleaned.split())
                        if not cleaned:
                            completion_reason = None
                        elif len(cleaned) > 300:
                            completion_reason = cleaned[:297].rstrip() + "..."
                        else:
                            completion_reason = cleaned
                    if proposal_result is not None:
                        if not isinstance(proposal_result, ActionProposal):
                            raise ProviderOutputError("INVALID_MODEL_OUTPUT")
                        try:
                            proposal_result = ActionProposal.from_external_dict(
                                proposal_result.to_external_dict()
                            )
                        except (ValueError, TypeError, AttributeError,
                                RecursionError, OverflowError):
                            raise ProviderOutputError("INVALID_MODEL_OUTPUT") from None
                        # Phase 3: Pre-gate schema validation + at most ONE targeted repair retry.
                        allowed_headers = getattr(
                            getattr(getattr(self.mediator, "gate_pipeline", None), "config", None),
                            "allowed_header_names",
                            None,
                        )
                        schema_err = validate_proposal_schema(
                            proposal_result, allowed_header_names=allowed_headers
                        )
                        if schema_err is not None:
                            repair_guidance = _dedupe_guidance_recent(
                                guidance + [f"SCHEMA REPAIR REQUIRED (1 retry): {schema_err}"]
                            )[-4:]
                            repair_result = self.llm_provider.generate_supervised_decision(
                                context_evidence=records,
                                rejection_history=rejection_history,
                                tool_catalog=catalog,
                                operator_guidance=repair_guidance,
                                context_memory=memory,
                                available_roles=(
                                    list(available_roles) if len(available_roles) > 1 else None
                                ),
                            )
                            if type(repair_result) is tuple and len(repair_result) == 2:
                                repaired_prop, repaired_reason = repair_result
                                if isinstance(repaired_prop, ActionProposal):
                                    try:
                                        proposal_result = ActionProposal.from_external_dict(
                                            repaired_prop.to_external_dict()
                                        )
                                        completion_reason = repaired_reason if isinstance(repaired_reason, str) else completion_reason
                                    except (ValueError, TypeError, AttributeError,
                                            RecursionError, OverflowError):
                                        pass
                    result = proposal_result, completion_reason
                    if current_diagnostics() is not None:
                        merged_diag, _ = self._merged_context_diagnostics()
                        if merged_diag is not None:
                            self.context_diagnostics = merged_diag
                    self._record_llm_input(
                        turn_number, occurrence_id, records, memory, rejection_history,
                        guidance, provider_diagnostics=current_diagnostics(),
                    )
                except ProviderOutputError as exc:
                    self._record_llm_input(
                        turn_number, occurrence_id, records, memory, rejection_history,
                        guidance, provider_diagnostics=current_diagnostics(),
                    )
                    self.output_contract = "INVALID"
                    self._record_attempt_duration(started)
                    err_code = getattr(exc, "code", "INVALID_MODEL_OUTPUT")
                    detail = getattr(exc, "validation_detail", None)
                    safe_detail = None
                    if isinstance(detail, str) and detail.strip():
                        safe_detail = " ".join(
                            "".join(ch if ch.isprintable() else " " for ch in detail).split()
                        )[:240]
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_INVALID",
                        turn=turn_number,
                        stage="MODEL_ATTEMPT",
                        error_type=type(exc).__name__,
                        error_code=err_code,
                        **({"validation_detail": safe_detail} if safe_detail else {}),
                        occurrence_id=occurrence_id,
                    )
                    if (not repair_used and err_code in {"INVALID_JSON", "INVALID_MODEL_OUTPUT"}
                            and not getattr(self.llm_provider, "handles_validation_retries", False)):
                        repair_used = True
                        self._record_activity(
                            f"Model output failed validation ({err_code}); retrying once with stricter JSON schema reminder.",
                            phase="model_output_retry",
                            turn=turn_number,
                        )
                        schema_hint = (
                            f"Previous response failed schema validation ({err_code}). "
                            "Return ONLY one valid JSON object matching the exact schema; "
                            "set vuln_class='NONE' when specifying a custom or taxonomy vuln_id."
                        )
                        return generate(list(guidance) + [schema_hint])
                    raise
                except Exception as exc:
                    self._record_llm_input(
                        turn_number, occurrence_id, records, memory, rejection_history,
                        guidance, provider_diagnostics=current_diagnostics(),
                    )
                    self._record_attempt_duration(started)
                    self.supervisor.record_event(
                        "OPERATIONAL_ERROR",
                        turn=turn_number,
                        stage="MODEL_ATTEMPT",
                        error_type=type(exc).__name__,
                    )
                    raise
                self._record_attempt_duration(started)
                self.output_contract = "INVALID"
                proposal_result = result[0]
                if proposal_result is None:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_EMPTY",
                        turn=turn_number,
                        occurrence_id=occurrence_id,
                        completion_reason_length=(
                            len(result[1]) if isinstance(result, tuple)
                            and len(result) > 1 and isinstance(result[1], str)
                            else 0
                        ),
                        **provenance,
                    )
                else:
                    self.supervisor.record_event(
                        "MODEL_OUTPUT_VALID",
                        turn=turn_number,
                        proposal_id=proposal_result.proposal_id,
                        occurrence_id=occurrence_id,
                        **provenance,
                    )
                self.output_contract = "VALID"
                return result

            report_step = task is not None and (
                task["steps_used"] >= task["effective_steps"]
                or task.get("force_report") is True
            )
            try:
                proposal, completion_reason = generate(operator_guidance)
            except (ProviderFailure, CircuitBreakerOpenError, TimeoutError, ConnectionError) as exc:
                err_code = getattr(exc, "code", type(exc).__name__)
                err_label = (
                    "Provider error · HTTP 429"
                    if err_code == "PROVIDER_RATE_LIMIT"
                    else f"Provider error · {err_code}"
                )
                self.turns.append({
                    "turn": turn_number,
                    "result": err_label,
                    "outcome": {"result": "provider_error", "reason": err_label},
                })
                if task is None:
                    raise
                if report_step:
                    proposal, completion_reason = self._fallback_task_response(task), None
                else:
                    self.supervisor.finish_active_task("EXECUTION_ERROR")
                    continue
            except Exception:
                if task is None:
                    raise
                # A failed model call ends only the operator task; the session stays usable.
                self.supervisor.finish_active_task("EXECUTION_ERROR")
                continue
            if report_step:
                known_ids = {
                    record.evidence_id for record in
                    self.evidence_repository.get_evidence_records(
                        target_id=self.mediator.profile.target_id
                    )
                }
                if (
                    proposal is None or proposal.action_type != ActionType.RESPOND
                    or not proposal.summary
                    or not set(proposal.cited_evidence_ids).issubset(known_ids)
                    or (known_ids and not proposal.cited_evidence_ids)
                    or re.search(
                        r"\bno\s+(?:(?:known|security|other)\s+)*(?:vulnerabilities|issues|findings)\b",
                        proposal.summary, re.I,
                    )
                ):
                    proposal = self._fallback_task_response(task)
            elif task is not None and proposal is None:
                proposal = self._fallback_task_response(task)
            if proposal is None:
                observation_count = len(
                    self.evidence_repository.get_evidence_records(
                        target_id=self.mediator.profile.target_id
                    )
                )
                finish_reason = (
                    completion_reason.strip()
                    if isinstance(completion_reason, str)
                    and completion_reason.strip()
                    else "the planner returned no proposal and supplied no "
                         "completion rationale."
                )
                last_decision = "FINISH — " + finish_reason
                retry_finish = (
                    task is None
                    and turn_number == 1
                    and observation_count < 2
                    and self.max_turns >= 1
                )
                if retry_finish:
                    self._record_activity(
                        "AI rationale / decision: " + last_decision,
                        category="ai_decision",
                        turn=turn_number,
                        decision="FINISH",
                        occurrence_id=occurrence_id,
                    )
                    profile = self.mediator.profile
                    observed = records[-1].endpoint if records else (
                        profile.base_url
                    )
                    retry_guidance = (
                        "Turn 1 FINISH is premature: fewer than two observations "
                        "are available. Propose one concrete passive RECON GET "
                        f"against this observed endpoint on the active target: {observed}. "
                        "Use no payload and do not change target state before finishing."
                    )
                    self._record_activity(
                        "Re-prompting Turn 1 to request a concrete passive RECON GET "
                        "before FINISH.",
                        phase="turn_one_finish_retry",
                        turn=turn_number,
                    )
                    proposal, completion_reason = generate(
                        operator_guidance + [retry_guidance]
                    )
                if proposal is None:
                    if retry_finish:
                        finish_reason = (
                            completion_reason.strip()
                            if isinstance(completion_reason, str)
                            and completion_reason.strip()
                            else "the planner returned no proposal after the "
                                 "Turn 1 passive-RECON retry."
                        )
                        last_decision = "FINISH — " + finish_reason
                    self._record_activity(
                        "AI rationale / decision: " + last_decision,
                        category="ai_decision",
                        turn=turn_number,
                        decision="FINISH",
                        occurrence_id=occurrence_id,
                    )
                    if task is not None:
                        self.supervisor.finish_active_task("TASK_COMPLETE")
                        continue
                    status = "provider_complete"
                    break
            if not isinstance(proposal, ActionProposal):
                raise TypeError("Provider must return an ActionProposal or None")
            if proposal.target_id in {None, "", "provider-transport"}:
                normalized = proposal.to_dict()
                normalized["target_id"] = self.mediator.profile.target_id
                proposal = ActionProposal.from_external_dict(normalized)

            # Enforce strictly monotonic proposal_id allocation for emitted proposals
            # (including proposals later rejected by policy filters) so IDs like prop-003
            # are never reused across distinct occurrences.
            incoming_pid = proposal.proposal_id or ""
            if (
                incoming_pid != "initial-target-observation"
                and (
                    not incoming_pid
                    or bool(re.fullmatch(r"prop-\d+", incoming_pid))
                    or incoming_pid in self._seen_proposal_ids
                )
            ):
                allocated_pid = self.evidence_repository.next_proposal_id()
                while allocated_pid in self._seen_proposal_ids:
                    allocated_pid = self.evidence_repository.next_proposal_id()
                rebuilt = proposal.to_dict()
                rebuilt["proposal_id"] = allocated_pid
                proposal = ActionProposal.from_external_dict(rebuilt)
            self._seen_proposal_ids.add(proposal.proposal_id)

            if proposal.action_type == ActionType.RESPOND:
                response_outcome = self.mediator.process_proposal(proposal, occurrence_id=occurrence_id)
                safe_summary = str(response_outcome.get("summary") or proposal.summary or "")
                validated_refs = list(response_outcome.get("evidence_refs") or [])
                last_decision = "RESPOND — " + (safe_summary[:240] or "Completed non-HTTP response.")
                self._record_activity(
                    "AI response: " + safe_summary,
                    category="ai_response",
                    turn=turn_number,
                    decision="RESPOND",
                    action_type="RESPOND",
                    proposal_id=proposal.proposal_id,
                    occurrence_id=occurrence_id,
                    summary=safe_summary,
                    evidence_refs=validated_refs,
                )
                turn = {
                    "turn": turn_number,
                    "proposal_id": proposal.proposal_id,
                    "occurrence_id": occurrence_id,
                    "action_type": "RESPOND",
                    "auth_role": proposal.auth_role,
                    "action": "RESPOND",
                    "summary": safe_summary,
                    "evidence_refs": validated_refs,
                    "outcome": response_outcome,
                    **provenance,
                }
                turns.append(turn)
                if response_outcome.get("result") in {"session_killed", "session_paused"}:
                    if response_outcome["result"] == "session_killed":
                        status = "killed"
                        break
                    self.supervisor.finish_active_task("OPERATOR_PAUSED")
                    continue
                if response_outcome.get("result") == "rejected":
                    task_stop = "BLOCKED"
                    guidance = _public_observation(
                        response_outcome.get("reason", ""), max_chars=500, secrets=secret_values
                    )
                    if guidance:
                        operator_guidance.append(guidance)
                    if task is not None and task["steps_used"] >= task["effective_steps"]:
                        self.supervisor.finish_active_task(task_stop)
                    continue
                if task is not None:
                    self.supervisor.finish_active_task(
                        task.get("termination_reason_after_report", "COMPLETED")
                    )
                    continue
                status = "provider_complete"
                break

            rationale = proposal.reasoning_note.strip() or (
                "The model proposed an action without a rationale."
            )
            last_decision = (
                f"{proposal.action_type.value} {proposal.http_method} proposal: "
                f"{rationale}"
            )
            self._record_activity(
                "AI rationale / decision: " + last_decision,
                category="ai_decision",
                turn=turn_number,
                decision=proposal.action_type.value,
                proposal_id=proposal.proposal_id,
                occurrence_id=occurrence_id,
            )
            outcome = self.mediator.process_stage_escalation(proposal, occurrence_id=occurrence_id)
            turn = {
                "turn": turn_number,
                "proposal_id": proposal.proposal_id,
                "occurrence_id": occurrence_id,
                "action_type": proposal.action_type.value,
                "auth_role": proposal.auth_role,
                "action": f"{proposal.http_method} {proposal.target_url}"[:300],
                "reasoning_note": sanitize_response_preview(
                    proposal.reasoning_note, max_chars=500, secrets=secret_values
                ),
                "outcome": outcome,
                **provenance,
            }
            turns.append(turn)

            if outcome.get("result") == "awaiting_approval":
                self._record_activity(
                    "Queued proposal for human approval.",
                    phase="proposal_queued",
                    turn=turn_number,
                    proposal_id=proposal.proposal_id,
                    occurrence_id=occurrence_id,
                )
                resolved = self._wait_until_resolved(
                    outcome["action_id"], occurrence_id=occurrence_id
                )
                turn["supervisor"] = resolved
                if resolved["state"] in {"KILLED", "INTERRUPTED"}:
                    status = "killed"
                    break
                feedback = resolved.get("feedback") or {}
                if (
                    feedback.get("decision") in {"APPROVED", "EDIT_APPROVED"}
                    and isinstance(feedback.get("execution_result"), dict)
                ):
                    turn["outcome"] = feedback["execution_result"]
                if feedback.get("decision") == "REJECTED":
                    task_stop = "DENIED"
                    guidance = _public_observation(
                        feedback.get("reason", ""),
                        max_chars=500,
                        secrets=secret_values,
                    )
                    if guidance:
                        operator_guidance.append(guidance)
                if feedback.get("decision") == "KILLED":
                    status = "killed"
                    break
            elif outcome.get("result") in {"session_killed", "session_paused"}:
                if outcome["result"] == "session_killed":
                    status = "killed"
                    break
                self.supervisor.finish_active_task("OPERATOR_PAUSED")
                continue
            elif outcome.get("result") == "rejected":
                verdict = outcome.get("verdict") or {}
                traces = verdict.get("filter_traces") or []
                failed_trace = next(
                    (
                        trace for trace in traces
                        if isinstance(trace, dict)
                        and trace.get("passed") is False
                    ),
                    {},
                )
                filter_name = (
                    verdict.get("failed_stage")
                    or failed_trace.get("filter_name")
                    or outcome.get("failed_stage")
                    or "UnknownFilter"
                )
                reason = (
                    verdict.get("reason")
                    or failed_trace.get("detail")
                    or outcome.get("reason")
                    or "No gate reason supplied."
                )
                self._record_activity(
                    "Deterministic gate blocked proposal "
                    f"({filter_name}: {reason})",
                    phase="gate_rejection",
                    turn=turn_number,
                    proposal_id=proposal.proposal_id,
                    occurrence_id=occurrence_id,
                    filter_name=filter_name,
                    reason=reason,
                )
                last_gate_rejection = f"{filter_name}: {reason}"
                # Phase 4/4b: Track consecutive blocks, rehydrate omitted ev-* IDs, and trip loop breaker.
                exhausted = self.record_gate_block_for_loop_breaker(
                    proposal, filter_name, reason
                )
                if exhausted:
                    operator_guidance.append(
                        "LOOP BREAKER: Surface exhausted after repeated blocks. "
                        "Pivot to an unvisited endpoint or emit RESPOND with recorded evidence."
                    )
                task_stop = (
                    "OUT_OF_SCOPE" if filter_name == "NetworkScopeBoundaryFilter" else "BLOCKED"
                )
                guidance = _public_observation(
                    outcome.get("reason", ""),
                    max_chars=500,
                    secrets=secret_values,
                )
                if guidance:
                    operator_guidance.append(guidance)
            else:
                guidance = _public_observation(
                    outcome.get("reason", ""),
                    max_chars=500,
                    secrets=secret_values,
                )
                if guidance:
                    operator_guidance.append(guidance)

            self._record_turn_provenance(
                proposal, turn["outcome"], provenance, occurrence_id=occurrence_id
            )
            if task is not None:
                final = turn["outcome"]
                if task_stop is None and final.get("result") == "execution_failed":
                    task_stop = "EXECUTION_ERROR"
                if task_stop is None and self.supervisor.state == "PAUSED":
                    task_stop = "OPERATOR_PAUSED"
                if task_stop is None and task["steps_used"] >= task["max_task_steps"]:
                    task_stop = "MAX_TASK_STEPS"
                if task_stop is None and self.steps_completed >= self.max_turns:
                    task_stop = "SESSION_MAX_STEPS"
                if task_stop is not None:
                    if task_stop == "BLOCKED" and task["steps_used"] < task["effective_steps"]:
                        # Single policy/gate/duplicate blocks are turn feedback, not task termination.
                        pass
                    elif task_stop in {"DENIED", "OUT_OF_SCOPE"}:
                        if task["steps_used"] < task["effective_steps"]:
                            task["force_report"] = True
                            task["termination_reason_after_report"] = task_stop
                        else:
                            self.supervisor.finish_active_task(task_stop)
                    else:
                        self.supervisor.finish_active_task(task_stop)

            suspension = self.monitor.observe(before, self.evidence_repository.get_session_accounting())
            if suspension and self.steps_completed < self.max_turns:
                with self.supervisor.lock:
                    if self.supervisor.state == "RUNNING":
                        self.supervisor.record_event("PROGRESS_SUSPENDED", **suspension)
                        self.supervisor.decide("", "pause", self.supervisor.revision,
                                               reason=suspension["reason"])
                if not self._wait_if_paused():
                    status = "killed"
                    break
                self.monitor.unsuccessful = self.monitor.policy_streak = 0

        if self.supervisor.active_task is not None:
            self.supervisor.finish_active_task(
                "OPERATOR_STOPPED" if status in {"killed", "stopped", "interrupted"}
                else "SESSION_MAX_STEPS")
        self._provenance = None
        if self.supervisor.snapshot()["state"] == "INTERRUPTED":
            status = "interrupted"
        self.status = status
        counters = self.evidence_repository.get_session_accounting()
        approved_steps = counters["human_approvals"] + counters["edited_approvals"]
        approved_summary = (
            f"{approved_steps} approved "
            f"{'step' if approved_steps == 1 else 'steps'}"
        )
        completion = f"Assessment ended with {approved_summary} (status: {status})."
        if approved_steps == 0:
            completion += (
                " No human approvals were recorded. Check the separate observation count."
            )
            if last_gate_rejection:
                completion += " Last gate rejection: " + last_gate_rejection + "."
            completion += " Last AI decision: " + (
                last_decision or "No proposal reached human approval."
            )
        diagnostic = getattr(self, "provider_diagnostic", None)
        stop_reason = {
            "max_turns": "BUDGET_EXHAUSTED", "killed": "OPERATOR_STOPPED",
            "stopped": (
                "INITIAL_OBSERVATION_DECLINED"
                if self._initial_observation_declined
                else "OPERATOR_STOPPED"
            ),
            "interrupted": "INTERRUPTED",
            "provider_complete": "INCOMPLETE_REVIEW", "completed": "COMPLETED_REVIEW",
            "failed": (
                "POLICY_RESTRICTION"
                if (self.initial_observation or {}).get("result") == "rejected"
                else "INTERNAL_ERROR"
            ),
        }.get(status)
        if diagnostic == "CONTEXT_CAPACITY_EXCEEDED":
            stop_reason = "INVALID_CONFIG"
        elif diagnostic == "PROVIDER_TIMEOUT":
            stop_reason = "PROVIDER_TIMEOUT"
        elif (
            any(
                row.get("event") == "PROGRESS_SUSPENDED"
                for row in self.supervisor.snapshot()["history"]
            )
            and status in {"killed", "stopped"}
        ):
            stop_reason = "NO_PROGRESS"
        self.supervisor.record_event(
            "EXECUTION_OUTCOME",
            status=status, lifecycle=self.lifecycle_state,
            termination_reason=stop_reason,
            steps_completed=self.steps_completed, max_steps=self.max_turns,
            target_id=self.mediator.profile.target_id,
        )
        if status in {"killed", "stopped", "failed", "interrupted"}:
            self.supervisor.record_event(
                "TERMINATED",
                status="TERMINATED",
                target_id=self.mediator.profile.target_id,
            )
        self._record_activity(
            completion,
            phase="assessment_completed",
            status=status,
            approved_steps=approved_steps,
            last_decision=last_decision,
        )
        try:
            report = self._export_report()
        except (OSError, ValueError):
            if not getattr(self, "publication_error", None):
                raise
            report = None
        result = {
            "status": status,
            "turns": turns,
            "initial_observation": self.initial_observation,
        }
        if self.report_out is not None:
            result["report"] = report
            result["report_path"] = str(self.report_out)
            result["report_history_path"] = str(
                self.report_out.parent / (self.report_out.stem + "_history")
            )
        return result
