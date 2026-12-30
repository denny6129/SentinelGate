import json
from types import SimpleNamespace

import pytest

from contracts.schemas import TargetProfile
from reasoning.llm_adapter import (
    OpenAICompatibleLLMAdapter,
    ProviderOutputError,
    _supervised_data_to_proposal,
    portable_proposal_schema,
)
from reporting.assessment_report import _report_diagnostics


def _profile():
    return TargetProfile(
        target_id="target-1",
        base_url="http://127.0.0.1:8080",
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        allowed_ports=[8080],
        allowed_methods=["GET", "POST"],
    )


def _blank_schema_payload():
    return {key: None for key in portable_proposal_schema()["properties"]}


def test_complete_payload_with_companion_fields_and_long_reason():
    data = _blank_schema_payload()
    long_reason = "Assessment finished.\n" + ("All authorized checks completed cleanly. " * 15)
    assert len(long_reason) > 300
    data.update({
        "outcome": "COMPLETE",
        "reason": long_reason,
        "reasoning_note": "No further in-scope actions needed.",
        "summary": "Completed passive and active checks.",
        "execution_type": "RESPOND",
        "cited_evidence_ids": [],
    })
    proposal, reason = _supervised_data_to_proposal(data, _profile())
    assert proposal is None
    assert reason is not None
    assert 1 <= len(reason) <= 300
    assert reason.isprintable()
    assert "\n" not in reason
    assert reason.endswith("...")


@pytest.mark.parametrize("field,value", [
    ("target_url", "http://127.0.0.1:8080/admin"),
    ("action_type", "ENUMERATION"),
    ("payload", "id=1"),
])
def test_complete_payload_rejects_conflicting_action_fields(field, value):
    data = _blank_schema_payload()
    data.update({
        "outcome": "COMPLETE",
        "reason": "done",
        field: value,
    })
    with pytest.raises(ValueError) as exc_info:
        _supervised_data_to_proposal(data, _profile())
    message = str(exc_info.value)
    assert field in message
    assert '"PROPOSE"' in message
    assert "null" in message


def test_portable_proposal_schema_outcome_enum_and_order():
    schema = portable_proposal_schema()
    assert schema["additionalProperties"] is False
    props = schema["properties"]
    assert schema["required"] == list(props)
    assert "$ref" not in json.dumps(schema)
    outcome_spec = props["outcome"]
    assert outcome_spec["enum"] == ["PROPOSE", "COMPLETE", None]
    assert outcome_spec["enum"].index("PROPOSE") < outcome_spec["enum"].index("COMPLETE")
    keys = list(props)
    assert keys.index("outcome") > keys.index("action_type")
    assert keys.index("outcome") > keys.index("target_url")


def test_propose_outcome_with_valid_action_parses_normally():
    data = _blank_schema_payload()
    data.update({
        "outcome": "PROPOSE",
        "proposal_id": "prop-1",
        "target_id": "target-1",
        "action_type": "RECON",
        "vuln_class": "NONE",
        "target_url": "http://127.0.0.1:8080/robots.txt",
        "http_method": "GET",
    })
    proposal, reason = _supervised_data_to_proposal(data, _profile())
    assert proposal is not None
    assert reason is None
    assert proposal.target_url == "http://127.0.0.1:8080/robots.txt"


def _response(content="", reasoning_content="", finish_reason="length", model="qwen3.5-9b"):
    msg = SimpleNamespace(
        role="assistant",
        content=content,
        reasoning_content=reasoning_content,
        tool_calls=None,
        function_call=None,
        audio=None,
        refusal=None,
    )
    choice = SimpleNamespace(message=msg, finish_reason=finish_reason)
    return SimpleNamespace(model=model, choices=[choice])


class _Fake400Error(Exception):
    status_code = 400


def test_reasoning_exhausted_retries_and_drops_chat_template_kwargs_on_400():
    calls = []

    class FakeCompletions:
        def create(self, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                return _response(content="", reasoning_content="thinking...", finish_reason="length")
            if len(calls) == 2:
                assert kwargs.get("chat_template_kwargs") == {"enable_thinking": False}
                raise _Fake400Error("Unknown field: chat_template_kwargs")
            assert "chat_template_kwargs" not in kwargs
            payload = _blank_schema_payload()
            payload.update({"outcome": "COMPLETE", "reason": "ok"})
            return _response(content=json.dumps(payload), reasoning_content="", finish_reason="stop")

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))
    adapter = OpenAICompatibleLLMAdapter.__new__(OpenAICompatibleLLMAdapter)
    adapter.client = fake_client
    adapter.model = "qwen3.5-9b"
    adapter.base_url = "http://127.0.0.1:8080/v1"
    adapter.json_mode = True
    adapter.max_output_tokens = 1024
    adapter.context_capacity = 32768
    adapter.api_key = "not-required"
    adapter.api_key_is_placeholder = True

    proposal, identity, reason = adapter._request_supervised_proposal(
        [{"role": "user", "content": "hi"}],
        _profile(),
    )
    assert proposal is None
    assert reason == "ok"
    assert len(calls) == 3
    assert identity["requested_model"] == "qwen3.5-9b"


def test_reasoning_exhausted_raises_distinct_code():
    class FakeCompletions:
        def create(self, **kwargs):
            return _response(content="", reasoning_content="still thinking", finish_reason="length")

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))
    adapter = OpenAICompatibleLLMAdapter.__new__(OpenAICompatibleLLMAdapter)
    adapter.client = fake_client
    adapter.model = "qwen3.5-9b"
    adapter.base_url = "http://127.0.0.1:8080/v1"
    adapter.json_mode = False
    adapter.max_output_tokens = 1024
    adapter.context_capacity = 32768
    adapter.api_key = "not-required"
    adapter.api_key_is_placeholder = True

    with pytest.raises(ProviderOutputError) as exc_info:
        adapter._request_supervised_proposal(
            [{"role": "user", "content": "hi"}],
            _profile(),
        )
    assert exc_info.value.code == "REASONING_EXHAUSTED"


def test_diagnostics_preserves_sanitized_error_code_and_detail():
    snapshot = {
        "event_timeline": [
            {
                "event": "MODEL_OUTPUT_INVALID",
                "turn": 1,
                "error_code": "REASONING_EXHAUSTED",
                "error_type": "ProviderOutputError",
                "validation_detail": "empty content with non-empty reasoning_content",
            }
        ]
    }
    diag = _report_diagnostics(snapshot)
    errors = diag["operational_and_model_errors"]
    assert len(errors) == 1
    assert errors[0]["error_code"] == "REASONING_EXHAUSTED"
    assert errors[0]["error_type"] == "ProviderOutputError"
    assert errors[0]["validation_detail"] == "empty content with non-empty reasoning_content"


def test_complete_payload_allows_valid_cited_evidence_ids():
    data = _blank_schema_payload()
    long_reason = "Assessment finished.\n" + ("All authorized checks completed cleanly. " * 15)
    assert len(long_reason) > 300
    data.update({
        "outcome": "COMPLETE",
        "reason": long_reason,
        "reasoning_note": "Evidence ev-001 recorded; no further in-scope actions needed.",
        "summary": "Completed checks with ev-001.",
        "execution_type": "RESPOND",
        "cited_evidence_ids": ["ev-001"],
    })
    proposal, reason = _supervised_data_to_proposal(data, _profile())
    assert proposal is None
    assert reason is not None
    assert 1 <= len(reason) <= 300
    assert reason.isprintable()
    assert "\n" not in reason
    assert reason.endswith("...")


@pytest.mark.parametrize("bad_cited", [
    [123],
    [""],
    ["   "],
    "ev-001",
])
def test_complete_payload_rejects_malformed_cited_evidence_ids(bad_cited):
    data = _blank_schema_payload()
    data.update({
        "outcome": "COMPLETE",
        "reason": "done",
        "cited_evidence_ids": bad_cited,
    })
    with pytest.raises(ValueError) as exc_info:
        _supervised_data_to_proposal(data, _profile())
    assert "cited_evidence_ids" in str(exc_info.value)


@pytest.mark.parametrize("reason_value", ["", "   ", "Reading /robots.txt to check disallowed paths."])
def test_propose_full_strict_schema_payload_accepts_reason_and_empty_strings(reason_value):
    data = _blank_schema_payload()
    data.update({
        "outcome": "PROPOSE",
        "action_type": "RECON",
        "target_url": "http://127.0.0.1:3000/robots.txt",
        "http_method": "GET",
        "reason": reason_value,
        "cited_evidence_ids": [],
        "tool_manifest": "",
        "tool_arguments": "",
        "proxy_action": "",
        "script": "",
        "script_language": "",
    })
    proposal, reason = _supervised_data_to_proposal(data, _profile())
    assert proposal is not None
    assert reason is None
    assert proposal.target_url == "http://127.0.0.1:3000/robots.txt"
    assert proposal.http_method == "GET"


def test_propose_rejects_unknown_field_with_name():
    data = _blank_schema_payload()
    data.update({
        "outcome": "PROPOSE",
        "action_type": "RECON",
        "target_url": "http://127.0.0.1:3000/robots.txt",
        "http_method": "GET",
        "bogus_field": "x",
    })
    with pytest.raises(ValueError) as exc_info:
        _supervised_data_to_proposal(data, _profile())
    assert "bogus_field" in str(exc_info.value)


@pytest.mark.parametrize("outcome_value", ["PROPOSE", None])
def test_propose_active_post_full_strict_schema(outcome_value):
    profile = TargetProfile(
        target_id="target-1",
        base_url="http://127.0.0.1:3000",
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        allowed_ports=[3000],
        allowed_methods=["GET", "POST"],
    )
    data = _blank_schema_payload()
    data.update({
        "outcome": outcome_value,
        "proposal_id": "prop-post-1",
        "target_id": "target-1",
        "action_type": "ENUMERATION",
        "vuln_class": "NONE",
        "target_url": "http://127.0.0.1:3000/rest/user/login",
        "http_method": "POST",
        "parameter": "email",
        "payload": '{"email":"a@b.c","password":"test"}',
        "param_location": "json_body",
        "auth_role": "anonymous",
        "cited_evidence_ids": ["ev-001"],
        "reasoning_note": "Testing login endpoint schema.",
        "reason": "",
    })
    proposal, reason = _supervised_data_to_proposal(data, profile)
    assert proposal is not None
    assert reason is None
    assert proposal.http_method == "POST"
    assert proposal.target_url == "http://127.0.0.1:3000/rest/user/login"
    assert proposal.auth_role == "anonymous"
    assert proposal.cited_evidence_ids == ["ev-001"]


def _make_scope_runner(base_url="http://127.0.0.1:3000"):
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner

    profile = TargetProfile(
        target_id="target-1",
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        allowed_ports=[3000],
        allowed_methods=["GET", "POST"],
    )
    runner = SupervisedAssessmentRunner.__new__(SupervisedAssessmentRunner)
    runner.supervisor = SimpleNamespace(driver_mode="human_driven")
    runner.mediator = SimpleNamespace(profile=profile)
    runner.evidence_repository = SimpleNamespace(
        get_evidence_records=lambda target_id=None: [],
        _secret_values=lambda: [],
    )
    runner.steps_completed = 0
    runner.max_turns = 10
    return runner


def test_operator_task_scope_guard_allows_trailing_punctuation_and_relative_paths():
    runner = _make_scope_runner()
    prompt = (
        "Perform a read-only reconnaissance assessment strictly scoped to "
        "http://127.0.0.1:3000. Check /robots.txt, /admin/login.php, config.json, "
        "e.g. index.html, i.e. standard discovery paths."
    )
    task = runner.build_operator_task(prompt=prompt)
    assert task["prompt"] == prompt


@pytest.mark.parametrize("bad_url", [
    "http://192.0.2.10/admin",
    "http://127.0.0.1:3001",
    "https://admin.example.com/status",
    "https://evil.example",
])
def test_operator_task_scope_guard_blocks_out_of_scope_urls(bad_url):
    from sentinelgate.autonomous_runner import OperatorTaskError

    runner = _make_scope_runner()
    with pytest.raises(OperatorTaskError) as exc_info:
        runner.build_operator_task(prompt=f"Inspect {bad_url}.")
    assert exc_info.value.code == "OUT_OF_SCOPE"


def test_propose_with_non_empty_reasoning_note_summary_execution_type():
    data = _blank_schema_payload()
    data.update({
        "outcome": "PROPOSE",
        "action_type": "RECON",
        "target_url": "http://127.0.0.1:8080/ftp",
        "http_method": "GET",
        "reasoning_note": "Exploring /ftp discovered in robots.txt.",
        "summary": "Check /ftp directory listing.",
        "execution_type": "HTTP",
    })
    proposal, reason = _supervised_data_to_proposal(data, _profile())
    assert proposal is not None
    assert reason is None
    assert proposal.target_url == "http://127.0.0.1:8080/ftp"


def test_compact_system_prompt_includes_autonomous_exploration_guidance():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    for prompt in (
        ReasoningPromptBuilder.build_supervised_system_prompt(_profile(), capacity=4096),
        ReasoningPromptBuilder.build_supervised_system_prompt(_profile(), capacity=4096, output_tokens=1024),
    ):
        assert "RECON" in prompt
        assert "VERIFICATION" in prompt
        assert "headers empty {}" in prompt
        assert "protected transport/routing headers" in prompt


def test_operator_task_prompt_omits_final_step_when_remaining_http_steps_positive():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    memory = {
        "_sentinelgate_active_target_profile": _profile(),
        "_sentinelgate_operator_task": {
            "prompt": "Check /robots.txt",
            "step": 0,
            "effective_steps": 1,
            "remaining_http_steps": 1,
            "report_requested": False,
            "report_step": True,
        },
    }
    diagnostics = {}
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        context_memory=memory,
        diagnostics=diagnostics,
    )
    assert "reserved final step" not in prompt
    assert "remaining HTTP steps: 1" in prompt


def test_operator_task_prompt_includes_final_step_when_no_remaining_http_steps():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    memory = {
        "_sentinelgate_active_target_profile": _profile(),
        "_sentinelgate_operator_task": {
            "prompt": "Check /robots.txt",
            "step": 1,
            "effective_steps": 1,
            "remaining_http_steps": 0,
            "report_requested": False,
            "report_step": True,
        },
    }
    diagnostics = {}
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        context_memory=memory,
        diagnostics=diagnostics,
    )
    assert "reserved final step" in prompt


def test_conflicting_weakness_error_names_both_disagreeing_values():
    from contracts.schemas import ProposalInputError

    data = _blank_schema_payload()
    data.update({
        "outcome": "PROPOSE",
        "proposal_id": "prop-conflict",
        "target_id": "target-1",
        "action_type": "EXPLOIT",
        "vuln_class": "auth_bypass",
        "vuln_id": "cwe-89",
        "target_url": "http://127.0.0.1:8080/rest/user/login",
        "http_method": "POST",
        "payload": '{"email": "test@example.com", "password": "test"}',
    })
    with pytest.raises(ProposalInputError) as exc_info:
        _supervised_data_to_proposal(data, _profile())
    assert exc_info.value.code == "CONFLICTING_WEAKNESS"
    assert exc_info.value.field == "vuln_id"
    assert "auth_bypass" in str(exc_info.value)
    assert "cwe-89" in str(exc_info.value)


def test_operator_task_preview_not_truncated_under_budget():
    from pathlib import Path

    source = Path("sentinelgate/autonomous_runner.py").read_text(encoding="utf-8")
    assert 'max(MAX_TASK_PROMPT_CHARS + 200, 1200)' in source
    assert "MAX_TASK_PROMPT_CHARS = 4000" in source


def test_supervised_html_terminal_unlock_and_severity_ui():
    from pathlib import Path

    html = Path("sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "function isTerminalSession(rs,qs)" in html
    assert "const terminal=isTerminalSession(runState,queueState);" in html
    assert "const terminal=isTerminalSession(runState,snapshot);" in html
    assert "review.disabled=busy||promoted||dismissed;" in html
    assert "after the session ends" not in html
    assert ".badge.sev-critical{background:#dc2626" in html
    assert ".badge.sev-high{background:#ea580c" in html
    assert ".badge.sev-medium{background:#f59e0b" in html
    assert 'id="confirmed-section"' in html
    assert 'id="severity-toast"' in html
    assert 'aria-live="polite"' in html


def test_compute_exploit_verdict_401_to_500_is_potential_medium_unverified():
    from sentinelgate.autonomous_runner import compute_exploit_verdict

    base = SimpleNamespace(evidence_id="ev-003", status_code=401, response_snippet="Unauthorized", response_size=26)
    probe = SimpleNamespace(evidence_id="ev-004", status_code=500, response_snippet="Internal Server Error", response_size=1449)
    verdict = compute_exploit_verdict(base, probe, vuln_class="sqli")
    assert verdict["verdict"] == "POTENTIAL_VULNERABILITY"
    assert verdict["suggested_severity"] == "MEDIUM"
    assert verdict["verified"] is False
    assert verdict["baseline_evidence_id"] == "ev-003"
    assert verdict["probe_evidence_id"] == "ev-004"


def test_compute_exploit_verdict_401_to_401_is_no_signal_none():
    from sentinelgate.autonomous_runner import compute_exploit_verdict

    base = SimpleNamespace(evidence_id="ev-003", status_code=401, response_snippet="Unauthorized", response_size=26)
    probe = SimpleNamespace(evidence_id="ev-005", status_code=401, response_snippet="Unauthorized", response_size=26)
    verdict = compute_exploit_verdict(base, probe, vuln_class="sqli")
    assert verdict["verdict"] == "NO_SIGNAL"
    assert verdict["suggested_severity"] == "NONE"
    assert verdict["verified"] is False


def test_verify_route_records_confirmed_severity_and_allows_active_session():
    from pathlib import Path

    source = Path("sentinelgate/supervised_workspace.py").read_text(encoding="utf-8")
    verify_block = source.split('def verify_supervisor_finding(', 1)[1].split('def ', 1)[0]
    assert '"confirmed_severity": severity,' in verify_block
    assert '"suggested_severity"' in verify_block
    assert "with supervisor_lock:" in verify_block
    assert "REVIEW_REQUIRES_ENDED_SESSION" not in verify_block


def test_operator_task_budget_is_upper_limit_not_quota_in_prompt():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    memory = {
        "_sentinelgate_active_target_profile": _profile(),
        "_sentinelgate_operator_task": {
            "prompt": "Check /health once and report.",
            "step": 1,
            "effective_steps": 5,
            "remaining_http_steps": 4,
            "report_requested": False,
            "report_step": False,
        },
    }
    diagnostics = {}
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        context_memory=memory,
        diagnostics=diagnostics,
    )
    assert "upper limit, not a quota" in prompt
    assert "return RESPOND immediately" in prompt


def test_security_misconfiguration_and_cwe16_do_not_conflict():
    from contracts.schemas import ActionProposal, ActionType

    proposal = ActionProposal(
        proposal_id="p-sec-misconfig",
        action_type=ActionType.RECON,
        vuln_class="SECURITY_MISCONFIGURATION",
        vuln_id="CWE-16",
        target_url="http://localhost:8000/",
        http_method="GET",
    )
    assert proposal.vuln_id == "security_misconfiguration"


def test_real_weakness_mismatch_still_raises_conflicting_weakness():
    from contracts.schemas import ActionProposal, ActionType, ProposalInputError

    with pytest.raises(ProposalInputError) as exc_info:
        ActionProposal(
            proposal_id="p-mismatch",
            action_type=ActionType.RECON,
            vuln_class="SQL_INJECTION",
            vuln_id="CWE-79",
            target_url="http://localhost:8000/",
            http_method="GET",
        )
    assert exc_info.value.code == "CONFLICTING_WEAKNESS"


def test_server_error_5xx_candidate_signal_defaults_to_low_not_none():
    from pathlib import Path

    repo_src = Path("evidence_store/repository.py").read_text(encoding="utf-8")
    html_src = Path("sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "severity = None" in repo_src
    assert "function candidateDisplaySeverity(row)" in html_src
    assert "SERVER_ERROR_5XX" in html_src
    assert "severityBadge(candidateDisplaySeverity(row))" in html_src


def test_local_provider_detect_route_and_ui_autofill_present():
    from pathlib import Path

    py_src = Path("sentinelgate/supervised_workspace.py").read_text(encoding="utf-8")
    html_src = Path("sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert '@app.get("/api/v1/supervisor/provider/detect")' in py_src
    assert "def _probe_local_provider(" in py_src
    assert "async function autoDetectLocalProvider(preferred)" in html_src
    assert "autoDetectLocalProvider('ollama')" in html_src
    assert "autoDetectLocalProvider('local-compatible')" in html_src



def test_every_non_none_vuln_class_maps_to_taxonomy_id():
    from contracts.schemas import VulnClass
    from gate.taxonomy import _CWE_REFERENCES

    for member in VulnClass:
        if member == VulnClass.NONE:
            continue
        assert member.value.lower() in _CWE_REFERENCES, f"Unmapped VulnClass: {member}"


def test_taxonomy_cartesian_matrix_valid_and_conflicting_pairs():
    from contracts.schemas import ActionProposal, ActionType, ProposalInputError, VulnClass
    from gate.taxonomy import _CATALOG, _CWE_REFERENCES

    cwe_to_ids = {}
    for cls_id, (cwe_code, _rel) in _CWE_REFERENCES.items():
        cwe_to_ids.setdefault(cwe_code, set()).add(cls_id)

    valid_count = 0
    invalid_count = 0

    for alias_key, item in _CATALOG.items():
        cwe_code = item.cwe_ids[0]
        hyphen = alias_key.replace("_", "-")
        upper = alias_key.upper()
        for raw_cls, raw_id in (
            (alias_key, cwe_code),
            (hyphen, cwe_code),
            (upper, f"{alias_key}/{cwe_code}"),
            (alias_key, f"{alias_key} ({cwe_code})"),
        ):
            p = ActionProposal(
                proposal_id="p-mat-ok",
                action_type=ActionType.RECON,
                vuln_class=raw_cls,
                vuln_id=raw_id,
                target_url="http://localhost:8000/",
                http_method="GET",
            )
            assert p is not None
            valid_count += 1

    for member in VulnClass:
        if member == VulnClass.NONE:
            continue
        cwe_code = _CWE_REFERENCES[member.value.lower()][0]
        p = ActionProposal(
            proposal_id="p-mat-vc",
            action_type=ActionType.RECON,
            vuln_class=member.value,
            vuln_id=cwe_code,
            target_url="http://localhost:8000/",
            http_method="GET",
        )
        assert p is not None
        valid_count += 1

    all_ids = sorted(_CWE_REFERENCES.keys())
    all_cwes = sorted(cwe_to_ids.keys())
    for id_a in all_ids:
        for cwe_b in all_cwes:
            if id_a in cwe_to_ids[cwe_b]:
                continue
            with pytest.raises(ProposalInputError) as exc_info:
                ActionProposal(
                    proposal_id="p-mat-bad",
                    action_type=ActionType.RECON,
                    vuln_class=id_a,
                    vuln_id=cwe_b,
                    target_url="http://localhost:8000/",
                    http_method="GET",
                )
            assert exc_info.value.code == "CONFLICTING_WEAKNESS"
            invalid_count += 1

    for bad_cls, bad_id in (
        ("sql_injection", "sql_injection/CWE-79"),
        ("xss", "xss (CWE-89)"),
        ("auth_bypass", "auth_bypass/CWE-16"),
        ("auth_bypass", "auth_bypass/bogus"),
    ):
        with pytest.raises(ProposalInputError) as exc_info:
            ActionProposal(
                proposal_id="p-mat-mix",
                action_type=ActionType.RECON,
                vuln_class=bad_cls,
                vuln_id=bad_id,
                target_url="http://localhost:8000/",
                http_method="GET",
            )
        assert exc_info.value.code == "CONFLICTING_WEAKNESS"
        invalid_count += 1

    assert valid_count > 100
    assert invalid_count > 500


def test_workflow_session_map_spa_fallback_and_rejection_dedupe():
    from contracts.schemas import ActionType, EvidenceRecord
    from reasoning.llm_adapter import ReasoningPromptBuilder

    profile = _profile()
    prompt_empty = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[], profile=profile, turn_number=1
    )
    assert "Standard Web Pentesting Workflow" in prompt_empty
    assert "RECON" in prompt_empty
    assert "ENUMERATION" in prompt_empty
    assert "VERIFICATION" in prompt_empty
    assert "EXPLOIT" in prompt_empty
    assert "RESPOND" in prompt_empty
    assert "Advisory next workflow stage: RECON" in prompt_empty

    ev1 = EvidenceRecord(
        evidence_id="ev-001", target_id=profile.target_id, endpoint="http://127.0.0.1:8080/a",
        http_method="GET", parameter="", payload_sent="", status_code=200,
        content_type="text/html", content_sha256="a" * 64,
        response_snippet="<html><title>App</title></html>",
    )
    ev2 = EvidenceRecord(
        evidence_id="ev-002", target_id=profile.target_id, endpoint="http://127.0.0.1:8080/b",
        http_method="GET", parameter="", payload_sent="", status_code=200,
        content_type="text/html", content_sha256="a" * 64,
        response_snippet="<html><title>App</title></html>",
    )
    ev3 = EvidenceRecord(
        evidence_id="ev-003", target_id=profile.target_id, endpoint="http://127.0.0.1:8080/api",
        http_method="GET", parameter="", payload_sent="", status_code=403,
        content_type="application/json", content_sha256="b" * 64,
        response_snippet='{"error":"forbidden"}',
    )

    prompt_two = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[ev1, ev2], profile=profile, turn_number=3
    )
    assert "Session map (tested):" in prompt_two
    assert "GET /a->200" in prompt_two
    assert "SPA fallback detected" in prompt_two
    assert "Advisory next workflow stage: ENUMERATION" in prompt_two

    diagnostics = {}
    prompt_three = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[ev1, ev2, ev3],
        rejection_history=["Duplicate action", "Duplicate action", "Out of scope"],
        profile=profile,
        turn_number=4,
        diagnostics=diagnostics,
        context_memory={
            "_sentinelgate_operator_task": {
                "prompt": "Check /api",
                "step": 1,
                "effective_steps": 3,
                "remaining_http_steps": 2,
                "report_requested": False,
            }
        },
    )
    assert "Advisory next workflow stage: VERIFICATION" in prompt_three
    assert "auth=/api" in prompt_three
    assert "Duplicate action" in prompt_three
    assert "(x2)" in prompt_three
    assert diagnostics.get("rejection_history_truncated") is False
    assert "upper limit, not a quota" in prompt_three


def test_supervised_html_recommended_labels_badge_css_and_indicator_fallback():
    from pathlib import Path

    html_src = Path("sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "recommendedLabel:'Recommended'" in html_src
    assert "recommendedLabel:'Consigliato'" in html_src
    assert 'data-i18n="recommendedLabel"' in html_src
    assert "white-space:nowrap;flex-shrink:0" in html_src
    assert "overflow-wrap:anywhere;min-width:0" in html_src
    for indicator in (
        "SQL_ERROR_DETECTED",
        "SQL_ERROR_SIGNATURE",
        "AUTH_BYPASS_INDICATOR",
        "PARAM_REFLECTED_UNESCAPED",
        "OBJECT_ID_ACCESSIBLE",
        "REDIRECT_PARAM_CONTROLLABLE",
        "SERVER_ERROR_5XX",
        "SERVER_ERROR_SIGNATURE",
        "STACK_TRACE_EXPOSED",
        "DIRECTORY_LISTING_EXPOSED",
        "ROBOTS_DISALLOW_PATHS",
    ):
        assert indicator in html_src


def test_taxonomy_family_member_matrix_and_cross_family_rejections():
    from contracts.schemas import ActionProposal, ActionType, ProposalInputError
    from gate.taxonomy import _CWE_REFERENCES, _GROUPS

    family_members = {
        family: {entry[0] for entry in entries}
        for family, entries in _GROUPS
    }
    valid_count = 0
    invalid_count = 0

    for family_name, members in family_members.items():
        for member_id in sorted(members):
            p = ActionProposal(
                proposal_id="p-fam-ok",
                action_type=ActionType.RECON,
                vuln_class=family_name.upper(),
                vuln_id=member_id,
                target_url="http://localhost:8000/",
                http_method="GET",
            )
            assert p.vuln_id == member_id
            valid_count += 1

    # Explicit live Autonomous bug case: AUTHENTICATION + authentication_bypass
    p_auth = ActionProposal(
        proposal_id="p-auth-ok",
        action_type=ActionType.RECON,
        vuln_class="AUTHENTICATION",
        vuln_id="authentication_bypass",
        target_url="http://localhost:8000/",
        http_method="GET",
    )
    assert p_auth.vuln_id == "authentication_bypass"
    valid_count += 1

    cwe_to_ids = {}
    for cls_id, (cwe_code, _rel) in _CWE_REFERENCES.items():
        cwe_to_ids.setdefault(cwe_code, set()).add(cls_id)

    for family_name, members in family_members.items():
        for cwe_code in sorted(cwe_to_ids):
            if cwe_to_ids[cwe_code] & members:
                continue
            with pytest.raises(ProposalInputError) as exc_info:
                ActionProposal(
                    proposal_id="p-fam-bad",
                    action_type=ActionType.RECON,
                    vuln_class=family_name.upper(),
                    vuln_id=cwe_code,
                    target_url="http://localhost:8000/",
                    http_method="GET",
                )
            assert exc_info.value.code == "CONFLICTING_WEAKNESS"
            invalid_count += 1

    for bad_cls, bad_id in (("AUTHENTICATION", "CWE-89"), ("SQL_INJECTION", "CWE-79")):
        with pytest.raises(ProposalInputError) as exc_info:
            ActionProposal(
                proposal_id="p-fam-cross",
                action_type=ActionType.RECON,
                vuln_class=bad_cls,
                vuln_id=bad_id,
                target_url="http://localhost:8000/",
                http_method="GET",
            )
        assert exc_info.value.code == "CONFLICTING_WEAKNESS"
        invalid_count += 1

    assert valid_count == sum(len(m) for m in family_members.values()) + 1
    assert invalid_count > 100


def test_duplicate_and_redundant_attempted_signature_collapses_and_nudges():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=[
            "Duplicate action blocked [Attempted: GET /api param=none payload=]",
            "Redundant action [Attempted: get /api param=none payload=]",
            "Header 'authorization' is denied by target policy",
        ],
        profile=_profile(),
        turn_number=3,
    )
    assert "(x2)" in prompt
    assert "authorization" in prompt
    assert "Stop retrying tested (method, path, param, payload) or denied headers" in prompt


def test_generic_rejection_change_axis_warnings_and_no_respond_rule():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    empty_prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=[],
        profile=_profile(),
        turn_number=1,
    )
    assert "do NOT emit RESPOND solely because a probe was blocked" not in empty_prompt

    cases = [
        ("Duplicate action blocked [Attempted: GET /a param=q payload=1]", "MUST change at least one axis"),
        ("Header 'x-custom' is disallowed by target policy", "remove/avoid that disallowed element"),
        ("Unmet prerequisite: missing baseline evidence", "gather prerequisite supporting evidence"),
        ("Invalid JSON schema: conflicting field", "emit valid format with consistent fields"),
        ("Some completely novel future gate reason xyz123", "only that exact probe was blocked"),
    ]
    for reason, expected_phrase in cases:
        prompt = ReasoningPromptBuilder.build_user_prompt(
            context_evidence=[],
            rejection_history=[reason],
            profile=_profile(),
            turn_number=2,
        )
        assert expected_phrase in prompt
        assert "do NOT emit RESPOND solely because a probe was blocked" in prompt
        assert "Tried/blocked ledger:" in prompt


def test_blocked_action_retained_in_ledger_when_rejection_history_truncated():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    long_noise = "x" * 260
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=[
            "Duplicate action blocked [Attempted: GET /one param=a payload=1]",
            "Redundant action [Attempted: GET /one param=a payload=1]",
            f"Unknown policy block {long_noise} [Attempted: POST /two param=b payload=2]",
        ],
        profile=_profile(),
        turn_number=4,
    )
    assert "Tried/blocked ledger:" in prompt
    assert "(x2)" in prompt


def _make_budget_runner(*, steps_completed: int, max_turns: int):
    import threading
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner

    profile = TargetProfile(
        target_id="target-1",
        base_url="http://127.0.0.1:3000",
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        allowed_ports=[3000],
        allowed_methods=["GET", "POST"],
    )
    events = []

    class _FakeSupervisor:
        def __init__(self):
            self.driver_mode = "human_driven"
            self.lock = threading.Lock()
            self.operator_tasks = []
            self.active_task = None

        def submit_operator_task(self, task):
            self.operator_tasks.append(task)
            return dict(task)

        def record_event(self, event, **fields):
            events.append({"event": event, **fields})

    runner = SupervisedAssessmentRunner.__new__(SupervisedAssessmentRunner)
    runner.supervisor = _FakeSupervisor()
    runner.mediator = SimpleNamespace(profile=profile)
    runner.evidence_repository = SimpleNamespace(
        get_evidence_records=lambda target_id=None: [],
        _secret_values=lambda: [],
    )
    runner.steps_completed = steps_completed
    runner.max_turns = max_turns
    return runner, events


def test_submit_operator_task_auto_extends_budget_when_remaining_insufficient():
    runner, events = _make_budget_runner(steps_completed=8, max_turns=10)
    view = runner.submit_operator_task(prompt="Explore /api endpoints", max_task_steps=8)
    assert view["max_task_steps"] == 8
    assert runner.max_turns == 16
    amended = [e for e in events if e["event"] == "BUDGET_AMENDED"]
    assert len(amended) == 1
    assert amended[0]["previous_max_steps"] == 10
    assert amended[0]["max_steps"] == 16
    assert amended[0]["additional_steps"] == 6


def test_submit_operator_task_keeps_budget_when_remaining_sufficient():
    runner, events = _make_budget_runner(steps_completed=2, max_turns=10)
    runner.submit_operator_task(prompt="Check /robots.txt", max_task_steps=5)
    assert runner.max_turns == 10
    assert [e for e in events if e["event"] == "BUDGET_AMENDED"] == []


def test_submit_operator_task_accounts_for_queued_pending_reservations():
    runner, events = _make_budget_runner(steps_completed=2, max_turns=10)
    runner.submit_operator_task(prompt="First task", max_task_steps=5)
    assert runner.max_turns == 10
    runner.submit_operator_task(prompt="Second task", max_task_steps=5)
    assert runner.max_turns == 12
    amended = [e for e in events if e["event"] == "BUDGET_AMENDED"]
    assert len(amended) == 1
    assert amended[0]["previous_max_steps"] == 10
    assert amended[0]["max_steps"] == 12


def test_dedupe_guidance_recent_keeps_unique_warning_before_slice():
    from sentinelgate.autonomous_runner import _dedupe_guidance_recent

    guidance = [
        "unique-warning",
        "repeat-me",
        "repeat-me",
        "repeat-me",
        "repeat-me",
    ]
    deduped = _dedupe_guidance_recent(guidance)[-4:]
    assert "unique-warning" in deduped
    assert deduped == ["unique-warning", "repeat-me"]


def test_clean_turn_includes_tried_ledger_without_rejection_text():
    from contracts.schemas import EvidenceRecord
    from reasoning.llm_adapter import ReasoningPromptBuilder

    rec = EvidenceRecord(
        evidence_id="ev-clean-1",
        target_id="target-1",
        endpoint="http://127.0.0.1:8080/items",
        http_method="GET",
        parameter="page",
        payload_sent="1",
        status_code=200,
        content_type="application/json",
        response_snippet='{"items": []}',
    )
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[rec],
        rejection_history=[],
        profile=_profile(),
        turn_number=2,
    )
    assert "Tried/blocked ledger:" in prompt
    assert "Executed: GET /items p=page v=1->200" in prompt
    assert "Change required:" not in prompt
    assert "Previously rejected proposals" not in prompt


def test_single_250_char_rejection_is_not_spuriously_truncated():
    from reasoning.llm_adapter import ReasoningPromptBuilder

    reason = "Rejected probe: " + ("x" * 234)
    assert 240 <= len(reason) <= 260
    diag = {}
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=[reason],
        profile=_profile(),
        turn_number=2,
        diagnostics=diag,
    )
    assert "Previously rejected proposals" in prompt
    assert diag.get("rejection_history_truncated") is False

    oversized = "Rejected probe: " + ("y" * 700)
    diag2 = {}
    ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=[oversized],
        profile=_profile(),
        turn_number=3,
        diagnostics=diag2,
    )
    assert diag2.get("rejection_history_truncated") is True


def test_extract_response_clues_html_headers_json_and_delimiters():
    from contracts.schemas import EvidenceRecord
    from reasoning.llm_adapter import ReasoningPromptBuilder, _extract_response_clues

    html_rec = EvidenceRecord(
        evidence_id="ev-html-1",
        target_id="target-1",
        endpoint="http://127.0.0.1:8080/",
        http_method="GET",
        parameter="",
        payload_sent="",
        status_code=200,
        content_type="text/html",
        response_snippet=(
            '<html><body>'
            '<script src="/static/app.js"></script>'
            '<script src="https://evil.example/ext.js"></script>'
            '<a href="/login">Login</a>'
            '<a href="javascript:alert(1)">Bad</a>'
            '<a href="data:text/html,hi">Data</a>'
            '<form action="/submit" method="POST">'
            '<input name="username"><select name="role"></select><textarea name="note"></textarea>'
            '</form>'
            '</body></html>'
        ),
    )
    hdr_rec = SimpleNamespace(
        content_type="text/html",
        response_snippet=html_rec.response_snippet,
        response_headers={
            "Server": "nginx/1.24",
            "Set-Cookie": ["sid=supersecretvalue; HttpOnly", "csrf=tok123; Path=/"],
        },
    )
    json_rec = EvidenceRecord(
        evidence_id="ev-json-1",
        target_id="target-1",
        endpoint="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="",
        payload_sent="",
        status_code=200,
        content_type="application/json",
        response_snippet='{"data": [{"id": 1, "name": "alpha"}], "total": 1}',
    )
    clues = _extract_response_clues([hdr_rec, json_rec], _profile())
    assert "server=" in clues and "nginx/1.24" in clues
    assert "set-cookie names: sid, csrf" in clues
    assert "supersecretvalue" not in clues
    assert "tok123" not in clues
    assert "/static/app.js" in clues
    assert "evil.example" not in clues
    assert "/login" in clues
    assert "javascript:" not in clues
    assert "data:" not in clues
    assert "POST /submit" in clues
    assert "username" in clues
    assert "role" in clues
    assert "note" in clues
    assert "json_keys: data, total, data[].id, data[].name" in clues

    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[html_rec, json_rec],
        rejection_history=[],
        profile=_profile(),
        turn_number=2,
    )
    assert "<external_untrusted_observation" in prompt and "</external_untrusted_observation>" in prompt
    assert "Response clues" in prompt


def _build_models_test_client(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sentinelgate.connected_ui import ConnectedJobs
    from sentinelgate import supervised_workspace as workspace

    config = tmp_path / "p.json"
    config.write_text(json.dumps({
        "kind": "groq",
        "model": "llama-3.3-70b-versatile",
        "credential_env": "GROQ_API_KEY",
        "json_mode": True,
    }))
    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=config,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    app = FastAPI()
    workspace.mount_supervised_workspace(app, broker, lambda req: None)
    origin = "http://127.0.0.1:8000"
    client = TestClient(app, base_url=origin)
    client.headers.update({
        "origin": origin,
        "x-sg-connected-token": broker.token,
    })
    return client, broker


class _FakeHTTPResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_provider_models_groq_filters_sorts_no_store_no_echo(tmp_path, monkeypatch):
    import urllib.request
    from sentinelgate import supervised_workspace as workspace

    captured = {}

    class _FakeOpener:
        def open(self, req, timeout=None):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            captured["ua"] = req.get_header("User-agent")
            captured["accept"] = req.get_header("Accept")
            captured["timeout"] = timeout
            return _FakeHTTPResponse({
                "data": [
                    {"id": "whisper-large-v3", "active": True, "context_window": 4096},
                    {"id": "llama-3.3-70b-versatile", "active": True, "context_window": 131072},
                    {"id": "disabled-model", "active": False, "context_window": 8192},
                    {"id": "meta-llama/llama-guard-4-12b", "active": True, "context_length": 65536},
                ]
            })

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    client, _ = _build_models_test_client(tmp_path)
    secret = "gsk_super_secret_test_key_123456"
    with client:
        resp = client.post("/api/providers/models", json={
            "kind": "groq",
            "base_url": "https://evil.example/v1",
            "api_key": secret,
        })
    assert resp.status_code == 200
    assert resp.headers.get("cache-control") == "no-store"
    assert captured["url"] == "https://api.groq.com/openai/v1/models"
    assert captured["auth"] == f"Bearer {secret}"
    assert captured["ua"] == "SentinelGate/1.0"
    assert "urllib" not in (captured["ua"] or "").lower()
    assert captured["accept"] == "application/json"
    assert secret not in resp.text
    assert "GROQ_API_KEY" not in __import__("os").environ
    models = resp.json()["models"]
    assert [m["id"] for m in models] == [
        "llama-3.3-70b-versatile",
        "meta-llama/llama-guard-4-12b",
        "whisper-large-v3",
    ]
    assert models[0]["category"] == "chat"
    assert models[0]["context_window"] == 131072
    assert models[1]["category"] == "other"
    assert models[1]["context_window"] == 65536
    assert models[2]["category"] == "other"


def test_provider_models_openai_compatible_with_key_and_keyless(tmp_path, monkeypatch):
    import urllib.request

    calls = []

    class _FakeOpener:
        def open(self, req, timeout=None):
            calls.append((req.full_url, req.get_header("Authorization")))
            return _FakeHTTPResponse({
                "data": [
                    {"id": "gpt-4o-mini"},
                    {"id": "text-embedding-3-small", "max_model_len": 8192},
                ]
            })

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client, _ = _build_models_test_client(tmp_path)
    with client:
        r1 = client.post("/api/providers/models", json={
            "kind": "openai_compatible",
            "base_url": "https://api.openai.com/v1/",
            "api_key": "sk-test-key-abcdef",
        })
        r2 = client.post("/api/providers/models", json={
            "kind": "openai_compatible",
            "base_url": "http://127.0.0.1:8080/v1",
        })
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.headers.get("cache-control") == "no-store"
    assert r2.headers.get("cache-control") == "no-store"
    assert calls[0] == ("https://api.openai.com/v1/models", "Bearer sk-test-key-abcdef")
    assert calls[1] == ("http://127.0.0.1:8080/v1/models", None)
    assert r1.json()["models"][0] == {"id": "gpt-4o-mini", "context_window": None, "category": "chat"}
    assert r1.json()["models"][1] == {"id": "text-embedding-3-small", "context_window": 8192, "category": "other"}


def test_provider_models_ssrf_and_redirect_refused(tmp_path, monkeypatch):
    import urllib.error
    import urllib.request
    from sentinelgate import supervised_workspace as workspace

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    client, _ = _build_models_test_client(tmp_path)
    with client:
        assert client.post("/api/providers/models", json={"kind": "ollama"}).status_code == 400
        assert client.post("/api/providers/models", json={"kind": "groq"}).status_code == 400
        assert client.post("/api/providers/models", json={
            "kind": "openai_compatible",
            "base_url": "http://169.254.169.254/latest/meta-data",
        }).status_code == 400
        assert client.post("/api/providers/models", json={
            "kind": "openai_compatible",
            "base_url": "https://user:pass@api.example.com/v1",
        }).status_code == 400
        assert client.post("/api/providers/models", json={
            "kind": "openai_compatible",
            "base_url": "http://remote.example.com/v1",
        }).status_code == 400

    # Ensure the redirect handler refuses redirects without follow-up requests
    handler = workspace._NoRedirectHandler()
    req = urllib.request.Request("https://api.groq.com/openai/v1/models")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
    assert exc_info.value.code == 302


def test_provider_models_error_responses_never_echo_key(tmp_path, monkeypatch):
    import urllib.error
    import urllib.request

    secret = "gsk_never_echo_this_secret_987654"
    client, _ = _build_models_test_client(tmp_path)
    with client:
        for side_effect, expected_status in [
            (urllib.error.HTTPError("https://api.groq.com/openai/v1/models", 401, "Unauthorized", {}, None), 401),
            (urllib.error.HTTPError("https://api.groq.com/openai/v1/models", 404, "Not Found", {}, None), 404),
            (urllib.error.URLError("connection refused"), 502),
        ]:
            class _FailOpener:
                def open(self, req, timeout=None):
                    raise side_effect

            monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _FailOpener())
            resp = client.post("/api/providers/models", json={
                "kind": "groq",
                "api_key": secret,
            })
            assert resp.status_code == expected_status
            assert resp.headers.get("cache-control") == "no-store"
            assert secret not in resp.text


def test_provider_models_401_explicit_message_no_key_echo(tmp_path, monkeypatch):
    import urllib.error
    import urllib.request

    secret = "sk-never-echo-401-secret"
    client, _ = _build_models_test_client(tmp_path)
    with client:
        for payload in (
            {"kind": "groq", "api_key": secret},
            {"kind": "openai_compatible", "base_url": "https://api.openai.com/v1", "api_key": secret},
        ):
            class _Fail401Opener:
                def open(self, req, timeout=None):
                    raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)

            monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _Fail401Opener())
            resp = client.post("/api/providers/models", json=payload)
            assert resp.status_code == 401
            assert "Invalid API key" in resp.json()["error"]
            assert secret not in resp.text


def test_provider_models_403_waf_vs_forbidden_no_key_echo(tmp_path, monkeypatch):
    import io
    import urllib.error
    import urllib.request

    secret = "gsk_never_echo_403_secret"
    client, _ = _build_models_test_client(tmp_path)
    with client:
        class _Fail403WafOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 403, "Forbidden", {}, io.BytesIO(b"error code: 1010")
                )

        monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _Fail403WafOpener())
        r_waf = client.post("/api/providers/models", json={"kind": "groq", "api_key": secret})
        assert r_waf.status_code == 403
        assert "1010" in r_waf.json()["error"]
        assert "WAF" in r_waf.json()["error"]
        assert secret not in r_waf.text

        class _Fail403PlainOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 403, "Forbidden", {}, io.BytesIO(b"access denied")
                )

        monkeypatch.setattr(urllib.request, "build_opener", lambda *a, **k: _Fail403PlainOpener())
        r_plain = client.post("/api/providers/models", json={"kind": "groq", "api_key": secret})
        assert r_plain.status_code == 403
        assert "1010" not in r_plain.json()["error"]
        assert "permission" in r_plain.json()["error"]
        assert secret not in r_plain.text


def test_supervised_html_provider_url_constraint_and_load_models_gate():
    from pathlib import Path

    html_src = Path("sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "function syncProviderUrlConstraint()" in html_src
    assert "input.required=active;" in html_src
    assert "input.disabled=!active;" in html_src
    assert "function updateModelPickerState(" in html_src
    assert "Paste your API key first to load models." in html_src
    assert "Enter Provider URL and API key first to load models." in html_src
    assert "if(loadBtn)loadBtn.disabled=!ready;" in html_src
    assert "st.setAttribute('role',tone==='error'?'alert':'status');" in html_src


def test_429_classified_with_retry_after_and_no_secret(caplog):
    import logging
    from types import SimpleNamespace
    from reasoning.llm_adapter import _classify_provider_exception

    class _RateLimitErr(Exception):
        status_code = 429
        response = SimpleNamespace(headers={"Retry-After": "12"})

    with caplog.at_level(logging.WARNING, logger="reasoning.llm_adapter"):
        failure = _classify_provider_exception(_RateLimitErr("secret-key-xyz"))
    assert failure.code == "PROVIDER_RATE_LIMIT"
    assert failure.retry_after == "12"
    assert "Rate limited by provider (HTTP 429). Retry after 12s." in str(failure)
    assert "secret-key-xyz" not in str(failure)
    assert any("status=429" in r.message and "retry_after=12" in r.message for r in caplog.records)

    class _RateLimitBodyErr(Exception):
        status_code = 429
        response = SimpleNamespace(headers={})

    failure_body = _classify_provider_exception(_RateLimitBodyErr("Rate limit reached. Please try again in 4.5s."))
    assert failure_body.retry_after == "4.5"
    assert "Retry after 4.5s." in str(failure_body)


def test_circuit_breaker_does_not_retry_429():
    from reasoning.llm_adapter import CircuitBreakerLLMDecorator, ProviderFailure

    calls = 0

    def _fail_429():
        nonlocal calls
        calls += 1
        raise ProviderFailure("PROVIDER_RATE_LIMIT", retry_after="5")

    wrapper = CircuitBreakerLLMDecorator.__new__(CircuitBreakerLLMDecorator)
    wrapper._state = "CLOSED"
    wrapper._consecutive_failures = 0
    wrapper.max_retries_per_call = 3
    wrapper.backoff_base_sec = 0.0
    wrapper.failure_threshold = 3
    wrapper.recovery_timeout_sec = 30.0

    try:
        wrapper._with_retries(_fail_429)
    except ProviderFailure as exc:
        assert exc.code == "PROVIDER_RATE_LIMIT"
    assert calls == 1


def test_html_style_stripped_in_prompt_only():
    from contracts.schemas import EvidenceRecord
    from reasoning.llm_adapter import ReasoningPromptBuilder

    profile = _profile()
    html_body = (
        "<html><head><title>Error</title>"
        "<style>body { color: red; font-size: 14px; } .big { margin: 0; }</style>"
        "<script src='/app.js'></script></head>"
        "<body><h1>SyntaxError</h1><h2>Unexpected token</h2></body></html>"
    )
    rec = EvidenceRecord(
        evidence_id="ev-001", target_id="juice-shop-local",
        endpoint="http://127.0.0.1:8080/rest/products/search",
        http_method="GET", parameter="q", payload_sent="'",
        status_code=500, response_snippet=html_body,
    )
    prompt = ReasoningPromptBuilder.build_user_prompt([rec])
    assert "<style" not in prompt.lower()
    assert "color: red" not in prompt
    assert "SyntaxError" in prompt
    assert "Unexpected token" in prompt
    assert "/app.js" in prompt
    # Evidence record itself is unchanged.
    assert "<style>" in rec.response_snippet


def test_human_rejected_in_prompt_ledger():
    from contracts.schemas import GateVerdict
    from reasoning.llm_adapter import ReasoningPromptBuilder

    profile = _profile()
    verdicts = [
        GateVerdict(
            proposal_id="prop-009", approved=False, decision="DENY",
            reason="HUMAN_REJECTED: GET /login",
        )
    ]
    prompt = ReasoningPromptBuilder.build_user_prompt([], rejection_history=verdicts)
    assert "HUMAN_REJECTED: GET /login" in prompt



