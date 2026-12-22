"""Targeted unit and integration tests for Pass 1 backend/LLM/event/evidence fixes."""

import json
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    ProposalInputError,
    TargetProfile,
)
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import HTTPClient
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import (
    ContextBudget,
    DeterministicMockLLMProvider,
    JSONProposalParser,
    ReasoningPromptBuilder,
)
from reporting.assessment_report import (
    build_session_report,
    provider_details,
    render_assessment_html,
)
from sentinelgate.archive_service import (
    cleanup_orphan_run,
    diagnose_saved_run,
    supervisor_report_catalog,
)
from sentinelgate.autonomous_runner import SupervisedAssessmentRunner
from sentinelgate.supervisor import (
    TERMINATION_REASONS,
    SupervisorSession,
    session_outcome,
)


def _profile():
    return TargetProfile(
        target_id="pass1-test-target",
        base_url="http://127.0.0.1:8080",
        authorized=True,
        allowed_origins=frozenset({"http://127.0.0.1:8080"}),
        allowed_schemes=frozenset({"http"}),
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({8080}),
        allowed_methods=frozenset({"GET", "HEAD", "POST"}),
        allowed_ip_cidrs=frozenset({"127.0.0.1/32"}),
    )


class _FakeSession:
    def __init__(self, handler):
        self.headers = {}
        self.calls = []
        self._handler = handler

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        return self._handler("GET", url, **kwargs)

    def post(self, url, **kwargs):
        self.calls.append(("POST", url))
        return self._handler("POST", url, **kwargs)

    def head(self, url, **kwargs):
        self.calls.append(("HEAD", url))
        return self._handler("HEAD", url, **kwargs)


class _ScriptedProvider(DeterministicMockLLMProvider):
    def __init__(self, profile, responses):
        super().__init__(profile=profile)
        self.responses = list(responses)
        self.calls = []

    def generate_supervised_decision(
        self,
        context_evidence,
        rejection_history=None,
        *,
        tool_catalog="",
        operator_guidance=None,
        context_memory=None,
        available_roles=None,
    ):
        self.calls.append({
            "context_evidence": list(context_evidence),
            "rejection_history": list(rejection_history or []),
            "operator_guidance": list(operator_guidance or []),
            "context_memory": dict(context_memory or {}),
        })
        item = self.responses.pop(0) if self.responses else None
        return item, ("done" if item is None else None)


def _setup_stack(tmp_path, responses, *, response_handler=None, policy_mode="double_check_all", max_turns=6):
    profile = _profile()
    if response_handler is None:
        def response_handler(method, url, **kwargs):
            body = "<html><title>ok</title></html>"
            return SimpleNamespace(
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=body,
                content=body.encode("utf-8"),
                cookies={},
                url=url,
            )
    session = _FakeSession(response_handler)
    client = HTTPClient(target_base_url=profile.base_url, session=session, profile=profile)
    repo = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    supervisor = SupervisorSession()
    supervisor.attach_evidence_repository(repo)
    supervisor.record_event("AUTHORIZATION_CONFIRMED", target_id=profile.target_id)
    gate = VerificationGatePipeline(
        config=GatePolicyConfig.from_profile(profile, policy_mode=policy_mode)
    )
    observer = AuditObserver()
    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repo,
        audit_observer=observer,
        gate_pipeline=gate,
        profile=profile,
        supervisor=supervisor,
    )
    provider = _ScriptedProvider(profile, responses)
    runner = SupervisedAssessmentRunner(
        llm_provider=provider,
        mediator=mediator,
        supervisor=supervisor,
        evidence_repository=repo,
        max_turns=max_turns,
    )
    return profile, session, repo, supervisor, mediator, provider, runner


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(0.01)
    raise AssertionError("Timed out waiting for condition")


def _decide_next(supervisor, decision="approve", reason="ok"):
    snap = _wait_for(lambda: (lambda s: s if s["pending"] else None)(supervisor.snapshot()))
    pending = snap["pending"][0]
    return supervisor.decide(pending["action_id"], decision, snap["revision"], reason=reason)


# 1. Non-request / summarize action contract (RESPOND)


@pytest.mark.parametrize("alias", ["RESPOND", "SUMMARIZE", "FINISH_TASK"])
def test_respond_action_contract_parses_and_roundtrips_without_target_url(alias):
    profile = _profile()
    raw = json.dumps({
        "action_type": alias,
        "summary": "Observed robots.txt content in ev-001.",
        "evidence_refs": ["ev-001"],
    })
    parsed = JSONProposalParser.parse(raw, profile=profile)
    assert parsed.action_type == ActionType.RESPOND
    assert parsed.execution_kind == "response"
    assert parsed.target_url == ""
    assert parsed.summary == "Observed robots.txt content in ev-001."
    assert parsed.cited_evidence_ids == ["ev-001"]

    rebuilt = ActionProposal.from_external_dict(parsed.to_external_dict())
    assert rebuilt.action_type == ActionType.RESPOND
    assert rebuilt.execution_kind == "response"
    assert rebuilt.summary == parsed.summary
    assert rebuilt.cited_evidence_ids == ["ev-001"]


def test_respond_action_rejects_smuggled_execution_kind():
    with pytest.raises(ProposalInputError):
        ActionProposal(
            proposal_id="prop-bad",
            action_type=ActionType.RESPOND,
            execution_kind="tool",
            summary="Should fail",
        )


def test_respond_action_bypasses_http_and_duplicate_suppression_and_completes_task(tmp_path):
    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(
        tmp_path, [], policy_mode="double_check_all", max_turns=6
    )
    supervisor.set_driver_mode("human_driven", reason="test", force=True)

    # First let initial observation run -> ev-001.
    # Then respond twice without HTTP traffic or duplicate suppression.
    provider.responses = [
        ActionProposal(
            proposal_id="prop-001",
            action_type=ActionType.RESPOND,
            target_id=profile.target_id,
            summary="Summary of ev-001: observed baseline page.",
            cited_evidence_ids=["ev-001"],
        ),
        ActionProposal(
            proposal_id="prop-002",
            action_type=ActionType.RESPOND,
            target_id=profile.target_id,
            summary="Summary of ev-001: observed baseline page.",
            cited_evidence_ids=["ev-001"],
        ),
        None,
    ]
    thread = threading.Thread(target=runner.run, daemon=True)
    thread.start()
    _decide_next(supervisor, "approve")
    _wait_for(lambda: runner.initial_observation is not None)
    initial_http_calls = len(session.calls)

    runner.submit_operator_task(prompt="Report exact contents of ev-001", max_task_steps=2)
    _wait_for(lambda: any(e["event"] == "OPERATOR_TASK_FINISHED" for e in supervisor.snapshot()["history"]))

    runner.submit_operator_task(prompt="Summarize and stop", max_task_steps=2)
    _wait_for(lambda: sum(1 for e in supervisor.snapshot()["history"] if e["event"] == "OPERATOR_TASK_FINISHED") == 2)

    snap = supervisor.snapshot()
    supervisor.decide("", "kill", snap["revision"], reason="Done")
    thread.join(timeout=3)

    assert len(session.calls) == initial_http_calls
    finished = [e for e in snap["history"] if e["event"] == "OPERATOR_TASK_FINISHED"]
    assert [e["termination_reason"] for e in finished] == ["COMPLETED", "COMPLETED"]
    responded = [e for e in snap["history"] if e["event"] == "MODEL_RESPONDED"]
    assert len(responded) == 2
    assert responded[0]["evidence_refs"] == ["ev-001"]
    assert responded[0]["action_type"] == "RESPOND"
    assert responded[0]["proposal_id"] != responded[1]["proposal_id"]
    assert responded[0]["occurrence_id"] != responded[1]["occurrence_id"]
    activity = [e for e in snap["history"] if e["event"] == "SESSION_ACTIVITY" and e.get("category") == "ai_response"]
    assert len(activity) == 2


def test_respond_action_rejects_unknown_evidence_ref(tmp_path):
    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(tmp_path, [])
    outcome = mediator.process_proposal(
        ActionProposal(
            proposal_id="prop-001",
            action_type=ActionType.RESPOND,
            target_id=profile.target_id,
            summary="Claiming fake ev-999",
            cited_evidence_ids=["ev-999"],
        )
    )
    assert outcome["result"] == "rejected"
    assert outcome["failed_stage"] == "EvidenceCitationIntegrityFilter"
    assert session.calls == []


# 2 & 3. Monotonic proposal_id, occurrence_id propagation & deduplicated AWAITING_APPROVAL


def test_monotonic_proposal_ids_full_propagation_and_single_awaiting_approval(tmp_path):
    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(
        tmp_path, [], policy_mode="double_check_all", max_turns=5
    )
    # Emit prop-003 (out-of-scope -> rejected by policy) then prop-003 again (valid -> approved)
    out_of_scope = ActionProposal(
        proposal_id="prop-003",
        action_type=ActionType.RECON,
        target_id=profile.target_id,
        target_url="http://example.invalid/bad",
        http_method="GET",
        reasoning_note="Out of scope test",
    )
    valid_second = ActionProposal(
        proposal_id="prop-003",
        action_type=ActionType.RECON,
        target_id=profile.target_id,
        target_url=profile.base_url + "/robots.txt",
        http_method="GET",
        reasoning_note="Valid recon",
    )
    provider.responses = [out_of_scope, valid_second, None]

    thread = threading.Thread(target=runner.run, daemon=True)
    thread.start()
    _decide_next(supervisor, "approve")  # initial seed
    _decide_next(supervisor, "approve")  # valid_second
    thread.join(timeout=3)

    events = repo.load_session_events()
    rejected = [e for e in events if e["event"] == "POLICY_REJECTED"]
    assert len(rejected) == 1
    rejected_pid = rejected[0]["data"]["proposal_id"]
    rejected_occ = rejected[0]["data"]["occurrence_id"]

    awaiting_for_valid = [
        e for e in events
        if e["event"] == "AWAITING_APPROVAL"
        and e["data"].get("proposal_id") != "initial-target-observation"
    ]
    assert len(awaiting_for_valid) == 1, f"Expected 1 canonical AWAITING_APPROVAL, got {len(awaiting_for_valid)}"
    valid_evt = awaiting_for_valid[0]["data"]
    valid_pid = valid_evt["proposal_id"]
    valid_occ = valid_evt["occurrence_id"]
    assert valid_evt.get("proposal_revision")
    assert valid_pid != rejected_pid
    assert valid_occ != rejected_occ

    # Check both proposal_id and occurrence_id propagate across the full lifecycle
    required_events = (
        "AWAITING_APPROVAL",
        "HUMAN_DECISION_RECEIVED",
        "APPROVED",
        "POLICY_REVALIDATED",
        "OPERATION_OUTCOME",
        "EXECUTION_OUTCOME",
        "OUTCOME_RECONCILED",
    )
    for event_name in required_events:
        matching = [
            e["data"] for e in events
            if e["event"] == event_name and e["data"].get("occurrence_id") == valid_occ
        ]
        assert len(matching) == 1, f"Missing or duplicate {event_name} for occurrence {valid_occ}"
        assert matching[0]["proposal_id"] == valid_pid
        assert matching[0]["occurrence_id"] == valid_occ

    # Verify next_proposal_id resumes monotonically from ledger
    reloaded = EvidenceRepository(storage_dir=str(tmp_path / "evidence"), rebuild_projection=False)
    reloaded.enable_session_ledger()
    next_id = reloaded.next_proposal_id()
    assert int(next_id.split("-")[1]) > int(valid_pid.split("-")[1])


def test_context_window_keys_supervisor_decisions_by_occurrence_id(tmp_path):
    repo = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    repo.enable_session_ledger()
    repo.save_evidence({
        "action_id": "shared-action",
        "proposal_id": "prop-001",
        "occurrence_id": "occ-old",
        "status": "REJECTED",
        "target_id": "t1",
        "reason": "Old rejected occurrence",
    })
    supervisor_snapshot = {
        "pending": [{
            "action_id": "shared-action",
            "occurrence_id": "occ-new",
            "proposal": {"reasoning_note": "New pending occurrence"},
            "gate_reason": "Needs approval",
        }],
        "history": [],
    }
    window = repo.build_context_window("t1", supervisor_snapshot=supervisor_snapshot)
    pending_occs = [row.get("occurrence_id") for row in window["pending_supervisor_feedback"] if row.get("occurrence_id")]
    assert "occ-new" in pending_occs


# 4. HTTP metadata & safe previews


def test_http_metadata_and_safe_preview_persisted_in_json_and_html_report(tmp_path):
    def handler(method, url, **kwargs):
        body = "User-agent: *\nDisallow: /admin\n<think>hidden secret</think>"
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "text/plain; charset=utf-8"},
            text=body,
            content=body.encode("utf-8"),
            cookies={},
            url=url,
        )

    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(
        tmp_path, [], response_handler=handler, policy_mode="balanced"
    )
    runner.run()
    records = repo.get_evidence_records(target_id=profile.target_id)
    assert len(records) == 1
    rec = records[0]
    assert rec.status_code == 200
    assert rec.content_type == "text/plain; charset=utf-8"
    assert rec.original_response_length == len("User-agent: *\nDisallow: /admin\n<think>hidden secret</think>")
    assert rec.content_sha256

    report = runner._report_snapshot()
    obs = report["evidence_inventory"]["observations"][0]
    assert obs["status_code"] == 200
    assert obs["content_type"] == "text/plain; charset=utf-8"
    assert "Disallow: /admin" in obs["response_preview"]
    assert "hidden secret" not in obs["response_preview"]
    assert obs["original_length"] == rec.original_response_length
    assert obs["retained_length"] == rec.retained_content_length
    assert obs["content_sha256"] == rec.content_sha256
    assert report["evidence_integrity"]["hashes_prove_capture_authenticity"] is False

    html = render_assessment_html(report)
    assert "text/plain; charset=utf-8" in html
    assert "Disallow: /admin" in html
    assert "hashes_prove_capture_authenticity" in html


def test_html_report_matrix_acronyms_and_evidence_fields():
    from html.parser import HTMLParser
    from reporting.assessment_report import build_verified_findings_report

    class Matrix(HTMLParser):
        def __init__(self):
            super().__init__()
            self.in_matrix = False
            self.cell = None
            self.cells = []
            self.rows = []

        def handle_starttag(self, tag, attrs):
            if tag == "h2" and dict(attrs).get("id") == "wstg_coverage_matrix":
                self.in_matrix = True
            elif self.in_matrix and tag == "tr":
                self.cells = []
            elif self.in_matrix and tag in {"td", "th"}:
                self.cell = []

        def handle_data(self, data):
            if self.cell is not None:
                self.cell.append(data)

        def handle_endtag(self, tag):
            if self.in_matrix and tag in {"td", "th"} and self.cell is not None:
                self.cells.append("".join(self.cell).strip())
                self.cell = None
            elif self.in_matrix and tag == "tr" and self.cells:
                self.rows.append(self.cells)
            elif self.in_matrix and tag == "section":
                self.in_matrix = False

    report = build_verified_findings_report([], [], target_id="fixture")
    report["evidence_inventory"] = {"observations": [{
        "evidence_id": "ev-001", "status_code": 200,
        "content_type": "text/plain", "response_preview": "<safe> & preview",
        "content_sha256": "abc",
    }]}
    report["session_id"] = "session-1"
    report["executive_summary"]["owasp_top10_2025"] = "A01"
    report["executive_summary"]["evidence_ids"] = ["ev-001"]
    html = render_assessment_html(report)
    matrix = Matrix()
    matrix.feed(html)
    assert len(matrix.rows) == 108
    assert all(row[-1] == "None recorded" for row in matrix.rows[1:])
    for label in ("WSTG Coverage Matrix", "Session ID", "OWASP Top 10 (2025)", "Evidence IDs",
                  "97 top-level controls", "107 rows", "WSTG-INPV-05.1", "WSTG-INPV-11.2",
                  "HTTP status", "Content type", "Safe response preview", "text/plain",
                  "&lt;safe&gt; &amp; preview", "abc", "do not establish capture authenticity"):
        assert label in html


# 5. Candidate signals quality & dismiss transition


def test_benign_recon_emits_no_candidate_signal_while_observed_indicator_does(tmp_path):
    def handler(method, url, **kwargs):
        if url.endswith("/robots.txt"):
            body = "User-agent: *\nDisallow: /internal-admin\n"
            return SimpleNamespace(
                status_code=200,
                headers={"Content-Type": "text/plain"},
                text=body,
                content=body.encode("utf-8"),
                cookies={},
                url=url,
            )
        if url.endswith("/boom"):
            body = "Internal Server Error"
            return SimpleNamespace(
                status_code=500,
                headers={"Content-Type": "text/plain"},
                text=body,
                content=body.encode("utf-8"),
                cookies={},
                url=url,
            )
        body = "<html><title>Normal Home</title></html>"
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "text/html"},
            text=body,
            content=body.encode("utf-8"),
            cookies={},
            url=url,
        )

    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(
        tmp_path,
        [
            ActionProposal(
                proposal_id="prop-001",
                action_type=ActionType.RECON,
                vuln_id="csrf",
                suggested_severity="INFO",
                target_id=_profile().target_id,
                target_url=_profile().base_url + "/benign",
                http_method="GET",
                reasoning_note="Speculative pre-execution rationale on a benign page.",
            ),
            ActionProposal(
                proposal_id="prop-002",
                action_type=ActionType.RECON,
                vuln_id="none",
                target_id=_profile().target_id,
                target_url=_profile().base_url + "/robots.txt",
                http_method="GET",
                reasoning_note="Check robots.txt",
            ),
            ActionProposal(
                proposal_id="prop-003",
                action_type=ActionType.RECON,
                vuln_id="none",
                target_id=_profile().target_id,
                target_url=_profile().base_url + "/boom",
                http_method="GET",
                reasoning_note="Check error path",
            ),
            None,
        ],
        response_handler=handler,
        policy_mode="balanced",
        max_turns=5,
    )
    thread = threading.Thread(target=runner.run, daemon=True)
    thread.start()
    _decide_next(supervisor, "approve")  # /benign
    _decide_next(supervisor, "approve")  # /robots.txt
    _decide_next(supervisor, "approve")  # /boom
    thread.join(timeout=3)

    signals = repo.candidate_signals([], target_id=profile.target_id)
    assert len(signals) == 2
    assert all(sig["source"] == "post_execution_analysis" for sig in signals)
    assert all("Speculative pre-execution" not in sig["rationale"] for sig in signals)
    by_indicator = {tuple(sig["observation_indicators"]): sig for sig in signals}
    robots_sig = by_indicator[("ROBOTS_DISALLOW_PATHS",)]
    assert robots_sig["http_status"] == 200
    assert robots_sig["evidence_id"] == "ev-003"
    assert "Disallow: /internal-admin" in robots_sig["response_excerpt"]
    boom_sig = by_indicator[("SERVER_ERROR_5XX",)]
    assert boom_sig["http_status"] == 500
    assert boom_sig["evidence_id"] == "ev-004"

    # Dismiss transition
    supervisor.record_event(
        "CANDIDATE_SIGNAL_DISMISSED",
        signal_id=robots_sig["signal_id"],
        target_id=profile.target_id,
        evidence_id=robots_sig["evidence_id"],
        reviewer_id="authenticated-supervisor-operator",
        reason="Intentional robots.txt entries; not a finding.",
    )
    after = repo.candidate_signals([], target_id=profile.target_id)
    updated = next(s for s in after if s["signal_id"] == robots_sig["signal_id"])
    assert updated["status"] == "DISMISSED"
    assert updated["dismissal_reason"] == "Intentional robots.txt entries; not a finding."
    report = runner._report_snapshot()
    assert report["executive_summary"]["candidate_signals"] == 1
    assert report["verified_findings"] == []


# 6. Truncation & context diagnostics alignment


def test_truncation_diagnostics_always_name_exact_cause_and_consistent_units(tmp_path):
    profile = _profile()
    budget = ContextBudget("compact_local", 6000, 1500)
    diagnostics = {}
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=[],
        rejection_history=["reason-1", "reason-2", "reason-3"],
        profile=profile,
        budget=budget,
        diagnostics=diagnostics,
    )
    assert prompt
    assert diagnostics["truncated"] is True
    assert diagnostics["rejection_history_truncated"] is True
    assert diagnostics["context_unit"] == "characters"
    assert isinstance(diagnostics["original_input_units"], int)
    assert isinstance(diagnostics["sent_input_units"], int)

    # Verify runner merges provider diagnostics so input_truncated can never be true with all causes false.
    _, _, repo, supervisor, mediator, provider, runner = _setup_stack(tmp_path, [])
    runner._context()
    provider.last_prompt_diagnostics = {
        "rejection_history_truncated": True,
        "original_input_units": 5000,
        "sent_input_units": 4200,
        "context_unit": "characters",
        "truncated": True,
    }
    provider.last_prompt_truncated = True
    merged, truncated = runner._merged_context_diagnostics()
    assert truncated is True
    assert merged["rejection_history_truncated"] is True
    assert merged["original_input_units"] == 5000
    assert merged["sent_input_units"] == 4200

    # Verify provider_details units are unambiguous and internally consistent.
    details = provider_details(provider, budget)
    assert details["context_unit"] == "characters"
    assert details["capacity_units"] == details["capacity_estimation_units"]
    assert details["capacity_estimation_units"] == "utf8_bytes"


def test_llm_input_snapshot_redacts_and_adapter_retains_only_telemetry(tmp_path, monkeypatch):
    from reasoning.llm_adapter import OpenAICompatibleAdapter
    from sentinelgate.supervised_workspace import _SupervisedScopeProvider

    profile, _, repo, _, _, _, runner = _setup_stack(tmp_path, [])
    monkeypatch.setenv("LLM_MAX_EVIDENCE", "5")
    monkeypatch.setattr(repo, "_secret_values", lambda: ("secret-token",))
    records = [
        EvidenceRecord(
            evidence_id=f"ev-{index:03d}", endpoint=profile.base_url + "/",
            http_method="GET", parameter="", payload_sent="", status_code=200,
            response_snippet="<think>private reasoning</think>visible secret-token",
            target_id=profile.target_id,
        )
        for index in range(1, 8)
    ]
    monkeypatch.setattr(repo, "get_evidence_records", lambda **kwargs: records)
    bounded, memory = runner._context()
    adapter = OpenAICompatibleAdapter.__new__(OpenAICompatibleAdapter)
    adapter.profile = profile
    monkeypatch.setattr(adapter, "_request_proposal", lambda *args, **kwargs: (None, {}, "done"))
    provider = _SupervisedScopeProvider(adapter)
    assert provider._checked(ActionProposal(
        proposal_id="response", target_id=profile.target_id,
        action_type=ActionType.RESPOND, summary="Safe summary",
    )).action_type == ActionType.RESPOND
    runner.llm_provider = provider
    provider.generate_supervised_decision(bounded, [], context_memory=memory)
    runner._record_llm_input(
        1, "occ-test", bounded, memory, [], ["<think>private guidance</think>secret-token"],
        provider_diagnostics=provider.last_prompt_diagnostics,
    )
    snapshot = runner.last_llm_input
    assert snapshot["occurrence_id"] == "occ-test"
    assert snapshot["selection_confirmed"]
    assert snapshot["included_evidence_ids"] == [f"ev-{index:03d}" for index in range(3, 8)]
    assert snapshot["omitted_evidence_count"] == 2
    assert snapshot["diagnostics"]["evidence_omitted"] is True
    assert "secret-token" not in str(snapshot)
    assert "private reasoning" not in str(snapshot) and "private guidance" not in str(snapshot)
    assert "visible" in str(snapshot)
    assert not any("prompt" in key and key not in {"last_prompt_diagnostics", "last_prompt_truncated"}
                   for key in vars(adapter))
    assert "visible" not in str(adapter.last_prompt_diagnostics)
    assert "private reasoning" not in str(vars(adapter)) and "visible secret-token" not in str(vars(adapter))


# 7. Termination explanation & orphan saved-runs cleanup


def test_termination_explanation_distinguishes_stop_vs_initial_observation_declined(tmp_path):
    # Case A: ev-001 executed, then operator stops -> must NOT mention declining initial observation.
    profile, session, repo, supervisor, mediator, provider, runner = _setup_stack(
        tmp_path / "stop_after_exec", [], policy_mode="double_check_all"
    )
    supervisor.set_driver_mode("human_driven", reason="test", force=True)
    provider.responses = [None]
    thread = threading.Thread(target=runner.run, daemon=True)
    thread.start()
    _decide_next(supervisor, "approve")  # initial observation executes as ev-001
    _wait_for(lambda: runner.initial_observation is not None)
    snap = supervisor.snapshot()
    supervisor.decide("", "kill", snap["revision"], reason="Operator stop")
    thread.join(timeout=3)
    outcome = session_outcome(supervisor.snapshot()["history"])
    assert outcome["lifecycle"] == "STOPPED"
    assert outcome["termination_reason"] == "OPERATOR_STOPPED"
    assert "initial observation" not in outcome["termination_explanation"].lower()

    # Case B: Operator declines initial-target-observation.
    profile2, session2, repo2, supervisor2, mediator2, provider2, runner2 = _setup_stack(
        tmp_path / "decline_seed", [], policy_mode="double_check_all"
    )
    thread2 = threading.Thread(target=runner2.run, daemon=True)
    thread2.start()
    _decide_next(supervisor2, "reject", reason="Not ready")
    result2 = thread2.join(timeout=3)
    outcome2 = session_outcome(supervisor2.snapshot()["history"])
    assert outcome2["termination_reason"] == "INITIAL_OBSERVATION_DECLINED"
    assert "declined the initial target observation" in outcome2["termination_explanation"].lower()


def test_orphan_saved_run_diagnostics_and_cleanup_archive_and_delete(tmp_path):
    root = tmp_path / "reports"
    root.mkdir()
    orphan_del = "a" * 32
    orphan_arc = "b" * 32
    for rid in (orphan_del, orphan_arc):
        run_dir = root / f"sg-{rid}"
        run_dir.mkdir()
        (run_dir / "supervisor-session.json").write_text(
            json.dumps({
                "version": 1,
                "run_id": rid,
                "status": "stopped",
                "session_state": "STOPPED",
                "created_at": "2026-12-21T00:00:00+00:00",
            }),
            encoding="utf-8",
        )

    catalog = supervisor_report_catalog(root, None, False, "IDLE", set(), set())
    by_id = {row["run_id"]: row for row in catalog["reports"]}
    assert by_id[orphan_del]["is_orphan"] is True
    assert by_id[orphan_del]["cleanup_eligible"] is True
    assert "SNAPSHOT_UNAVAILABLE" in by_id[orphan_del]["orphan_reasons"]

    diag = diagnose_saved_run(root / f"sg-{orphan_del}")
    assert diag["is_orphan"] is True
    assert diag["deletable"] is True

    deleted = cleanup_orphan_run(root, orphan_del, action="delete", reason="No snapshot")
    assert deleted["ok"] is True
    assert deleted["action"] == "delete"
    assert "SNAPSHOT_UNAVAILABLE" in deleted["orphan_reasons"]
    assert not (root / f"sg-{orphan_del}").exists()

    archived = cleanup_orphan_run(root, orphan_arc, action="archive", reason="Retain for audit")
    assert archived["ok"] is True
    assert archived["action"] == "archive"
    assert not (root / f"sg-{orphan_arc}").exists()
    assert len(archived["archived_paths"]) == 1
    assert Path(archived["archived_paths"][0]).exists()


def test_orphan_cleanup_and_signal_dismiss_fastapi_endpoints(tmp_path):
    from fastapi import FastAPI
    from sentinelgate.connected_ui import ConnectedJobs
    from sentinelgate.supervised_workspace import mount_supervised_workspace

    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    app = FastAPI()
    mount_supervised_workspace(app, broker, lambda request: None)

    orphan_post = "c" * 32
    orphan_del = "d" * 32
    for rid in (orphan_post, orphan_del):
        run_dir = broker.root / f"sg-{rid}"
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "supervisor-session.json").write_text(
            json.dumps({
                "version": 1,
                "run_id": rid,
                "status": "stopped",
                "session_state": "STOPPED",
                "created_at": "2026-12-21T00:00:00+00:00",
            }),
            encoding="utf-8",
        )

    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}
    with TestClient(app, base_url=origin, headers=headers) as client:
        # Catalog exposes orphan diagnostics
        cat = client.get("/api/v1/supervisor/reports")
        assert cat.status_code == 200
        by_id = {row["run_id"]: row for row in cat.json()["reports"]}
        assert by_id[orphan_post]["is_orphan"] is True
        assert by_id[orphan_post]["cleanup_eligible"] is True

        # Invalid action -> 400
        bad = client.post(
            f"/api/v1/supervisor/reports/{orphan_post}/cleanup",
            json={"action": "explode"},
        )
        assert bad.status_code == 400
        assert bad.json()["detail"]["code"] == "INVALID_CLEANUP_ACTION"

        # Archive via cleanup endpoint
        resp = client.post(
            f"/api/v1/supervisor/reports/{orphan_post}/cleanup",
            json={"action": "archive", "reason": "Archive orphan"},
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["ok"] is True
        assert data["action"] == "archive"
        assert "SNAPSHOT_UNAVAILABLE" in data["orphan_reasons"]

        # Delete via DELETE ?allow_orphan=true
        del_resp = client.delete(f"/api/v1/supervisor/reports/{orphan_del}?allow_orphan=true")
        assert del_resp.status_code == 200, del_resp.text
        assert del_resp.json()["ok"] is True
        assert not (broker.root / f"sg-{orphan_del}").exists()

        # Dismiss signal validation
        bad_sig = client.post("/api/v1/supervisor/signals/not-a-signal/dismiss", json={})
        assert bad_sig.status_code == 400
        missing_sig = client.post("/api/v1/supervisor/signals/signal-0123456789abcdef/dismiss", json={})
        assert missing_sig.status_code == 404

