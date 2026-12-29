"""End-to-end standard pentest lifecycle and stage-gated governance verification."""

import pytest

from contracts.schemas import (
    ActionProposal,
    ActionType,
    AssessmentStage,
    GateDecision,
    GateVerdict,
    ParamLocation,
    TargetProfile,
    VulnClass,
)
from evidence_store.repository import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import ExecutionAuthority, ExecutionAuthorizationError
from execution.http_client import HTTPClient
from mediator.pipeline_mediator import PipelineMediator
from sentinelgate.governance import OPERATOR_ROLE


class _FakeResponse:
    def __init__(
        self,
        status_code=200,
        text="ok",
        headers=None,
        url="http://local-lab.test:8087/robots.txt",
    ):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {"Content-Type": "text/plain"}
        self.url = url
        self.content = text.encode("utf-8")

    def iter_content(self, chunk_size=8192):
        yield self.content

    def close(self):
        pass


class _RecordingSession:
    def __init__(self):
        self.headers = {}
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if "/api/users" in url:
            return _FakeResponse(
                text='{"users": []}',
                headers={"Content-Type": "application/json"},
                url=url,
            )
        return _FakeResponse(text="User-agent: *\nDisallow: /admin\n", url=url)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def head(self, url, **kwargs):
        return self.request("HEAD", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)


def _build_profile() -> TargetProfile:
    return TargetProfile(
        target_id="target-standard-chain",
        base_url="http://local-lab.test:8087",
        allowed_hosts=frozenset({"local-lab.test"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({8087}),
        allowed_methods=frozenset({"GET", "HEAD", "POST"}),
        allowed_origins=frozenset({"http://local-lab.test:8087"}),
        authorized=True,
        allowed_ip_cidrs=frozenset({"127.0.0.0/8"}),
    )


def _build_mediator(tmp_path):
    profile = _build_profile()
    session = _RecordingSession()
    client = HTTPClient(profile=profile, session=session)
    repo = EvidenceRepository(storage_dir=str(tmp_path / "audit"))
    repo.enable_session_ledger()
    observer = AuditObserver()
    mediator = PipelineMediator(
        client,
        repo,
        observer,
        profile=profile,
        managed_execution=True,
    )
    return profile, repo, mediator, client, session


def test_standard_chain_stage_gating_and_controlled_returns(tmp_path):
    profile, repo, mediator, client, session = _build_mediator(tmp_path)

    # 1. Pre-engagement scoping & authorization -> enters DISCOVERY_BASELINE
    repo.append_session_event(
        {
            "event": "SESSION_CREATED",
            "target_id": profile.target_id,
            "session_id": "sess-chain-1",
        }
    )
    repo.append_session_event(
        {
            "event": "AUTHORIZATION_CONFIRMED",
            "target_id": profile.target_id,
            "operator": "reviewer",
        }
    )
    assert repo.review_projection()["current_stage"] == AssessmentStage.DISCOVERY_BASELINE.value

    # 2. DISCOVERY_BASELINE: RECON is permitted, ENUMERATION/VERIFICATION/EXPLOIT are blocked
    recon_prop = ActionProposal.from_external_dict(
        {
            "action_id": "act-recon-1",
            "target_id": profile.target_id,
            "action_type": ActionType.RECON.value,
            "vuln_class": VulnClass.NONE.value,
            "vuln_id": "none",
            "target_url": "http://local-lab.test:8087/robots.txt",
            "http_method": "GET",
            "rationale": "Baseline passive endpoint discovery.",
        }
    )
    recon_res = mediator.process_proposal(recon_prop)
    assert recon_res["result"] == "success"
    assert len(session.calls) == 1
    recon_evidence_id = repo.get_evidence_records(target_id=profile.target_id)[0].evidence_id

    premature_enum = ActionProposal.from_external_dict(
        {
            "action_id": "act-enum-blocked",
            "target_id": profile.target_id,
            "action_type": ActionType.ENUMERATION.value,
            "vuln_class": VulnClass.NONE.value,
            "vuln_id": "none",
            "target_url": "http://local-lab.test:8087/api/users",
            "http_method": "GET",
            "parameter": "id",
            "param_location": ParamLocation.QUERY.value,
            "rationale": "Premature enumeration during baseline stage.",
        }
    )
    blocked_res = mediator.process_proposal(premature_enum)
    assert blocked_res["result"] == "rejected"
    assert "DISCOVERY_BASELINE" in blocked_res["reason"]
    assert len(session.calls) == 1

    # 3. Advance DISCOVERY_BASELINE -> SURFACE_INVENTORY: ENUMERATION now allowed (with citation)
    repo.append_session_event(
        {
            "event": "STAGE_TRANSITIONED",
            "target_id": profile.target_id,
            "from_stage": AssessmentStage.DISCOVERY_BASELINE.value,
            "to_stage": AssessmentStage.SURFACE_INVENTORY.value,
        }
    )
    enum_ok = mediator.process_proposal(
        ActionProposal.from_external_dict(
            {
                "action_id": "act-enum-1",
                "target_id": profile.target_id,
                "action_type": ActionType.ENUMERATION.value,
                "vuln_class": VulnClass.NONE.value,
                "vuln_id": "none",
                "target_url": "http://local-lab.test:8087/api/users",
                "http_method": "GET",
                "parameter": "id",
                "param_location": ParamLocation.QUERY.value,
                "cited_evidence_ids": [recon_evidence_id],
                "rationale": "Enumerate query parameters after baseline.",
            }
        )
    )
    assert enum_ok["result"] == "awaiting_approval"
    assert enum_ok["gate_decision"] == GateDecision.REQUIRE_APPROVAL.value
    assert enum_ok["verdict"]["approved"] is True
    assert len(session.calls) == 1

    # 4. ExecutionAuthority binds grants to exact request parameters (tampering fails closed)
    authority = ExecutionAuthority(ttl_seconds=30)
    context_digest = "a" * 64
    grant = authority.issue(
        GateVerdict(approved=True, reason="ok", proposal_id="act-enum-1"),
        target_id=profile.target_id,
        proposal_id="act-enum-1",
        context_digest=context_digest,
        request={
            "endpoint": "http://local-lab.test:8087/api/users",
            "method": "GET",
            "payload": {"id": "1"},
            "parameter": "id",
            "param_location": ParamLocation.QUERY.value,
        },
    )
    with pytest.raises(ExecutionAuthorizationError):
        authority.consume(
            grant,
            target_id=profile.target_id,
            proposal_id="act-enum-1",
            context_digest=context_digest,
            request={
                "endpoint": "http://local-lab.test:8087/api/users",
                "method": "GET",
                "payload": {"id": "2 OR 1=1"},
                "parameter": "id",
                "param_location": ParamLocation.QUERY.value,
            },
        )

    # 5. Advance SURFACE_INVENTORY -> CONTROL_VERIFICATION and verify controlled return to SURFACE_INVENTORY
    repo.append_session_event(
        {
            "event": "STAGE_TRANSITIONED",
            "target_id": profile.target_id,
            "from_stage": AssessmentStage.SURFACE_INVENTORY.value,
            "to_stage": AssessmentStage.CONTROL_VERIFICATION.value,
        }
    )
    assert repo.review_projection()["current_stage"] == AssessmentStage.CONTROL_VERIFICATION.value

    repo.append_session_event(
        {
            "event": "STAGE_TRANSITIONED",
            "target_id": profile.target_id,
            "from_stage": AssessmentStage.CONTROL_VERIFICATION.value,
            "to_stage": AssessmentStage.SURFACE_INVENTORY.value,
            "reviewer_id": OPERATOR_ROLE,
        }
    )
    assert repo.review_projection()["current_stage"] == AssessmentStage.SURFACE_INVENTORY.value

    # 6. Transition to REVIEW_AND_REPORTING blocks all active execution
    repo.append_session_event(
        {
            "event": "STAGE_TRANSITIONED",
            "target_id": profile.target_id,
            "from_stage": AssessmentStage.SURFACE_INVENTORY.value,
            "to_stage": AssessmentStage.CONTROL_VERIFICATION.value,
        }
    )
    repo.append_session_event(
        {
            "event": "STAGE_TRANSITIONED",
            "target_id": profile.target_id,
            "from_stage": AssessmentStage.CONTROL_VERIFICATION.value,
            "to_stage": AssessmentStage.REVIEW_AND_REPORTING.value,
        }
    )
    post_review = mediator.process_proposal(recon_prop)
    assert post_review["result"] == "rejected"
    assert post_review["reason"] == "STAGE_EXECUTION_PROHIBITED"
    assert len(session.calls) == 1


def test_policy_chain_pinned():
    from dataclasses import replace
    from gate.handlers import GatePolicyConfig, VerificationGatePipeline

    profile = replace(_build_profile(), base_url="https://review.invalid",
                      allowed_hosts=frozenset({"review.invalid"}), allowed_schemes=frozenset({"https"}),
                      allowed_ports=frozenset({443}), allowed_origins=frozenset({"https://review.invalid"}))
    gate = VerificationGatePipeline(GatePolicyConfig.from_profile(profile))
    digest = gate.bind_execution_policy(profile)
    first = digest()
    node = gate._head_filter
    for name in ("SyntacticSanityFilter", "NetworkScopeBoundaryFilter",
                 "DuplicateActionSuppressionFilter", "EvidenceCitationIntegrityFilter",
                 "VulnerabilityStrategyFilter"):
        assert type(node).__name__ == name
        node = node._successor
    assert node is None and digest() == first
    gate.config = replace(gate.config)
    with pytest.raises(ValueError, match="replaced"):
        digest()


def test_governed_archive_and_next_session(tmp_path, monkeypatch):
    import json
    from pathlib import Path
    from threading import Event
    import time
    from fastapi.testclient import TestClient
    from sentinelgate import supervised_workspace as workspace
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner
    from sentinelgate.supervisor import session_outcome
    from tests.test_supervised_workspace import _runtime_test_app
    from tests.test_release_governance import _release_dependency
    from reporting.assessment_report import audit_report_dir, mirror_supervisor_session
    from reporting.publication import REPORT

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "mirror"))
    app, broker = _runtime_test_app(tmp_path)
    from dataclasses import replace
    profile = replace(_build_profile(), base_url="http://127.0.0.1:8087",
                      allowed_hosts=frozenset({"127.0.0.1"}),
                      allowed_origins=frozenset({"http://127.0.0.1:8087"}))
    monkeypatch.setattr(workspace, "_browser_supervisor_profile", lambda _: (profile, profile.base_url + "/"))
    ready, finish = Event(), Event()
    repositories = []

    def fixture_run(self):
        repositories.append(self.evidence_repository)
        ready.set()
        assert finish.wait(10)
        for before, after in (("DISCOVERY_BASELINE", "SURFACE_INVENTORY"),
                              ("SURFACE_INVENTORY", "CONTROL_VERIFICATION"),
                              ("CONTROL_VERIFICATION", "DISCOVERY_BASELINE"),
                              ("DISCOVERY_BASELINE", "SURFACE_INVENTORY"),
                              ("SURFACE_INVENTORY", "CONTROL_VERIFICATION")):
            self.supervisor.record_event("STAGE_TRANSITIONED", from_stage=before,
                                         to_stage=after, reviewer_id=OPERATOR_ROLE)
        self.status = "max_turns"
        self.supervisor.record_event("EXECUTION_OUTCOME", lifecycle="BUDGET_EXHAUSTED",
                                     status=self.status, target_id=profile.target_id)
        self._export_report()
        return dict(status=self.status, turns=[])

    monkeypatch.setattr(SupervisedAssessmentRunner, "run", fixture_run)
    origin = "http://127.0.0.1:8000"
    base = "/api/v1/supervisor"
    from types import SimpleNamespace
    from unittest.mock import Mock
    fake_provider = SimpleNamespace(
        max_output_tokens=0,
        client=SimpleNamespace(
            close=Mock(), models=SimpleNamespace(list=Mock())
        ),
        model_identity=lambda: "fixture",
    )
    monkeypatch.setattr(
        workspace, "build_configured_provider",
        lambda *args, **kwargs: fake_provider,
    )
    monkeypatch.setattr(
        "execution.http_client.HTTPClient.send_request",
        lambda self, target_url, *, method: {"status_code": 204},
    )
    provider_config = {
        "kind": "ollama",
        "model": "fixture",
        "base_url": "http://127.0.0.1:11434/v1",
    }
    setup = dict(target_url=profile.base_url + "/", authorized_scope=True, policy_mode="double_check_all",
                 provider=provider_config, max_steps=1)

    def stopped(client):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            snapshot = client.get(base).json()
            if snapshot["runner"]["report_available"]:
                return snapshot
            time.sleep(.02)
        pytest.fail("No published report")

    with TestClient(app, base_url=origin) as client:
        assert client.post(base + "/stage", json={}).status_code == 403
        client.headers.update({"Origin": origin, "X-SG-Operator-Token": broker.token})
        checked = client.post(base + "/check-target", json={
            "target_url": setup["target_url"], "authorized_scope": True,
        })
        tested = client.post(base + "/test-provider", json={
            **provider_config, "target_url": setup["target_url"],
            "provider_mode": "ollama", "launcher": None,
        })
        assert checked.json()["ok"] is True and tested.json()["ok"] is True
        setup["prerequisites"] = {
            "target_verification": checked.json()["verification_id"],
            "provider_verification": tested.json()["verification_id"],
            "provider_mode": "ollama",
            "launcher": None,
        }
        try:
            assert client.post(base + "/start", json=setup).status_code == 200
            assert ready.wait(5)
            live = client.get(base).json()
            runner = live["runner"]
            assert live["current_stage"] == "DISCOVERY_BASELINE"
            assert live["stage_readiness"]["allowed_next_stages"] == []
            identity = dict(session_id=runner["session_id"], revision=runner["journal_revision"])
            assert client.post(base + "/stage", json=dict(identity, stage="SURFACE_INVENTORY")).status_code == 409
        finally:
            finish.set()
        status = stopped(client)
        repo = repositories[0]
        assert status["stage_history"][0]["from_stage"] == "PLANNING"
        assert status["current_stage"] == "REVIEW_AND_REPORTING"
        identity["revision"] = status["runner"]["journal_revision"]
        assert identity["revision"] == repo.get_session_accounting()["revision"]
        assert client.post(base + "/review/complete", json=dict(identity, reason="Partial review")).status_code == 200
        signed = client.get(base).json()
        assert signed["stage_readiness"]["can_archive"]
        identity["revision"] = signed["runner"]["journal_revision"]
        folder = Path(repo.storage_dir).parent
        mirror_supervisor_session(folder)
        mirror = audit_report_dir(folder)
        assert (mirror / REPORT).read_bytes() == (folder / REPORT).read_bytes()
        assert (mirror / "supervisor-session.json").read_bytes() == (folder / "supervisor-session.json").read_bytes()
        report = client.get(base + "/report").json()
        assert report["coverage_counts"]["NOT_ASSESSED"] == 97
        assert report["source_revision"] == identity["revision"]
        state = json.loads((folder / "evidence/session-state.json").read_bytes())
        for item in (state, signed, report, session_outcome(repo.load_supervisor_events())):
            assert item["assessment_completeness"] == "INCOMPLETE"
        sarif = client.get(base + "/report?format=sarif").json()
        assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"] == []
        schema = Path(__file__).parent / "schemas/sarif-schema-2.1.0.json"
        _release_dependency("jsonschema").validate(sarif, json.loads(schema.read_bytes()))
        request = dict(identity, stage="SIGNED_OFF_AND_ARCHIVED", confirm=True)
        assert client.post(base + "/stage", json=request).status_code == 200
        assert client.get(base).json()["current_stage"] == request["stage"]
        journal = folder / "evidence/session-events.jsonl"
        before = journal.read_bytes(), (folder / REPORT).read_bytes()
        assert client.post(base + "/stage", json=request).status_code == 409
        assert client.delete(base + "/reports/" + runner["run_id"]).status_code == 409
        assert client.post(base + "/start", json=setup).status_code == 200
        assert stopped(client)["runner"]["run_id"] != runner["run_id"]
        assert before == (journal.read_bytes(), (folder / REPORT).read_bytes())


def test_legacy_stage_replay_and_projection(tmp_path):
    repo = EvidenceRepository(str(tmp_path))
    repo.append_session_event(dict(event="AUTHORIZATION_CONFIRMED", target_id="sample"))
    repo.append_session_event(dict(event="STAGE_TRANSITIONED", from_stage="DISCOVERY_BASELINE",
                                   to_stage="CONTROL_VERIFICATION"))
    (tmp_path / "session-state.json").write_bytes(b"{")
    restored = EvidenceRepository(str(tmp_path))
    assert restored.review_projection()["current_stage"] == "CONTROL_VERIFICATION"
    assert restored.load_session_events() == repo.load_session_events()


@pytest.mark.parametrize("marker", [".sentinelgate-publication-pending",
                                     ".sentinelgate-archive-pending.json", ".sentinelgate-mirror-pending"])
def test_sealing_pending_states(tmp_path, monkeypatch, marker):
    from reporting.publication import seal_audit_directory, verify_audit_directory
    monkeypatch.setenv("SG_AUDIT_INTEGRITY_KEY", "synthetic-only-" * 4)
    (tmp_path / "fixture.json").write_text("{}")
    path = tmp_path / marker
    path.touch()
    assert verify_audit_directory(tmp_path)["state"] == "INCOMPLETE"
    with pytest.raises(ValueError):
        seal_audit_directory(tmp_path)
    path.unlink()
    assert seal_audit_directory(tmp_path)["state"] == "SEALED"
    assert verify_audit_directory(tmp_path)["state"] == "VERIFIED"


def test_public_flag_contract(monkeypatch, capsys, tmp_path):
    import argparse
    from sentinelgate import cli, service
    launcher = service
    seen = set()
    original = argparse._ActionsContainer.add_argument

    def track(parser, *args, **kwargs):
        seen.update(name for name in args if name.startswith("--"))
        return original(parser, *args, **kwargs)

    monkeypatch.setattr(argparse._ActionsContainer, "add_argument", track)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    for main in (cli.main, service.main, launcher.launch_main, service.launch_desktop):
        with pytest.raises(SystemExit) as exit_info:
            main(["--help"])
        assert exit_info.value.code == 0
        assert ("--version" if main is cli.main else "--port") in capsys.readouterr().out
    assert set("""--help --version --profile --suite --responses --model-id --model --out
        --proposal --context-id --run-id --response --port --timeout --context-digest --audit-root
        --format --connected-journal --managed-audit --observations --adaptive --turn-log --review-capture
        --provider --stdio-model --model-responses --env-file --target-url --allowed-cidr --provider-url
        --tools-dir --max-turns --report-out --workspace --connected-provider --provider-directory
        --workspace-login --managed-audit-directory --supervised-headers --shutdown-on-cleanup
        --managed-backend-status --provider-env-file --allow-profile-registration --open-browser
        --copy-token --no-browser --no-clipboard --stop --native""".split()) == seen
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0 and capsys.readouterr().out.startswith("sentinelgate ")
    assert cli.main(["supervise", "--target-url", "https://review.invalid",
                     "--allowed-cidr", "127.0.0.0/8"]) == 2
    assert "sentinelgate-api" in capsys.readouterr().err


def test_optional_checks_disabled(monkeypatch, tmp_path):
    from tests import test_full_pipeline as pipeline, test_gate_and_reasoning as gate
    from tests import test_mediator_and_execution as integration
    from tests.test_release_governance import _release_dependency
    import socket
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("Network access"))
    for name in ("SG_DOCKER_TESTS", "SG_DOCKER_RECON", "SG_GROQ_TEST", "SG_REAL_CLIENT_PILOT",
                 "SG_VERIFY_DOCKER_ISOLATION", "SG_LIVE_CAPTURE_REVIEW"):
        monkeypatch.delenv(name, raising=False)
    for check in (pipeline.test_live_docker_api_rejects_unsafe_requests,
                  pipeline.test_live_docker_juice_shop_recon_creates_evidence,
                  pipeline.test_sg_live_docker_network_isolation,
                  lambda: gate.test_live_groq_proposal_passes_through_gate_without_execution(monkeypatch),
                  lambda: integration.test_adaptive_capture_live_acceptance(tmp_path)):
        with pytest.raises(pytest.skip.Exception):
            check()
    monkeypatch.setenv("SG_REQUIRE_RELEASE_CHECKS", "1")
    with pytest.raises(pytest.fail.Exception):
        _release_dependency("sentinelgate_missing_release_fixture")
    monkeypatch.setenv("SG_API_URL", "https://review.invalid")
    with pytest.raises(ValueError, match="loopback"):
        pipeline._live_api_request("/health")


def test_offline_configuration(tmp_path):
    import os
    from pathlib import Path
    import subprocess
    import sys
    from demos.release_smoke import private_env

    root = Path(__file__).parents[1]
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "fixture.json").write_bytes((root / "docs/examples/supervised/profile.json").read_bytes())
    config_dir = tmp_path / "config"
    run_audit_dir = tmp_path / "runs"
    audit_dir = tmp_path / "audit"
    for directory in (config_dir, run_audit_dir, audit_dir):
        os.mkdir(directory)
    env = dict(private_env(), SENTINELGATE_CONFIG_DIR=os.fspath(config_dir),
               SENTINELGATE_RUN_AUDIT_DIR=os.fspath(run_audit_dir),
               AUDIT_LOG_DIR=os.fspath(audit_dir),
               SENTINELGATE_PREVIEW_PROFILE_DIR=str(profiles),
               SENTINELGATE_PROVIDER_CONFIG="ignored-offline", LLM_PROVIDER_MODE="mock",
               SG_TRUSTED_PROVIDER_URLS='["https://review.invalid"]')
    probe = """
import main
assert main.RUNTIME_MODE == "offline" and main._PROVIDER_CONFIG_TEXT is None
assert len(main._preview_profiles()) == 1
config = dict(kind="openai-compatible", base_url="https://review.invalid")
assert main._validate_runtime_provider_destination(config) == config
try:
    main._validate_runtime_provider_destination(dict(config, base_url="https://other.invalid"))
except ValueError:
    pass
else:
    raise AssertionError("Unexpected provider destination")
"""
    subprocess.run([sys.executable, "-B", "-c", probe], cwd=root, env=env, check=True, timeout=30)


def test_workspace_client_options(tmp_path, monkeypatch):
    from sentinelgate import cli, client
    from unittest.mock import Mock
    evaluate = Mock(return_value={"status": "ABSTAIN"})
    monkeypatch.setattr(client, "evaluate_response", evaluate)
    monkeypatch.setenv("SG_WORKSPACE_TOKEN", "synthetic-only")
    path = tmp_path / "response.txt"
    path.write_text("{}")
    cli.main(["submit", "--response", str(path), "--context-id", "fixture",
              "--port", "8001", "--timeout", "2"])
    evaluate.assert_called_once_with("{}", context_id="fixture", run_id=None, port=8001,
                                     timeout=2, workspace_token="synthetic-only")
