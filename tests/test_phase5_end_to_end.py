import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from contracts.schemas import ActionProposal, TargetProfile
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import HTTPClient
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import DeterministicMockLLMProvider
from sentinelgate.autonomous_runner import SupervisedAssessmentRunner
from sentinelgate.supervisor import SupervisorSession


@pytest.fixture
def loopback_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"loopback healthy"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = b"state changed"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _profile(loopback_server):
    port = loopback_server.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    return TargetProfile(
        target_id="loopback-phase5",
        base_url=origin,
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({port}),
        allowed_methods=frozenset({"GET", "POST"}),
        authorized=True,
        allowed_origins=frozenset({origin}),
        allowed_ip_cidrs=frozenset({"127.0.0.0/8"}),
    )


def _runner(tmp_path, loopback_server, proposals, *, max_turns=2):
    profile = _profile(loopback_server)
    provider = DeterministicMockLLMProvider(proposals, profile=profile)
    supervisor = SupervisorSession()
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    mediator = PipelineMediator(
        HTTPClient(profile=profile, target_base_url=profile.base_url),
        repository,
        AuditObserver(),
        llm_provider=provider,
        profile=profile,
        supervisor=supervisor,
    )
    runner = SupervisedAssessmentRunner(
        provider,
        mediator,
        supervisor,
        repository,
        max_turns=max_turns,
        report_out=tmp_path / "report.json",
    )
    return profile, provider, supervisor, repository, mediator, runner


def test_loopback_readonly_autoapprove_records_sanitized_evidence(tmp_path, loopback_server):
    profile = _profile(loopback_server)
    profile, provider, supervisor, repository, mediator, runner = _runner(
        tmp_path,
        loopback_server,
        [ActionProposal(
            proposal_id="read-loopback",
            target_id=profile.target_id,
            target_url=profile.base_url + "/health",
            http_method="GET",
            reasoning_note="Read-only loopback health observation.",
        )],
        max_turns=1,
    )

    result = runner.run()

    assert result["status"] == "max_turns"
    assert result["turns"][0]["outcome"]["result"] == "success"
    records = repository.get_evidence_records(target_id=profile.target_id)
    assert records
    assert all(len(record.response_snippet) <= 500 for record in records)


def test_loopback_out_of_scope_denial_is_fed_back(tmp_path, loopback_server):
    profile = _profile(loopback_server)
    proposals = [ActionProposal(
        proposal_id="out-of-scope",
        target_id=profile.target_id,
        target_url="http://127.0.0.1:1/private",
        http_method="GET",
    )]
    provider = DeterministicMockLLMProvider(proposals, profile=profile)
    supervisor = SupervisorSession()
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    mediator = PipelineMediator(
        HTTPClient(profile=profile, target_base_url=profile.base_url),
        repository,
        AuditObserver(),
        llm_provider=provider,
        profile=profile,
        supervisor=supervisor,
    )
    runner = SupervisedAssessmentRunner(
        provider, mediator, supervisor, repository,
        max_turns=1, report_out=tmp_path / "report.json",
    )

    result = runner.run()

    assert result["turns"][0]["outcome"]["result"] == "rejected"
    assert result["turns"][0]["outcome"]["verdict"]["decision"] == "DENY"
    assert mediator.rejection_history


def test_loopback_edit_approve_and_report(tmp_path, loopback_server):
    profile = _profile(loopback_server)
    proposals = [
        ActionProposal(
            proposal_id="change-loopback",
            target_id=profile.target_id,
            target_url=profile.base_url + "/profile",
            http_method="POST",
            payload={"name": "before"},
            param_location="json_body",
        ),
        ActionProposal(
            proposal_id="read-after-reject",
            target_id=profile.target_id,
            target_url=profile.base_url + "/health",
            http_method="GET",
        ),
    ]
    provider = DeterministicMockLLMProvider(proposals, profile=profile)
    supervisor = SupervisorSession()
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    mediator = PipelineMediator(
        HTTPClient(profile=profile, target_base_url=profile.base_url),
        repository,
        AuditObserver(),
        llm_provider=provider,
        profile=profile,
        supervisor=supervisor,
    )
    runner = SupervisedAssessmentRunner(
        provider, mediator, supervisor, repository,
        max_turns=2, report_out=tmp_path / "report.json",
    )

    def run():
        return runner.run()

    result_slot = {}
    initial = supervisor.snapshot()
    thread = threading.Thread(target=lambda: result_slot.setdefault("result", run()), daemon=True)
    thread.start()
    pending = supervisor.wait_for_change(initial["revision"], timeout=3)
    assert pending["state"] == "AWAITING_APPROVAL"
    edited = dict(pending["pending"][0]["proposal"])
    edited["payload"] = {"name": "edited"}
    approved = supervisor.decide(
        pending["pending"][0]["action_id"],
        "edit_approve",
        pending["revision"],
        edited_proposal=edited,
        reason="Edited for the loopback fixture.",
    )
    assert approved["feedback"]["decision"] == "EDIT_APPROVED"

    thread.join(timeout=5)
    result = result_slot["result"]

    report_path = tmp_path / "report.json"
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["wstg_version"] == "4.2"
    assert isinstance(report["findings"], list)
    assert result["turns"][0]["outcome"]["result"] == "awaiting_approval"


def test_loopback_reject_feeds_operator_guidance(tmp_path, loopback_server):
    profile = _profile(loopback_server)
    proposals = [
        ActionProposal(
            proposal_id="reject-loopback",
            target_id=profile.target_id,
            target_url=profile.base_url + "/profile",
            http_method="POST",
            payload={"name": "stateful"},
        ),
        ActionProposal(
            proposal_id="read-after-reject",
            target_id=profile.target_id,
            target_url=profile.base_url + "/health",
            http_method="GET",
        ),
    ]
    provider = DeterministicMockLLMProvider(proposals, profile=profile)
    supervisor = SupervisorSession()
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    mediator = PipelineMediator(
        HTTPClient(profile=profile, target_base_url=profile.base_url),
        repository,
        AuditObserver(),
        llm_provider=provider,
        profile=profile,
        supervisor=supervisor,
    )
    runner = SupervisedAssessmentRunner(
        provider, mediator, supervisor, repository,
        max_turns=2, report_out=tmp_path / "reject-report.json",
    )
    result_slot = {}
    initial_revision = supervisor.snapshot()["revision"]
    thread = threading.Thread(
        target=lambda: result_slot.setdefault("result", runner.run()),
        daemon=True,
    )
    thread.start()
    pending = supervisor.wait_for_change(initial_revision, timeout=3)
    rejected = supervisor.decide(
        pending["pending"][0]["action_id"],
        "reject",
        pending["revision"],
        reason="Use a read-only health check instead.",
    )
    assert rejected["feedback"]["decision"] == "REJECTED"
    thread.join(timeout=5)
    assert "result" in result_slot
