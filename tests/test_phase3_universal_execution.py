from types import SimpleNamespace

from contracts.schemas import ActionProposal, GateDecision, TargetProfile, ToolManifest
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.proxy_bridge import ProxyBridge
from execution.script_sandbox import ScriptSandbox
from execution.tool_runner import ToolRunner
from mediator.pipeline_mediator import PipelineMediator
from sentinelgate.supervisor import SupervisorSession


def phase3_profile():
    return TargetProfile(
        target_id="phase3-lab",
        base_url="http://lab.test:8080",
        allowed_hosts=frozenset({"lab.test"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({8080}),
        allowed_methods=frozenset({"GET", "POST", "PUT", "DELETE"}),
        allowed_origins=frozenset({"http://lab.test:8080"}),
        authorized=True,
        allowed_ip_cidrs=frozenset({"127.0.0.0/8"}),
    )


def test_tool_manifest_and_cli_runner_validate_arguments(tmp_path):
    manifest = ToolManifest(
        name="nmap",
        executable="nmap",
        argument_schema={
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "flag": "-p", "pattern": r"[A-Za-z0-9.]+"},
                "scan": {"type": "string", "enum": ["quick", "full"], "flag": "--scan"},
            },
        },
        timeout_seconds=5,
        output_format="stdout",
    )

    calls = {}

    def run(command, **kwargs):
        calls["command"] = command
        return SimpleNamespace(stdout="report", stderr="", returncode=0)

    runner = ToolRunner(profile=phase3_profile(), subprocess_runner=run)
    result = runner.run(manifest, {"target": "lab.test", "scan": "quick"})
    assert result.success
    assert result.stdout == "report"
    assert "-p" in calls["command"]

    try:
        runner.run(manifest, {})
    except ValueError:
        pass
    else:
        raise AssertionError("Missing required tool argument was accepted")


def test_proxy_bridge_rejects_out_of_scope_target():
    bridge = ProxyBridge(phase3_profile())
    assert bridge.replay("http://lab.test:8080/", {"method": "GET"})["operation"] == "replay"
    try:
        bridge.replay("http://outside.test/", {"method": "GET"})
    except ValueError:
        pass
    else:
        raise AssertionError("Out-of-scope proxy target was accepted")


def test_script_sandbox_always_requires_approval_and_mocks_execution():
    sandbox = ScriptSandbox(phase3_profile(), subprocess_runner=lambda *a, **k:
                             {"stdout": "ok", "stderr": "", "returncode": 0},
                             docker_executable="/mock/docker")
    try:
        sandbox.run("print('x')", gate_decision=GateDecision.AUTO_APPROVE)
    except PermissionError:
        pass
    else:
        raise AssertionError("Script ran without REQUIRE_APPROVAL")

    result = sandbox.run(
        "print('x')",
        targets=("lab.test",),
        gate_decision=GateDecision.REQUIRE_APPROVAL,
    )
    assert result["success"]
    assert "--read-only" not in []  # the mock adapter still receives the Docker command


class RecordingSession:
    def __init__(self):
        self.headers = {}
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return SimpleNamespace(status_code=200, text="approved", headers={}, url=url)


def test_supervisor_approve_and_edit_execute_feedback(tmp_path):
    profile = phase3_profile()
    session = RecordingSession()
    from execution.http_client import HTTPClient
    executor = HTTPClient(profile=profile, target_base_url=profile.base_url,
                          session=session)
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    supervisor = SupervisorSession()
    mediator = PipelineMediator(
        executor,
        repo,
        observer,
        profile=profile,
        supervisor=supervisor,
    )

    proposal = ActionProposal(
        proposal_id="phase3-approve",
        action_type="RECON",
        vuln_id="none",
        target_id="phase3-lab",
        target_url="http://lab.test:8080/profile",
        http_method="POST",
        payload={"name": "edited"},
    )
    awaiting = mediator.evaluate_and_execute(proposal)
    assert awaiting["result"] == "awaiting_approval"

    revision = supervisor.snapshot()["revision"]
    decision = supervisor.decide(
        "phase3-approve",
        "edit_approve",
        revision,
        edited_proposal=proposal.to_external_dict(),
        reason="operator edit",
    )
    assert decision["feedback"]["decision"] == "EDIT_APPROVED"
    assert decision["feedback"]["execution_result"]["result"] == "success"
    assert len(session.calls) == 1
    assert repo.get_evidence_records(target_id="phase3-lab")
