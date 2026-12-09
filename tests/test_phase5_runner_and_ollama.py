import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import pytest

from contracts.schemas import ActionProposal, TargetProfile, ToolManifest
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import HTTPClient
from execution.tool_registry import ToolRegistry
from mediator.pipeline_mediator import PipelineMediator
from reasoning import llm_adapter
from reasoning.llm_adapter import (
    DeterministicMockLLMProvider,
    OllamaLLMAdapter,
    build_configured_provider,
)
from sentinelgate.autonomous_runner import SupervisedAssessmentRunner
from sentinelgate.supervisor import SupervisorSession


def _profile():
    return TargetProfile(
        target_id="phase5-lab",
        base_url="http://lab.test:8080",
        allowed_hosts=frozenset({"lab.test"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({8080}),
        allowed_methods=frozenset({"GET", "POST"}),
        allowed_origins=frozenset({"http://lab.test:8080"}),
        authorized=True,
        allowed_ip_cidrs=frozenset({"127.0.0.0/8"}),
    )


def test_tool_registry_loads_json_and_renders_compact_catalog(tmp_path):
    manifest_path = tmp_path / "read_probe.json"
    manifest_path.write_text(json.dumps({
        "name": "read_probe",
        "kind": "proxy",
        "read_only": True,
        "argument_schema": {
            "type": "object",
            "required": ["path"],
            "properties": {"path": {"type": "string", "maxLength": 120}},
        },
    }), encoding="utf-8")

    registry = ToolRegistry()
    loaded = registry.load_directory(str(tmp_path))

    catalog = registry.render_prompt_catalog()
    assert [manifest.name for manifest in loaded] == ["read_probe"]
    assert registry.get("http_request").read_only is True
    assert "- http_request (read-only):" in catalog
    assert '"required":["path"]' in catalog
    assert "\n" not in catalog.split("- read_probe", 1)[1]


def test_tool_registry_rejects_invalid_manifest_schema():
    registry = ToolRegistry()
    invalid = ToolManifest(
        name="bad",
        argument_schema={"properties": {"value": {"type": "unknown"}}},
    )
    with pytest.raises(ValueError, match="Unsupported tool argument type"):
        registry.register(invalid)


def test_ollama_adapter_uses_openai_compatible_json_http(monkeypatch):
    profile = _profile()
    captured = {}
    content = json.dumps({
        "proposal_id": "ollama-recon",
        "target_id": profile.target_id,
        "action_type": "RECON",
        "http_method": "GET",
        "target_url": profile.base_url + "/health",
    })

    def handle(request):
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "model": "qwen3.5:9b",
            "choices": [{
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }],
        })

    monkeypatch.setattr(
        llm_adapter,
        "_build_provider_http_client",
        lambda *_args: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    adapter = OllamaLLMAdapter(profile=profile)
    proposal = adapter.generate_proposal([])

    assert captured["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert captured["body"]["model"] == "qwen3.5:9b"
    assert captured["body"]["response_format"] == {"type": "json_object"}
    assert proposal.proposal_id == "ollama-recon"
    configured = build_configured_provider({"kind": "ollama"}, profile=profile)
    assert isinstance(configured, OllamaLLMAdapter)


def test_ollama_adapter_accepts_completion_signal(monkeypatch):
    profile = _profile()

    def handle(_request):
        return httpx.Response(200, json={
            "model": "qwen3.5:9b",
            "choices": [{
                "message": {"role": "assistant", "content": '{"outcome":"COMPLETE"}'},
                "finish_reason": "stop",
            }],
        })

    monkeypatch.setattr(
        llm_adapter,
        "_build_provider_http_client",
        lambda *_args: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    adapter = OllamaLLMAdapter(profile=profile)

    assert adapter.generate_supervised_proposal([]) is None


class _RecordingSession:
    def __init__(self):
        self.headers = {}
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append(("POST", url))
        return SimpleNamespace(status_code=200, text="approved", headers={}, url=url)

    def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        return SimpleNamespace(status_code=200, text="observed", headers={}, url=url)


class _CapturingMockProvider(DeterministicMockLLMProvider):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.calls = []
        self.second_call = threading.Event()

    def generate_supervised_proposal(
        self,
        context_evidence,
        rejection_history=None,
        *,
        tool_catalog="",
        operator_guidance=None,
        context_memory=None,
    ):
        self.calls.append({
            "tool_catalog": tool_catalog,
            "operator_guidance": list(operator_guidance or []),
            "context_evidence": context_evidence,
        })
        if len(self.calls) >= 2:
            self.second_call.set()
        return super().generate_proposal(context_evidence, rejection_history)


def test_supervised_runner_waits_for_resume_and_feeds_rejection_guidance(tmp_path):
    profile = _profile()
    proposals = [
        ActionProposal(
            proposal_id="needs-review",
            target_id=profile.target_id,
            target_url=profile.base_url + "/profile",
            http_method="POST",
            payload={"name": "candidate"},
        ),
        ActionProposal(
            proposal_id="read-after-review",
            target_id=profile.target_id,
            target_url=profile.base_url + "/health",
            http_method="GET",
        ),
    ]
    provider = _CapturingMockProvider(proposals, profile=profile)
    supervisor = SupervisorSession()
    session = _RecordingSession()
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    mediator = PipelineMediator(
        HTTPClient(profile=profile, target_base_url=profile.base_url, session=session),
        repository,
        AuditObserver(),
        llm_provider=provider,
        profile=profile,
        supervisor=supervisor,
    )
    registry = ToolRegistry()
    runner = SupervisedAssessmentRunner(
        provider, mediator, supervisor, repository,
        tool_registry=registry, max_turns=2,
        report_out=tmp_path / "assessment.json",
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        initial_revision = supervisor.snapshot()["revision"]
        future = pool.submit(runner.run)
        pending = supervisor.wait_for_change(
            initial_revision, timeout=3
        )
        assert pending["pending"][0]["action_id"] == "needs-review"

        paused = supervisor.decide(
            "needs-review", "pause", pending["revision"], reason="reviewing"
        )
        resumed = supervisor.resume(paused["revision"])
        rejected = supervisor.decide(
            "needs-review", "reject", resumed["revision"],
            reason="Use a read-only request instead.",
        )
        assert rejected["feedback"]["decision"] == "REJECTED"
        assert provider.second_call.wait(3)
        result = future.result(timeout=3)

    assert result["status"] == "max_turns"
    assert result["turns"][0]["outcome"]["result"] == "awaiting_approval"
    assert result["turns"][1]["outcome"]["result"] == "success"
    assert session.calls == [("GET", profile.base_url + "/health")]
    assert "Use a read-only request instead." in provider.calls[1]["operator_guidance"][0]
    assert "http_request" in provider.calls[0]["tool_catalog"]
    assert result["report"]["wstg_version"] == "4.2"
    assert result["report"]["finding_count"] == 0
    assert json.loads((tmp_path / "assessment.json").read_text(encoding="utf-8")) == result["report"]
