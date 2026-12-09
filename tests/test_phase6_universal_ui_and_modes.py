import json
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from contracts.schemas import (
    ActionProposal,
    ActionType,
    GateDecision,
    load_target_profile,
)
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
from reasoning.llm_adapter import (
    OpenAICompatibleLLMAdapter,
    ProviderOutputError,
    build_configured_provider,
)


ROOT = Path(__file__).resolve().parents[1]


def _profile():
    return load_target_profile(ROOT / "docs" / "examples" / "supervised" / "profile.json")


def _proposal(*, method="GET", parameter="", payload=""):
    profile = _gate_profile()
    return ActionProposal(
        proposal_id="phase6-proposal",
        action_type=ActionType.RECON,
        target_url=profile.base_url + "/health",
        http_method=method,
        parameter=parameter,
        payload=payload,
        target_id=profile.target_id,
    )


def _gate_profile():
    return replace(
        _profile(),
        allowed_methods=frozenset({"GET", "HEAD", "POST"}),
        max_payload_length=1024,
    )


def test_openai_compatible_provider_uses_env_key_and_redacts_it(monkeypatch):
    profile = _profile()
    api_key = "phase6-secret-not-for-logs"
    monkeypatch.setenv("PHASE6_API_KEY", api_key)
    calls = {}
    proposal = _proposal()
    response_content = {
        "value": json.dumps({
            "proposal_id": proposal.proposal_id,
            "target_id": profile.target_id,
            "action_type": "RECON",
            "http_method": "GET",
            "target_url": proposal.target_url,
        })
    }

    class Completions:
        def create(self, **kwargs):
            calls["request"] = kwargs
            return SimpleNamespace(
                model="fixture-model",
                choices=[SimpleNamespace(
                    finish_reason="stop",
                    message=SimpleNamespace(
                        role="assistant",
                        content=response_content["value"],
                        tool_calls=None,
                        function_call=None,
                        audio=None,
                        refusal=None,
                    ),
                )],
            )

    def openai_factory(**kwargs):
        calls["client"] = kwargs
        return SimpleNamespace(
            chat=SimpleNamespace(completions=Completions()),
            close=Mock(),
        )

    monkeypatch.setitem(
        sys.modules, "openai", SimpleNamespace(OpenAI=openai_factory)
    )
    provider = build_configured_provider(
        {
            "kind": "api",
            "base_url": "https://provider.example.test/v1",
            "model": "fixture-model",
            "api_key_env": "PHASE6_API_KEY",
            "json_mode": True,
            "timeout_seconds": 4,
            "max_retries": 1,
        },
        profile=profile,
    )
    assert isinstance(provider, OpenAICompatibleLLMAdapter)
    generated = provider.generate_proposal([])
    assert generated.target_url == proposal.target_url
    assert calls["client"]["api_key"] == api_key
    assert calls["client"]["max_retries"] == 1
    assert calls["request"]["response_format"] == {"type": "json_object"}
    assert api_key not in json.dumps(calls["request"])
    assert api_key not in repr(provider.model_identity("fixture-model"))
    assert api_key not in repr(generated)
    response_content["value"] = api_key
    with pytest.raises(ProviderOutputError) as failure:
        provider.generate_proposal([])
    assert failure.value.code == "SENSITIVE_PROVIDER_OUTPUT"
    assert api_key not in str(failure.value)
    provider.client.close()


def test_openai_compatible_provider_rejects_reserved_or_missing_key_env(monkeypatch):
    profile = _profile()
    with pytest.raises(ValueError):
        build_configured_provider(
            {
                "kind": "openai_compatible",
                "base_url": "https://provider.example.test/v1",
                "model": "fixture",
                "api_key_env": "SG_WORKSPACE_TOKEN",
            },
            profile=profile,
        )
    with pytest.raises(ValueError):
        OpenAICompatibleLLMAdapter(
            base_url="https://provider.example.test/v1",
            model="fixture",
            api_key_env="PHASE6_MISSING_KEY",
            profile=profile,
        )


@pytest.mark.parametrize(
    ("mode", "decision"),
    [
        ("balanced", GateDecision.AUTO_APPROVE),
        ("double_check_all", GateDecision.REQUIRE_APPROVAL),
        ("read_only", GateDecision.AUTO_APPROVE),
    ],
)
def test_policy_modes_classify_passive_observations(mode, decision):
    config = GatePolicyConfig.from_profile(_gate_profile(), policy_mode=mode)
    verdict = VerificationGatePipeline(config).evaluate_proposal(_proposal(), [])
    assert verdict.decision == decision


@pytest.mark.parametrize(
    ("mode", "decision", "approved"),
    [
        ("balanced", GateDecision.REQUIRE_APPROVAL, True),
        ("double_check_all", GateDecision.REQUIRE_APPROVAL, True),
        ("read_only", GateDecision.DENY, False),
    ],
)
def test_policy_modes_classify_active_observations(mode, decision, approved):
    proposal = _proposal(method="POST")
    verdict = VerificationGatePipeline(
        GatePolicyConfig.from_profile(_gate_profile(), policy_mode=mode)
    ).evaluate_proposal(proposal, [])
    assert verdict.decision == decision
    assert verdict.approved is approved


def test_policy_config_rejects_unknown_mode():
    with pytest.raises(ValueError, match="policy mode"):
        GatePolicyConfig(policy_mode="unrestricted")


def test_read_only_policy_denies_parameterized_recon():
    profile = _gate_profile()
    proposal = ActionProposal(
        proposal_id="read-only-parameterized",
        action_type=ActionType.RECON,
        target_url=profile.base_url + "/search?q=value",
        http_method="GET",
        parameter="q",
        payload="value",
        target_id=profile.target_id,
    )
    verdict = VerificationGatePipeline(
        GatePolicyConfig.from_profile(profile, policy_mode="read_only")
    ).evaluate_proposal(proposal, [])
    assert verdict.decision == GateDecision.DENY
    assert verdict.approved is False


def test_browser_setup_queue_and_report_download(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace
    from sentinelgate.connected_ui import ConnectedJobs, mount_connected_jobs
    from sentinelgate.workspace_auth import mount_workspace_login

    profile = _profile()
    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {profile.target_id: profile},
    )
    fake_provider = Mock()
    monkeypatch.setattr(
        workspace, "build_configured_provider", lambda *args, **kwargs: fake_provider
    )
    monkeypatch.setattr(
        workspace,
        "_model_text",
        lambda *args: (
            json.dumps({
                "check_id": "check-1",
                "rationale": "Review the registered page's response headers.",
            }),
            None,
        ),
    )
    app = FastAPI()
    mount_connected_jobs(app, broker, supervised_headers=True)
    mount_workspace_login(app, port=8000, token=broker.token)

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.headers.update({
            "X-SG-Connected-Token": broker.token,
            "Origin": "http://127.0.0.1:8000",
        })
        setup = client.get("/api/v1/connected/headers/setup").json()
        assert setup["profiles"][0]["target_id"] == profile.target_id
        assert "credentials" not in json.dumps(setup).lower()
        assert "Double-Check Every Action" in client.get("/supervisor").text

        started = client.post(
            "/api/v1/connected/headers",
            json={
                "command": "start",
                "context_id": profile.target_id,
                "target_url": profile.base_url + "/",
                "policy_mode": "double_check_all",
                "provider": {
                    "kind": "ollama",
                    "model": "fixture-model",
                    "base_url": "http://127.0.0.1:11434/v1",
                },
            },
        )
        assert started.status_code == 200
        state = started.json()["run"]
        proposed = client.post(
            "/api/v1/connected/headers",
            json={
                "command": "recommend",
                "revision": state["revision"],
                "key": "",
            },
        )
        assert proposed.status_code == 200
        queue = client.get("/api/v1/connected/headers/queue").json()
        assert queue["pending"]["what"] == "Review response headers at the selected target URL"
        assert queue["pending"]["why"].startswith("Review the registered")
        assert queue["pending"]["parameters"]["method"] == "HEAD"
        assert queue["pending"]["policy_mode"] == "double_check_all"

        result = proposed.json()["run"]
        approved = client.post(
            "/api/v1/connected/headers",
            json={
                "command": "send",
                "revision": result["revision"],
                "key": "check-1",
            },
        )
        assert approved.status_code == 200
        downloaded = client.get("/api/v1/connected/headers/report")
        assert downloaded.status_code == 200
        assert "attachment" in downloaded.headers["content-disposition"]
        report = downloaded.json()
        assert report["scope"] == "REGISTERED_HEAD_OBSERVATIONS"
        assert report["policy_mode"] == "double_check_all"

        stopped_api = client.get("/api/v1/connected/headers/queue")
        assert stopped_api.json()["report_available"] is True
