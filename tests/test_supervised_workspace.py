import json
from pathlib import Path
from unittest.mock import Mock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from contracts.schemas import load_target_profile
from sentinelgate.connected_ui import ConnectedJobs, mount_connected_jobs
from sentinelgate.workspace_auth import mount_workspace_login


def test_workbench_supervised_authorization(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    config = tmp_path / "p.json"
    config.write_text(json.dumps(dict(kind="groq", model="fixture",
                                      credential_env="SG_TEST_KEY", json_mode=False)))
    broker = ConnectedJobs(workspace=tmp_path, provider_path=config, env_file=None,
                           port=8000, profiles=lambda: {"fixture": profile})
    app = FastAPI()
    mount_connected_jobs(app, broker, supervised_headers=True)
    mount_workspace_login(app, port=8000, token=broker.token)
    monkeypatch.setenv("SG_TEST_KEY", "fixture")
    provider = Mock()
    monkeypatch.setattr(workspace, "build_configured_provider", lambda *a, **k: provider)
    monkeypatch.setattr(workspace, "_model_text", lambda *a: ('{"check_id":"check-1","rationale":"Inspect headers."}', None))
    observe = Mock(return_value={"status": 200, "headers": {}})
    monkeypatch.setattr("sentinelgate.supervised.observe", observe)
    origin = "http://127.0.0.1:8000"
    path = "/api/v1/connected/headers"
    body = dict(command="start", context_id="fixture", provider_id="provider-1",
                urls=[profile.base_url + "/"])
    with TestClient(app, base_url=origin) as client:
        assert client.post(path, json=body).status_code == 403
        client.headers.update({"x-sg-connected-token": broker.token})
        assert client.post(path, json=body).status_code == 403
        client.headers.update({"origin": origin})
        assert client.post(path, json=dict(body, urls=["https://outside.invalid/"])).status_code == 400
        run = client.post(path, json=body).json()["run"]
        assert client.get(path).json()["run"] == run
        def act(command, state):
            return client.post(path, json=dict(command=command, revision=state["revision"], key=state["selection"]))
        proposed = act("recommend", run).json()["run"]
        observe.assert_not_called()
        assert act("send", run).status_code == 409
        result = act("send", proposed).json()
        assert result["run"]["closed"]
        assert act("send", proposed).status_code == 409
        observe.assert_called_once()
        assert json.loads((Path(result["folder"]) / "report.json").read_text())["status"] == "CATALOG_COMPLETE"


def test_delete_workspace_website(tmp_path):
    from sentinelgate.connected_ui import ProfileRegistration
    directory = tmp_path / "profiles"
    directory.mkdir()
    policy = json.loads((Path(__file__).resolve().parents[1] /
                         "docs/examples/supervised/profile.json").read_text())
    loaded = {}
    def publish(mapping):
        nonlocal loaded
        loaded = dict(mapping)
    registry = ProfileRegistration(directory, lambda: loaded, publish, ())
    registry(policy)
    broker = ConnectedJobs(workspace=tmp_path, provider_path=None, port=8000,
                           profiles=lambda: loaded, env_file=None, register_profile=registry)
    app = FastAPI()
    mount_connected_jobs(app, broker)
    origin = "http://127.0.0.1:8000"
    target = policy["target_id"]
    path = "/api/v1/connected/profiles/" + target
    with TestClient(app, base_url=origin) as client:
        assert client.delete(path).status_code == 403
        client.headers.update({"x-sg-connected-token": broker.token})
        assert client.delete(path).status_code == 403
        client.headers.update({"origin": origin})
        broker.supervised_target = target
        assert client.delete(path).status_code == 409
        assert target in loaded and len(list(directory.glob("*.json"))) == 1
        broker.supervised_target = None
        assert client.delete(path).json() == {"removed": target}
        assert not loaded and not list(directory.glob("*.json"))
        assert client.delete(path).status_code == 404


def test_explain_gate_preview_and_rejection(tmp_path):
    from sentinelgate.supervised import Assessment
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    replies = iter(["{}", '{"check_id":"other","rationale":"allowed"}',
                    '{"check_id":"first","rationale":"inspect headers"}'])
    run = Assessment(profile, {"first":profile.base_url+"/","next":profile.base_url+"/next"},
                     tmp_path/"run", lambda _:next(replies))
    for reason in ("INVALID_PROPOSAL_FORMAT","CHECK_NOT_PENDING_IN_CATALOG"):
        run.act("recommend",run.revision)
        assert run.selection is None
        assert run.history[-1]["gate"]["reason"] == reason
    run.act("recommend",run.revision)
    assert run.history[-1]["gate"]["decision"] == "REVIEW_REQUIRED"
    run.act("edit",run.revision,"next")
    assert run.history[-1]["gate"]["url"] == profile.base_url+"/next"
    run.act("close",run.revision)
    report = json.loads((run.folder/"report.json").read_text())
    assert report["events"] == run.history
    assert "AUTHORIZED" not in [event["event"] for event in run.history]


def test_supervised_session_objective_and_feedback(tmp_path, monkeypatch):
    from sentinelgate.supervised import Assessment
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    pages = {k: profile.base_url + "/" + k for k in ("one", "two", "three")}
    contexts = []
    def model(messages):
        context = json.loads(messages[-1]["content"])
        contexts.append(context)
        return json.dumps({"check_id":context["pending"][0], "rationale":"Read headers."})
    run = Assessment(profile, pages, tmp_path / "run", model, objective="Compare headers")
    observe = Mock(return_value={"status":200, "headers":{}})
    monkeypatch.setattr("sentinelgate.supervised.observe", observe)
    run.act("recommend", run.revision)
    assert contexts[-1]["outcomes"] == []
    run.act("send", run.revision, "one")
    assert run.selection == "two"
    run.act("decline", run.revision, "two")
    assert run.selection == "three"
    assert contexts[-1]["pages"] == pages and contexts[-1]["objective"] == "Compare headers"
    assert [r["decision"] for r in contexts[-1]["outcomes"]] == ["OBSERVED","DECLINED"]
    observe.assert_called_once()
    fresh = Assessment(profile, pages, tmp_path / "fresh", model, objective="New session")
    fresh.act("recommend", fresh.revision)
    assert contexts[-1]["outcomes"] == [] and contexts[-1]["feedback"] is None


def test_supervisor_restart_marks_pending_interrupted_and_excludes_rejections(tmp_path):
    from evidence_store.repository import EvidenceRepository
    from sentinelgate.supervisor import SupervisorSession

    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    session = SupervisorSession(evidence_repository=repository)
    session.checkpoint(
        "action-rejected",
        {"target_url": "http://127.0.0.1:3000/profile", "http_method": "POST"},
        "Human approval required",
    )
    revision = session.snapshot()["revision"]
    session.decide(
        "action-rejected",
        "REJECT",
        revision,
        reason="operator rejected",
    )

    restarted = SupervisorSession(evidence_repository=repository)
    snapshot = restarted.snapshot()
    assert snapshot["state"] == "INTERRUPTED"
    assert snapshot["pending"] == []
    assert any(
        event.get("event") == "REJECTED"
        for event in snapshot["history"]
    )

    context = repository.build_context_window(
        "fixture",
        supervisor_snapshot=snapshot,
    )
    assert not any(
        item.get("action_id") == "action-rejected"
        and "decision" not in item
        for item in context["pending_supervisor_feedback"]
    )
