from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from sentinelgate.supervisor import SupervisorSession, mount_supervisor_api


def test_supervisor_action_lifecycle_and_one_use_revision():
    session = SupervisorSession()
    item = session.checkpoint(
        "action-1",
        {"target_url": "http://localhost:3000/profile", "http_method": "POST"},
        "State-changing request requires approval",
    )
    assert item.status == "AWAITING_APPROVAL"

    revision = session.snapshot()["revision"]
    result = session.decide(
        "action-1", "edit_approve", revision,
        edited_proposal={"target_url": "http://localhost:3000/profile",
                         "http_method": "PUT"},
        reason="Operator-approved edited request",
    )
    assert result["approved_proposal"]["http_method"] == "PUT"
    assert session.snapshot()["pending"] == []

    try:
        session.decide("action-1", "approve", revision)
    except ValueError:
        pass
    else:
        raise AssertionError("stale or consumed revision was accepted")


def test_supervisor_pause_resume_kill_and_reject():
    session = SupervisorSession()
    session.checkpoint("action-1", {"http_method": "POST"})

    paused = session.decide(
        "action-1", "pause", session.snapshot()["revision"], reason="review risk"
    )
    assert paused["state"] == "PAUSED"

    old_revision = paused["revision"]
    resumed = session.resume(old_revision)
    assert resumed["state"] == "AWAITING_APPROVAL"

    killed = session.decide(
        "action-1", "kill", resumed["revision"], reason="stop assessment"
    )
    assert killed["state"] == "KILLED"
    assert session.snapshot()["pending"] == []


def test_supervisor_reject_feedback_is_returned():
    session = SupervisorSession()
    session.checkpoint("action-1", {"http_method": "DELETE"})
    revision = session.snapshot()["revision"]

    result = session.decide(
        "action-1", "reject", revision,
        reason="Destructive route",
    )
    assert result["approved_proposal"] is None
    assert result["feedback"]["decision"] == "REJECTED"
    assert result["feedback"]["reason"] == "Destructive route"


def test_supervisor_api_requires_guard_and_revision():
    app = FastAPI()
    session = SupervisorSession()

    def guard(request: Request):
        if request.headers.get("x-supervisor") != "operator":
            from fastapi import HTTPException
            raise HTTPException(403)

    mount_supervisor_api(app, session, guard)
    with TestClient(app) as client:
        assert client.get("/api/v1/supervisor").status_code == 403
        client.headers.update({"x-supervisor": "operator"})
        snapshot = client.get("/api/v1/supervisor").json()
        revision = snapshot["revision"]
        created = client.post(
            "/api/v1/supervisor/checkpoint",
            json={"action_id": "action-1", "proposal": {"http_method": "POST"},
                  "gate_reason": "approval required"},
        )
        assert created.status_code == 200
        current = created.json()
        current_revision = current["revision"]
        response = client.post(
            "/api/v1/supervisor/decision",
            json={"action_id": "action-1", "decision": "approve",
                  "revision": current_revision},
        )
        assert response.status_code == 200
        assert client.post(
            "/api/v1/supervisor/decision",
            json={"action_id": "action-1", "decision": "approve",
                  "revision": current_revision},
        ).status_code == 409


def test_supervisor_callback_failure_is_atomic():
    def fail_callback(*args, **kwargs):
        raise RuntimeError("execution callback failed")

    session = SupervisorSession(decision_callback=fail_callback)
    session.checkpoint("action-atomic", {"http_method": "POST"})
    revision = session.snapshot()["revision"]

    try:
        session.decide("action-atomic", "APPROVE", revision)
    except RuntimeError:
        pass
    else:
        raise AssertionError("callback failure was not surfaced")

    snapshot = session.snapshot()
    assert snapshot["revision"] == revision
    assert snapshot["state"] == "AWAITING_APPROVAL"
    assert [item["action_id"] for item in snapshot["pending"]] == ["action-atomic"]


def test_supervisor_concurrent_revisions_and_edit_revalidation():
    calls = []

    def callback(action_id, proposal, decision, *, reason=""):
        calls.append((action_id, proposal, decision))
        if proposal.get("http_method") == "DELETE":
            raise ValueError("Edited proposal failed revalidation")
        return {"result": "success"}

    session = SupervisorSession(decision_callback=callback)
    session.checkpoint("action-edit", {"http_method": "POST"})
    revision = session.snapshot()["revision"]

    try:
        session.decide(
            "action-edit",
            "EDIT_AND_APPROVE",
            revision,
            edited_proposal={"http_method": "DELETE"},
        )
    except ValueError:
        pass
    else:
        raise AssertionError("edited proposal should fail callback revalidation")

    assert [item["action_id"] for item in session.snapshot()["pending"]] == ["action-edit"]
    assert session.snapshot()["revision"] == revision

    second_revision = session.snapshot()["revision"]
    session.decide(
        "action-edit",
        "APPROVE",
        second_revision,
        reason="fresh approval",
    )
    assert calls == [
        ("action-edit", {"http_method": "DELETE"}, "edit_approve"),
        ("action-edit", {"http_method": "POST"}, "approve"),
    ]
    try:
        session.decide("action-edit", "APPROVE", second_revision)
    except ValueError:
        pass
    else:
        raise AssertionError("consumed approval revision was accepted")


def test_pending_approval_is_bound_to_immutable_proposal_revision():
    session = SupervisorSession()
    item = session.checkpoint(
        "immutable-action",
        {"http_method": "POST", "payload": {"name": "original"}},
    )
    revision = session.snapshot()["revision"]
    snapshot = session.snapshot()
    snapshot["pending"][0]["proposal"]["payload"]["name"] = "snapshot edit"
    assert item.proposal["payload"]["name"] == "original"

    item.proposal["payload"]["name"] = "internal mutation"
    try:
        session.decide("immutable-action", "approve", revision)
    except ValueError as exc:
        assert "proposal changed" in str(exc)
    else:
        raise AssertionError("a changed proposal retained its approval")
    assert session.snapshot()["state"] == "AWAITING_APPROVAL"
