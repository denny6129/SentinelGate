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
