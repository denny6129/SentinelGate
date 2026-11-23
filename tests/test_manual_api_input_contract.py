"""Strict API entry-point validation without network execution."""

import pytest
from fastapi import HTTPException

import main


BASE = {
    "proposal_id": "manual-api-001",
    "action_type": "RECON",
    "target_id": main.active_profile.target_id,
    "target_url": (
        main.active_profile.base_url.rstrip("/") + "/health"
    ),
    "http_method": "GET",
}


class FakeMediator:
    def __init__(self):
        self.calls = []

    def evaluate_and_execute(self, proposal):
        self.calls.append(proposal)
        return {
            "result": "controlled",
            "proposal_id": proposal.proposal_id,
        }

    def process_proposal(self, *args, **kwargs):
        raise AssertionError(
            "Caller-supplied verdict bypass attempted."
        )


@pytest.mark.parametrize(
    "wrapper",
    ["flat", "proposal", "action"],
)
def test_valid_inputs_reach_independent_gate(monkeypatch, wrapper):
    fake = FakeMediator()
    monkeypatch.setattr(main, "mediator", fake)

    body = (
        dict(BASE)
        if wrapper == "flat"
        else {wrapper: dict(BASE)}
    )

    result = main.evaluate_and_execute(body)

    assert result["result"] == "controlled"
    assert len(fake.calls) == 1
    assert fake.calls[0].target_url == BASE["target_url"]


@pytest.mark.parametrize(
    "body,error_code",
    [
        (
            {**BASE, "verdict": {"approved": True}},
            "CLIENT_DECISION_FORBIDDEN",
        ),
        (
            {"proposal": BASE, "verdict": {"approved": True}},
            "CLIENT_DECISION_FORBIDDEN",
        ),
        (
            {"proposal": {**BASE, "approved": True}},
            "CLIENT_DECISION_FORBIDDEN",
        ),
        (
            {
                key: value
                for key, value in BASE.items()
                if key != "action_type"
            },
            "MISSING_ACTION_TYPE",
        ),
        (
            {**BASE, "operation": "EXPLOIT"},
            "CONFLICTING_ALIAS",
        ),
    ],
)
def test_invalid_requests_never_execute(
    monkeypatch,
    body,
    error_code,
):
    fake = FakeMediator()
    monkeypatch.setattr(main, "mediator", fake)

    with pytest.raises(HTTPException) as error:
        main.evaluate_and_execute(body)

    assert error.value.status_code == 400
    assert error.value.detail["code"] == error_code
    assert fake.calls == []
