import json

import pytest

from contracts.schemas import (
    ActionProposal,
    ActionType,
    ParamLocation,
    ProposalInputError,
)
from reasoning.llm_adapter import JSONProposalParser


BASE = {
    "proposal_id": "universal-001",
    "action_type": "RECON",
    "vuln_class": "NONE",
    "target_url": "https://api.example.test:8443/health",
    "http_method": "GET",
    "param_location": "query",
    "target_id": "authorized-api",
}


def parse_both(data):
    return (
        ActionProposal.from_external_dict(data),
        JSONProposalParser.parse(json.dumps(data)),
    )


@pytest.mark.parametrize("target_url,target_id", [
    ("https://api.example.test:8443/health", "authorized-api"),
    ("http://127.0.0.1:8080/status", "local-stage"),
])
def test_two_targets_and_wrappers(target_url, target_id):
    case = {
        **BASE,
        "target_url": target_url,
        "target_id": target_id,
    }

    for shape in (
        case,
        {"proposal": case},
        {"action": case},
    ):
        direct, model = parse_both(shape)

        assert direct.to_dict() == model.to_dict()
        assert direct.action_type == ActionType.RECON


def test_legacy_aliases():
    case = dict(BASE)
    case.pop("action_type")
    case["operation"] = "recon"
    case.pop("target_url")
    case["url"] = BASE["target_url"]
    case.pop("http_method")
    case["method"] = "get"

    direct, model = parse_both(case)

    assert direct.to_dict() == model.to_dict()
    assert direct.http_method == "GET"


@pytest.mark.parametrize("data,code", [
    (
        {"target_url": BASE["target_url"]},
        "MISSING_ACTION_TYPE",
    ),
    (
        {"action_type": "SCAN", "target_url": BASE["target_url"]},
        "UNSUPPORTED_ACTION_TYPE",
    ),
    (
        {"action_type": "RECON"},
        "MISSING_TARGET_URL",
    ),
    (
        {**BASE, "operation": "EXPLOIT"},
        "CONFLICTING_ALIAS",
    ),
    (
        {**BASE, "method": "DELETE"},
        "CONFLICTING_ALIAS",
    ),
    (
        {**BASE, "param_location": "query", "payload_location": "form"},
        "CONFLICTING_ALIAS",
    ),
    (
        {**BASE, "schema_version": 999},
        "UNSUPPORTED_SCHEMA_VERSION",
    ),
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
        {**BASE, "param_location": "cloud_magic"},
        "INVALID_PARAM_LOCATION",
    ),
])
def test_invalid_inputs_have_consistent_errors(data, code):
    for decoder in (
        ActionProposal.from_external_dict,
        lambda d: JSONProposalParser.parse(json.dumps(d)),
    ):
        with pytest.raises(ProposalInputError) as error:
            decoder(data)

        assert error.value.code == code


def test_json_payload_roundtrip():
    case = {
        **BASE,
        "payload": {
            "safe": [1, 2],
            "nested": {"ok": True},
        },
        "param_location": "json_body",
    }

    direct, model = parse_both(case)

    assert direct.to_dict() == model.to_dict()

    restored = ActionProposal.from_external_dict(
        direct.to_dict()
    )

    assert restored.raw_payload == case["payload"]
    assert restored.param_location == ParamLocation.JSON_BODY
    assert restored.to_dict() == direct.to_dict()


def test_historical_reader_remains_compatible():
    historical = {
        "proposal_id": "historical",
        "target_url": BASE["target_url"],
        "http_method": "GET",
    }

    old = ActionProposal.from_dict(historical)

    assert old.action_type == ActionType.RECON

    with pytest.raises(ProposalInputError) as error:
        ActionProposal.from_external_dict(historical)

    assert error.value.code == "MISSING_ACTION_TYPE"


def test_wrapper_conflict():
    case = {
        "proposal": BASE,
        "action_type": "EXPLOIT",
    }

    for decoder in (
        ActionProposal.from_external_dict,
        lambda d: JSONProposalParser.parse(json.dumps(d)),
    ):
        with pytest.raises(ProposalInputError) as error:
            decoder(case)

        assert error.value.code == "CONFLICTING_ALIAS"
