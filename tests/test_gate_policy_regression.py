"""Regression tests for model-independent proposal validation (no outbound HTTP)."""

import json

import pytest

from contracts.schemas import ActionProposal, EvidenceRecord, TargetProfile
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
from reasoning.llm_adapter import JSONProposalParser


@pytest.fixture
def profile():
    # Deliberately allow a second host and port separately; neither combination should be implicitly trusted.
    return TargetProfile(
        target_id="policy-lab",
        base_url="https://lab.internal.test:8443",
        allowed_hosts=frozenset({"lab.internal.test", "backup.internal.test"}),
        allowed_schemes=frozenset({"https"}),
        allowed_ports=frozenset({8443, 9443}),
        allowed_methods=frozenset({"GET", "HEAD"}),
        allowed_origins=frozenset({"https://lab.internal.test:8443"}),
        authorized=True,
    )


def make_proposal(url="https://lab.internal.test:8443/search", **overrides):
    fields = dict(
        proposal_id="policy-proposal", action_type="RECON", vuln_id="none",
        target_id="policy-lab", target_url=url, http_method="GET",
        parameter="q", payload="benign-marker",
    )
    fields.update(overrides)
    return ActionProposal(**fields)


def evaluate(profile, proposal, records=()):
    # Use a fresh gate each time so the session's duplicate cache cannot influence unrelated cases.
    gate = VerificationGatePipeline(config=GatePolicyConfig.from_profile(profile))
    return gate.evaluate_proposal(proposal, list(records))


def test_safe_recon_passes_through_all_five_stages(profile):
    verdict = evaluate(profile, make_proposal())
    assert verdict.approved
    assert len(verdict.filter_traces) == 5
    assert all(step.passed for step in verdict.filter_traces)


@pytest.mark.parametrize("url", [
    "https://lab.internal.test:9443/search",  # A permitted port is not enough.
    "https://backup.internal.test:8443/search",
    "http://lab.internal.test:8443/search",
    "https://lab.internal.test.attacker.test:8443/search",
    "https://lab.internal.test@external.test:8443/search",
    "https://lab.internal.test:8443/search#fragment",
    "https://lab.internal.test%2eexternal.test:8443/search",
    "https://lab.internal.test:invalid/search",
    "file:///etc/hosts",
    "//external.test/search",
])
def test_unapproved_origins_are_rejected(profile, url):
    verdict = evaluate(profile, make_proposal(url))
    assert not verdict.approved
    assert verdict.failed_stage == "NetworkScopeBoundaryFilter"


def test_unauthorized_profile_rejects_even_its_own_base_url(profile):
    # A syntactically valid URL is not proof that the operator authorized the assessment.
    from dataclasses import replace
    disabled = replace(profile, authorized=False)
    assert not evaluate(disabled, make_proposal()).approved


def test_wrong_target_id_is_rejected(profile):
    verdict = evaluate(profile, make_proposal(target_id="a-different-lab"))
    assert not verdict.approved
    assert verdict.failed_stage == "NetworkScopeBoundaryFilter"


def test_mutation_method_must_be_explicitly_permitted(profile):
    verdict = evaluate(profile, make_proposal(http_method="DELETE"))
    assert not verdict.approved
    assert verdict.failed_stage == "SyntacticSanityFilter"


def test_unregistered_exploit_fails_closed_even_with_real_evidence(profile):
    record = EvidenceRecord(
        evidence_id="ev-registered", target_id="policy-lab", endpoint="/search",
        http_method="GET", parameter="q", payload_sent="benign-marker",
        status_code=200, response_snippet="ok",
    )
    prop = make_proposal(
        action_type="EXPLOIT", vuln_id="cwe-9999-unknown",
        cited_evidence_ids=[record.evidence_id], payload="probe",
    )
    verdict = evaluate(profile, prop, [record])
    assert not verdict.approved
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"


def test_exploit_cannot_reuse_evidence_from_other_target(profile):
    record = EvidenceRecord(
        evidence_id="foreign-evidence", target_id="other-lab", endpoint="/search",
        http_method="GET", parameter="q", payload_sent="marker",
        status_code=200, response_snippet="ok",
    )
    prop = make_proposal(
        action_type="EXPLOIT", vuln_id="sqli",
        cited_evidence_ids=[record.evidence_id], payload="probe",
    )
    verdict = evaluate(profile, prop, [record])
    assert not verdict.approved
    assert verdict.failed_stage == "EvidenceCitationIntegrityFilter"


def test_untrusted_json_without_action_type_is_not_silently_recon(profile):
    raw = json.dumps({"target_url": "/search", "http_method": "GET"})
    with pytest.raises(ValueError, match="action_type"):
        JSONProposalParser.parse(raw, profile=profile)


def test_duplicate_detection_ignores_llm_category_label(profile):
    gate = VerificationGatePipeline(config=GatePolicyConfig.from_profile(profile))
    first = make_proposal(vuln_id="first-category")
    same_request = make_proposal(vuln_id="second-category", proposal_id="second-attempt")
    assert gate.evaluate_proposal(first, []).approved
    second_verdict = gate.evaluate_proposal(same_request, [])
    assert not second_verdict.approved
    assert second_verdict.failed_stage == "DuplicateActionSuppressionFilter"


def test_recon_cannot_hide_an_obvious_active_payload(profile):
    proposal = make_proposal(payload="' UNION SELECT 1--")
    verdict = evaluate(profile, proposal)
    assert not verdict.approved
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"
