"""Focused tests for SentinelGate LLM reliability refactoring."""

from unittest.mock import MagicMock

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FindingTag,
    ParamLocation,
    TargetProfile,
    VulnClass,
)
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
from reasoning.llm_adapter import (
    ReasoningPromptBuilder,
    extract_passive_same_origin_routes,
    validate_proposal_schema,
)
from sentinelgate.autonomous_runner import SupervisedAssessmentRunner


def _make_profile() -> TargetProfile:
    return TargetProfile(
        target_id="lab-target",
        base_url="http://127.0.0.1:8080",
        allowed_schemes=("http",),
        allowed_hosts=("127.0.0.1",),
        allowed_ports=(8080,),
        allowed_origins=("http://127.0.0.1:8080",),
        allowed_methods=("GET", "POST", "HEAD"),
        authorized=True,
    )


def _make_evidence(
    ev_id: str,
    endpoint: str = "http://127.0.0.1:8080/api/items",
    *,
    method: str = "GET",
    param: str = "q",
    payload: str = "",
    status_code: int = 200,
    tags=(),
    snippet: str = "ok",
    content_type: str = "application/json",
    target_id: str = "lab-target",
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=ev_id,
        target_id=target_id,
        endpoint=endpoint,
        http_method=method,
        parameter=param,
        payload_sent=payload,
        status_code=status_code,
        response_snippet=snippet,
        content_type=content_type,
        tags=list(tags),
        action_type="RECON",
    )


def test_bounded_verification_allowed_without_weakness_tag():
    profile = _make_profile()
    gate = VerificationGatePipeline(GatePolicyConfig.from_profile(profile))
    baseline = _make_evidence("ev-001", status_code=200, param="q", payload="test")
    proposal = ActionProposal(
        proposal_id="prop-ver-1",
        target_id=profile.target_id,
        action_type=ActionType.VERIFICATION,
        vuln_class=VulnClass.SQLI,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="q",
        payload="probe'",
        cited_evidence_ids=["ev-001"],
    )
    verdict = gate.evaluate_proposal(proposal, [baseline])
    assert verdict.approved is True
    assert verdict.failed_stage is None


def test_exploit_still_blocked_fail_closed_without_weakness_tag():
    profile = _make_profile()
    gate = VerificationGatePipeline(GatePolicyConfig.from_profile(profile))
    baseline = _make_evidence("ev-001", status_code=200, param="q", payload="test")
    proposal = ActionProposal(
        proposal_id="prop-exp-1",
        target_id=profile.target_id,
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="q",
        payload="' OR '1'='1",
        cited_evidence_ids=["ev-001"],
    )
    verdict = gate.evaluate_proposal(proposal, [baseline])
    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"


def test_adapter_schema_validation_catches_missing_vuln_class_and_protected_header():
    missing_vuln = ActionProposal(
        proposal_id="prop-s1",
        target_id="lab-target",
        action_type=ActionType.VERIFICATION,
        vuln_class=VulnClass.NONE,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        cited_evidence_ids=["ev-001"],
    )
    err = validate_proposal_schema(missing_vuln)
    assert err is not None
    assert "vuln_id/vulnerability_class" in err

    bad_header = ActionProposal(
        proposal_id="prop-s2",
        target_id="lab-target",
        action_type=ActionType.RECON,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="Host",
        param_location=ParamLocation.HEADER,
    )
    err_hdr = validate_proposal_schema(bad_header, allowed_header_names=set())
    assert err_hdr is not None
    assert "protected transport/routing header" in err_hdr


def test_state_index_and_rehydrated_evidence_survive_truncation(monkeypatch):
    monkeypatch.setenv("LLM_MAX_EVIDENCE", "2")
    profile = _make_profile()
    records = [
        _make_evidence(
            "ev-001",
            endpoint="http://127.0.0.1:8080/api/login",
            method="POST",
            param="email",
            status_code=500,
            tags=[FindingTag.SQL_ERROR_DETECTED],
            snippet="SQL syntax error",
        ),
        _make_evidence("ev-002", endpoint="http://127.0.0.1:8080/a", status_code=200),
        _make_evidence("ev-003", endpoint="http://127.0.0.1:8080/b", status_code=200),
        _make_evidence("ev-004", endpoint="http://127.0.0.1:8080/c", status_code=200),
    ]
    prompt = ReasoningPromptBuilder.build_user_prompt(
        context_evidence=records,
        profile=profile,
        context_memory={
            "_sentinelgate_rehydrated_evidence": [records[0]],
            "_sentinelgate_blocked_index": ["/api/login(sqli)"],
            "_sentinelgate_exhausted_surfaces": ["/api/login(email)"],
        },
    )
    assert "State index (pinned):" in prompt
    assert "ev-001" in prompt
    assert "SQL_ERROR_DETECTED" in prompt
    assert "Tested (method path(param)):" in prompt
    assert "Blocked surfaces: /api/login(sqli)" in prompt
    assert "EXHAUSTED SURFACES" in prompt


def test_loop_breaker_marks_surface_exhausted_and_rehydrates_ev_id():
    runner = object.__new__(SupervisedAssessmentRunner)
    runner.loop_breaker_threshold = 2
    runner._surface_block_counts = {}
    runner._exhausted_surfaces = []
    runner._blocked_index = []
    runner._rehydrated_evidence_ids = set()

    prop = ActionProposal(
        proposal_id="prop-dup-1",
        target_id="lab-target",
        action_type=ActionType.RECON,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="q",
        payload="abc",
    )
    exhausted_1 = runner.record_gate_block_for_loop_breaker(
        prop,
        "DuplicateActionSuppressionFilter",
        "Already recorded as ev-001 on '/api/items' | use ev-001 or test a different surface.",
    )
    assert exhausted_1 is False
    assert "ev-001" in runner._rehydrated_evidence_ids

    exhausted_2 = runner.record_gate_block_for_loop_breaker(
        prop,
        "DuplicateActionSuppressionFilter",
        "Already recorded as ev-001 on '/api/items' | use ev-001 or test a different surface.",
    )
    assert exhausted_2 is True
    assert "/api/items(q)" in runner._exhausted_surfaces


def test_passive_same_origin_route_extraction_is_scoped_deduped_and_capped():
    profile = _make_profile()
    records = [
        _make_evidence(
            "ev-001",
            endpoint="http://127.0.0.1:8080/robots.txt",
            content_type="text/plain",
            snippet="Disallow: /admin\nDisallow: /admin\nAllow: /public\nDisallow: https://evil.example/steal\n",
        ),
        _make_evidence(
            "ev-002",
            endpoint="http://127.0.0.1:8080/",
            content_type="text/html",
            snippet=(
                '<a href="/about">About</a>'
                '<a href="https://evil.example/phish">Out</a>'
                '<form action="/login" method="POST"></form>'
                '<script src="/main.js"></script>'
            ),
        ),
        _make_evidence(
            "ev-003",
            endpoint="http://127.0.0.1:8080/main.js",
            content_type="application/javascript",
            snippet='const a = "/api/v1/orders"; const b = "/api/v1/orders"; const c = "/auth/token";',
        ),
    ]
    routes = extract_passive_same_origin_routes(records, profile, max_routes=5)
    assert "/admin" in routes
    assert "/about" in routes
    assert "/login" in routes
    assert "/main.js" in routes
    assert len(routes) == 5
    assert all("evil.example" not in r for r in routes)
    assert len(set(routes)) == len(routes)


def test_duplicate_action_suppression_toggle_permits_bounded_rerun_up_to_cap():
    profile = _make_profile()
    config = GatePolicyConfig.from_profile(profile)
    config.duplicate_action_suppression = False
    config.max_duplicate_reruns = 2
    gate = VerificationGatePipeline(config)

    prop = ActionProposal(
        proposal_id="prop-r1",
        target_id=profile.target_id,
        action_type=ActionType.RECON,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="q",
        payload="x",
    )
    ev1 = _make_evidence("ev-001", payload="x")
    verdict_allowed = gate.evaluate_proposal(prop, [ev1])
    assert verdict_allowed.approved is True

    ev2 = _make_evidence("ev-002", payload="x")
    prop2 = ActionProposal(
        proposal_id="prop-r2",
        target_id=profile.target_id,
        action_type=ActionType.RECON,
        target_url="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="q",
        payload="x",
    )
    verdict_capped = gate.evaluate_proposal(prop2, [ev1, ev2])
    assert verdict_capped.approved is False
    assert verdict_capped.failed_stage == "DuplicateActionSuppressionFilter"
    assert "cap reached (2/2)" in verdict_capped.reason


def test_runner_set_duplicate_action_suppression_toggles_gate_config_preserving_cap():
    profile = _make_profile()
    config = GatePolicyConfig.from_profile(profile)
    gate = VerificationGatePipeline(config)
    runner = object.__new__(SupervisedAssessmentRunner)
    runner.mediator = MagicMock(gate_pipeline=gate)
    runner.duplicate_action_suppression = True

    assert gate.config.duplicate_action_suppression is True
    assert gate.config.max_duplicate_reruns == 2

    runner.set_duplicate_action_suppression(False)
    assert runner.duplicate_action_suppression is False
    assert gate.config.duplicate_action_suppression is False
    assert gate.config.max_duplicate_reruns == 2

    runner.set_duplicate_action_suppression(True)
    assert runner.duplicate_action_suppression is True
    assert gate.config.duplicate_action_suppression is True


def test_enumeration_evidence_and_tags_satisfy_verification_and_exploit():
    """ENUMERATION evidence (with zero RECON records) satisfies both VERIFICATION and tag-backed EXPLOIT."""
    profile = _make_profile()
    gate = VerificationGatePipeline(GatePolicyConfig.from_profile(profile))
    enum_ev = EvidenceRecord(
        evidence_id="ev-enum-1",
        target_id=profile.target_id,
        endpoint="http://127.0.0.1:8080/api/search",
        http_method="GET",
        parameter="q",
        payload_sent="baseline",
        status_code=200,
        response_snippet="SQL syntax error near 'baseline'",
        content_type="text/html",
        tags=[FindingTag.SQL_ERROR_DETECTED],
        action_type="ENUMERATION",
    )

    ver_prop = ActionProposal(
        proposal_id="prop-enum-ver",
        target_id=profile.target_id,
        action_type=ActionType.VERIFICATION,
        vuln_class=VulnClass.SQLI,
        target_url="http://127.0.0.1:8080/api/search",
        http_method="GET",
        parameter="q",
        payload="control_probe_1",
        cited_evidence_ids=["ev-enum-1"],
    )
    ver_verdict = gate.evaluate_proposal(ver_prop, [enum_ev])
    assert ver_verdict.approved is True, f"VERIFICATION rejected: {ver_verdict.reason}"

    exp_prop = ActionProposal(
        proposal_id="prop-enum-exp",
        target_id=profile.target_id,
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://127.0.0.1:8080/api/search",
        http_method="GET",
        parameter="q",
        payload="' OR '1'='1",
        cited_evidence_ids=["ev-enum-1"],
    )
    exp_verdict = gate.evaluate_proposal(exp_prop, [enum_ev])
    assert exp_verdict.approved is True, f"EXPLOIT rejected: {exp_verdict.reason}"


def test_all_registered_strategies_verification_no_deadlock_and_exploit_fail_closed():
    """Every registered strategy allows a bounded non-destructive VERIFICATION probe against
    prior baseline evidence (avoiding empty-only/dedup and tag-required catch-22s),
    while ungrounded active/exploit payloads stay fail-closed.
    """
    from gate.strategies import StrategyRegistry

    profile = _make_profile()
    gate = VerificationGatePipeline(GatePolicyConfig.from_profile(profile))
    baseline = EvidenceRecord(
        evidence_id="ev-base-1",
        target_id=profile.target_id,
        endpoint="http://127.0.0.1:8080/api/items",
        http_method="GET",
        parameter="",
        payload_sent="",
        status_code=200,
        response_snippet="ok",
        content_type="application/json",
        tags=[],
        action_type="ENUMERATION",
    )

    strategies = StrategyRegistry.list_all()
    assert strategies, "Expected at least one registered strategy"

    for plugin_id, strat in strategies.items():
        # Bounded non-destructive control probe (differs from empty baseline to avoid dedup).
        ver_prop = ActionProposal(
            proposal_id=f"prop-ver-{plugin_id}",
            target_id=profile.target_id,
            action_type=ActionType.VERIFICATION,
            vuln_id=plugin_id,
            target_url="http://127.0.0.1:8080/api/items",
            http_method="GET",
            parameter="sg_probe",
            payload=f"benign_control_{plugin_id}",
            cited_evidence_ids=["ev-base-1"],
        )
        ok, msg = strat.verify_prerequisites(ver_prop, [baseline])
        assert ok is True, f"VERIFICATION deadlocked for {plugin_id}: {msg}"

        # Ungrounded active exploit syntax in VERIFICATION must stay fail-closed.
        active_ver_prop = ActionProposal(
            proposal_id=f"prop-active-ver-{plugin_id}",
            target_id=profile.target_id,
            action_type=ActionType.VERIFICATION,
            vuln_id=plugin_id,
            target_url="http://127.0.0.1:8080/api/items",
            http_method="GET",
            parameter="sg_probe",
            payload="<script>alert(1)</script>",
            cited_evidence_ids=["ev-base-1"],
        )
        ok_active, _ = strat.verify_prerequisites(active_ver_prop, [baseline])
        assert ok_active is False, f"Active exploit in VERIFICATION was allowed for {plugin_id}"

        # Ungrounded EXPLOIT with no matching evidence tag must stay fail-closed.
        exp_prop = ActionProposal(
            proposal_id=f"prop-exp-{plugin_id}",
            target_id=profile.target_id,
            action_type=ActionType.EXPLOIT,
            vuln_id=plugin_id,
            target_url="http://127.0.0.1:8080/api/items",
            http_method="GET",
            parameter="sg_probe",
            payload="' OR '1'='1",
            cited_evidence_ids=["ev-base-1"],
        )
        ok_exp, _ = strat.verify_prerequisites(exp_prop, [baseline])
        assert ok_exp is False, f"Ungrounded EXPLOIT was allowed for {plugin_id}"

        # Also verify the full gate pipeline (including DuplicateActionSuppressionFilter) approves it.
        verdict = gate.evaluate_proposal(ver_prop, [baseline])
        assert verdict.approved is True, (
            f"Gate rejected bounded VERIFICATION for {plugin_id} at {verdict.failed_stage}: {verdict.reason}"
        )

