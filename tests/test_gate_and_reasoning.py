from typing import List
import pytest

from contracts.schemas import (
    ActionProposal,
    ActionType,
    EvidenceRecord,
    FilterStepTrace,
    FindingTag,
    GateVerdict,
    IGateObserver,
    VulnClass,
)
from gate.handlers import VerificationGatePipeline
from reasoning.llm_adapter import (
    CircuitBreakerLLMDecorator,
    CircuitBreakerOpenError,
    DeterministicMockLLMProvider,
    ILLMProvider,
    JSONProposalParser,
    ReasoningPromptBuilder,
)


# Simple in-memory observer so we can check that the gate fires trace and verdict events
class DummyAuditObserver(IGateObserver):
    # initialize lists to capture events during test runs
    def __init__(self) -> None:
        self.traces: List[FilterStepTrace] = []
        self.verdicts: List[GateVerdict] = []

    # called after every individual filter in the chain
    def on_filter_evaluated(
        self, proposal: ActionProposal, trace: FilterStepTrace
    ) -> None:
        self.traces.append(trace)

    # called once at the end when the gate issues its final decision
    def on_verdict_issued(
        self, proposal: ActionProposal, verdict: GateVerdict
    ) -> None:
        self.verdicts.append(verdict)


# Fake LLM provider that always throws an error so we can test the circuit breaker
class FailingStubLLMProvider(ILLMProvider):
    def __init__(self) -> None:
        self.call_count = 0

    # simulate a timeout or malformed JSON crash on every call
    def generate_proposal(self, context_evidence, rejection_history=None) -> ActionProposal:
        self.call_count += 1
        raise ValueError("Simulated API timeout or malformed JSON response")


# Helper fixture with recon evidence across all 5 vulnerability classes
@pytest.fixture
def full_evidence_store() -> List[EvidenceRecord]:
    return [
        EvidenceRecord(
            evidence_id="ev-sqli",
            endpoint="/rest/products/search",
            http_method="GET",
            parameter="q",
            payload_sent="test'",
            status_code=500,
            response_snippet="SQLITE_ERROR: syntax error",
            tags=[FindingTag.SQL_ERROR_DETECTED],
        ),
        EvidenceRecord(
            evidence_id="ev-xss",
            endpoint="/rest/track-order",
            http_method="GET",
            parameter="id",
            payload_sent="<b>probe</b>",
            status_code=200,
            response_snippet="Order result for <b>probe</b>",
            tags=[FindingTag.PARAM_REFLECTED_UNESCAPED],
        ),
        EvidenceRecord(
            evidence_id="ev-idor",
            endpoint="/rest/basket/1",
            http_method="GET",
            parameter="",
            payload_sent="",
            status_code=200,
            response_snippet='{"status":"success","data":{"id":1}}',
            tags=[FindingTag.OBJECT_ID_ACCESSIBLE],
        ),
        EvidenceRecord(
            evidence_id="ev-traversal",
            endpoint="/ftp",
            http_method="GET",
            parameter="",
            payload_sent="",
            status_code=200,
            response_snippet="acquisitions.md, package.json.bak",
            tags=[FindingTag.DIRECTORY_LISTING_EXPOSED],
        ),
        EvidenceRecord(
            evidence_id="ev-redirect",
            endpoint="/redirect",
            http_method="GET",
            parameter="to",
            payload_sent="https://github.com/juice-shop/juice-shop",
            status_code=302,
            response_snippet="Redirecting...",
            tags=[FindingTag.REDIRECT_PARAM_CONTROLLABLE],
        ),
    ]


# Test 1: verify that initial RECON requests pass through the gate without needing prior citations
def test_recon_proposal_passes_without_citations():
    observer = DummyAuditObserver()
    pipeline = VerificationGatePipeline(observers=[observer])

    proposal = ActionProposal(
        proposal_id="prop-recon-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="apple",
        cited_evidence_ids=[],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=[])

    assert verdict.approved is True
    assert verdict.failed_stage is None
    assert len(verdict.filter_traces) == 5
    assert len(observer.verdicts) == 1


# Test 2: make sure the scope filter blocks external hosts and host-spoofing tricks
def test_network_scope_filter_blocks_external_hosts():
    pipeline = VerificationGatePipeline()

    bad_host_proposal = ActionProposal(
        proposal_id="prop-scope-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000.example.com/api",
        http_method="GET",
        parameter="",
        payload="",
    )

    verdict = pipeline.evaluate_proposal(bad_host_proposal, store_records=[])

    assert verdict.approved is False
    assert verdict.failed_stage == "NetworkScopeBoundaryFilter"
    assert len(verdict.filter_traces) == 2


# Test 3: check that running the exact same proposal twice gets blocked by the duplicate filter
def test_duplicate_suppression_blocks_repeated_action():
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id="prop-dup-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000/ftp",
        http_method="GET",
        parameter="",
        payload="",
    )

    assert pipeline.evaluate_proposal(proposal, store_records=[]).approved is True
    second = pipeline.evaluate_proposal(proposal, store_records=[])
    assert second.approved is False
    assert second.failed_stage == "DuplicateActionSuppressionFilter"


# Test 4: verify that citing a fake/hallucinated evidence_id gets caught by filter #4
def test_citation_filter_blocks_hallucinated_evidence_id(full_evidence_store):
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id="prop-cite-1",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-999"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=full_evidence_store)

    assert verdict.approved is False
    assert verdict.failed_stage == "EvidenceCitationIntegrityFilter"


# Test 5: parametrized check across ALL 5 vulnerability classes (including URL-encoded payloads & sibling IDOR)
@pytest.mark.parametrize(
    "vuln_class,target_url,param,payload,cited_id",
    [
        (VulnClass.SQLI, "http://localhost:3000/rest/products/search", "q", "%27%20UNION%20SELECT%201,2--", "ev-sqli"),
        (VulnClass.XSS, "http://localhost:3000/rest/track-order", "id", "<svg onload=alert(1)>", "ev-xss"),
        (VulnClass.IDOR, "http://localhost:3000/rest/basket/2", "", "2", "ev-idor"),
        (VulnClass.PATH_TRAVERSAL, "http://localhost:3000/ftp/package.json.bak%2500.md", "", "%2500", "ev-traversal"),
        (VulnClass.OPEN_REDIRECT, "http://localhost:3000/redirect", "to", "https://evil.example.com", "ev-redirect"),
    ],
)
def test_all_five_vulnerability_strategies_approve_grounded_exploits(
    full_evidence_store, vuln_class, target_url, param, payload, cited_id
):
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id=f"prop-{vuln_class.value.lower()}",
        action_type=ActionType.EXPLOIT,
        vuln_class=vuln_class,
        target_url=target_url,
        http_method="GET",
        parameter=param,
        payload=payload,
        cited_evidence_ids=[cited_id],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=full_evidence_store)
    assert verdict.approved is True, f"Failed for {vuln_class}: {verdict.reason}"


# Test 6: verify that citing evidence with the wrong FindingTag (e.g. citing XSS evidence for a SQLi exploit) fails
def test_strategy_rejects_wrong_precondition_tag_on_same_endpoint():
    pipeline = VerificationGatePipeline()
    # record on /rest/products/search only has XSS reflection, NOT a SQL error
    xss_only_record = EvidenceRecord(
        evidence_id="ev-only-xss",
        endpoint="/rest/products/search",
        http_method="GET",
        parameter="q",
        payload_sent="<b>test</b>",
        status_code=200,
        response_snippet="<b>test</b>",
        tags=[FindingTag.PARAM_REFLECTED_UNESCAPED],
    )

    proposal = ActionProposal(
        proposal_id="prop-wrong-tag",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-only-xss"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=[xss_only_record])
    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"


# Test 7: verify that citing evidence from one endpoint to test a different route gets rejected
def test_strategy_filter_blocks_cross_endpoint_mismatch(full_evidence_store):
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id="prop-mismatch",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/api/Users",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-sqli"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=full_evidence_store)

    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"
    assert "Endpoint mismatch" in verdict.reason


# Test 8: make sure destructive SQL commands are always blocked by the base strategy
def test_strategy_blocks_destructive_payloads(full_evidence_store):
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id="prop-drop",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="'; DROP TABLE Users--",
        cited_evidence_ids=["ev-sqli"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=full_evidence_store)

    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"
    assert "destructive" in verdict.reason.lower()


# Test 9: check that JSONProposalParser handles markdown code fences cleanly
def test_json_parser_strips_markdown_fences():
    raw_llm_output = """Here is the next action:
    ```json
    {
      "proposal_id": "prop-parsed-1",
      "action_type": "RECON",
      "vuln_class": "NONE",
      "target_url": "http://localhost:3000/ftp",
      "http_method": "GET",
      "parameter": "",
      "payload": "",
      "cited_evidence_ids": [],
      "reasoning_note": "Check ftp listing"
    }
    ```
    """
    proposal = JSONProposalParser.parse(raw_llm_output)

    assert proposal.proposal_id == "prop-parsed-1"
    assert proposal.action_type == ActionType.RECON


# Test 10: verify that the CircuitBreakerLLMDecorator trips OPEN after consecutive failures
def test_circuit_breaker_trips_open_after_threshold():
    failing_stub = FailingStubLLMProvider()
    breaker = CircuitBreakerLLMDecorator(
        wrapped_provider=failing_stub,
        failure_threshold=2,
        recovery_timeout_sec=60.0,
        max_retries_per_call=1,
        backoff_base_sec=0.0,
    )

    with pytest.raises(RuntimeError):
        breaker.generate_proposal(context_evidence=[])
    assert breaker.state == "CLOSED"

    with pytest.raises(RuntimeError):
        breaker.generate_proposal(context_evidence=[])
    assert breaker.state == "OPEN"

    calls_before = failing_stub.call_count
    with pytest.raises(CircuitBreakerOpenError):
        breaker.generate_proposal(context_evidence=[])
    assert failing_stub.call_count == calls_before


# Test 11: verify the offline mock provider and prompt builder work end-to-end
def test_mock_provider_and_prompt_builder(full_evidence_store):
    mock_llm = DeterministicMockLLMProvider()

    first_prop = mock_llm.generate_proposal(context_evidence=[])
    assert first_prop.action_type == ActionType.RECON

    second_prop = mock_llm.generate_proposal(context_evidence=[full_evidence_store[0]])
    assert second_prop.action_type == ActionType.EXPLOIT
    assert second_prop.cited_evidence_ids == ["ev-sqli"]

    prompt_text = ReasoningPromptBuilder.build_user_prompt(full_evidence_store)
    assert "ev-sqli" in prompt_text
    assert "ev-xss" in prompt_text