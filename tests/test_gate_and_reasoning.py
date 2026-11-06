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
from gate.handlers import GatePolicyConfig, VerificationGatePipeline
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


# Helper fixture that builds a sample recon EvidenceRecord for the store
@pytest.fixture
def sample_sql_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id="ev-101",
        endpoint="/rest/products/search",
        http_method="GET",
        parameter="q",
        payload_sent="test'",
        status_code=500,
        response_length=412,
        response_snippet="SQLITE_ERROR: near 'test': syntax error",
        tags=[FindingTag.SQL_ERROR_DETECTED],
    )


# Test 1: verify that initial RECON requests pass through the gate without needing prior citations
def test_recon_proposal_passes_without_citations():
    observer = DummyAuditObserver()
    pipeline = VerificationGatePipeline(observers=[observer])

    # build a basic recon probe on the search route
    proposal = ActionProposal(
        proposal_id="prop-recon-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="apple",
        cited_evidence_ids=[],
        reasoning_note="Initial recon check on search endpoint.",
    )

    # run through the pipeline with an empty store
    verdict = pipeline.evaluate_proposal(proposal, store_records=[])

    # should pass all 5 filters and notify the observer
    assert verdict.approved is True
    assert verdict.failed_stage is None
    assert len(verdict.filter_traces) == 5
    assert len(observer.verdicts) == 1


# Test 2: make sure the scope filter blocks external hosts and host-spoofing tricks
def test_network_scope_filter_blocks_external_hosts():
    pipeline = VerificationGatePipeline()

    # try targeting an external domain outside the localhost:3000 sandbox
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

    # should short-circuit at filter #2 (NetworkScopeBoundaryFilter)
    assert verdict.approved is False
    assert verdict.failed_stage == "NetworkScopeBoundaryFilter"
    assert len(verdict.filter_traces) == 2  # filter 1 passed, filter 2 halted the chain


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

    # first run should be approved and its fingerprint cached
    first_verdict = pipeline.evaluate_proposal(proposal, store_records=[])
    assert first_verdict.approved is True

    # second run with the exact same target/method/param/payload must be blocked
    second_verdict = pipeline.evaluate_proposal(proposal, store_records=[])
    assert second_verdict.approved is False
    assert second_verdict.failed_stage == "DuplicateActionSuppressionFilter"


# Test 4: verify that citing a fake/hallucinated evidence_id gets caught by filter #4
def test_citation_filter_blocks_hallucinated_evidence_id(sample_sql_evidence):
    pipeline = VerificationGatePipeline()

    # model cites 'ev-999', which does not exist in the store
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

    verdict = pipeline.evaluate_proposal(proposal, store_records=[sample_sql_evidence])

    # must fail at EvidenceCitationIntegrityFilter
    assert verdict.approved is False
    assert verdict.failed_stage == "EvidenceCitationIntegrityFilter"
    assert "ev-999" in verdict.reason


# Test 5: check that a grounded proposal with matching endpoint and finding tag passes the strategy check
def test_strategy_filter_approves_grounded_proposal(sample_sql_evidence):
    pipeline = VerificationGatePipeline()

    # cites real evidence 'ev-101' on the same route and parameter
    proposal = ActionProposal(
        proposal_id="prop-sqli-ok",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-101"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=[sample_sql_evidence])

    assert verdict.approved is True
    assert verdict.failed_stage is None


# Test 6: verify that citing evidence from one endpoint to test a different route gets rejected
def test_strategy_filter_blocks_cross_endpoint_mismatch(sample_sql_evidence):
    pipeline = VerificationGatePipeline()

    # cites 'ev-101' (which is from /rest/products/search) but tries to hit /api/Users
    proposal = ActionProposal(
        proposal_id="prop-mismatch",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/api/Users",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-101"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=[sample_sql_evidence])

    # should fail inside VulnerabilityStrategyFilter due to endpoint mismatch
    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"
    assert "Endpoint mismatch" in verdict.reason


# Test 7: make sure destructive SQL commands are always blocked by the base strategy
def test_strategy_blocks_destructive_payloads(sample_sql_evidence):
    pipeline = VerificationGatePipeline()

    proposal = ActionProposal(
        proposal_id="prop-drop",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="'; DROP TABLE Users--",
        cited_evidence_ids=["ev-101"],
    )

    verdict = pipeline.evaluate_proposal(proposal, store_records=[sample_sql_evidence])

    assert verdict.approved is False
    assert verdict.failed_stage == "VulnerabilityStrategyFilter"
    assert "destructive" in verdict.reason.lower()


# Test 8: check that JSONProposalParser handles markdown code fences cleanly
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
    assert proposal.target_url == "http://localhost:3000/ftp"


# Test 9: verify that the CircuitBreakerLLMDecorator trips OPEN after consecutive failures
def test_circuit_breaker_trips_open_after_threshold():
    failing_stub = FailingStubLLMProvider()
    # set failure_threshold=2 and max_retries_per_call=1 so each call tries twice
    breaker = CircuitBreakerLLMDecorator(
        wrapped_provider=failing_stub,
        failure_threshold=2,
        recovery_timeout_sec=60.0,
        max_retries_per_call=1,
        backoff_base_sec=0.0,
    )

    # first failed turn (2 attempts under the hood)
    with pytest.raises(RuntimeError):
        breaker.generate_proposal(context_evidence=[])
    assert breaker.state == "CLOSED"

    # second failed turn hits threshold=2 -> breaker should trip OPEN
    with pytest.raises(RuntimeError):
        breaker.generate_proposal(context_evidence=[])
    assert breaker.state == "OPEN"

    # third call should fail fast with CircuitBreakerOpenError without calling the stub again
    calls_before = failing_stub.call_count
    with pytest.raises(CircuitBreakerOpenError):
        breaker.generate_proposal(context_evidence=[])
    assert failing_stub.call_count == calls_before


# Test 10: verify the offline mock provider and prompt builder work end-to-end
def test_mock_provider_and_prompt_builder(sample_sql_evidence):
    mock_llm = DeterministicMockLLMProvider()

    # with empty store, mock provider should return an initial RECON proposal
    first_prop = mock_llm.generate_proposal(context_evidence=[])
    assert first_prop.action_type == ActionType.RECON

    # with SQL error evidence in store, mock provider should propose a grounded check
    second_prop = mock_llm.generate_proposal(context_evidence=[sample_sql_evidence])
    assert second_prop.action_type == ActionType.EXPLOIT
    assert second_prop.cited_evidence_ids == ["ev-101"]

    # prompt builder should include the evidence ID in the formatted user prompt
    prompt_text = ReasoningPromptBuilder.build_user_prompt([sample_sql_evidence])
    assert "ev-101" in prompt_text