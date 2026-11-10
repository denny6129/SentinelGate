from unittest.mock import MagicMock
import pytest
import requests

import main
from contracts.schemas import (
    ActionProposal,
    ActionType,
    FindingTag,
    VulnClass,
)
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import HTTPClient
from gate.handlers import VerificationGatePipeline
from mediator.pipeline_mediator import PipelineMediator
from reasoning.llm_adapter import (
    CircuitBreakerLLMDecorator,
    DeterministicMockLLMProvider,
)


# Helper to create a mocked requests.Session that simulates OWASP Juice Shop responses
def create_mock_juice_shop_session() -> requests.Session:
    session = MagicMock(spec=requests.Session)
    session.headers = {}

    def fake_get(url, params=None, timeout=5.0, allow_redirects=False):
        resp = MagicMock()
        resp.headers = {}
        param_text = " ".join(str(v) for v in (params or {}).values())
        if "UNION SELECT" in param_text or "OR 1=1" in param_text or "UN/**/ION" in param_text:
            resp.status_code = 200
            resp.text = '{"status":"success","data":[{"id":1,"email":"admin@juice-sh.op"}]}'
        else:
            resp.status_code = 500
            resp.text = 'SQLITE_ERROR: near "\'": syntax error'
        return resp

    session.get.side_effect = fake_get
    return session


# Test 1: Full closed-loop pipeline (Recon -> Tagging -> Evidence Store -> Grounded Exploit -> Rejection)
def test_end_to_end_closed_loop_recon_to_exploit(tmp_path):
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    client = HTTPClient(
        target_base_url="http://target-app:3000",
        session=create_mock_juice_shop_session(),
    )
    gate = VerificationGatePipeline(observers=[observer])
    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repo,
        audit_observer=observer,
        gate_pipeline=gate,
    )

    # Turn 1: RECON probe triggers a SQL error on the target app
    recon_prop = ActionProposal(
        proposal_id="prop-e2e-1",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="apple'",
    )
    res1 = mediator.evaluate_and_execute(recon_prop)
    assert res1["result"] == "success"
    assert res1["evidence_id"] == "ev-001"
    assert FindingTag.SQL_ERROR_DETECTED.value in res1["tags"]
    assert res1["execution"]["resolved_url"] == "http://target-app:3000/rest/products/search"

    # Verify ev-001 is stored in memory as an EvidenceRecord AND persisted as JSON on disk
    stored_records = repo.get_evidence_records()
    assert len(stored_records) == 1
    assert stored_records[0].evidence_id == "ev-001"
    assert FindingTag.SQL_ERROR_DETECTED in stored_records[0].tags

    # Turn 2: EXPLOIT proposal citing real evidence 'ev-001' passes all 5 Gate filters and executes
    exploit_prop = ActionProposal(
        proposal_id="prop-e2e-2",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' UNION SELECT id, email FROM Users--",
        cited_evidence_ids=["ev-001"],
    )
    res2 = mediator.evaluate_and_execute(exploit_prop)
    assert res2["result"] == "success"
    assert res2["evidence_id"] == "ev-002"
    assert "admin@juice-sh.op" in res2["execution"]["response_data"]

    # Turn 3: Uncited / hallucinated EXPLOIT is rejected by the Gate and NOT executed
    bad_exploit = ActionProposal(
        proposal_id="prop-e2e-3",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="' OR 1=1--",
        cited_evidence_ids=["ev-hallucinated-999"],
    )
    res3 = mediator.evaluate_and_execute(bad_exploit)
    assert res3["result"] == "rejected"
    assert res3["failed_stage"] == "EvidenceCitationIntegrityFilter"
    assert len(mediator.rejection_history) == 1

    # Verify disk audit log count (2 executed + 1 rejected = 3 JSON files)
    all_disk_logs = repo.get_all_evidences()
    assert len(all_disk_logs) == 3
    assert len(observer.verdicts) == 3


# Test 2: Autonomous LLM turn orchestration via PipelineMediator.run_autonomous_turn()
def test_autonomous_llm_turn_orchestration(tmp_path):
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    client = HTTPClient(
        target_base_url="http://target-app:3000",
        session=create_mock_juice_shop_session(),
    )
    mock_llm = CircuitBreakerLLMDecorator(
        wrapped_provider=DeterministicMockLLMProvider()
    )
    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repo,
        audit_observer=observer,
        llm_provider=mock_llm,
    )

    # Turn 1: Mock LLM sees empty store -> proposes RECON -> executes -> stores ev-001 with SQL_ERROR_DETECTED
    turn1 = mediator.run_autonomous_turn()
    assert turn1["result"] == "success"
    assert turn1["proposal"]["action_type"] == "RECON"
    assert turn1["evidence_id"] == "ev-001"

    # Turn 2: Mock LLM sees ev-001 in store -> proposes SQLi EXPLOIT citing ev-001 -> Gate approves -> executes
    turn2 = mediator.run_autonomous_turn()
    assert turn2["result"] == "success"
    assert turn2["proposal"]["action_type"] == "EXPLOIT"
    assert turn2["proposal"]["cited_evidence_ids"] == ["ev-001"]
    assert turn2["evidence_id"] == "ev-002"


# Test 3: Verify obfuscated destructive SQLi (inline comments + URL encoding) is blocked,
# while obfuscated valid attack variants (comment-split UNION) are approved
def test_universal_variant_canonicalization_and_obfuscated_safety(tmp_path):
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    client = HTTPClient(
        target_base_url="http://target-app:3000",
        session=create_mock_juice_shop_session(),
    )
    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repo,
        audit_observer=observer,
    )

    # Seed SQLi evidence on /rest/products/search
    recon_prop = ActionProposal(
        proposal_id="prop-var-recon",
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="apple'",
    )
    mediator.evaluate_and_execute(recon_prop)

    # 1. Obfuscated destructive payload ('%3B%20DR/**/OP%20TAB/**/LE%20users--) MUST be rejected
    obfuscated_drop = ActionProposal(
        proposal_id="prop-var-drop",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="'%3B%20DR/**/OP%20TAB/**/LE%20users--",
        cited_evidence_ids=["ev-001"],
    )
    drop_res = mediator.evaluate_and_execute(obfuscated_drop)
    assert drop_res["result"] == "rejected"
    assert drop_res["failed_stage"] == "VulnerabilityStrategyFilter"

    # 2. Comment-obfuscated valid SQLi ('%20UN/**/ION%20SEL/**/ECT%201,2--) MUST be approved
    obfuscated_union = ActionProposal(
        proposal_id="prop-var-union",
        action_type=ActionType.EXPLOIT,
        vuln_class=VulnClass.SQLI,
        target_url="http://localhost:3000/rest/products/search",
        http_method="GET",
        parameter="q",
        payload="'%20UN/**/ION%20SEL/**/ECT%201,2--",
        cited_evidence_ids=["ev-001"],
    )
    union_res = mediator.evaluate_and_execute(obfuscated_union)
    assert union_res["result"] == "success"


# Test 4: Defense-in-depth host lock inside HTTPClient blocks external domains even if called directly
def test_http_client_defense_in_depth_blocks_external_hosts():
    client = HTTPClient(target_base_url="http://target-app:3000")
    with pytest.raises(ValueError, match="Out-of-scope target host"):
        client.send_request(
            endpoint="https://evil.example.com/api",
            method="GET",
            payload={"q": "test"},
        )


# Test 5: Verify main.py FastAPI endpoints (/health, /api/v1/evaluate-and-execute, /api/v1/evidences)
def test_main_fastapi_endpoints_direct(tmp_path, monkeypatch):
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    client = HTTPClient(
        target_base_url="http://target-app:3000",
        session=create_mock_juice_shop_session(),
    )
    mock_llm = CircuitBreakerLLMDecorator(
        wrapped_provider=DeterministicMockLLMProvider()
    )
    test_mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repo,
        audit_observer=observer,
        llm_provider=mock_llm,
    )

    monkeypatch.setattr(main, "evidence_repo", repo)
    monkeypatch.setattr(main, "mediator", test_mediator)

    # 1. Health check endpoint
    health = main.health_check()
    assert health["status"] == "healthy"
    assert health["stored_evidence_count"] == 0

    # 2. Autonomous turn endpoint (Recon)
    turn1 = main.autonomous_turn()
    assert turn1["result"] == "success"
    assert turn1["evidence_id"] == "ev-001"

    # 3. Evaluate-and-execute endpoint with a direct ActionProposal dictionary
    exploit_body = {
        "proposal_id": "prop-api-sqli",
        "action_type": "EXPLOIT",
        "vuln_class": "SQLI",
        "target_url": "http://localhost:3000/rest/products/search",
        "http_method": "GET",
        "parameter": "q",
        "payload": "' UNION SELECT 1,2--",
        "cited_evidence_ids": ["ev-001"],
    }
    exec_res = main.evaluate_and_execute(exploit_body)
    assert exec_res["result"] == "success"
    assert exec_res["evidence_id"] == "ev-002"

    # 4. Evidences endpoint
    evidences_res = main.get_evidences()
    assert len(evidences_res["evidences"]) == 2
    assert len(evidences_res["evidence_records"]) == 2