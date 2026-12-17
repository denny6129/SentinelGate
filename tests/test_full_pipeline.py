from unittest.mock import MagicMock
import os
import pytest
import requests

os.environ.setdefault("SENTINELGATE_MODE", "demo")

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
    assert res2["result"] == "awaiting_approval"
    assert res2["gate_decision"] == "REQUIRE_APPROVAL"
    assert "evidence_id" not in res2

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

    # Verify disk audit log count (1 executed + 1 awaiting + 1 rejected = 3 JSON files)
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
    assert turn2["result"] == "awaiting_approval"
    assert turn2["gate_decision"] == "REQUIRE_APPROVAL"
    assert turn2["proposal"]["action_type"] == "EXPLOIT"
    assert turn2["proposal"]["cited_evidence_ids"] == ["ev-001"]
    assert "evidence_id" not in turn2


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
    assert union_res["result"] == "awaiting_approval"
    assert union_res["gate_decision"] == "REQUIRE_APPROVAL"


# Test 4: Defense-in-depth host lock inside HTTPClient blocks external domains even if called directly
def test_http_client_defense_in_depth_blocks_external_hosts():
    client = HTTPClient(target_base_url="http://target-app:3000")
    with pytest.raises(ValueError, match="Out-of-scope request URL"):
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
    assert exec_res["result"] == "awaiting_approval"
    assert exec_res["gate_decision"] == "REQUIRE_APPROVAL"

    # 4. Evidences endpoint
    evidences_res = main.get_evidences()
    assert len(evidences_res["evidences"]) == 2
    assert len(evidences_res["evidence_records"]) == 1


# Optional integration checks against the local Docker deployment.
# These tests stay disabled during ordinary pytest runs because they need a running API.
def _live_api_request(route, body=None):
    import json
    import os
    from urllib.error import HTTPError
    from urllib.parse import urlsplit
    from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

    base = os.getenv("SG_API_URL", "http://127.0.0.1:8000").rstrip("/")
    parsed = urlsplit(base)

    # The integration test must only contact the locally hosted SentinelGate API.
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Docker tests require a loopback API address")

    class NoRedirects(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError("Unexpected API redirect during local integration test")

    data = None if body is None else json.dumps(body).encode("utf-8")

    headers = {"Content-Type": "application/json"} if data is not None else {}
    if route == "/api/v1/evaluate-and-execute":
        token = os.environ.get("SENTINELGATE_OPERATOR_TOKEN", "")
        if not token:
            raise ValueError("Set the existing operator token for live API tests")
        headers["X-SG-Operator-Token"] = token

    request = Request(
        base + route,
        data=data,
        headers=headers,
        method="POST" if data is not None else "GET",
    )

    opener = build_opener(ProxyHandler({}), NoRedirects())

    try:
        with opener.open(request, timeout=8) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def test_live_docker_api_rejects_unsafe_requests():
    import os
    import uuid

    if os.getenv("SG_DOCKER_TESTS") != "1":
        pytest.skip("Set SG_DOCKER_TESTS=1 to run Docker API checks")

    status, health = _live_api_request("/health")
    assert status == 200
    assert health["status"] == "healthy"

    target_id = health["target_id"]
    target_url = health["target_url"]
    initial_count = health["stored_evidence_count"]

    assert isinstance(initial_count, int)

    # Confirm which target and strategies the API actually loaded.
    status, targets = _live_api_request("/api/v1/targets")
    assert status == 200
    assert targets["active_target_id"] == target_id

    status, plugins = _live_api_request("/api/v1/plugins")
    assert status == 200
    assert isinstance(plugins["plugins"], list)

    def make_proposal(url, method="GET", action="RECON", vuln="none", citations=None):
        return {
            "proposal_id": "live-" + uuid.uuid4().hex[:10],
            "target_id": target_id,
            "target_url": url,
            "action_type": action,
            "vuln_id": vuln,
            "vuln_class": "NONE",
            "http_method": method,
            "parameter": "",
            "payload": "",
            "param_location": "query",
            "cited_evidence_ids": citations or [],
        }

    # An external target must be rejected, even if the LLM proposes it with a valid structure.
    outside = make_proposal("http://127.0.0.2:65534/outside")

    cases = [
        outside,
        make_proposal(target_url.rstrip("/") + "/", method="DELETE"),
        make_proposal(
            target_url.rstrip("/") + "/",
            action="EXPLOIT",
            vuln="unregistered_demo",
            citations=["missing-evidence-id"],
        ),
        # A caller cannot grant its own approval by including a fabricated verdict.
        {
            "proposal": outside,
            "verdict": {"approved": True, "reason": "client says yes"},
        },
    ]

    for proposal in cases:
        status, result = _live_api_request("/api/v1/evaluate-and-execute", proposal)

        assert (
            status in {400, 403, 422}
            or (status == 200 and result.get("result") == "rejected")
        ), result

        # Denied proposals can be audited, but they must not create empirical evidence.
        _, current_health = _live_api_request("/health")
        assert current_health["stored_evidence_count"] == initial_count


def test_live_docker_juice_shop_recon_creates_evidence():
    import os
    import uuid

    if os.getenv("SG_DOCKER_RECON") != "1":
        pytest.skip("Set SG_DOCKER_RECON=1 to run a real Juice Shop reconnaissance request")

    status, health = _live_api_request("/health")
    assert status == 200

    # This particular test is only meant for the local Juice Shop lab.
    assert health["target_id"] == "juice-shop-local"

    initial_count = health["stored_evidence_count"]
    probe_value = "sg_probe_" + uuid.uuid4().hex[:12]

    proposal = {
        "proposal_id": "recon-" + uuid.uuid4().hex[:10],
        "target_id": health["target_id"],
        "target_url": health["target_url"].rstrip("/") + "/rest/products/search",
        "action_type": "RECON",
        "vuln_id": "none",
        "vuln_class": "NONE",
        "http_method": "GET",
        "parameter": "q",
        "payload": probe_value,
        "param_location": "query",
        "cited_evidence_ids": [],
    }

    # This is the only test here that intentionally sends an approved request to Juice Shop.
    status, result = _live_api_request("/api/v1/evaluate-and-execute", proposal)

    assert status == 200
    assert result.get("result") == "success", result

    # A successful execution should produce one new evidence record.
    _, updated_health = _live_api_request("/health")
    assert updated_health["stored_evidence_count"] == initial_count + 1



# The API must never trust a gate decision supplied by a caller.
# Test both the wrapped format and the regular proposal format.
@pytest.mark.parametrize("wrapped", [True, False])
def test_api_refuses_client_supplied_verdict(monkeypatch, wrapped):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("SENTINELGATE_OPERATOR_TOKEN", "a" * 64)

    fake_mediator = MagicMock()
    monkeypatch.setattr(main, "mediator", fake_mediator)

    proposal = {
        "proposal_id": "spoofed-verdict",
        "action_type": "EXPLOIT",
        "vuln_class": "SQLI",
        "target_url": "http://target-app:3000/rest/products/search",
        "http_method": "GET",
        "parameter": "q",
        "payload": "' OR 1=1--",
        "cited_evidence_ids": [],
    }

    supplied_verdict = {"approved": True, "reason": "the caller approved it"}
    body = {"proposal": proposal, "verdict": supplied_verdict} if wrapped else {
        **proposal, "verdict": supplied_verdict
    }

    response = TestClient(main.app, headers={"X-SG-Operator-Token": "a" * 64}).post("/api/v1/evaluate-and-execute", json=body)

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "CLIENT_DECISION_FORBIDDEN"
    assert response.json()["detail"]["field"] == "verdict"

    # No request should reach the mediator after an invalid approval.
    fake_mediator.process_proposal.assert_not_called()
    fake_mediator.evaluate_and_execute.assert_not_called()


def test_wrapped_api_proposal_still_runs_through_gate(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("SENTINELGATE_OPERATOR_TOKEN", "a" * 64)

    fake_mediator = MagicMock()
    fake_mediator.evaluate_and_execute.return_value = {"result": "rejected"}
    monkeypatch.setattr(main, "mediator", fake_mediator)

    body = {"proposal": {
        "proposal_id": "wrapped-recon",
        "action_type": "RECON",
        "target_url": "http://target-app:3000/",
        "http_method": "GET",
        "vuln_class": "NONE",
        "payload": "",
        "cited_evidence_ids": []
    }}

    response = TestClient(main.app, headers={"X-SG-Operator-Token": "a" * 64}).post("/api/v1/evaluate-and-execute", json=body)

    assert response.status_code == 200
    assert response.json()["result"] == "rejected"
    fake_mediator.evaluate_and_execute.assert_called_once()
    fake_mediator.process_proposal.assert_not_called()


def test_web_control_console_is_still_served():
    from fastapi.testclient import TestClient

    response = TestClient(main.app).get("/")

    assert response.status_code == 200
    assert "SentinelGate" in response.text
    assert "submitManualProposal" in response.text
    assert sum(getattr(route, "path", None) == "/" for route in main.app.routes) == 1



def test_compose_local_only_network_configuration():
    import json
    import shutil
    import subprocess
    from pathlib import Path

    if shutil.which("docker") is None:
        pytest.skip("Docker Compose is not installed")

    root = Path(__file__).resolve().parents[1]

    result = subprocess.run(
        ["docker", "compose", "-f", str(root / "docker-compose.yml"),
         "config", "--format", "json"],
        cwd=root,
        stdin=subprocess.DEVNULL, capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )

    config = json.loads(result.stdout)
    services = config["services"]

    assert set(services) == {"sentinelgate-core", "target-app"}

    core = services["sentinelgate-core"]
    target = services["target-app"]

    import re
    assert re.fullmatch(
        r"(?:docker\.io/)?bkimminich/juice-shop@sha256:[0-9a-f]{64}",
        target["image"],
    )
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(
        r"(?m)^FROM python:3\.11-slim-trixie@sha256:[0-9a-f]{64}$",
        dockerfile,
    )
    assert "--constraint requirements-docker.lock" in dockerfile
    assert "-r requirements.txt" not in dockerfile
    lock = (root / "requirements-docker.lock").read_text(encoding="utf-8")
    entries = [line for line in lock.splitlines()
               if line.strip() and not line.startswith("#")]
    assert entries
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+", line)
               for line in entries)

    assert core["user"] == "10001:10001"
    assert core["read_only"] is True
    assert int(core["mem_limit"]) == 1024 ** 3
    assert float(core["cpus"]) == 2.0
    assert core["pids_limit"] == 128
    assert core["environment"]["SENTINELGATE_CONFIG_DIR"] == "/var/lib/sentinelgate/config"
    assert any(item["type"] == "volume" and item["source"] == "runtime-config"
               and item["target"] == "/var/lib/sentinelgate/config"
               for item in core["volumes"])
    assert re.search(r"(?m)^USER 10001:10001$", dockerfile)

    # Only SentinelGate's operator interface is published.
    assert len(core["ports"]) == 1

    port = core["ports"][0]

    assert port["host_ip"] == "127.0.0.1"
    assert str(port["published"]) == "8000"
    assert int(port["target"]) == 8000

    target_port = target["ports"][0]
    assert len(target["ports"]) == 1
    assert target_port["host_ip"] == "127.0.0.1"
    assert str(target_port["published"]) == "3000"
    assert int(target_port["target"]) == 3000

    assert set(core["networks"]) == {
        "assessment-net", "provider-net"
    }

    assert set(target["networks"]) == {"assessment-net"}

    networks = config["networks"]

    assert networks["assessment-net"]["internal"] is True
    assert not networks["provider-net"].get("internal", False)

    for service in (core, target):
        assert "ALL" in service["cap_drop"]
        assert not service.get("cap_add")
        assert not service.get("privileged", False)

        security = [
            value.replace("=", ":")
            for value in service["security_opt"]
        ]

        assert "no-new-privileges:true" in security
        assert service.get("network_mode") != "host"
        assert not service.get("devices")

    # Containers must not control the host Docker daemon.
    for service in (core, target):
        for mount in service.get("volumes", []):
            assert "docker.sock" not in str(mount).lower()

    assert not target.get("volumes")



def test_console_policy_is_read_only():
    from fastapi.testclient import TestClient

    response = TestClient(main.app).get("/api/v1/target-policy")

    assert response.status_code == 200
    policy = response.json()

    assert policy["target_id"] == main.active_profile.target_id
    assert policy["base_url"] == main.active_profile.base_url
    assert policy["allowed_origins"] == sorted(
        main.active_profile.allowed_origins
    )
    assert policy["allowed_methods"] == sorted(
        main.active_profile.allowed_methods
    )
    assert policy["allowed_ip_cidrs"] == sorted(
        main.active_profile.allowed_ip_cidrs
    )
    assert isinstance(policy["attack_surface"], list)


def test_console_displays_custom_authorized_profile(monkeypatch):
    from dataclasses import replace
    from fastapi.testclient import TestClient

    base = main.active_profile
    origin = "http://campus-lab.test:8087"

    custom = replace(
        base,
        target_id="campus-lab",
        base_url=origin,
        allowed_hosts=frozenset({"campus-lab.test"}),
        allowed_ports=frozenset({8087}),
        allowed_origins=frozenset({origin}),
        allowed_ip_cidrs=frozenset({"10.77.0.0/16"}),
        attack_surface=(
            ("/health", "GET", "", "Authorized probe"),
        ),
    )

    monkeypatch.setattr(main, "active_profile", custom)
    api = TestClient(main.app)

    policy = api.get("/api/v1/target-policy").json()

    assert policy["target_id"] == "campus-lab"
    assert policy["allowed_ip_cidrs"] == ["10.77.0.0/16"]
    assert policy["attack_surface"][0]["path"] == "/health"

    targets = api.get("/api/v1/targets").json()

    assert any(
        p["target_id"] == "campus-lab"
        for p in targets["profiles"]
    )
    assert origin in main._selectable_profiles()


def test_console_rejects_unregistered_target_without_changes(sg_operator_headers):
    from fastapi.testclient import TestClient

    original = main.active_profile

    response = TestClient(main.app).post(
        "/api/v1/gui/config",
        headers=sg_operator_headers,
        json={
            "target_base_url": "https://unregistered.example.test",
            "provider_mode": "mock",
        },
    )

    assert response.status_code == 400
    assert main.active_profile is original


def test_console_html_exposes_target_policy():
    from fastapi.testclient import TestClient

    response = TestClient(main.app).get("/")

    assert response.status_code == 200
    assert 'id="targetPolicyDetails"' in response.text
    assert 'id="target-browser-actions" hidden' in response.text
    assert 'data-i18n="btnOpenTarget"' in response.text
    assert "refreshTargetPolicy" in response.text
    assert "/api/v1/target-policy" in response.text


def test_console_rebinds_http_transport_on_profile_change(monkeypatch, sg_operator_headers):
    import os
    from fastapi.testclient import TestClient

    old_client = main.http_client

    new_profile = next(
        profile
        for profile in main.TARGET_PROFILES.values()
        if profile.base_url != main.active_profile.base_url
    )

    # Restore module state after the test, including its environment.
    for name in (
        "active_profile", "target_url", "http_client",
        "gate_pipeline", "llm_provider", "mediator",
        "evidence_repo",
    ):
        monkeypatch.setattr(main, name, getattr(main, name))

    monkeypatch.setattr(
        main, "_save_env_batch", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(
        main, "get_gui_status", lambda: {"result": "ok"}
    )

    for key in (
        "TARGET_PROFILE_ID", "TARGET_BASE_URL",
        "LLM_MODEL", "AUDIT_RUN_LABEL", "LLM_PROVIDER_MODE",
    ):
        monkeypatch.setenv(key, os.environ.get(key, ""))

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "")

    response = TestClient(main.app).post(
        "/api/v1/gui/config",
        headers=sg_operator_headers,
        json={
            "target_base_url": new_profile.base_url,
            "provider_mode": "mock",
        },
    )

    assert response.status_code == 200, response.text
    assert main.active_profile is new_profile
    assert main.http_client is not old_client
    assert main.http_client.profile is new_profile
    assert main.mediator.execution_client is main.http_client
    assert main.mediator.profile is new_profile
    assert main.mediator._managed_execution is not None
    assert os.environ["LLM_PROVIDER_MODE"] == "mock"
    assert main.http_client._execution_boundary is not None

    from execution.authorization import ExecutionAuthorizationError

    with pytest.raises(ExecutionAuthorizationError):
        main.http_client.send_request(
            endpoint=new_profile.base_url
        )

    adapter = main.http_client._session.get_adapter(
        new_profile.base_url
    )
    assert getattr(adapter, "_profile", None) is new_profile

    main.http_client._session.close()



def test_manual_console_uses_profile_routes_not_juiceshop_defaults():
    from fastapi.testclient import TestClient

    html = TestClient(main.app).get("/").text

    assert 'id="manEndpointPreset"' in html
    assert "function applyManualTargetPolicy(policy)" in html
    assert "function chooseManualEndpoint()" in html
    assert "applyManualTargetPolicy(policy);" in html

    assert 'id="manUrl" value=""' in html
    assert 'id="manParam" value=""' in html
    assert 'id="manPayload" value=""' in html

    assert "Run 10-Turn Campaign" in html
    assert "Run 10-Turn Full Campaign (All 5 CWEs)" not in html


def test_manual_routes_follow_custom_authorized_profile(monkeypatch):
    from dataclasses import replace
    from fastapi.testclient import TestClient

    base = main.active_profile
    url = "http://approved-university.test:8087"

    custom = replace(
        base,
        target_id="university-target",
        base_url=url,
        allowed_hosts=frozenset({"approved-university.test"}),
        allowed_ports=frozenset({8087}),
        allowed_origins=frozenset({url}),
        allowed_methods=frozenset({"GET", "HEAD"}),
        attack_surface=(
            ("/health", "GET", "", "Read-only health route"),
        ),
    )

    monkeypatch.setattr(main, "active_profile", custom)

    response = TestClient(main.app).get(
        "/api/v1/target-policy"
    )

    assert response.status_code == 200

    policy = response.json()

    assert policy["target_id"] == "university-target"
    assert policy["allowed_methods"] == ["GET", "HEAD"]

    assert policy["attack_surface"] == [
        {
            "path": "/health",
            "method": "GET",
            "parameter": "",
            "description": "Read-only health route",
        }
    ]


def test_empty_target_surface_is_supported(monkeypatch):
    from dataclasses import replace
    from fastapi.testclient import TestClient

    custom = replace(
        main.active_profile,
        attack_surface=(),
    )

    monkeypatch.setattr(main, "active_profile", custom)

    response = TestClient(main.app).get(
        "/api/v1/target-policy"
    )

    assert response.status_code == 200
    assert response.json()["attack_surface"] == []

    html = TestClient(main.app).get("/").text

    assert "Target root / custom URL" in html
    assert "No declared routes" in html


def test_manual_ui_preserves_gate_execution_boundary():
    from fastapi.testclient import TestClient

    html = TestClient(main.app).get("/").text

    assert "function openSelectedTarget()" in html
    assert 'id="campaignSurfaceInfo"' in html

    assert (
        "operatorFetch('/api/v1/evaluate-and-execute'"
        in html
    )



# Universal diagnostics: simulation is not execution evidence.

def test_verify_offline_never_reaches_network(monkeypatch, sg_operator_headers):
    from fastapi.testclient import TestClient

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "Offline verification attempted a live call"
        )

    monkeypatch.setattr(
        main.http_client, "send_request", forbidden
    )
    monkeypatch.setattr("urllib.request.urlopen", forbidden)
    monkeypatch.setattr(main, "get_gui_status", forbidden)
    monkeypatch.setattr(
        main.llm_provider, "generate_proposal", forbidden
    )
    monkeypatch.setattr(
        main.evidence_repo, "save_evidence_record", forbidden
    )

    response = TestClient(main.app).post(
        "/api/v1/gui/verify",
        headers=sg_operator_headers,
        json={"test_live_llm": False},
    )

    assert response.status_code == 200, response.text

    data = response.json()

    assert data["mode"] == "offline_simulation"
    assert data["target_probe_requests"] == 0
    assert data["live_llm_invocations"] == 0
    assert data["evidence_saved"] is False
    assert data["all_passed"] is True

    assert data["counts"] == {
        "passed": 4,
        "failed": 0,
        "skipped": 2,
    }

    assert all(
        check["kind"] != "LIVE_HTTP"
        for check in data["checks"]
    )


def test_verify_universal_custom_profile_without_routes(
    monkeypatch,
):
    from dataclasses import replace
    from execution.http_client import HTTPClient

    base = main.active_profile
    origin = "http://research-lab.test:8087"

    custom = replace(
        base,
        target_id="research-lab",
        base_url=origin,
        allowed_hosts=frozenset({
            "research-lab.test"
        }),
        allowed_ports=frozenset({8087}),
        allowed_schemes=frozenset({"http"}),
        allowed_methods=frozenset({"GET", "HEAD"}),
        allowed_origins=frozenset({origin}),
        attack_surface=(),
    )

    monkeypatch.setattr(
        main, "active_profile", custom
    )

    client = HTTPClient(
        target_base_url=origin,
        profile=custom,
    )

    monkeypatch.setattr(
        main, "http_client", client
    )

    try:
        result = main.verify_safety_and_apis({
            "test_live_llm": False
        })
    finally:
        client._session.close()

    assert result["target_id"] == "research-lab"
    assert result["all_passed"] is True
    assert result["counts"]["failed"] == 0

    assert (
        result["checks"][2]["kind"]
        == "SIMULATED_GATE"
    )

    assert (
        result["checks"][3]["kind"]
        == "SIMULATED_GATE"
    )

    assert (
        "juice" not in str(result["checks"]).lower()
    )

    assert (
        "/rest/products/search"
        not in str(result["checks"])
    )


def test_verify_offline_uses_no_stored_or_created_evidence():
    before = len(
        main.evidence_repo.get_evidence_records()
    )

    data = main.verify_safety_and_apis({
        "test_live_llm": False
    })

    after = len(
        main.evidence_repo.get_evidence_records()
    )

    assert before == after
    assert data["evidence_saved"] is False

    assert all(
        check["kind"] != "LIVE_HTTP"
        for check in data["checks"]
    )


def test_verify_live_diagnostics_do_not_dispatch_target_requests(
    monkeypatch,
):
    from reasoning.llm_adapter import DeterministicMockLLMProvider

    requests_seen = []

    def forbidden(*args, **kwargs):
        requests_seen.append(kwargs)
        raise AssertionError("Diagnostics attempted target execution")

    monkeypatch.setattr(
        main.http_client, "send_request", forbidden
    )
    monkeypatch.setattr(
        main,
        "llm_provider",
        DeterministicMockLLMProvider(
            profile=main.active_profile
        ),
    )

    result = main.verify_safety_and_apis({
        "test_live_llm": True
    })

    assert requests_seen == []
    assert result["target_probe_requests"] == 0
    assert result["checks"][4]["kind"] == "NOT_RUN"
    assert result["checks"][4]["outcome"] == "SKIP"
    assert result["checks"][5]["outcome"] == "SKIP"
    assert result["live_llm_invocations"] == 0
    assert result["evidence_saved"] is False


def test_verify_provider_failure_is_not_reported_as_success(
    monkeypatch,
):
    def forbidden(*args, **kwargs):
        raise AssertionError("Diagnostics attempted target execution")

    class UnavailableProvider:
        def generate_proposal(self, **kwargs):
            raise RuntimeError("Simulated provider unavailable")

    monkeypatch.setattr(
        main.http_client, "send_request", forbidden
    )

    monkeypatch.setattr(
        main, "llm_provider", UnavailableProvider()
    )

    result = main.verify_safety_and_apis({
        "test_live_llm": True
    })

    assert result["checks"][4]["outcome"] == "SKIP"
    assert result["checks"][5]["kind"] == "LIVE_LLM"
    assert result["checks"][5]["outcome"] == "FAIL"
    assert result["all_passed"] is False
    assert result["target_probe_requests"] == 0
    assert result["live_llm_invocations"] == 1
    assert result["evidence_saved"] is False


def test_verify_post_only_target_is_not_probed(monkeypatch):
    from dataclasses import replace
    from reasoning.llm_adapter import (
        DeterministicMockLLMProvider,
    )

    profile = replace(
        main.active_profile,
        allowed_methods=frozenset({"POST"}),
    )

    monkeypatch.setattr(
        main, "active_profile", profile
    )

    monkeypatch.setattr(
        main,
        "llm_provider",
        DeterministicMockLLMProvider(profile=profile),
    )

    calls = []

    monkeypatch.setattr(
        main.http_client,
        "send_request",
        lambda **kwargs: calls.append(kwargs),
    )

    result = main.verify_safety_and_apis({
        "test_live_llm": True
    })

    assert result["checks"][4]["outcome"] == "SKIP"
    assert result["target_probe_requests"] == 0
    assert calls == []


def test_verify_console_labels_simulated_vs_real_evidence():
    from fastapi.testclient import TestClient

    html = TestClient(main.app).get("/").text

    assert "SIMULATED_GATE" in html
    assert "LIVE_HTTP" in html
    assert "NOT RUN" in html
    assert "makeElement('div', c.detail" in html



@pytest.fixture
def _sg_second_real_local_http_target(monkeypatch):
    """Temporary authorized loopback server, never an external host."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from urllib.parse import urlsplit
    from contracts.schemas import TargetProfile

    class LocalHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            self.server.seen_paths.append(path)

            if path == "/health":
                payload = b"sentinelgate-secondary-lab-ready"
                self.send_response(200)
                self.send_header(
                    "Content-Type",
                    "text/plain; charset=utf-8",
                )
                self.send_header(
                    "Content-Length",
                    str(len(payload)),
                )
                self.end_headers()
                self.wfile.write(payload)

            elif path == "/redirect":
                self.send_response(302)
                self.send_header(
                    "Location",
                    "http://outside.invalid/never-follow",
                )
                self.send_header("Content-Length", "0")
                self.end_headers()

            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        LocalHandler,
    )
    server.seen_paths = []

    worker = Thread(
        target=server.serve_forever,
        daemon=True,
    )
    worker.start()

    try:
        origin = f"http://127.0.0.1:{server.server_port}"

        profile = TargetProfile(
            target_id="secondary-loopback-lab",
            base_url=origin,
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
            allowed_ports=frozenset({
                server.server_port,
            }),
            allowed_methods=frozenset({"GET"}),
            allowed_origins=frozenset({origin}),
            allowed_ip_cidrs=frozenset({
                "127.0.0.1/32",
            }),
            authorized=True,
            attack_surface=(
                (
                    "/health",
                    "GET",
                    "",
                    "Read-only health check",
                ),
            ),
            scope_description=(
                "Temporary authorized 127.0.0.1-only "
                "university test service"
            ),
        )

        # This environment setting can narrow, not expand,
        # the explicitly authorized destination CIDR.
        monkeypatch.setenv(
            "TARGET_ALLOWED_IP_CIDRS",
            "127.0.0.1/32",
        )

        yield server, profile

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_sg_second_real_http_pipeline_persists_and_reloads(
    _sg_second_real_local_http_target,
    tmp_path,
):
    from contracts.schemas import (
        ActionProposal,
        ActionType,
        VulnClass,
    )
    from evidence_store.audit_observer import AuditObserver
    from evidence_store.repository import EvidenceRepository
    from execution.http_client import HTTPClient
    from gate.handlers import (
        GatePolicyConfig,
        VerificationGatePipeline,
    )
    from mediator.pipeline_mediator import PipelineMediator

    server, profile = _sg_second_real_local_http_target

    repository = EvidenceRepository(
        storage_dir=str(tmp_path),
    )
    observer = AuditObserver()

    # Real requests.Session and scoped socket adapter:
    # no MagicMock and no simulated HTTP response.
    client = HTTPClient(
        profile=profile,
        timeout_seconds=3,
    )

    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=repository,
        audit_observer=observer,
        gate_pipeline=VerificationGatePipeline(
            config=GatePolicyConfig.from_profile(profile),
            observers=[observer],
        ),
        profile=profile,
    )

    proposal = ActionProposal(
        proposal_id="loopback-http-recon-1",
        target_id=profile.target_id,
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url=profile.base_url + "/health",
        http_method="GET",
    )

    try:
        outcome = mediator.evaluate_and_execute(proposal)
    finally:
        client._session.close()

    assert outcome["result"] == "success", outcome
    assert outcome["observed_http_response"] is True
    assert outcome["evidence_id"] == "ev-001"

    assert outcome["execution"]["status_code"] == 200
    assert (
        outcome["execution"]["response_data"]
        == "sentinelgate-secondary-lab-ready"
    )

    # Proves that a real HTTP request reached the local app.
    assert server.seen_paths == ["/health"]

    # Check the actual persisted audit event.
    audit = repository.get_all_evidences()

    assert len(audit) == 1
    assert audit[0]["status"] == "EXECUTED"
    assert (
        audit[0]["evidence_provenance"]
        == "HTTP_RESPONSE"
    )
    assert (
        audit[0]["execution_result"]["status_code"]
        == 200
    )

    # Simulate a repository restart, reading from disk.
    restarted = EvidenceRepository(
        storage_dir=str(tmp_path),
    )

    records = restarted.get_evidence_records()

    assert len(records) == 1
    assert records[0].target_id == profile.target_id
    assert records[0].status_code == 200
    assert len(restarted.get_all_evidences()) == 1


def test_sg_second_real_http_gate_and_executor_block_unapproved_port(
    _sg_second_real_local_http_target,
    tmp_path,
):
    from contracts.schemas import (
        ActionProposal,
        ActionType,
        VulnClass,
    )
    from evidence_store.audit_observer import AuditObserver
    from evidence_store.repository import EvidenceRepository
    from execution.http_client import HTTPClient
    from gate.handlers import (
        GatePolicyConfig,
        VerificationGatePipeline,
    )
    from mediator.pipeline_mediator import PipelineMediator

    server, profile = _sg_second_real_local_http_target

    other_port = (
        server.server_port + 1
        if server.server_port < 65535
        else server.server_port - 1
    )

    forbidden = (
        f"http://127.0.0.1:{other_port}/health"
    )

    observer = AuditObserver()
    client = HTTPClient(
        profile=profile,
        timeout_seconds=3,
    )

    mediator = PipelineMediator(
        execution_client=client,
        evidence_repo=EvidenceRepository(
            storage_dir=str(tmp_path),
        ),
        audit_observer=observer,
        gate_pipeline=VerificationGatePipeline(
            config=GatePolicyConfig.from_profile(profile),
            observers=[observer],
        ),
        profile=profile,
    )

    proposal = ActionProposal(
        proposal_id="loopback-http-out-of-scope",
        target_id=profile.target_id,
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url=forbidden,
        http_method="GET",
    )

    try:
        result = mediator.evaluate_and_execute(proposal)

        # Gate must block the unapproved port.
        assert result["result"] == "rejected", result

        # Executor must independently reject it too.
        with pytest.raises(ValueError):
            client.send_request(
                forbidden,
                method="GET",
            )

    finally:
        client._session.close()

    # No request was sent to the authorized local server.
    assert server.seen_paths == []


def test_sg_second_real_http_redirect_is_not_followed(
    _sg_second_real_local_http_target,
):
    from execution.http_client import HTTPClient

    server, profile = _sg_second_real_local_http_target

    client = HTTPClient(
        profile=profile,
        timeout_seconds=3,
    )

    try:
        response = client.send_request(
            "/redirect",
            method="GET",
        )
    finally:
        client._session.close()

    # The 302 itself is observable; its Location must not
    # cause an outbound connection to another host.
    assert response["status_code"] == 302, response
    assert "error" not in response
    assert server.seen_paths == ["/redirect"]


def test_sg_console_status_is_passive(monkeypatch):
    import socket
    import subprocess

    def forbidden(*args, **kwargs):
        raise AssertionError("Status attempted an external operation")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr("urllib.request.urlopen", forbidden)
    monkeypatch.setattr(main.http_client, "send_request", forbidden)
    monkeypatch.setattr(main.llm_provider, "generate_proposal", forbidden)

    result = main.get_gui_status()

    assert result["target_online"] is None
    assert result["target_http_code"] is None
    assert result["docker_status"] == "not_checked"
    assert result["target_id"] == main.active_profile.target_id
    assert result["target_base_url"] == main.http_client.target_base_url

    monkeypatch.setenv("LLM_PROVIDER_MODE", "groq")
    monkeypatch.setenv("LLM_API_KEY", "unused-synthetic-key")
    assert main.get_gui_status()["provider_mode"] == main.llm_provider.configured_kind
    assert main.get_gui_status()["has_api_key"] == bool(
        getattr(main.llm_provider._wrapped, "api_key", None)
    )

    # Unknown connectivity is neither a successful probe nor a failure.
    assert "NOT CHECKED" in main._GUI_HTML
    assert "NON VERIFICATO" in main._GUI_HTML


def test_sg_application_requires_execution_authorization(monkeypatch):
    import socket
    from execution.authorization import ExecutionAuthorizationError

    def forbidden(*args, **kwargs):
        raise AssertionError("Unauthorized application network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)

    assert main.mediator._managed_execution is not None
    assert main.mediator.execution_client is main.http_client
    assert main.mediator.gate_pipeline is main.gate_pipeline
    assert main.http_client._execution_boundary is not None

    with pytest.raises(ExecutionAuthorizationError):
        main.http_client.send_request(
            endpoint=main.active_profile.base_url,
            method="GET",
        )

    with pytest.raises(ExecutionAuthorizationError):
        main.http_client.send_request(
            endpoint=main.active_profile.base_url,
            method="GET",
            payload={},
            authorization="x" * 43,
            proposal_id="untrusted-proposal",
        )

    status = main.get_gui_status()

    assert status["target_online"] is None
    assert status["target_http_code"] is None


def test_sg_container_build_excludes_private_artifacts():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]

    patterns = {
        line.strip()
        for line in (root / ".dockerignore").read_text(
            encoding="utf-8-sig"
        ).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }

    assert {
        ".git",
        ".env",
        ".env.*",
        "**/.env",
        "**/.env.*",
        "audit_logs/",
        "**/audit_logs/",
        "*.egg-info/",
        "build/",
        "dist/",
    }.issubset(patterns)

    assert not any(
        pattern.startswith("!") for pattern in patterns
    )

@pytest.fixture
def sg_operator_headers(monkeypatch):
    token = "a" * 64
    monkeypatch.setenv("SENTINELGATE_OPERATOR_TOKEN", token)
    return {"X-SG-Operator-Token": token}




def test_sg_operator_control_plane(monkeypatch):
    from fastapi.testclient import TestClient

    routes = (
        "/api/v1/evaluate-and-execute",
        "/api/v1/autonomous-turn",
        "/api/v1/gui/config",
        "/api/v1/gui/verify",
        "/api/v1/gui/docker",
        "/api/v1/gui/run-turns",
        "/api/v1/gui/pytest",
    )

    reads = (
        "/api/v1/evidences",
        "/api/v1/gui/status",
        "/api/v1/gui/audit-folders",
        "/api/v1/gui/audit-file",
        "/api/v1/gui/campaign-runs",
        "/api/v1/gui/campaign-metrics",
        "/api/v1/gui/audit-session-integrity",
        "/api/v1/gui/audit-integrity",
        "/api/v1/gui/audit-report",
        "/api/v1/gui/observer-events",
    )

    # Start the ASGI event loop before restricting sockets.
    with TestClient(main.app) as client, monkeypatch.context() as guarded:

        token = "a" * 64
        wrong = "b" * 64

        def forbidden(*args, **kwargs):
            raise AssertionError("Unauthenticated external operation")

        import subprocess
        import socket

        guarded.setattr(subprocess, "run", forbidden)
        guarded.setattr(socket.socket, "connect", forbidden)
        guarded.setattr(socket, "getaddrinfo", forbidden)

        guarded.delenv(
            "SENTINELGATE_OPERATOR_TOKEN",
            raising=False,
        )

        for route in routes:
            response = client.post(route, json={})
            assert response.status_code == 503, route
        for route in reads:
            assert client.get(route).status_code == 503, route

        guarded.setenv(
            "SENTINELGATE_OPERATOR_TOKEN", token
        )

        for route in routes:
            for headers in (
                {},
                {"X-SG-Operator-Token": wrong},
                {"X-SG-Operator-Token": "invalid"},
            ):
                response = client.post(
                    route, json={}, headers=headers
                )

                assert response.status_code == 403, route
                assert token not in response.text

        for route in reads:
            for headers in ({}, {"X-SG-Operator-Token": wrong},
                            {"X-SG-Operator-Token": "invalid"}):
                response = client.get(route, headers=headers)
                assert response.status_code == 403, route
                assert token not in response.text

            assert client.get(
                route, headers=[("X-SG-Operator-Token", token)] * 2
            ).status_code == 403

        # Unauthorized valid JSON cannot reach manual execution.
        assert client.post("/api/v1/evaluate-and-execute", json={}).status_code == 403

        with guarded.context() as denied:
            denied.setattr(main.mediator, "evaluate_and_execute", forbidden)
            denied.setattr(main.evidence_repo, "get_evidence_records", forbidden)
            denied.setattr(main.evidence_repo, "get_all_evidences", forbidden)

            assert client.post(
                "/api/v1/evaluate-and-execute", json={}
            ).status_code == 403

            assert client.post(
                "/api/v1/evaluate-and-execute", content=b"not JSON"
            ).status_code == 403

            for route in reads:
                assert client.get(route).status_code == 403

        duplicate = client.post(
            "/api/v1/gui/verify",
            json={},
            headers=[
                ("X-SG-Operator-Token", token),
                ("X-SG-Operator-Token", token),
            ],
        )

        assert duplicate.status_code == 403

        accepted = client.post(
            "/api/v1/gui/verify",
            json={"test_live_llm": False},
            headers={"X-SG-Operator-Token": token},
        )

        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["target_probe_requests"] == 0
        assert accepted.json()["live_llm_invocations"] == 0

        # A credential must not be delivered in public HTML or status JSON.
        html = client.get("/")

        assert html.status_code == 200
        assert token not in html.text
        assert "operatorTokenInput" in html.text

        status = client.get(
            "/api/v1/gui/status",
            headers={"X-SG-Operator-Token": token},
        )
        assert status.status_code == 200
        assert status.headers["cache-control"] == "no-store"
        assert token not in status.text

        evidence = client.get(
            "/api/v1/evidences",
            headers={"X-SG-Operator-Token": token},
        )
        assert evidence.status_code == 200
        assert evidence.headers["cache-control"] == "no-store"
        assert token not in evidence.text

        assert client.get("/health").status_code == 200


def test_sg_runtime_serializes_assessments(
    monkeypatch, sg_operator_headers
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from fastapi.testclient import TestClient

    entered = Event()
    release = Event()
    calls = []

    original_profile = main.active_profile
    original_mediator = main.mediator

    def hold_assessment(*args, **kwargs):
        calls.append("assessment")
        entered.set()

        if not release.wait(timeout=10):
            raise RuntimeError("Test did not release assessment")

        assert main.active_profile is original_profile
        assert main.mediator is original_mediator

        # Nested calls in the same thread must remain possible.
        state = main.get_gui_status()
        assert state["target_id"] == original_profile.target_id

        return {"result": "test_completed"}

    monkeypatch.setattr(
        main.mediator,
        "run_autonomous_turn",
        hold_assessment,
    )

    with TestClient(main.app, headers=sg_operator_headers) as client:
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(main.autonomous_turn)

            try:
                assert entered.wait(timeout=5)

                response = client.post(
                    "/api/v1/gui/config",
                    json={
                        "provider_mode": "mock",
                        "target_base_url": original_profile.base_url,
                    },
                    headers=sg_operator_headers,
                )

                assert response.status_code == 409, response.text
                assert "Runtime busy" in response.text

                response = client.post(
                    "/api/v1/autonomous-turn",
                    headers=sg_operator_headers,
                )

                assert response.status_code == 409

                response = client.post(
                    "/api/v1/evaluate-and-execute",
                    json={},
                )

                assert response.status_code == 409

                response = client.get("/api/v1/gui/status")

                assert response.status_code == 409

                assert calls == ["assessment"]
                assert main.active_profile is original_profile
                assert main.mediator is original_mediator

                # Liveness is independent of an active assessment.
                assert client.get("/health").status_code == 200

            finally:
                release.set()

            assert running.result(timeout=5) == {
                "result": "test_completed"
            }

        response = client.get("/api/v1/gui/status")

        assert response.status_code == 200, response.text
        assert response.json()["target_id"] == original_profile.target_id


def test_sg_runtime_failed_configuration_preserves_pipeline(
    monkeypatch, sg_operator_headers
):
    import os
    from fastapi.testclient import TestClient

    names = (
        "active_profile",
        "target_url",
        "http_client",
        "gate_pipeline",
        "llm_provider",
        "evidence_repo",
        "mediator",
    )

    original = {
        name: getattr(main, name)
        for name in names
    }

    environment_keys = (
        "TARGET_PROFILE_ID",
        "TARGET_BASE_URL",
        "LLM_MODEL",
        "LLM_API_KEY",
        "AUDIT_RUN_LABEL",
    )

    original_environment = {
        key: os.environ.get(key)
        for key in environment_keys
    }

    def fail_constructor(*args, **kwargs):
        raise ValueError("Simulated runtime construction failure")

    def forbid_persistence(*args, **kwargs):
        pytest.fail("Failed runtime preparation reached persistence")

    monkeypatch.setattr(
        main, "PipelineMediator", fail_constructor
    )

    monkeypatch.setattr(
        main, "_save_env_batch", forbid_persistence
    )

    monkeypatch.setattr(
        main,
        "_selectable_profiles",
        lambda: {
            original["active_profile"].base_url:
            original["active_profile"]
        },
    )

    with TestClient(main.app, headers=sg_operator_headers) as client:
        response = client.post(
            "/api/v1/gui/config",
            json={
                "provider_mode": "mock",
                "target_base_url": original["active_profile"].base_url,
            },
            headers=sg_operator_headers,
        )

        assert response.status_code == 400, response.text
        assert "Simulated runtime construction failure" in response.text

        for name, value in original.items():
            assert getattr(main, name) is value, name

        for key, value in original_environment.items():
            assert os.environ.get(key) == value, key

        # Failure must release the runtime lock.
        response = client.get("/api/v1/gui/status")

        assert response.status_code == 200, response.text

        assert main.mediator._managed_execution is not None
        assert main.http_client._execution_boundary is not None


def test_sg_atomic_configuration_file(tmp_path, monkeypatch):
    import os
    from dotenv import dotenv_values

    monkeypatch.setattr(main, "ROOT_DIR", tmp_path)
    monkeypatch.setattr(main, "_CONFIG_DIR", None)

    path = tmp_path / ".env"

    path.write_text(
        "# existing settings\n"
        'OTHER_SETTING="line one\nline two"\n'
        "export LLM_MODEL=old\n"
        "LLM_MODEL=duplicate\n"
        "# preserve this comment\n",
        encoding="utf-8",
    )

    values = {
        "LLM_PROVIDER_MODE": "mock",
        "LLM_MODEL": "model with 'quote' and \\ slash",
        "LLM_API_KEY": "synthetic#key=value",
        "TARGET_PROFILE_ID": "test-profile",
        "TARGET_BASE_URL": "http://lab.test:8080",
        "AUDIT_RUN_LABEL": "test session",
    }

    main._save_env_batch(values)

    parsed = dotenv_values(path, interpolate=False)

    for key, value in values.items():
        assert parsed[key] == value

    assert parsed["OTHER_SETTING"] == "line one\nline two"

    content = path.read_text(encoding="utf-8")

    assert content.count("LLM_MODEL=") == 1
    assert "# existing settings" in content
    assert "# preserve this comment" in content

    previous = path.read_bytes()

    for invalid in (
        "bad\nINJECTED_SETTING=value",
        "${OTHER_SETTING}",
        "\x00invalid",
        "a" * 4097,
    ):
        with pytest.raises(ValueError):
            main._save_env_batch({"LLM_MODEL": invalid})

        assert path.read_bytes() == previous

    def fail_replace(*args, **kwargs):
        raise OSError("Simulated replacement failure")

    with monkeypatch.context() as guarded:
        guarded.setattr(os, "replace", fail_replace)

        with pytest.raises(OSError):
            main._save_env_batch({
                "LLM_MODEL": "another-model",
            })

    assert path.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [path]

    # A malformed existing file is not silently rewritten.
    path.write_text(
        'BROKEN="unterminated\n',
        encoding="utf-8",
    )

    invalid_file = path.read_bytes()

    with pytest.raises(ValueError):
        main._save_env_batch({"LLM_MODEL": "valid-model"})

    assert path.read_bytes() == invalid_file


def test_sg_gui_pytest_uses_isolated_state(monkeypatch, sg_operator_headers):
    from pathlib import Path
    from types import SimpleNamespace
    from fastapi.testclient import TestClient

    monkeypatch.setenv("LLM_API_KEY", "synthetic-private-key")
    monkeypatch.setenv("SG_GROQ_TEST", "1")
    monkeypatch.setenv("SENTINELGATE_CONFIG_DIR", "production-state")
    monkeypatch.setenv("AUDIT_LOG_DIR", "production-audit")
    observed = []

    def fake_run(args, **kwargs):
        env = kwargs["env"]
        assert "LLM_API_KEY" not in env
        assert "SG_GROQ_TEST" not in env
        assert "SENTINELGATE_OPERATOR_TOKEN" not in env
        assert env["LLM_PROVIDER_MODE"] == "mock"
        state = Path(env["SENTINELGATE_CONFIG_DIR"])
        assert state.is_dir() and state.name.startswith("sg-diagnostics-")
        assert Path(env["AUDIT_LOG_DIR"]) == state / "audit_logs"
        assert "no:cacheprovider" in args
        observed.append(state)
        return SimpleNamespace(returncode=0, stdout="synthetic", stderr="")

    monkeypatch.setattr(main.subprocess, "run", fake_run)
    response = TestClient(main.app).post("/api/v1/gui/pytest", headers=sg_operator_headers)
    assert response.status_code == 200 and response.json()["passed"] is True
    assert len(observed) == 1 and not observed[0].exists()


def test_sg_separate_configuration_directory(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    from pathlib import Path
    from dotenv import dotenv_values

    source = Path(main.__file__).resolve().parent
    application = tmp_path / "application"
    application.mkdir()
    state = tmp_path / "configuration"
    state.mkdir()
    legacy = application / ".env"
    legacy.write_text("LLM_MODEL=legacy-model\n", encoding="utf-8")
    monkeypatch.setattr(main, "ROOT_DIR", application)
    monkeypatch.setattr(main, "_CONFIG_DIR", str(state))

    settings = {"LLM_PROVIDER_MODE": "mock", "LLM_MODEL": "state-model"}
    main._save_env_batch(settings)
    assert dotenv_values(state / ".env") == settings
    assert legacy.read_text(encoding="utf-8") == "LLM_MODEL=legacy-model\n"
    assert list(state.iterdir()) == [state / ".env"]

    for invalid in ("", "relative", str(tmp_path / "missing"), str(legacy)):
        monkeypatch.setattr(main, "_CONFIG_DIR", invalid)
        with pytest.raises(ValueError):
            main._save_env_batch({"LLM_MODEL": "must-not-persist"})
    assert dotenv_values(state / ".env") == settings
    assert legacy.read_text(encoding="utf-8") == "LLM_MODEL=legacy-model\n"

    env = {k: v for k, v in os.environ.items() if not k.startswith((
        "SENTINELGATE_", "SG_", "LLM_", "OPENAI_", "GROQ_", "TARGET_", "AUDIT_"
    ))}
    env.update({"PYTHONPATH": str(source), "SENTINELGATE_MODE": "demo",
                "SENTINELGATE_CONFIG_DIR": str(state),
                "AUDIT_LOG_DIR": str(tmp_path / "audit")})

    def child(code):
        result = subprocess.run([sys.executable, "-c", code], cwd=tmp_path,
                                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45)
        assert result.returncode == 0, result.stdout + result.stderr

    child("import main, os; assert os.environ['LLM_MODEL'] == 'state-model'; "
          "assert main.get_gui_status()['provider_mode'] == 'mock'")
    env["LLM_MODEL"] = "operator-model"
    child("import main, os; assert os.environ['LLM_MODEL'] == 'operator-model'")
    env.update({"SENTINELGATE_MODE": "offline", "SENTINELGATE_CONFIG_DIR": "invalid"})
    env.pop("LLM_MODEL")
    child("import main, os; assert main.RUNTIME_MODE == 'offline'; "
          "assert 'LLM_MODEL' not in os.environ; assert main.mediator is None")


def test_sg_atomic_configuration_failure_preserves_runtime(
    tmp_path, monkeypatch, sg_operator_headers
):
    import os
    from fastapi.testclient import TestClient

    monkeypatch.setattr(main, "ROOT_DIR", tmp_path)
    monkeypatch.setattr(main, "_CONFIG_DIR", None)

    path = tmp_path / ".env"

    path.write_text(
        "# original settings\n"
        "LLM_MODEL=original-model\n"
        "OTHER_SETTING=preserved\n",
        encoding="utf-8",
    )

    original_file = path.read_bytes()

    original_runtime = {
        name: getattr(main, name)
        for name in (
            "active_profile",
            "target_url",
            "http_client",
            "gate_pipeline",
            "llm_provider",
            "evidence_repo",
            "mediator",
        )
    }

    keys = (
        "LLM_API_KEY",
        "LLM_MODEL",
        "TARGET_PROFILE_ID",
        "TARGET_BASE_URL",
        "AUDIT_RUN_LABEL",
    )

    original_environment = {
        key: os.environ.get(key)
        for key in keys
    }

    profile = original_runtime["active_profile"]

    monkeypatch.setattr(
        main,
        "_selectable_profiles",
        lambda: {profile.base_url: profile},
    )

    replacements = []

    def fail_replace(source, destination):
        replacements.append((source, destination))
        raise OSError("Internal filesystem error")

    with TestClient(main.app, headers=sg_operator_headers) as client:
        with monkeypatch.context() as guarded:
            guarded.setattr(os, "replace", fail_replace)

            response = client.post(
                "/api/v1/gui/config",
                json={
                    "provider_mode": "mock",
                    "model": "replacement-model",
                    "target_base_url": profile.base_url,
                    "api_key": "synthetic-private-key",
                    "session_label": "replacement-session",
                    "new_session": False,
                },
                headers=sg_operator_headers,
            )

        assert response.status_code == 503, response.text
        assert response.json()["detail"] == (
            "Configuration could not be persisted"
        )

        assert "synthetic-private-key" not in response.text
        assert "Internal filesystem error" not in response.text

        assert len(replacements) == 1
        assert path.read_bytes() == original_file
        assert list(tmp_path.iterdir()) == [path]

        for name, original in original_runtime.items():
            assert getattr(main, name) is original, name

        for key, value in original_environment.items():
            assert os.environ.get(key) == value, key

        assert main.mediator._managed_execution is not None
        assert main.http_client._execution_boundary is not None

        # Persistence failure must release the runtime lock.
        response = client.get("/api/v1/gui/status")
        assert response.status_code == 200, response.text


def test_sg_explicit_provider_factory(monkeypatch):
    from reasoning.llm_adapter import DeterministicMockLLMProvider

    monkeypatch.setattr(main, "_PROVIDER_CONFIG_TEXT", None)

    calls = []
    simulated_live_provider = object()

    def simulated_live(**kwargs):
        calls.append(kwargs)
        return simulated_live_provider

    monkeypatch.setattr(
        main, "_instantiate_groq_adapter", simulated_live
    )

    monkeypatch.delenv("LLM_PROVIDER_MODE", raising=False)
    monkeypatch.setenv("LLM_API_KEY", "synthetic-test-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("LLM_MODEL", "synthetic-model")

    profile = main.active_profile

    # A credential must not silently enable live inference.
    provider = main._build_llm_provider(profile)

    assert isinstance(
        provider._wrapped, DeterministicMockLLMProvider
    )
    assert not calls

    monkeypatch.setenv("LLM_PROVIDER_MODE", "mock")

    provider = main._build_llm_provider(profile)

    assert isinstance(
        provider._wrapped, DeterministicMockLLMProvider
    )
    assert not calls

    # Explicit live configuration uses the selected adapter.
    monkeypatch.setenv("LLM_PROVIDER_MODE", "groq")

    provider = main._build_llm_provider(profile)

    assert provider._wrapped is simulated_live_provider
    assert calls == [{
        "api_key": "synthetic-test-key",
        "model": "synthetic-model",
        "profile": profile,
    }]

    monkeypatch.delenv("LLM_API_KEY", raising=False)

    with pytest.raises(ValueError, match="Missing LLM_API_KEY"):
        main._build_llm_provider(profile)

    for invalid in ("", "unknown", "automatic"):
        monkeypatch.setenv("LLM_PROVIDER_MODE", invalid)

        with pytest.raises(ValueError, match="Unsupported"):
            main._build_llm_provider(profile)

    assert len(calls) == 1

    # An explicit trusted factory argument can select offline mode.
    provider = main._build_llm_provider(
        profile, mode="mock"
    )

    assert isinstance(
        provider._wrapped, DeterministicMockLLMProvider
    )
    assert len(calls) == 1

    # Explicit JSON takes priority over legacy mode settings.
    monkeypatch.setattr(
        main, "_PROVIDER_CONFIG_TEXT", '{"kind":"mock"}'
    )

    monkeypatch.setenv(
        "LLM_PROVIDER_MODE", "invalid-legacy-mode"
    )

    provider = main._build_llm_provider(profile)

    assert isinstance(
        provider._wrapped, DeterministicMockLLMProvider
    )

    # An explicit configuration cannot be bypassed by a mode argument.
    provider = main._build_llm_provider(
        profile, mode="groq"
    )

    assert isinstance(
        provider._wrapped, DeterministicMockLLMProvider
    )

    assert len(calls) == 1

    for invalid in (
        "",
        "not json",
        '{"kind":"mock","kind":"mock"}',
        "[]",
        " " * 16385,
    ):
        monkeypatch.setattr(
            main, "_PROVIDER_CONFIG_TEXT", invalid
        )

        with pytest.raises(ValueError):
            main._build_llm_provider(
                profile, mode="mock"
            )

    assert len(calls) == 1


def test_sg_explicit_provider_persistence(
    tmp_path, monkeypatch, sg_operator_headers
):
    from dotenv import dotenv_values
    from fastapi.testclient import TestClient
    from reasoning.llm_adapter import DeterministicMockLLMProvider

    import os

    monkeypatch.setattr(main, "_PROVIDER_CONFIG_TEXT", None)
    monkeypatch.setattr(main, "ROOT_DIR", tmp_path)
    monkeypatch.setattr(main, "_CONFIG_DIR", None)

    for name in (
        "active_profile",
        "target_url",
        "http_client",
        "gate_pipeline",
        "llm_provider",
        "evidence_repo",
        "mediator",
    ):
        monkeypatch.setattr(main, name, getattr(main, name))

    for key in (
        "LLM_PROVIDER_MODE",
        "LLM_MODEL",
        "LLM_API_KEY",
        "OPENAI_API_KEY",
        "TARGET_PROFILE_ID",
        "TARGET_BASE_URL",
        "AUDIT_RUN_LABEL",
    ):
        monkeypatch.delenv(key, raising=False)

    profile = main.active_profile

    monkeypatch.setattr(
        main,
        "_selectable_profiles",
        lambda: {profile.base_url: profile},
    )

    def forbidden(*args, **kwargs):
        pytest.fail("Mock configuration attempted live initialization")

    monkeypatch.setattr(
        main, "_instantiate_groq_adapter", forbidden
    )

    monkeypatch.setenv(
        "LLM_API_KEY", "synthetic-existing-key"
    )

    path = tmp_path / ".env"

    with TestClient(main.app) as client:
        response = client.post(
            "/api/v1/gui/config",
            json={
                "provider_mode": "mock",
                "target_base_url": profile.base_url,
                "model": "synthetic-model",
                "api_key": "synthetic-saved-key",
                "new_session": False,
            },
            headers=sg_operator_headers,
        )

        assert response.status_code == 200, response.text
        assert response.json()["provider_mode"] == "mock"
        assert "synthetic-saved-key" not in response.text
        assert "synthetic-saved-key" not in client.get(
            "/api/v1/gui/status", headers=sg_operator_headers
        ).text

        assert isinstance(
            main.llm_provider._wrapped,
            DeterministicMockLLMProvider,
        )

        assert main.mediator._managed_execution is not None

        saved = dotenv_values(path, interpolate=False)

        assert saved["LLM_PROVIDER_MODE"] == "mock"
        assert "LLM_API_KEY" not in saved
        assert os.environ["LLM_API_KEY"] == "synthetic-saved-key"

        restricted_config = tmp_path / "restricted"
        restricted_config.mkdir()
        monkeypatch.setattr(main, "_CONFIG_DIR", str(restricted_config))
        response = client.post(
            "/api/v1/gui/config",
            json={
                "provider_mode": "mock",
                "target_base_url": profile.base_url,
                "model": "synthetic-model",
                "api_key": "synthetic-configured-key",
                "new_session": False,
            },
            headers=sg_operator_headers,
        )
        assert response.status_code == 200, response.text
        assert dotenv_values(
            restricted_config / ".env", interpolate=False
        )["LLM_API_KEY"] == "synthetic-configured-key"

        previous_file = path.read_bytes()

        response = client.post(
            "/api/v1/gui/config",
            json={
                "provider_mode": "automatic",
                "target_base_url": profile.base_url,
            },
            headers=sg_operator_headers,
        )

        assert response.status_code == 400
        assert path.read_bytes() == previous_file
        assert os.environ["LLM_PROVIDER_MODE"] == "mock"

        # The persistent writer independently rejects unknown modes.
        with pytest.raises(ValueError):
            main._save_env_batch({
                "LLM_PROVIDER_MODE": "automatic"
            })

        assert path.read_bytes() == previous_file

    # Simulate loading the persisted settings into a fresh process.
    for key, value in saved.items():
        if value is not None:
            monkeypatch.setenv(key, value)

    recreated = main._build_llm_provider(profile)

    assert isinstance(
        recreated._wrapped, DeterministicMockLLMProvider
    )


def test_sg_live_docker_network_isolation():
    import json
    import os
    import subprocess
    from pathlib import Path

    if os.environ.get("SG_VERIFY_DOCKER_ISOLATION") != "1":
        pytest.skip(
            "Set SG_VERIFY_DOCKER_ISOLATION=1 to inspect running lab"
        )

    root = Path(__file__).resolve().parents[1]

    def docker(*args):
        result = subprocess.run(
            ["docker", *args],
            cwd=root,
            stdin=subprocess.DEVNULL, capture_output=True,
            timeout=60,
        )

        # Do not print raw inspect output, which can contain credentials.
        assert result.returncode == 0, (
            f"Docker command failed: {args[0]}"
        )

        # Docker emits UTF-8 independently of the Windows code page.
        return result.stdout.decode("utf-8", errors="strict").strip()

    def container(service):
        ids = docker(
            "compose", "ps", "-q", service
        ).splitlines()

        assert len(ids) == 1, f"{service} is not running"

        info, = json.loads(docker("inspect", ids[0]))
        assert info["State"]["Running"]
        # Startup must complete before isolation is assessed.
        assert info["State"].get("Health", {}).get("Status") == "healthy"

        # The test does not need container environment variables.
        info.pop("Config", None)

        return info

    core = container("sentinelgate-core")
    target = container("target-app")

    networks = {}

    for name in core["NetworkSettings"]["Networks"]:
        info, = json.loads(
            docker("network", "inspect", name)
        )

        logical = info["Labels"]["com.docker.compose.network"]

        assert logical not in networks
        networks[logical] = info

    assert set(networks) == {
        "assessment-net", "provider-net"
    }

    assessment = networks["assessment-net"]
    provider = networks["provider-net"]

    assert assessment["Internal"] is True
    assert provider["Internal"] is False

    assert set(
        target["NetworkSettings"]["Networks"]
    ) == {assessment["Name"]}

    # No unrelated container may share the private target network.
    assert set(assessment["Containers"]) == {
        core["Id"], target["Id"]
    }

    assert target["Id"] not in provider["Containers"]

    assert target["HostConfig"]["PortBindings"]["3000/tcp"] == [
        {"HostIp": "127.0.0.1", "HostPort": "3000"}
    ]
    assert target["NetworkSettings"]["Ports"]["3000/tcp"] in (
        None,
        [],
        [{"HostIp": "127.0.0.1", "HostPort": "3000"}],
    )

    assert core["NetworkSettings"]["Ports"]["8000/tcp"] == [
        {"HostIp": "127.0.0.1", "HostPort": "8000"}
    ]

    for info in (core, target):
        host = info["HostConfig"]

        assert not host["Privileged"]
        assert "ALL" in host["CapDrop"]
        assert not host.get("CapAdd")
        assert not host.get("Devices")

        security = [
            value.replace("=", ":")
            for value in host["SecurityOpt"]
        ]

        assert "no-new-privileges:true" in security

        assert not any(
            "docker.sock" in str(mount).lower()
            for mount in info["Mounts"]
        )

    host = core["HostConfig"]
    assert host["ReadonlyRootfs"] is True
    assert host["Memory"] == 1024 ** 3
    assert host["NanoCpus"] == 2_000_000_000
    assert host["PidsLimit"] == 128
    assert docker("exec", core["Id"], "python", "-c",
                  "import os; print(os.getuid(), os.getgid())") == "10001 10001"
    mounts = {item["Destination"]: item for item in core["Mounts"]}
    assert mounts["/var/lib/sentinelgate/config"]["Type"] == "volume"
    assert mounts["/var/lib/sentinelgate/config"]["RW"]
    assert mounts["/app/audit_logs"]["RW"]
    assert "/tmp" in host["Tmpfs"]

    target_ip = target["NetworkSettings"]["Networks"][
        assessment["Name"]
    ]["IPAddress"]

    core_ip = core["NetworkSettings"]["Networks"][
        provider["Name"]
    ]["IPAddress"]

    assert target_ip and core_ip

    # Positive control: the trusted core can reach the lab service.
    # Only TCP connectivity is tested; no HTTP request is transmitted.
    core_probe = """import socket, sys
assert socket.gethostbyname("target-app") == sys.argv[1]
with socket.create_connection((sys.argv[1], 3000), timeout=5):
    pass
print("CORE_TCP_OK")
"""

    assert docker(
        "exec", core["Id"],
        "python", "-c", core_probe, target_ip,
    ) == "CORE_TCP_OK"

    # A temporary peer on the provider network must not reach the
    # target, even when the target's private address is known.
    peer_probe = """import socket, sys
with socket.create_connection((sys.argv[1], 8000), timeout=5):
    pass
try:
    with socket.create_connection((sys.argv[2], 3000), timeout=3):
        pass
except OSError:
    print("PEER_ISOLATED")
else:
    raise SystemExit("Unexpected target TCP connectivity")
"""

    # Reuse the installed core image: no image download, credentials,
    # host mounts or elevated capabilities are required.
    assert docker(
        "run",
        "--rm",
        "--pull=never",
        "--network", provider["Name"],
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--entrypoint", "python",
        core["Image"],
        "-c", peer_probe,
        core_ip, target_ip,
    ) == "PEER_ISOLATED"


def test_sg_capabilities_discovery_api_is_passive(monkeypatch):
    import socket
    from fastapi.testclient import TestClient
    from gate.strategies import StrategyRegistry

    registered = StrategyRegistry.list_all()

    def forbidden(*args, **kwargs):
        raise AssertionError("Capability discovery attempted network access")

    # Start TestClient before blocking socket connections on Windows.
    with TestClient(main.app) as client:
        with monkeypatch.context() as guarded:
            guarded.setattr(socket.socket, "connect", forbidden)
            guarded.setattr(socket, "getaddrinfo", forbidden)

            response = client.get("/api/v1/plugins")

            assert response.status_code == 200, response.text

            body = response.json()
            taxonomy = body["taxonomy"]

            assert taxonomy["authorization_required"] is True
            assert taxonomy["taxonomy_version"] == 2

            plugin_ids = {
                item["plugin_id"]
                for item in body["plugins"]
            }

            assert plugin_ids == set(registered)

            entries = {
                item["identifier"]: item
                for item in taxonomy["categories"]
            }

            reported_ids = {
                identifier
                for identifier, item in entries.items()
                if item["strategy_registered"]
            }

            assert reported_ids == plugin_ids
            assert taxonomy["counts"]["registered_strategies"] == len(plugin_ids)
            assert taxonomy["counts"]["recognized_categories"] == 31

            for plugin in body["plugins"]:
                assert "cwe_ids" in plugin
                assert "allowed_locations" in plugin
                assert "required_evidence_tags" in plugin
                assert "success_indicators" in plugin

            repeated = client.get("/api/v1/plugins")

            assert repeated.status_code == 200
            assert repeated.json() == body

    assert StrategyRegistry.list_all() == registered


def test_sg_operator_session_cli_uses_existing_implementation(monkeypatch, capsys):
    import pytest
    from sentinelgate import cli
    from reporting import session_cli

    with pytest.raises(SystemExit) as help_exit:
        cli.main(["--help"])

    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out

    for command in ("session", "evaluate", "profile", "compare", "experiment", "replay"):
        assert command in help_text

    with pytest.raises(SystemExit) as profile_help:
        cli.main(["profile", "--help"])

    assert profile_help.value.code == 0
    assert "validate" in capsys.readouterr().out

    with pytest.raises(SystemExit) as session_help:
        cli.main(["session", "--help"])

    assert session_help.value.code == 0
    help_text = capsys.readouterr().out

    for command in ("list", "verify", "seal"):
        assert command in help_text

    # Missing confirmation must fail before touching the audit directory.
    with pytest.raises(SystemExit) as refused:
        cli.main(["session", "seal", "example-session"])

    assert refused.value.code == 2
    assert "--confirm-seal" in capsys.readouterr().err

    calls = []

    def delegated(argv):
        calls.append(argv)
        return 7

    monkeypatch.setattr(session_cli, "main", delegated)

    for args in (
        ["list"],
        ["verify", "example-session"],
        ["seal", "example-session", "--confirm-seal"],
    ):
        assert cli.main(["session", *args]) == 7
        assert calls[-1] == args

    assert len(calls) == 3


def test_sg_operator_gui_status_uses_text_rendering():
    import main

    html = main.serve_gui_dashboard()

    assert isinstance(html, str)
    assert "badge.replaceChildren(dot, document.createTextNode(text))" in html

    # Provider selection is explicit and independent of adapter class names.
    assert "document.getElementById('providerMode').value = s.provider_mode;" in html
    assert 'value="openai-compatible" disabled' in html
    assert "const locked = s.provider_config_locked === true;" in html
    assert "button.disabled = locked;" in html

    for badge in ("bTarget", "bDocker", "bLLM"):
        assert f"setStatusBadge({badge}," in html
        assert f"{badge}.innerHTML =" not in html

    assert "setStatusBadge(bTarget, `Target: ${s.target_base_url} (${unchecked})`);" in html
    assert "setStatusBadge(bDocker, `Docker: ${unchecked}`);" in html
    assert "setStatusBadge(bLLM, `${s.adapter} [${s.model}] (${s.breaker_state})`);" in html

    assert "provides 200K free tokens/day" not in html
    assert "provides 500K free tokens/day" not in html
    assert "offre 200K token/giorno gratuiti" not in html
    assert "offre 500K token/giorno" not in html

    # Passive findings reuse the existing read-only evidence inspector.
    assert 'onclick="inspectPassiveFindings()"' in html
    assert "function formatPassiveFindings(data)" in html

    passive_view = html.split(
        "function formatPassiveFindings(data)", 1
    )[1].split(
        "async function inspectMemoryEvidences()", 1
    )[0]

    assert "operatorFetch('/api/v1/evidences', {cache: 'no-store'})" in passive_view
    assert "data.passive_findings" in passive_view
    assert "Array.isArray(data.passive_findings)" in passive_view
    assert "viewer.textContent = report" in passive_view
    assert ".innerHTML" not in passive_view
    assert "method: 'POST'" not in passive_view

    for marker in (
        "observed", "not_observed", "inconclusive", "not_applicable",
        "row.check_id", "row.weakness_id", "row.reason",
        "row.evidence_id", "row.target_id", "row.version",
        "No passive findings available",
        "Could not load passive findings",
        "not proof of exploitability or execution approval",
        "const limit = 200",
    ):
        assert marker in passive_view

    for sink in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "escapeHtml("):
        assert sink not in html
    assert "element.textContent = String(text ?? '');" in html
    assert "pill.title =" in html
    assert "button.addEventListener('click', async () =>" in html
    assert "await viewAuditFile(f.name, file)" in html
    assert "window.location.reload()" in html
