"""No-network checks for the HTTP executor and end-to-end rejection boundary."""

import pytest

from contracts.schemas import ActionProposal, TargetProfile
from evidence_store.audit_observer import AuditObserver
from evidence_store.repository import EvidenceRepository
from execution.http_client import HTTPClient
from mediator.pipeline_mediator import PipelineMediator


class FakeResponse:
    status_code = 200
    text = "healthy local response"
    headers = {}


class RecordingSession:
    def __init__(self):
        self.headers = {}
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return FakeResponse()

    def head(self, url, **kwargs):
        self.calls.append(("HEAD", url, kwargs))
        return FakeResponse()

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return FakeResponse()

    def put(self, url, **kwargs):
        self.calls.append(("PUT", url, kwargs))
        return FakeResponse()


@pytest.fixture
def profile():
    return TargetProfile(
        target_id="executor-lab",
        base_url="http://local-lab.test:8087",
        allowed_hosts=frozenset({"local-lab.test", "backup-lab.test"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({8087, 9091}),
        allowed_methods=frozenset({"GET", "HEAD"}),
        allowed_origins=frozenset({"http://local-lab.test:8087"}),
        authorized=True,
        allowed_header_names=frozenset({"x-test-marker"}),
    )


@pytest.fixture
def client(profile):
    session = RecordingSession()
    return HTTPClient(profile=profile, session=session), session


@pytest.mark.parametrize("endpoint", [
    "https://outside.example.net/",
    "http://backup-lab.test:8087/",
    "http://local-lab.test:9091/",
    "http://local-lab.test@outside.example.net/",
    "//outside.example.net/",
    "http://local-lab.test%2eoutside.example.net:8087/",
    "http://local-lab.test:8087/#bad-fragment",
])
def test_bad_destination_never_reaches_transport(client, endpoint):
    executor, session = client
    with pytest.raises(ValueError):
        executor.send_request(endpoint=endpoint, method="GET")
    assert session.calls == []


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "TRACE"])
def test_disallowed_methods_never_reach_transport(client, method):
    executor, session = client
    with pytest.raises(ValueError):
        executor.send_request(endpoint="/health", method=method)
    assert not session.calls


def test_invalid_payload_location_never_reaches_transport(client):
    executor, session = client
    with pytest.raises(ValueError):
        executor.send_request(endpoint="/health", param_location="unknown")
    assert not session.calls


def test_unapproved_header_never_reaches_transport(client):
    executor, session = client
    with pytest.raises(ValueError):
        executor.send_request(
            endpoint="/health", parameter="Host", payload="outside.example.net",
            param_location="header",
        )
    assert not session.calls


def test_request_redirects_are_not_followed(client):
    executor, session = client
    result = executor.send_request(endpoint="/health", method="GET")
    assert result["status_code"] == 200
    assert len(session.calls) == 1
    assert session.calls[0][2]["allow_redirects"] is False


def test_mediator_denied_proposal_does_not_call_executor(profile, tmp_path):
    session = RecordingSession()
    executor = HTTPClient(profile=profile, session=session)
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    observer = AuditObserver()
    mediator = PipelineMediator(executor, repo, observer, profile=profile)
    proposal = ActionProposal(
        proposal_id="blocked-test", action_type="RECON", vuln_id="none",
        target_id="executor-lab", target_url="http://outside.example.net/",
        http_method="GET", parameter="", payload="",
    )

    result = mediator.evaluate_and_execute(proposal)
    assert result["result"] == "rejected"
    assert not session.calls
    # A rejection belongs in the audit stream, never among empirical findings.
    assert not repo.get_evidence_records(target_id="executor-lab")
    assert any(event["event_type"] == "ACTION_REJECTED" for event in observer.events)


# Executor transport policy must not depend on who created the session.
def test_injected_requests_session_disables_environment_proxy(monkeypatch, profile):
    import requests

    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")

    session = requests.Session()
    assert session.trust_env is True

    HTTPClient(profile=profile, session=session)

    assert session.trust_env is False


def test_configured_session_proxy_is_rejected_before_any_request(profile):
    import requests

    session = requests.Session()
    session.proxies["http"] = "http://proxy.invalid:8080"

    with pytest.raises(ValueError, match="proxy"):
        HTTPClient(profile=profile, session=session)


def test_session_proxy_added_later_is_rejected_without_dispatch(profile, monkeypatch):
    import requests

    session = requests.Session()
    executor = HTTPClient(profile=profile, session=session)

    calls = []
    monkeypatch.setattr(session, "get", lambda *args, **kwargs: calls.append(args))

    session.proxies["http"] = "http://proxy.invalid:8080"

    with pytest.raises(ValueError, match="proxy"):
        executor.send_request("/health")

    assert calls == []


@pytest.mark.parametrize(
    "endpoint",
    [" /health", "/health ", "/hea\nlth", "/hea\tlth"],
)
def test_endpoint_whitespace_or_control_bytes_rejected_before_dispatch(client, endpoint):
    executor, session = client

    with pytest.raises(ValueError, match="Out-of-scope"):
        executor.send_request(endpoint)

    assert session.calls == []


@pytest.mark.parametrize(
    "header",
    ["Host", "Forwarded", "X-Forwarded-Host", "Proxy-Connection"],
)
def test_routing_headers_rejected_even_when_listed_in_profile(profile, header):
    from dataclasses import replace

    # Even an explicit allowlist entry must not enable dangerous routing headers.
    custom_profile = replace(
        profile,
        allowed_header_names=frozenset({header.lower()}),
    )

    session = RecordingSession()
    executor = HTTPClient(profile=custom_profile, session=session)

    with pytest.raises(ValueError, match="Header is not allowed"):
        executor.send_request(
            "/health",
            parameter=header,
            payload="attacker.invalid",
            param_location="header",
        )

    assert session.calls == []


def test_header_newlines_rejected_without_transport(client):
    executor, session = client

    with pytest.raises(ValueError, match="Header is not allowed"):
        executor.send_request(
            "/health",
            parameter="X-Test-Marker",
            payload="ok\r\nHost: attacker.invalid",
            param_location="header",
        )

    assert session.calls == []


def test_safe_header_probe_still_works(client):
    executor, session = client

    result = executor.send_request(
        "/health",
        parameter="X-Test-Marker",
        payload="safe",
        param_location="header",
    )

    assert result["status_code"] == 200
    assert session.calls[0][2]["headers"] == {"X-Test-Marker": "safe"}
    assert session.calls[0][2]["allow_redirects"] is False
