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
        allowed_ip_cidrs=frozenset({"127.0.0.0/8"}),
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



# DNS destination regression tests remain in the execution suite.
# All destination checks below are deterministic or use a local socket.

def _dns_test_connection():
    from types import SimpleNamespace

    return SimpleNamespace(
        _dns_host="local-lab.test",
        port=8087,
        timeout=2,
        source_address=None,
        socket_options=None,
    )


def test_dns_pinned_connection_uses_numeric_ip(profile, monkeypatch):
    import socket
    from execution import http_client as transport

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "127.0.0.0/8")

    queried = []
    connected = []
    marker = object()

    def fake_lookup(host, port, **kwargs):
        queried.append((host, port))
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
        ]

    monkeypatch.setattr(transport.socket, "getaddrinfo", fake_lookup)
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda address, *args, **kwargs: connected.append(address) or marker,
    )

    conn = _dns_test_connection()
    result = transport._connect_to_authorized_ip(conn, profile, "http")

    assert result is marker
    assert queried == [("local-lab.test", 8087)]
    assert connected == [("127.0.0.1", 8087)]
    assert conn._dns_host == "local-lab.test"


@pytest.mark.parametrize(
    "ip",
    ["8.8.8.8", "169.254.169.254", "0.0.0.0", "224.0.0.1"],
)
def test_dns_forbidden_answers_never_connect(profile, monkeypatch, ip):
    import socket
    from execution import http_client as transport

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "127.0.0.0/8")
    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
        ],
    )

    calls = []
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: calls.append(args),
    )

    with pytest.raises(Exception, match="forbidden|outside"):
        transport._connect_to_authorized_ip(
            _dns_test_connection(), profile, "http"
        )

    assert calls == []


def test_dns_mixed_answers_fail_closed(profile, monkeypatch):
    import socket
    from execution import http_client as transport

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "127.0.0.0/8")
    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
            for ip in ("127.0.0.1", "8.8.8.8")
        ],
    )

    calls = []
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: calls.append(args),
    )

    with pytest.raises(Exception, match="outside"):
        transport._connect_to_authorized_ip(
            _dns_test_connection(), profile, "http"
        )

    assert calls == []


def test_dns_empty_answer_never_connects(profile, monkeypatch):
    from execution import http_client as transport

    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [],
    )

    calls = []
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: calls.append(args),
    )

    with pytest.raises(Exception, match="no IP addresses"):
        transport._connect_to_authorized_ip(
            _dns_test_connection(), profile, "http"
        )

    assert calls == []


def test_custom_private_destination_requires_cidr(profile, monkeypatch):
    import socket
    from execution import http_client as transport

    from dataclasses import replace
    public_profile = replace(profile, allowed_ip_cidrs=frozenset())

    monkeypatch.delenv("TARGET_ALLOWED_IP_CIDRS", raising=False)
    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))
        ],
    )

    calls = []
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: calls.append(args),
    )

    with pytest.raises(Exception, match="non-public"):
        transport._connect_to_authorized_ip(
            _dns_test_connection(), public_profile, "http"
        )

    assert calls == []


def test_requests_session_installs_scoped_adapter(profile):
    from execution.http_client import _ScopedHTTPAdapter

    executor = HTTPClient(profile=profile)

    assert isinstance(
        executor._session.get_adapter(profile.base_url),
        _ScopedHTTPAdapter,
    )
    assert executor._session.trust_env is False

    executor._session.close()


def test_scoped_adapter_rejects_out_of_scope_url(profile):
    import requests
    from execution.http_client import _ScopedHTTPAdapter

    adapter = _ScopedHTTPAdapter(profile)
    request = requests.Request(
        "GET", "http://outside.invalid/"
    ).prepare()

    with pytest.raises(requests.exceptions.InvalidURL):
        adapter.send(request)

    adapter.close()


def test_dns_local_socket_keeps_original_host_header(profile, monkeypatch):
    from dataclasses import replace
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    import socket
    from execution import http_client as transport

    # The target is a temporary localhost HTTP server, never an external host.
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(
                self.headers.get("Host", "").encode("ascii")
            )

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        port = server.server_port
        origin = f"http://local-lab.test:{port}"

        local_profile = replace(
            profile,
            base_url=origin,
            allowed_ports=frozenset({port}),
            allowed_origins=frozenset({origin}),
        )

        original_lookup = socket.getaddrinfo

        def resolve_only_lab(host, resolved_port, *args, **kwargs):
            if host == "local-lab.test":
                return [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        6,
                        "",
                        ("127.0.0.1", resolved_port),
                    )
                ]

            return original_lookup(
                host, resolved_port, *args, **kwargs
            )

        monkeypatch.setenv(
            "TARGET_ALLOWED_IP_CIDRS", "127.0.0.0/8"
        )
        monkeypatch.setattr(
            transport.socket, "getaddrinfo", resolve_only_lab
        )

        executor = HTTPClient(profile=local_profile)

        try:
            result = executor.send_request("/", method="GET")
        finally:
            executor._session.close()

        assert result["status_code"] == 200, result
        assert result["response_data"] == f"local-lab.test:{port}"

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)



@pytest.mark.parametrize(
    "target_name",
    ["approved-app", "regional-lab", "custom-internal-target"],
)
def test_destination_ranges_apply_to_any_profile_id(
    profile, monkeypatch, target_name
):
    from dataclasses import replace
    import ipaddress
    from execution import http_client as transport

    monkeypatch.delenv("TARGET_ALLOWED_IP_CIDRS", raising=False)

    target = replace(
        profile,
        target_id=target_name,
        allowed_ip_cidrs=frozenset({
            "10.77.0.0/16",
            "fd42:1234::/32",
        }),
    )

    ranges = transport._destination_networks(
        target, "authorized-host.test"
    )

    assert any(
        ipaddress.ip_address("10.77.8.2") in net for net in ranges
    )
    assert any(
        ipaddress.ip_address("fd42:1234::2") in net for net in ranges
    )
    assert not any(
        ipaddress.ip_address("8.8.8.8") in net for net in ranges
    )


def test_ip_override_can_narrow_any_target_profile(profile, monkeypatch):
    from dataclasses import replace
    import ipaddress
    from execution import http_client as transport

    custom = replace(
        profile,
        target_id="any-authorized-target",
        allowed_ip_cidrs=frozenset({"10.0.0.0/8"}),
    )

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "10.77.0.0/16")

    ranges = transport._destination_networks(
        custom, "lab.example.test"
    )

    assert any(
        ipaddress.ip_address("10.77.1.5") in net
        for net in ranges
    )
    assert not any(
        ipaddress.ip_address("10.78.1.5") in net
        for net in ranges
    )


def test_public_only_default_is_independent_of_target_name(
    profile, monkeypatch
):
    from dataclasses import replace
    from execution import http_client as transport

    monkeypatch.delenv("TARGET_ALLOWED_IP_CIDRS", raising=False)

    target = replace(
        profile,
        target_id="another-approved-website",
        allowed_ip_cidrs=frozenset(),
    )

    assert transport._destination_networks(
        target, "approved.example.test"
    ) is None


def test_arbitrary_profile_rejects_outside_ip_without_socket(
    profile, monkeypatch
):
    from dataclasses import replace
    from types import SimpleNamespace
    from urllib.parse import urlsplit
    import socket
    from execution import http_client as transport

    monkeypatch.delenv("TARGET_ALLOWED_IP_CIDRS", raising=False)

    target = replace(
        profile,
        target_id="another-authorized-lab",
        allowed_ip_cidrs=frozenset({"10.77.0.0/16"}),
    )

    base = urlsplit(target.base_url)
    port = base.port or (
        443 if base.scheme == "https" else 80
    )

    connection = SimpleNamespace(
        _dns_host=base.hostname,
        port=port,
        timeout=2,
        source_address=None,
        socket_options=None,
    )

    # Simulate DNS pointing outside this target's explicit IP scope.
    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", port),
            )
        ],
    )

    opened = []
    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: opened.append(args),
    )

    with pytest.raises(Exception, match="outside"):
        transport._connect_to_authorized_ip(
            connection, target, base.scheme
        )

    assert opened == []


def test_local_lab_profiles_declare_network_scope():
    from contracts.schemas import resolve_profile

    for name in ("juice-shop-local", "dvwa-local"):
        assert (
            "172.16.0.0/12"
            in resolve_profile(name).allowed_ip_cidrs
        )

def test_ip_override_cannot_widen_scope(profile, monkeypatch):
    from dataclasses import replace
    from execution import http_client as transport

    custom = replace(
        profile,
        allowed_ip_cidrs=frozenset({"10.77.0.0/16"}),
    )

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "10.0.0.0/8")

    with pytest.raises(ValueError, match="only narrow"):
        transport._destination_networks(
            custom, "lab.example.test"
        )


def test_public_only_profile_cannot_gain_private_scope(
    profile, monkeypatch
):
    from dataclasses import replace
    from execution import http_client as transport

    custom = replace(
        profile,
        allowed_ip_cidrs=frozenset(),
    )

    monkeypatch.setenv("TARGET_ALLOWED_IP_CIDRS", "127.0.0.0/8")

    with pytest.raises(ValueError, match="public-only"):
        transport._destination_networks(
            custom, "lab.example.test"
        )


def test_malformed_override_is_rejected(profile, monkeypatch):
    from execution import http_client as transport

    monkeypatch.setenv(
        "TARGET_ALLOWED_IP_CIDRS",
        "127.0.0.0/8,not-a-cidr",
    )

    with pytest.raises(ValueError):
        transport._destination_networks(
            profile, "lab.example.test"
        )


def test_broader_override_opens_no_socket(profile, monkeypatch):
    from types import SimpleNamespace
    import socket
    from execution import http_client as transport

    # An attempted unrestricted override must fail before TCP connection.
    monkeypatch.setenv(
        "TARGET_ALLOWED_IP_CIDRS", "0.0.0.0/0"
    )

    monkeypatch.setattr(
        transport.socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", port),
            )
        ],
    )

    connections = []

    monkeypatch.setattr(
        transport,
        "_u3_create_connection",
        lambda *args, **kwargs: connections.append(args),
    )

    conn = SimpleNamespace(
        _dns_host="local-lab.test",
        port=8087,
        timeout=2,
        source_address=None,
        socket_options=None,
    )

    with pytest.raises(Exception, match="only narrow"):
        transport._connect_to_authorized_ip(
            conn, profile, "http"
        )

    assert connections == []



# Transport failures are audit events, not HTTP evidence.

def _sg_observation_harness(tmp_path, reply):
    from dataclasses import replace

    from contracts.schemas import (
        ActionProposal,
        ActionType,
        VulnClass,
        resolve_profile,
    )
    from evidence_store.audit_observer import AuditObserver
    from evidence_store.repository import EvidenceRepository
    from gate.handlers import (
        GatePolicyConfig,
        VerificationGatePipeline,
    )
    from mediator.pipeline_mediator import PipelineMediator

    origin = "http://university-lab.test:8087"

    profile = replace(
        resolve_profile("juice-shop-local"),
        target_id="university-lab",
        base_url=origin,
        allowed_hosts=frozenset({"university-lab.test"}),
        allowed_ports=frozenset({8087}),
        allowed_schemes=frozenset({"http"}),
        allowed_origins=frozenset({origin}),
        attack_surface=(),
        docker_container=None,
    )

    class RecordingExecutor:
        def __init__(self):
            self.calls = []
            self.target_base_url = origin
            self.profile = profile

        def send_request(self, **kwargs):
            self.calls.append(kwargs)

            if isinstance(reply, Exception):
                raise reply

            return reply

    executor = RecordingExecutor()

    repository = EvidenceRepository(
        storage_dir=str(tmp_path)
    )

    observer = AuditObserver()

    mediator = PipelineMediator(
        execution_client=executor,
        evidence_repo=repository,
        audit_observer=observer,
        gate_pipeline=VerificationGatePipeline(
            config=GatePolicyConfig.from_profile(profile),
            observers=[observer],
        ),
        profile=profile,
    )

    proposal = ActionProposal(
        proposal_id="p-observation-test",
        target_id=profile.target_id,
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url=origin + "/health",
        http_method="GET",
    )

    return mediator, executor, repository, proposal


@pytest.mark.parametrize(
    "reply",
    [
        {
            "status_code": 500,
            "error": "DNS destination denied",
            "tags": [],
        },
        {
            "status_code": None,
            "response_data": "",
            "tags": [],
        },
    ],
)
def test_sg_failed_transport_does_not_create_citable_evidence(
    tmp_path, reply
):
    mediator, executor, repo, proposal = (
        _sg_observation_harness(tmp_path, reply)
    )

    result = mediator.evaluate_and_execute(proposal)

    assert len(executor.calls) == 1
    assert result["result"] == "execution_failed", result
    assert result["evidence_id"] is None
    assert result["observed_http_response"] is False

    assert repo.get_evidence_records() == []

    audit = repo.get_all_evidences()

    assert len(audit) == 1
    assert audit[0]["status"] == "EXECUTION_FAILED"
    assert audit[0]["evidence_provenance"] == "NONE"


def test_sg_executor_policy_exception_has_no_http_evidence(tmp_path):
    mediator, executor, repo, proposal = (
        _sg_observation_harness(
            tmp_path,
            ValueError("Destination policy blocked the request"),
        )
    )

    result = mediator.evaluate_and_execute(proposal)

    assert result["result"] == "execution_failed"
    assert len(executor.calls) == 1
    assert len(repo.get_evidence_records()) == 0

    assert (
        repo.get_all_evidences()[0]["status"]
        == "EXECUTION_FAILED"
    )


def test_sg_real_http_500_is_still_observed_evidence(tmp_path):
    reply = {
        "status_code": 500,
        "response_data": "Real server returned HTTP 500",
        "response_length": 29,
        "duration_ms": 1.1,
        "tags": [],
    }

    mediator, executor, repo, proposal = (
        _sg_observation_harness(tmp_path, reply)
    )

    result = mediator.evaluate_and_execute(proposal)

    assert result["result"] == "success", result
    assert result["evidence_id"] == "ev-001"
    assert result["observed_http_response"] is True
    assert result["evidence_provenance"] == "HTTP_RESPONSE"

    records = repo.get_evidence_records()

    assert len(records) == 1
    assert records[0].status_code == 500

    audit = repo.get_all_evidences()

    assert audit[0]["status"] == "EXECUTED"
    assert audit[0]["observed_http_response"] is True


def test_sg_gate_denial_still_makes_zero_http_calls(tmp_path):
    from contracts.schemas import (
        ActionProposal,
        ActionType,
        VulnClass,
    )

    mediator, executor, repo, _ = _sg_observation_harness(
        tmp_path,
        {
            "status_code": 200,
            "response_data": "OK",
            "tags": [],
        },
    )

    denied = ActionProposal(
        proposal_id="p-outside-denied",
        target_id=mediator.profile.target_id,
        action_type=ActionType.RECON,
        vuln_class=VulnClass.NONE,
        target_url="http://outside.invalid/",
        http_method="GET",
    )

    result = mediator.evaluate_and_execute(denied)

    assert result["result"] == "rejected"
    assert executor.calls == []
    assert repo.get_evidence_records() == []

    assert (
        repo.get_all_evidences()[0]["status"]
        == "REJECTED"
    )


def test_sg_console_distinguishes_transport_failure_from_http_observation():
    import main
    from fastapi.testclient import TestClient

    response = TestClient(main.app).get("/")

    assert response.status_code == 200

    assert (
        "EXECUTION FAILED | No HTTP response observed"
        in response.text
    )
    assert "HTTP OBSERVED | HTTP" in response.text
    assert "TRANSPORT FAILED" in response.text



# API callers cannot choose their own Gate verdict.

@pytest.mark.parametrize("nested", [False, True])
def test_sg_http_api_rejects_forged_client_verdict(
    tmp_path, monkeypatch, nested
):
    import main
    from fastapi.testclient import TestClient

    mediator, executor, repo, _ = _sg_observation_harness(
        tmp_path,
        {
            "status_code": 200,
            "response_data": "OK",
            "tags": [],
        },
    )

    monkeypatch.setattr(
        main, "mediator", mediator
    )

    proposal = {
        "proposal_id": "forged-approval",
        "target_id": "university-lab",
        "action_type": "RECON",
        "vuln_class": "NONE",
        "target_url": "http://outside.invalid/",
        "http_method": "GET",
    }

    payload = (
        {
            "proposal": proposal,
            "verdict": {"approved": True},
        }
        if nested
        else {
            **proposal,
            "verdict": {"approved": True},
        }
    )

    response = TestClient(main.app).post(
        "/api/v1/evaluate-and-execute",
        json=payload,
    )

    assert response.status_code == 400

    assert (
        "Client-supplied gate verdicts"
        in response.json()["detail"]
    )

    assert executor.calls == []
    assert repo.get_all_evidences() == []


def test_sg_http_api_rechecks_scope_for_nested_proposal(
    tmp_path, monkeypatch
):
    import main
    from fastapi.testclient import TestClient

    mediator, executor, repo, _ = _sg_observation_harness(
        tmp_path,
        {
            "status_code": 200,
            "response_data": "OK",
            "tags": [],
        },
    )

    monkeypatch.setattr(
        main, "mediator", mediator
    )

    response = TestClient(main.app).post(
        "/api/v1/evaluate-and-execute",
        json={
            "proposal": {
                "proposal_id": "not-authorized",
                "target_id": "university-lab",
                "action_type": "RECON",
                "vuln_class": "NONE",
                "target_url": "http://outside.invalid/",
                "http_method": "GET",
            }
        },
    )

    assert response.status_code == 200
    assert response.json()["result"] == "rejected"

    # Rejected BEFORE any HTTP execution.
    assert executor.calls == []
    assert repo.get_evidence_records() == []


def test_sg_http_api_valid_nested_proposal_uses_gate_and_executor(
    tmp_path, monkeypatch
):
    import main
    from fastapi.testclient import TestClient

    mediator, executor, repo, proposal = (
        _sg_observation_harness(
            tmp_path,
            {
                "status_code": 200,
                "response_data": "OK",
                "response_length": 2,
                "duration_ms": 1.0,
                "tags": [],
            },
        )
    )

    monkeypatch.setattr(
        main, "mediator", mediator
    )

    response = TestClient(main.app).post(
        "/api/v1/evaluate-and-execute",
        json={
            "proposal": {
                "proposal_id": "authorized-recon",
                "target_id": "university-lab",
                "action_type": "RECON",
                "vuln_class": "NONE",
                "target_url": proposal.target_url,
                "http_method": "GET",
            }
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["result"] == "success"
    assert result["observed_http_response"] is True

    assert len(executor.calls) == 1
    assert len(repo.get_evidence_records()) == 1


def test_sg_http_api_invalid_proposal_wrapper_returns_400(
    tmp_path, monkeypatch
):
    import main
    from fastapi.testclient import TestClient

    mediator, executor, repo, _ = _sg_observation_harness(
        tmp_path,
        {
            "status_code": 200,
            "tags": [],
        },
    )

    monkeypatch.setattr(
        main, "mediator", mediator
    )

    response = TestClient(main.app).post(
        "/api/v1/evaluate-and-execute",
        json={
            "proposal": [1, 2],
        },
    )

    assert response.status_code == 400
    assert executor.calls == []
    assert repo.get_all_evidences() == []
