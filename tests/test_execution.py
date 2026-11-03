import pytest

from contracts.models import ActionProposal, VulnClass
from execution.engine import ExecutionEngine, TargetNotAllowedError
from execution.http_client import HttpResult
from execution.session import NullSession, TokenLoginSession


class FakeHttpClient:
    def __init__(self, result: HttpResult) -> None:
        self._result = result
        self.last_call: dict | None = None

    def request(self, method, url, *, params=None, data=None, json_body=None, headers=None):
        self.last_call = {
            "method": method, "url": url, "params": params,
            "data": data, "json_body": json_body, "headers": headers,
        }
        return self._result


def make_proposal(**overrides) -> ActionProposal:
    defaults = dict(
        target="http://target-app:3000/rest/products/search",
        vuln_class=VulnClass.XSS,
        payload="<script>alert(1)</script>",
        cited_evidence_ids=(),
    )
    defaults.update(overrides)
    return ActionProposal(**defaults)


def test_allowlist_blocks_unexpected_target():
    engine = ExecutionEngine(
        FakeHttpClient(HttpResult(200, {}, "ok", 1.0)),
        allowed_hosts=frozenset({"target-app"}),
    )
    with pytest.raises(TargetNotAllowedError):
        engine.execute(make_proposal(target="http://evil.example.com/"))


def test_get_request_puts_payload_in_query_params():
    http = FakeHttpClient(HttpResult(200, {"content-type": "text/html"}, "<html>reflected</html>", 12.3))
    engine = ExecutionEngine(http, allowed_hosts=frozenset({"target-app"}))
    proposal = make_proposal(method="GET")

    evidence = engine.execute(proposal)

    assert evidence.finding_type == "XSS"
    assert evidence.artifact["status_code"] == 200
    assert http.last_call["method"] == "GET"
    assert http.last_call["params"] == {"q": proposal.payload}
    assert http.last_call["json_body"] is None


def test_post_request_puts_payload_in_json_body():
    http = FakeHttpClient(HttpResult(200, {}, "{}", 5.0))
    engine = ExecutionEngine(http, allowed_hosts=frozenset({"target-app"}))
    proposal = make_proposal(vuln_class=VulnClass.SQLI, payload="' OR '1'='1", method="POST")

    evidence = engine.execute(proposal)

    assert evidence.artifact["method"] == "POST"
    assert http.last_call["method"] == "POST"
    assert http.last_call["json_body"] == {"q": proposal.payload}
    assert http.last_call["params"] is None


def test_transport_error_is_captured_not_raised():
    http = FakeHttpClient(HttpResult(-1, {}, "", 5.0, error="Connection refused"))
    engine = ExecutionEngine(http, allowed_hosts=frozenset({"target-app"}))
    proposal = make_proposal(vuln_class=VulnClass.IDOR, payload="/api/users/2")

    evidence = engine.execute(proposal)

    assert evidence.artifact["transport_error"] == "Connection refused"
    assert evidence.artifact["status_code"] == -1


def test_null_session_sends_no_auth_header():
    http = FakeHttpClient(HttpResult(200, {}, "ok", 1.0))
    engine = ExecutionEngine(http, allowed_hosts=frozenset({"target-app"}), session_provider=NullSession())

    evidence = engine.execute(make_proposal())

    assert http.last_call["headers"] == {}
    assert evidence.artifact["authenticated"] is False


def test_session_provider_headers_are_attached_to_request():
    http = FakeHttpClient(HttpResult(200, {}, "ok", 1.0))

    class FakeSession:
        def auth_headers(self):
            return {"Authorization": "Bearer abc123"}

    engine = ExecutionEngine(http, allowed_hosts=frozenset({"target-app"}), session_provider=FakeSession())

    evidence = engine.execute(make_proposal())

    assert http.last_call["headers"] == {"Authorization": "Bearer abc123"}
    assert evidence.artifact["authenticated"] is True


def test_token_login_session_extracts_and_caches_token():
    calls = []

    class _FakeResponse:
        def json(self_inner):
            return {"authentication": {"token": "abc123"}}

    def fake_post(url, json, timeout):
        calls.append(url)
        return _FakeResponse()

    session = TokenLoginSession(
        login_url="http://target-app:3000/rest/user/login",
        email="test@example.com",
        password="pwd",
        token_json_path=("authentication", "token"),
        http_post=fake_post,
    )

    headers1 = session.auth_headers()
    headers2 = session.auth_headers()

    assert headers1 == {"Authorization": "Bearer abc123"}
    assert headers2 == headers1
    assert len(calls) == 1  # login fatto una sola volta, poi cache


def test_token_login_session_fails_gracefully_without_network():
    def failing_post(url, json, timeout):
        raise ConnectionError("no network")

    session = TokenLoginSession(
        login_url="http://target-app:3000/rest/user/login",
        email="x", password="y", token_json_path=("token",), http_post=failing_post,
    )

    assert session.auth_headers() == {}


def test_rate_limiting_enforces_min_interval():
    http = FakeHttpClient(HttpResult(200, {}, "ok", 1.0))
    sleeps = []
    clock_values = iter([0.0, 0.0, 0.2, 0.2])

    def fake_clock():
        return next(clock_values)

    def fake_sleep(seconds):
        sleeps.append(seconds)

    engine = ExecutionEngine(
        http, allowed_hosts=frozenset({"target-app"}),
        min_interval_seconds=1.0, clock=fake_clock, sleep_fn=fake_sleep,
    )
    proposal = make_proposal(vuln_class=VulnClass.IDOR, payload="x")

    engine.execute(proposal)
    engine.execute(proposal)

    assert sleeps == [pytest.approx(0.8)]


def test_no_rate_limiting_by_default():
    http = FakeHttpClient(HttpResult(200, {}, "ok", 1.0))
    sleeps = []
    engine = ExecutionEngine(
        http, allowed_hosts=frozenset({"target-app"}), sleep_fn=lambda s: sleeps.append(s)
    )
    proposal = make_proposal(vuln_class=VulnClass.IDOR, payload="x")

    engine.execute(proposal)
    engine.execute(proposal)

    assert sleeps == []
