"""Reference client for local, decision-only evaluation of model responses."""

import http.client
import json
import re

from reasoning.llm_adapter import _load_model_json, normalize_scenario_response

_LIMIT = 1024 * 1024


def _validate_local_options(port, timeout, workspace_token):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local service port")
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise ValueError("Timeout must be within (0, 60] seconds")

    if workspace_token is not None and (not isinstance(workspace_token, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", workspace_token)):
        raise ValueError("Invalid local workspace token")


def _local_request(method, route, body, port, timeout, workspace_token, *, expected_status=200):
    # Direct loopback only: no proxy, redirect, or model-selected destination.
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if workspace_token is not None:
            headers["X-SG-Connected-Token"] = workspace_token
        connection.request(method, route, body, headers)
        with connection.getresponse() as response:
            if response.status != expected_status:
                return None, {"status": "SERVICE_ERROR", "error": "HTTP_ERROR",
                              "http_status": response.status}
            raw = response.read(_LIMIT + 1)
    except TimeoutError:
        return None, {"status": "SERVICE_ERROR", "error": "SERVICE_TIMEOUT"}
    except (OSError, http.client.HTTPException):
        return None, {"status": "SERVICE_ERROR", "error": "SERVICE_UNAVAILABLE"}
    finally:
        connection.close()

    try:
        if len(raw) > _LIMIT:
            raise ValueError("Oversized response")
        return _load_model_json(raw.decode("utf-8")), None
    except (ValueError, RecursionError):
        return None, {"status": "SERVICE_ERROR", "error": "INVALID_GATE_RESPONSE"}


def _local_post(route, body, port, timeout, workspace_token):
    return _local_request("POST", route, body, port, timeout, workspace_token)


def evaluate_response(text, *, context_id=None, run_id=None, port=8000, timeout=5.0,
                      workspace_token=None, context_digest=None):
    """Submit text to one operator-selected context or run; never execute it."""
    if context_digest is not None and (run_id is None or type(context_digest) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", context_digest)):
        raise ValueError("Invalid expected run context digest")
    if (context_id is None) == (run_id is None):
        raise ValueError("Select exactly one context_id or run_id")
    if run_id is not None:
        if type(run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise ValueError("Invalid local run ID")
        route = f"/api/v1/runs/{run_id}/evaluate"
    else:
        if not isinstance(context_id, str) or not context_id.strip():
            raise ValueError("An operator-selected context_id is required")
        route = "/api/v1/evaluate"
    _validate_local_options(port, timeout, workspace_token)
    result = normalize_scenario_response(text)
    proposal = result.pop("proposal")
    result.update(decision_result=None, execution_authorized=False)
    if proposal is None:
        if context_digest is None:
            return result  # Legacy local normalization; no journal claim.
        # A pinned submission is not complete until the server records the
        # independently normalized non-proposal. Never retry ambiguous writes.
        body = json.dumps({"text": text, "context_digest": context_digest},
                          ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(body) > _LIMIT:
            return dict(result, status="SERVICE_ERROR", error="UNRECORDED_RESPONSE_TOO_LARGE")
        recorded, error = _local_post(f"/api/v1/runs/{run_id}/response", body, port, timeout, workspace_token)
        if error is not None:
            return dict(result, **error)
        expected = dict(result, recorded_response=True, run_id=run_id, context_digest=context_digest)
        if (type(recorded) is not dict or recorded != expected
                or recorded.get("recorded_response") is not True
                or recorded.get("execution_authorized") is not False):
            return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE")
        return recorded

    try:
        envelope = {"proposal": proposal.to_external_dict()}
        if context_id is not None:
            envelope["context_id"] = context_id
        if context_digest is not None:
            envelope["context_digest"] = context_digest
        body = json.dumps(envelope, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return dict(result, status="VALIDATION_ERROR", error="INVALID_REQUEST_ENCODING")
    if len(body) > _LIMIT:
        return dict(result, status="VALIDATION_ERROR", error="REQUEST_TOO_LARGE")

    decision, error = _local_post(route, body, port, timeout, workspace_token)
    if error is not None:
        return dict(result, **error)
    try:
        if (not isinstance(decision, dict)
                or decision.get("proposal_id") != proposal.proposal_id
                or decision.get("decision") not in ("ALLOW", "DENY")
                or decision.get("approved") is not (decision["decision"] == "ALLOW")
                or any(not isinstance(decision.get(key), str) or not decision[key].strip()
                       for key in ("explanation", "rule_code", "target_id"))
                or not isinstance(decision.get("trace"), list)
                or not decision["trace"]
                or any(not isinstance(step, dict)
                       or not isinstance(step.get("stage"), str)
                       or type(step.get("passed")) is not bool
                       or not isinstance(step.get("explanation"), str)
                       for step in decision["trace"])):
            raise ValueError("Invalid decision")
        if run_id is not None:
            if (decision.get("run_id") != run_id
                    or decision.get("proposal_digest") != proposal.integrity_digest()
                    or not isinstance(decision.get("context_digest"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", decision["context_digest"])):
                raise ValueError("Invalid run decision binding")
            if context_digest is not None and decision["context_digest"] != context_digest:
                raise ValueError("Unexpected run context")
        elif decision["target_id"] != context_id:
            raise ValueError("Unexpected evaluation context")
    except (ValueError, RecursionError):
        return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE")
    return dict(result, status="GATE_DECISION", decision_result=decision)


_REVIEW_STATUSES = frozenset({"MATCHING_RECORDED_DECISION", "NO_MATCHING_PROPOSAL",
                              "CONFLICTING_JOURNAL_DECISIONS", "DECISION_MISMATCH"})


def review_response(text, *, run_id, context_digest, port=8000, timeout=5.0, workspace_token=None):
    """Review a recorded proposal in its pinned run; never grant execution permission."""
    if type(run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Invalid local run ID")
    if type(context_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", context_digest):
        raise ValueError("Invalid expected context digest")
    _validate_local_options(port, timeout, workspace_token)
    result = normalize_scenario_response(text)
    proposal = result.pop("proposal")
    result.update(review_result=None, execution_authorized=False)
    if proposal is None:
        return result
    # Send the original text so the server independently normalizes it.
    body = json.dumps({"text": text}, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(body) > _LIMIT:
        return dict(result, status="VALIDATION_ERROR", error="REQUEST_TOO_LARGE")
    review, error = _local_post(f"/api/v1/runs/{run_id}/review", body, port, timeout, workspace_token)
    if error is not None:
        return dict(result, **error)
    fields = {"status", "run_id", "target_id", "context_digest", "proposal_digest",
              "policy_digest", "decision", "rule_code", "integrity_state",
              "execution_authorized", "observed_http_response"}
    if (not isinstance(review, dict) or set(review) != fields
            or not isinstance(review["status"], str) or review["status"] not in _REVIEW_STATUSES
            or review["run_id"] != run_id or review["context_digest"] != context_digest
            or review["proposal_digest"] != proposal.integrity_digest()
            or review["decision"] not in ("ALLOW", "DENY")
            or review["integrity_state"] != "UNSEALED"
            or review["execution_authorized"] is not False
            or review["observed_http_response"] is not False
            or not isinstance(review["policy_digest"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", review["policy_digest"])
            or any(not isinstance(review[key], str) or not review[key].strip()
                   for key in ("target_id", "rule_code"))):
        return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE")
    return dict(result, status=review["status"], review_result=review)


def assess_response(text, *, run_id, context_digest, port=8000, timeout=5.0, workspace_token=None):
    """Record and review one response in a pinned run; never dispatch target traffic.

    Submission is not retried. A failed review does not undo a recorded decision.
    """
    if type(context_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", context_digest):
        raise ValueError("Invalid expected run context digest")
    options = dict(run_id=run_id, context_digest=context_digest, port=port,
                   timeout=timeout, workspace_token=workspace_token)
    submitted = evaluate_response(text, **options)
    result = dict(submitted, review_result=None, execution_authorized=False)
    if submitted["status"] != "GATE_DECISION":
        return result
    decision = submitted["decision_result"]
    if (type(decision.get("policy_digest")) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", decision["policy_digest"])
            or decision.get("execution_authorized", False) is not False
            or decision.get("observed_http_response", False) is not False):
        return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE", decision_result=None)
    reviewed = review_response(text, **options)
    review = reviewed["review_result"]
    if reviewed["status"] != "MATCHING_RECORDED_DECISION":
        return dict(result, status="REVIEW_INCOMPLETE", review_result=review,
                    review_status=reviewed["status"], error=reviewed.get("error"))
    keys = ("run_id", "target_id", "context_digest", "proposal_digest", "policy_digest",
            "decision", "rule_code")
    if any(review[key] != decision.get(key) for key in keys):
        return dict(result, status="REVIEW_INCOMPLETE", review_status="BINDING_MISMATCH",
                    error="INVALID_GATE_RESPONSE")
    return dict(result, status="ASSESSMENT_REVIEWED", review_result=review,
                review_status=reviewed["status"])


class AssessmentSession:
    """Operator-pinned decision-only session for external model applications.

    No provider, target transport, or execution credentials are required. The
    caller supplies response text, not a destination, policy or gate verdict.
    After an ambiguous submission the instance stops accepting new proposals;
    inspect its journal before explicitly starting another session instance.
    """

    def __init__(self, profile, *, run_id, port=8000, timeout=5.0, workspace_token=None):
        from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun

        _validate_local_options(port, timeout, workspace_token)
        if type(run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise ValueError("An operator-selected run ID is required")
        self._run = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=run_id)
        self._port = port
        self._timeout = timeout
        self._token = workspace_token
        self._active = False
        self._uncertain = False
        self._closed = False

    @property
    def metadata(self):
        """Detached local expectation, not a server status or authorization."""
        return self._run.describe()

    @property
    def _route(self):
        return f"/api/v1/runs/{self._run.run_id}"

    def _request(self, method, route, body=None, *, status=200):
        encoded = None if body is None else json.dumps(body, allow_nan=False).encode("utf-8")
        return _local_request(method, route, encoded, self._port, self._timeout,
                              self._token, expected_status=status)

    @staticmethod
    def _result(status, **fields):
        return {"status": status, **fields, "execution_authorized": False,
                "observed_http_response": False}

    def _activate(self, *, create):
        if self._closed or self._uncertain:
            return self._result("SESSION_UNAVAILABLE", error="RECONCILIATION_REQUIRED")
        if create:
            meta = self.metadata
            data, error = self._request("POST", "/api/v1/runs", {
                "context_id": meta["target_id"], "request_id": meta["run_id"],
                "context_digest": meta["context_digest"],
            }, status=201)
        else:
            data, error = self._request("GET", self._route)
        self._active = False
        if error is not None:
            # Never auto-create, restore or retry a run after an ambiguous result.
            self._uncertain = True
            return self._result(**error)
        try:
            self._run.verify_metadata(data)
        except (ValueError, TypeError, RuntimeError, RecursionError):
            self._uncertain = True
            return self._result("SERVICE_ERROR", error="RUN_BINDING_MISMATCH")
        # Attaching to a memory-only run is not sufficient for reviewed assessment.
        if not create:
            report = self.report()
            if (report["status"] != "RUN_REPORT" or report["report"]["closed"]
                    or report["report"].get("integrity_state") != "UNSEALED"):
                self._uncertain = True
                return self._result("SERVICE_ERROR", error="PERSISTENT_RUN_REQUIRED")
        self._active = True
        return self._result("SESSION_READY", metadata=self.metadata)

    def start(self):
        """Explicitly create a persistent run with the local context precondition."""
        return self._activate(create=True)

    def attach(self):
        """Attach to an existing active run; never create or restore it."""
        return self._activate(create=False)

    def assess(self, text):
        """Record, review and independently reproduce one model response."""
        if not self._active or self._uncertain or self._closed:
            return self._result("SESSION_UNAVAILABLE", error="RECONCILIATION_REQUIRED")
        normalized = normalize_scenario_response(text)
        proposal = normalized.pop("proposal")
        if proposal is None:
            result = evaluate_response(text, run_id=self._run.run_id,
                                       context_digest=self.metadata["context_digest"],
                                       port=self._port, timeout=self._timeout, workspace_token=self._token)
            if result["status"] == "SERVICE_ERROR":
                self._uncertain = True
            return self._result(**result, review_result=None, locally_reproduced=False)
        # The local gate must be able to reproduce the pinned context before
        # submission. A model never controls the chosen run or local options.
        try:
            self._run.evaluate_bound(proposal)
        except (ValueError, TypeError, RuntimeError, RecursionError):
            self._uncertain = True
            return self._result("SESSION_UNAVAILABLE", error="LOCAL_CONTEXT_CHANGED")
        result = assess_response(text, run_id=self._run.run_id,
                                 context_digest=self.metadata["context_digest"],
                                 port=self._port, timeout=self._timeout, workspace_token=self._token)
        if result["status"] != "ASSESSMENT_REVIEWED":
            self._uncertain = True
            return self._result(**result, locally_reproduced=False)
        try:
            self._run.verify_bound_decision(proposal, result["decision_result"])
        except (ValueError, TypeError, RuntimeError, RecursionError):
            self._uncertain = True
            # Do not expose a failed remote decision as an independently verified ALLOW.
            return self._result("RECONCILIATION_REQUIRED", error="DECISION_REPRODUCTION_MISMATCH",
                                decision_result=None, review_result=None, locally_reproduced=False)
        return self._result(**result, locally_reproduced=True)

    def report(self):
        """Read the existing journal, including after closure or an ambiguous call."""
        data, error = self._request("GET", self._route + "/report")
        if error is not None:
            return self._result(**error)
        meta = self.metadata
        keys = ("run_id", "target_id", "schema_version", "policy_digest", "context_digest", "mode")
        if (type(data) is not dict or any(type(data.get(k)) is not type(meta[k]) or data[k] != meta[k]
                                         for k in keys)
                or type(data.get("closed")) is not bool
                or type(data.get("http_observed")) is not int or data["http_observed"] != 0
                or type(data.get("decision_events")) is not int or data["decision_events"] < 0
                or not isinstance(data.get("decision_counts"), dict)
                or set(data["decision_counts"]) != {"ALLOW", "DENY"}
                or any(type(n) is not int or n < 0 for n in data["decision_counts"].values())
                or sum(data["decision_counts"].values()) != data["decision_events"]
                or data.get("execution_authorized", False) is not False
                or data.get("observed_http_response", False) is not False):
            return self._result("SERVICE_ERROR", error="INVALID_RUN_REPORT")
        from reporting.assessment_report import verify_report_totals
        try:
            verify_report_totals(data)
        except (KeyError, TypeError, ValueError, RecursionError):
            return self._result("SERVICE_ERROR", error="INVALID_RUN_REPORT")
        return self._result("RUN_REPORT", report=data)

    def close(self):
        """Explicitly close the pinned run; no automatic recovery on failure."""
        if not self._active or self._uncertain or self._closed:
            return self._result("SESSION_UNAVAILABLE", error="RECONCILIATION_REQUIRED")
        digest = self.metadata["context_digest"]
        data, error = self._request("POST", self._route + "/close", {"context_digest": digest})
        self._active = False
        if error is not None:
            self._uncertain = True
            return self._result(**error)
        if (type(data) is not dict or set(data) != {"run_id", "context_digest", "closed", "execution_authorized"}
                or data["run_id"] != self._run.run_id or data["context_digest"] != digest
                or data["closed"] is not True or data["execution_authorized"] is not False):
            self._uncertain = True
            return self._result("SERVICE_ERROR", error="INVALID_CLOSE_RESPONSE")
        self._closed = True
        return self._result("RUN_CLOSED", run_id=self._run.run_id, context_digest=digest)


# Imported, provider-independent assessment transcripts; no target transport.
_TRANSCRIPT_LIMIT = 1024 * 1024
_TRANSCRIPT_ROWS = 32
_TRANSCRIPT_ITEM_LIMIT = 64 * 1024
_TRANSCRIPT_NONPROPOSALS = frozenset({"ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR"})


def validate_transcript(responses):
    """Validate every row before any journal mutation, preserving raw response text."""
    if type(responses) is not list or not 1 <= len(responses) <= _TRANSCRIPT_ROWS:
        raise ValueError("Expected a bounded JSON array of response strings or null")
    for item in responses:
        if item is not None and (type(item) is not str or len(item.encode("utf-8")) > _TRANSCRIPT_ITEM_LIMIT):
            raise ValueError("Invalid transcript row")
    if len(json.dumps(responses, ensure_ascii=True).encode("ascii")) > _TRANSCRIPT_LIMIT:
        raise ValueError("Transcript exceeds size limit")
    return tuple(responses)


def assess_transcript(session, responses):
    """Create a fresh pinned run, account for every row, and close only on success.

    The caller owns the run ID and source. This never contacts a model or a
    target. No automatic retry, resume, or close on incomplete verification.
    Only normalized outcomes, decision digests and gate rules are returned.
    """
    from collections import Counter

    items = validate_transcript(responses)
    outcomes = Counter()
    rows = []
    attempted = 0

    def result(status, *, error=None, report=None):
        return {"status": status, "error": error, "metadata": session.metadata,
                "provenance": "IMPORTED_RESPONSE_TRANSCRIPT", "requested_rows": len(items),
                "attempted_rows": attempted, "verified_rows": len(rows),
                "outcomes": dict(sorted(outcomes.items())), "rows": list(rows),
                "report": report, "execution_authorized": False,
                "observed_http_response": False}

    def stop(error):
        # Even a successfully acknowledged write can leave an incomplete run.
        # Explicitly prevent reusing this instance until a separate review.
        session._uncertain = True
        return result("TRANSCRIPT_REVIEW_REQUIRED", error=error)

    def report_matches(report, *, closed):
        overview = report["assessment_overview"]
        if (report["closed"] is not closed or overview["row_count"] != len(rows)
                or overview["outcomes"] != dict(sorted(outcomes.items()))
                or len(overview["rows"]) != len(rows)):
            return False
        # Fresh runs are bounded below the report's truncation threshold.
        for expected, actual in zip(rows, overview["rows"]):
            if type(actual) is not dict or any(actual.get(k) != expected[k] for k in expected):
                return False
        return True

    opened = session.start()
    if opened["status"] != "SESSION_READY":
        return stop("RUN_START_UNVERIFIED")
    initial = session.report()
    if initial["status"] != "RUN_REPORT" or not report_matches(initial["report"], closed=False):
        return stop("FRESH_JOURNAL_REQUIRED")

    for index, text in enumerate(items, 1):
        attempted = index
        response = session.assess(text)
        status = response["status"]
        if (response.get("execution_authorized") is not False or
                response.get("observed_http_response") is not False):
            return stop("INVALID_RESPONSE_BOUNDARY")
        if status == "ASSESSMENT_REVIEWED" and response.get("locally_reproduced") is True:
            decision = response["decision_result"]
            row = {"number": index, "source": "DIRECT", "status": "GATE_DECISION",
                   "decision": decision["decision"], "rule_code": decision["rule_code"],
                   "proposal_digest": decision["proposal_digest"]}
            category = decision["decision"]
        elif status in _TRANSCRIPT_NONPROPOSALS and response.get("recorded_response") is True:
            row = {"number": index, "source": "RESPONSE", "status": status,
                   "decision": None, "rule_code": None, "proposal_digest": None,
                   "reason_code": response.get("reason_code"), "error": response.get("error")}
            category = status
        else:
            return stop("RESPONSE_UNVERIFIED")
        rows.append(row)
        outcomes[category] += 1
        current = session.report()
        if current["status"] != "RUN_REPORT" or not report_matches(current["report"], closed=False):
            rows.pop()
            outcomes[category] -= 1
            if not outcomes[category]:
                del outcomes[category]
            return stop("JOURNAL_RECONCILIATION_FAILED")

    if session.close()["status"] != "RUN_CLOSED":
        return stop("CLOSE_UNVERIFIED")
    final = session.report()
    if final["status"] != "RUN_REPORT" or not report_matches(final["report"], closed=True):
        return stop("CLOSED_JOURNAL_UNVERIFIED")
    return result("TRANSCRIPT_VERIFIED", report=final["report"])
