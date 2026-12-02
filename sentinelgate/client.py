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


def _local_post(route, body, port, timeout, workspace_token):
    # Direct loopback only: no proxy, redirect, or model-selected destination.
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if workspace_token is not None:
            headers["X-SG-Connected-Token"] = workspace_token
        connection.request("POST", route, body, headers)
        with connection.getresponse() as response:
            if response.status != 200:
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
        return result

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
