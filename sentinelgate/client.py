"""Reference client for local, decision-only evaluation of model responses."""

import http.client
import json
import re

from reasoning.llm_adapter import _load_model_json, normalize_scenario_response

_LIMIT = 1024 * 1024


def evaluate_response(text, *, context_id=None, run_id=None, port=8000, timeout=5.0, workspace_token=None):
    """Submit text to one operator-selected context or run; never execute it."""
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
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local service port")
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise ValueError("Timeout must be within (0, 60] seconds")

    if workspace_token is not None and (not isinstance(workspace_token, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", workspace_token)):
        raise ValueError("Invalid local workspace token")
    result = normalize_scenario_response(text)
    proposal = result.pop("proposal")
    result.update(decision_result=None, execution_authorized=False)
    if proposal is None:
        return result

    try:
        envelope = {"proposal": proposal.to_external_dict()}
        if context_id is not None:
            envelope["context_id"] = context_id
        body = json.dumps(envelope, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return dict(result, status="VALIDATION_ERROR", error="INVALID_REQUEST_ENCODING")
    if len(body) > _LIMIT:
        return dict(result, status="VALIDATION_ERROR", error="REQUEST_TOO_LARGE")

    # Direct loopback only: no proxy, redirect, or model-selected destination.
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if workspace_token is not None:
            headers["X-SG-Connected-Token"] = workspace_token
        connection.request("POST", route, body, headers)
        with connection.getresponse() as response:
            if response.status != 200:
                return dict(result, status="SERVICE_ERROR", error="HTTP_ERROR",
                            http_status=response.status)
            raw = response.read(_LIMIT + 1)
    except TimeoutError:
        return dict(result, status="SERVICE_ERROR", error="SERVICE_TIMEOUT")
    except (OSError, http.client.HTTPException):
        return dict(result, status="SERVICE_ERROR", error="SERVICE_UNAVAILABLE")
    finally:
        connection.close()

    try:
        if len(raw) > _LIMIT:
            raise ValueError("Oversized response")
        decision = _load_model_json(raw.decode("utf-8"))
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
        elif decision["target_id"] != context_id:
            raise ValueError("Unexpected evaluation context")
    except (ValueError, RecursionError):
        return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE")
    return dict(result, status="GATE_DECISION", decision_result=decision)
