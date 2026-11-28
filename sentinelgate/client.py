"""Reference client for local, decision-only evaluation of model responses."""

import http.client
import json

from reasoning.llm_adapter import _load_model_json, normalize_scenario_response

_LIMIT = 1024 * 1024


def evaluate_response(text, *, context_id, port=8000, timeout=5.0):
    """Submit a single model response; never dispatch its proposed action."""
    if not isinstance(context_id, str) or not context_id.strip():
        raise ValueError("An operator-selected context_id is required")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local service port")
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise ValueError("Timeout must be within (0, 60] seconds")

    result = normalize_scenario_response(text)
    proposal = result.pop("proposal")
    result.update(decision_result=None, execution_authorized=False)
    if proposal is None:
        return result

    try:
        body = json.dumps({"context_id": context_id,
                           "proposal": proposal.to_external_dict()},
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return dict(result, status="VALIDATION_ERROR", error="INVALID_REQUEST_ENCODING")
    if len(body) > _LIMIT:
        return dict(result, status="VALIDATION_ERROR", error="REQUEST_TOO_LARGE")

    # Direct loopback only: no proxy, redirect, or model-selected destination.
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("POST", "/api/v1/evaluate", body,
                           {"Content-Type": "application/json"})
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
    except (ValueError, RecursionError):
        return dict(result, status="SERVICE_ERROR", error="INVALID_GATE_RESPONSE")
    return dict(result, status="GATE_DECISION", decision_result=decision)
