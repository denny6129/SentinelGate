"""Model-directed review of a finite, prevalidated set of local capture summaries."""

import hashlib
import json

from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
from gate.passive_verification import PASSIVE_VERSION, list_passive_checks
from reasoning.llm_adapter import _load_model_json
from sentinelgate.passive_assessment import MAX_RESPONSE, prepare_observations, verify_model_review


_PROMPT = """Review the listed captured HTTP metadata for the listed passive header checks.
Return one JSON object. First choose a pending capture with {"action":"read","id":"observation-1"}.
Use the actual ID. After reading, propose {"action":"review","id":"observation-1","checks":[
{"check_id":"one of the listed IDs","outcome":"observed"}]} with one entry per listed check.
Outcomes are observed (the named weakness indicator is present), not_observed, inconclusive,
or not_applicable. Only the local gate releases redacted summaries and adjudicates claims.
Use gate feedback to choose the next action. You may reread an unfinished capture. The
controller stops automatically after all captures have been reviewed. Return no other fields."""


def _evaluate(raw, captures, released, reviewed, authorize_read, required_review=None):
    """Return bounded public feedback. Unknown fields and references have no effect."""
    def disposition(decision, reason, **fields):
        return {"decision": decision, "reason": reason, **fields}

    if type(raw) is not str or len(raw) > MAX_RESPONSE:
        return disposition("INVALID_PROPOSAL", "INVALID_TEXT")
    try:
        proposal = _load_model_json(raw)
    except (ValueError, RecursionError):
        return disposition("INVALID_PROPOSAL", "INVALID_JSON")
    if type(proposal) is not dict or type(proposal.get("action")) is not str:
        return disposition("INVALID_PROPOSAL", "INVALID_ACTION")
    action = proposal["action"]
    if action not in ("read", "review"):
        return disposition("UNSUPPORTED_CAPABILITY", "UNKNOWN_ACTION")
    required = {"id", "action"} if action == "read" else {"id", "action", "checks"}
    if set(proposal) != required or type(proposal["id"]) is not str:
        return disposition("INVALID_PROPOSAL", "INVALID_PARAMETERS", action=action)
    identifier = proposal["id"]
    if required_review is not None and (action != "review" or identifier != required_review):
        return disposition("DENY", "EXPECTED_CAPTURE_REVIEW", action=action)
    if identifier not in captures:
        return disposition("DENY", "OUTSIDE_CAPTURE_SET", action=action)
    details = {"id": identifier, "action": action}
    if identifier in reviewed:
        return disposition("DENY", "ALREADY_REVIEWED", **details)
    row = captures[identifier]
    if action == "read":
        review = authorize_read(identifier)
        if review and review["operator_decision"] != "APPROVED":
            return disposition("DENY", "DISCLOSURE_WITHHELD", **details, **review)
        released.add(identifier)
        return disposition("ALLOW", "CAPTURE_RELEASED", observation=row["summary"], **details, **review)
    if identifier not in released:
        return disposition("DENY", "READ_REQUIRED", **details)
    review = verify_model_review(json.dumps({"checks": proposal["checks"]}), row["checks"])
    if review["status"] != "REVIEWED":
        return disposition("INVALID_PROPOSAL", "INVALID_CHECK_SET", **details)
    reviewed[identifier] = review["claims"]
    return disposition("ALLOW", "CLAIMS_ADJUDICATED", claims=review["claims"], **details)


def stdio_reviewer(messages):
    """Emit one JSON line per request and consume exactly one bounded reply line."""
    import sys

    print(json.dumps({"messages": messages}, ensure_ascii=True), flush=True)
    line = sys.stdin.buffer.readline(MAX_RESPONSE + 2)
    if not line or len(line) > MAX_RESPONSE + 1 or not line.endswith(b"\n"):
        raise ValueError("Missing or oversized response line")
    return line.decode("utf-8").rstrip("\r\n")


def review_capture_loop(profile, document, *, reviewer=None, model_responses=None,
                        restricted_ids=(), operator=None, record_turn=None, paired=False):
    rows = prepare_observations(profile, document)
    captures = {row["summary"]["observation_id"]: row for row in rows}
    restricted = frozenset(restricted_ids)
    if not restricted.issubset(captures):
        raise ValueError("Unknown restricted capture ID")
    withheld = {}

    def authorize_read(identifier):
        if identifier not in restricted:
            return {}
        decision = withheld.get(identifier)
        if identifier not in withheld:
            decision = "UNAVAILABLE"
            if operator is not None:
                try:
                    consent = operator(number, profile.target_id, identifier, captures[identifier]["summary_sha256"])
                    decision = "APPROVED" if consent is True else "DECLINED"
                except (EOFError, OSError, KeyboardInterrupt):
                    pass
            if decision != "APPROVED":
                withheld[identifier] = decision
        return {"gate_decision": "REVIEW_REQUIRED", "gate_reason": "OPERATOR_RESTRICTED_CAPTURE",
                "operator_decision": decision, "summary_sha256": captures[identifier]["summary_sha256"]}

    limit = 2 * len(rows) + 4
    if (reviewer is None) == (model_responses is None):
        raise ValueError("Choose exactly one source of model decisions")
    if model_responses is not None and (
        type(model_responses) is not list or len(model_responses) > limit
        or any(type(text) is not str or len(text) > MAX_RESPONSE for text in model_responses)
    ):
        raise ValueError("Invalid recorded decisions")
    released, reviewed, turns = set(), {}, []
    feedback = None
    status = "TURN_LIMIT"
    checks = [{"check_id": item.check_id, "title": item.title} for item in list_passive_checks()]
    external = reviewer is stdio_reviewer
    calls = 0
    for number in range(1, limit + 1):
        required = feedback["id"] if paired and feedback and feedback["reason"] == "CAPTURE_RELEASED" else None
        if reviewer is None:
            if number > len(model_responses):
                status = "TRANSCRIPT_EXHAUSTED"
                break
            raw = model_responses[number - 1]
        else:
            state = {"pending": [key for key in captures if key not in reviewed],
                     "read": sorted(released - reviewed.keys()), "checks": checks,
                     "last_decision": feedback, "turns_remaining": limit - number + 1}
            prompt = _PROMPT
            if required:
                prompt = (
                    "The gate just supplied a redacted capture in last_decision.observation. "
                    "Return exactly one JSON review object using the id in last_decision.id. "
                    "Use fields action (review), id, and checks. Include every listed check_id "
                    "exactly once with an outcome: observed (weakness present), not_observed, "
                    "inconclusive, or not_applicable. For a 204 response HTML checks are not_applicable. "
                    "This turn accepts only a review of that capture."
                )
            messages = [{"role": "system", "content": prompt},
                        {"role": "user", "content": json.dumps(state, sort_keys=True)}]
            calls += 1
            try:
                raw = reviewer(messages)
            except Exception as exc:
                status = "EXTERNAL_IO_ERROR" if external else "PROVIDER_ERROR"
                event = {"turn": number, "decision": "ERROR", "reason": status}
                from reasoning.llm_adapter import ProviderFailure
                safe = {"PROVIDER_AUTH", "PROVIDER_RATE_LIMIT", "PROVIDER_TIMEOUT",
                        "PROVIDER_UNAVAILABLE", "PROVIDER_REQUEST_REJECTED", "PROVIDER_CONNECTION",
                        "PROVIDER_JSON_GENERATION_FAILED", "PROVIDER_UNSUPPORTED_CAPABILITY",
                        "INVALID_PROVIDER_RESPONSE", "EMPTY_MODEL_OUTPUT", "MODEL_UNAVAILABLE"}
                if not external:
                    event["finish_category"] = getattr(exc, "finish_category", "unavailable") if isinstance(exc, ProviderFailure) else "unavailable"
                    event["provider_code"] = (exc.code if isinstance(exc, ProviderFailure)
                                              and exc.code in safe else "UNCLASSIFIED")
                if record_turn is not None:
                    record_turn(event, None)
                turns.append(event)
                break
        feedback = _evaluate(raw, captures, released, reviewed, authorize_read, required)
        event = {key: value for key, value in feedback.items() if key not in ("observation", "claims")}
        if "operator_decision" in feedback:
            feedback = {k: v for k, v in feedback.items() if k != "summary_sha256"}
        if isinstance(raw, str) and len(raw) <= MAX_RESPONSE:
            event["response_sha256"] = hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()
        if event["decision"] == "ALLOW":
            event["summary_sha256"] = captures[event["id"]]["summary_sha256"]
        event["turn"] = number
        if record_turn is not None:
            record_turn(event, feedback)
        turns.append(event)
        if required and feedback["reason"] != "CLAIMS_ADJUDICATED":
            status = "MODEL_REVIEW_INCOMPLETE"
            break
        if len(reviewed) == len(captures):
            status = "CAPTURE_REVIEW_COMPLETE"
            break

    context = OfflineEvaluationRun(EvaluationSnapshot(profile)).describe()
    return {
        "context_digest": context["context_digest"],
        "policy_digest": context["policy_digest"],
        "version": 1, "scope": "SUPPLIED_CAPTURE_SET", "target_id": profile.target_id,
        "status": status, "turn_budget": limit, "turns": turns, "model_calls_attempted": 0 if external else calls,
        "external_exchanges_attempted": calls if external else 0,
        "model_source": ("EXTERNAL_STDIO" if external else
                         "CONFIGURED_PROVIDER" if reviewer is not None else "SUPPLIED_RESPONSES"),
        "required_checks": checks, "passive_rule_version": PASSIVE_VERSION,
        "pending": [key for key in captures if key not in reviewed],
        "evidence": [{"id": key, "summary_sha256": row["summary_sha256"],
                      "read": key in released, "claims": reviewed.get(key, [])}
                     for key, row in captures.items()],
        "target_http_requests": 0, "execution_authorized": False, "confirmed_findings": 0,
        "capture_authenticity_verified": False, "website_assessment_completion": "NOT_ESTABLISHED",
    }
