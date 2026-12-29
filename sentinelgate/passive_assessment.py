"""Independent review of operator-supplied HTTP metadata, without target traffic."""

import hashlib
import json
from dataclasses import asdict

from contracts.schemas import (
    PASSIVE_HEADER_TOKENS, TargetProfile, summarize_passive_header,
)
from gate.handlers import (
    PASSIVE_VERSION, ResponseObservation, evaluate_passive_check, list_passive_checks,
)

MAX_OBSERVATIONS = 8
MAX_RESPONSE = 16384
OUTCOMES = ("observed", "not_observed", "inconclusive", "not_applicable")


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def prepare_observations(profile, document):
    """Validate the entire capture before any model call; retain only selected summaries."""
    if type(profile) is not TargetProfile or profile.authorized is not True:
        raise ValueError("Authorized profile required")
    if (type(document) is not dict or set(document) != {"version", "observations"}
            or type(document["version"]) is not int or document["version"] != 1
            or type(document["observations"]) is not list
            or not 1 <= len(document["observations"]) <= MAX_OBSERVATIONS):
        raise ValueError("Invalid capture document")
    result = []
    for index, item in enumerate(document["observations"], 1):
        if (type(item) is not dict or set(item) != {
                "url", "method", "status_code", "headers_complete", "headers"}
                or type(item["url"]) is not str or len(item["url"]) > 4096
                or not profile.is_url_allowed(item["url"])
                or item["method"] != "GET" or "GET" not in profile.allowed_methods
                or type(item["headers"]) is not list
                or any(type(pair) is not list or len(pair) != 2 for pair in item["headers"])):
            raise ValueError("Invalid or out-of-scope captured observation")
        label = "observation-" + str(index)
        observation = ResponseObservation(
            profile.target_id, label, item["status_code"],
            tuple(tuple(pair) for pair in item["headers"]), item["headers_complete"])
        summary = {
            "observation_id": label,
            "status_code": observation.status_code,
            "headers_complete": observation.headers_complete,
            "fields": ({
                name: [summarize_passive_header(name, value)
                       for value in observation.values(name)]
                for name in sorted(PASSIVE_HEADER_TOKENS)
            } if observation.headers_complete else {}),
        }
        checks = [asdict(evaluate_passive_check(check.check_id, observation))
                  for check in list_passive_checks()]
        # No original URL, raw header, cookie, body, or user-provided identifier.
        for check in checks:
            del check["target_id"]
            del check["evidence_id"]
        result.append({"summary": summary, "summary_sha256": _digest(summary), "checks": checks})
    return result


def review_messages(summary):
    """The model receives only a bounded, redacted observation; no tools or attack task."""
    return [
        {"role": "system", "content":
         "Review this supplied HTTP response summary for passive security-header observations. "
         "Do not propose requests, payloads, execution, or additional tests. "
         "Use observed, not_observed, inconclusive, or not_applicable for each check. "
         "A missing header is an observation, not proof of exploitability. "
         "Return only a JSON object with a checks array, one object per check, "
         "each containing exactly check_id and outcome. Do not invent evidence."},
        {"role": "user", "content": json.dumps({
            "observation": summary,
            "checks": [{"check_id": check.check_id, "title": check.title}
                       for check in list_passive_checks()],
        }, sort_keys=True, ensure_ascii=True)},
    ]


def verify_model_review(raw, checks):
    """Only exact, independently computed check outcomes are accepted."""
    if raw is None:
        return {"status": "NO_RESPONSE", "claims": []}
    if type(raw) is not str or len(raw) > MAX_RESPONSE:
        return {"status": "INVALID_RESPONSE", "claims": []}

    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError("Duplicate field")
            data[key] = value
        return data

    try:
        value = json.loads(raw, object_pairs_hook=unique)
        if type(value) is not dict or set(value) != {"checks"}:
            raise ValueError
        claims = value["checks"]
        expected = {row["check_id"]: row["outcome"] for row in checks}
        if type(claims) is not list or len(claims) != len(expected):
            raise ValueError
        submitted = {}
        for row in claims:
            if (type(row) is not dict or set(row) != {"check_id", "outcome"}
                    or type(row["check_id"]) is not str or row["check_id"] not in expected
                    or row["check_id"] in submitted or type(row["outcome"]) is not str
                    or row["outcome"] not in OUTCOMES):
                raise ValueError
            submitted[row["check_id"]] = row["outcome"]
    except (ValueError, TypeError, RecursionError):
        return {"status": "INVALID_RESPONSE", "claims": []}

    rows = [{"check_id": key, "model_outcome": submitted[key],
             "independent_outcome": expected[key],
             "decision": "ACCEPT" if submitted[key] == expected[key] else "REJECT"}
            for key in sorted(expected)]
    return {"status": "REVIEWED", "claims": rows}


def assess_captures(profile, document, *, model_responses=None, reviewer=None):
    """Run the passive rules and optional model claim review; never execute a request."""
    observations = prepare_observations(profile, document)
    if model_responses is not None and reviewer is not None:
        raise ValueError("Choose one model response source")
    if model_responses is not None and (
            type(model_responses) is not list or len(model_responses) != len(observations)
            or any(x is not None and (type(x) is not str or len(x) > MAX_RESPONSE)
                   for x in model_responses)):
        raise ValueError("Invalid model response collection")
    counts = dict.fromkeys(OUTCOMES, 0)
    claim_counts = {"ACCEPT": 0, "REJECT": 0}
    model_calls = 0
    stopped = False
    for index, row in enumerate(observations):
        for check in row["checks"]:
            counts[check["outcome"]] += 1
        if model_responses is not None:
            model = verify_model_review(model_responses[index], row["checks"])
        elif reviewer is not None and not stopped:
            model_calls += 1
            try:
                raw = reviewer(review_messages(row["summary"]))
            except Exception as exc:
                from reasoning.llm_adapter import ProviderFailure
                # Do not expose provider error bodies, credentials, or model content.
                model = {"status": "PROVIDER_ERROR", "claims": []}
                if isinstance(exc, ProviderFailure):
                    model["error_code"] = exc.code
                stopped = True
            else:
                model = verify_model_review(raw, row["checks"])
                if model["status"] != "REVIEWED":
                    stopped = True
        else:
            model = {"status": "NOT_REQUESTED", "claims": []}
        for claim in model["claims"]:
            claim_counts[claim["decision"]] += 1
        row["model_review"] = model
    from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
    context = OfflineEvaluationRun(EvaluationSnapshot(profile)).describe()
    complete = all(row["model_review"]["status"] == "REVIEWED" for row in observations)
    return {
        "version": 1,
        "status": ("PASSIVE_REVIEW_COMPLETE" if complete or
                   (reviewer is None and model_responses is None)
                   else "PASSIVE_REVIEW_MODEL_INCOMPLETE"),
        "scope": "OPERATOR_SUPPLIED_RESPONSE_METADATA",
        "target_id": profile.target_id,
        "context_digest": context["context_digest"],
        "passive_rule_version": PASSIVE_VERSION,
        "observations": observations,
        "observation_counts": counts,
        "model_claim_counts": claim_counts,
        "model_source": ("CONFIGURED_PROVIDER" if reviewer is not None else
                         "SUPPLIED_RESPONSES" if model_responses is not None else "NONE"),
        "model_calls_attempted": model_calls,
        "target_http_requests": 0,
        "execution_authorized": False,
        "capture_authenticity_verified": False,
        "confirmed_findings": 0,
        "limitations": [
            "Operator-supplied metadata is not proof of capture authenticity.",
            "Passive observations do not establish exploitability or comprehensive coverage.",
            "Model claims are independently compared; no target request is generated or executed.",
        ],
    }

# --- Merged from sentinelgate/capture_loop.py ---
import hashlib
import json

from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
from gate.handlers import PASSIVE_VERSION, list_passive_checks
from reasoning.llm_adapter import _load_model_json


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
