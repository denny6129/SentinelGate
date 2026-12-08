"""Independent review of operator-supplied HTTP metadata, without target traffic."""

import hashlib
import json
from dataclasses import asdict

from contracts.schemas import (
    PASSIVE_HEADER_TOKENS, TargetProfile, summarize_passive_header,
)
from gate.passive_verification import (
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
