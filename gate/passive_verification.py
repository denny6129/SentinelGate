"""Offline checks of supplied response metadata; no execution authority."""

from dataclasses import dataclass
import re
from types import MappingProxyType

from contracts.schemas import (
    EvidenceRecord, PASSIVE_HEADER_TOKENS,
    normalize_response_header_metadata, summarize_passive_header,
)

PASSIVE_VERSION = 3
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True)
class ResponseObservation:
    target_id: str
    evidence_id: str
    status_code: int
    headers: tuple[tuple[str, str], ...]
    headers_complete: bool = False

    def __post_init__(self):
        for identifier in (self.target_id, self.evidence_id):
            if (type(identifier) is not str or not identifier.strip()
                    or len(identifier) > 256 or not identifier.isprintable()):
                raise ValueError("Invalid observation identifier")
        if type(self.status_code) is not int or not 100 <= self.status_code <= 599:
            raise ValueError("Invalid observation status")
        if type(self.headers) is not tuple or len(self.headers) > 128:
            raise ValueError("Invalid observation headers")

        if type(self.headers_complete) is not bool:
            raise ValueError("Invalid header completeness")

        total = 0
        normalized = []
        for pair in self.headers:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError("Invalid observation header")
            name, value = pair
            if (type(name) is not str or len(name) > 128
                    or not _HEADER_NAME.fullmatch(name)
                    or type(value) is not str or len(value) > 8192
                    or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value)):
                raise ValueError("Invalid observation header")
            try:
                total += len(name.encode("ascii")) + len(value.encode("utf-8"))
            except UnicodeError:
                raise ValueError("Invalid observation header") from None
            if total > 65536:
                raise ValueError("Observation headers exceed limit")
            normalized.append((name.lower(), value))
        object.__setattr__(self, "headers", tuple(normalized))

    def values(self, name):
        return tuple(value for key, value in self.headers if key == name.lower())


@dataclass(frozen=True)
class PassiveCheck:
    check_id: str
    weakness_id: str
    title: str


@dataclass(frozen=True)
class PassiveResult:
    check_id: str
    weakness_id: str
    target_id: str
    evidence_id: str
    outcome: str
    reason: str
    version: int = PASSIVE_VERSION


def _html_applicability(status, fields):
    if not 200 <= status < 300:
        return "not_applicable", "NOT_SUCCESSFUL_RESPONSE"
    if status in (204, 205):
        return "not_applicable", "NO_RESPONSE_CONTENT"
    if status == 206:
        return "inconclusive", "PARTIAL_RESPONSE"
    if fields is None:
        return "inconclusive", "HEADERS_INCOMPLETE"

    types = fields["content-type"]
    if (len(types) != 1 or types[0]["shape"] != "single"
            or types[0]["token"] not in {"text/html", "other_media_type"}):
        return "inconclusive", "CONTENT_TYPE_UNCLEAR"
    if types[0]["token"] != "text/html":
        return "not_applicable", "NOT_HTML_RESPONSE"
    return None


def _ambiguous(entries):
    return len(entries) != 1 or entries[0]["shape"] == "comma_separated"


def _protection_header(fields, name, prefix, invalid_reason):
    entries = fields[name]
    if not entries:
        return "observed", prefix + "_MISSING"
    if _ambiguous(entries):
        return "inconclusive", prefix + "_AMBIGUOUS"
    if entries[0]["token"] is None:
        return "observed", invalid_reason
    return "not_observed", prefix + "_PRESENT"


def _nosniff(fields):
    return _protection_header(fields, "x-content-type-options",
                              "NOSNIFF_HEADER", "NOSNIFF_HEADER_UNEXPECTED")


def _csp(fields):
    entries = fields["content-security-policy"]
    if not entries:
        return "observed", "CSP_HEADER_MISSING"
    if _ambiguous(entries):
        return "inconclusive", "CSP_HEADER_AMBIGUOUS"
    if entries[0]["shape"] == "empty":
        return "observed", "CSP_HEADER_EMPTY"
    return "not_observed", "CSP_HEADER_PRESENT"


def _frame_protection(fields):
    # Effective framing rules require CSP directive analysis.
    if fields["content-security-policy"]:
        return "inconclusive", "FRAME_CSP_REQUIRES_ANALYSIS"
    return _protection_header(fields, "x-frame-options",
                              "FRAME_HEADER", "FRAME_HEADER_UNSUPPORTED")


def _referrer_policy(fields):
    entries = fields["referrer-policy"]
    if not entries:
        return "inconclusive", "REFERRER_POLICY_UNSPECIFIED"
    if _ambiguous(entries):
        return "inconclusive", "REFERRER_POLICY_AMBIGUOUS"
    token = entries[0]["token"]
    if token == "unsafe-url":
        return "observed", "REFERRER_UNSAFE_URL"
    if token is not None:
        return "not_observed", "REFERRER_UNSAFE_URL_NOT_DECLARED"
    return "inconclusive", "REFERRER_POLICY_UNRECOGNIZED"


_CHECKS = MappingProxyType({
    "html_csp": (
        PassiveCheck("html_csp", "security_misconfiguration", "HTML CSP header presence"),
        _csp,
    ),
    "html_frame_protection": (
        PassiveCheck("html_frame_protection", "clickjacking", "HTML framing header protection"),
        _frame_protection,
    ),
    "html_referrer_policy": (
        PassiveCheck("html_referrer_policy", "information_disclosure", "HTML explicit unsafe-url policy"),
        _referrer_policy,
    ),
    "html_nosniff": (
        PassiveCheck("html_nosniff", "security_misconfiguration", "HTML nosniff header"),
        _nosniff,
    ),
})


def list_passive_checks():
    return tuple(item[0] for _, item in sorted(_CHECKS.items()))


def evaluate_passive_check(check_id, observation):
    if type(check_id) is not str or check_id not in _CHECKS:
        raise ValueError("Unknown passive check")
    if type(observation) is not ResponseObservation:
        raise ValueError("Invalid response observation")
    fields = None
    if observation.headers_complete:
        fields = {
            name: [summarize_passive_header(name, value)
                   for value in observation.values(name)]
            for name in PASSIVE_HEADER_TOKENS
        }
    return _evaluate_summary(check_id, observation, fields)


def _evaluate_summary(check_id, observation, fields, *, head=False):
    descriptor, evaluate = _CHECKS[check_id]
    excluded = (("not_applicable", "HEAD_RESPONSE") if head else
                _html_applicability(observation.status_code, fields))
    outcome, reason = excluded or evaluate(fields)
    return PassiveResult(check_id, descriptor.weakness_id, observation.target_id,
                         observation.evidence_id, outcome, reason)


def evaluate_evidence_passively(record):
    """Derive descriptive results from stored summaries, not execution grants."""
    if type(record) is not EvidenceRecord:
        raise ValueError("Invalid evidence record")
    try:
        # Validate identity and status without pretending raw headers were captured.
        observation = ResponseObservation(record.target_id, record.evidence_id,
                                          record.status_code, ())
    except ValueError:
        return ()

    metadata = normalize_response_header_metadata(record.response_header_metadata)
    fields = (metadata["fields"] if metadata and
              metadata["complete_for_selected_headers"] else None)

    return tuple(_evaluate_summary(check.check_id, observation, fields,
                                   head=record.http_method == "HEAD")
                 for check in list_passive_checks())
