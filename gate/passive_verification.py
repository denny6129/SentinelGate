"""Offline checks of supplied response metadata; no execution authority."""

from dataclasses import dataclass
import re
from types import MappingProxyType

PASSIVE_VERSION = 1
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True)
class ResponseObservation:
    target_id: str
    evidence_id: str
    status_code: int
    headers: tuple[tuple[str, str], ...]

    def __post_init__(self):
        for identifier in (self.target_id, self.evidence_id):
            if (type(identifier) is not str or not identifier.strip()
                    or len(identifier) > 256 or not identifier.isprintable()):
                raise ValueError("Invalid observation identifier")
        if type(self.status_code) is not int or not 100 <= self.status_code <= 599:
            raise ValueError("Invalid observation status")
        if type(self.headers) is not tuple or len(self.headers) > 128:
            raise ValueError("Invalid observation headers")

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


def _nosniff(observation):
    if not 200 <= observation.status_code < 300:
        return "not_applicable", "NOT_SUCCESSFUL_RESPONSE"

    types = observation.values("content-type")
    if len(types) != 1 or not types[0].strip():
        return "inconclusive", "CONTENT_TYPE_UNCLEAR"
    if types[0].split(";", 1)[0].strip().lower() != "text/html":
        return "not_applicable", "NOT_HTML_RESPONSE"

    values = observation.values("x-content-type-options")
    if not values:
        return "observed", "NOSNIFF_HEADER_MISSING"
    if len(values) != 1 or "," in values[0]:
        return "inconclusive", "NOSNIFF_HEADER_AMBIGUOUS"
    if values[0].strip().lower() != "nosniff":
        return "observed", "NOSNIFF_HEADER_UNEXPECTED"
    return "not_observed", "NOSNIFF_HEADER_PRESENT"


_CHECKS = MappingProxyType({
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
    descriptor, evaluate = _CHECKS[check_id]
    outcome, reason = evaluate(observation)
    return PassiveResult(check_id, descriptor.weakness_id, observation.target_id,
                         observation.evidence_id, outcome, reason)
