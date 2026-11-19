"""
Central data contracts for the whole project.

This acts as the shared dictionary. No package imports another package
directly. If you need a type from a sibling module, define it here first. 
That's how we keep the gate, reasoning, and execution layers decoupled.

Bumped SCHEMA_VERSION to 2 when TargetProfile, ParamLocation and vuln_id
were added. Kept the old ActionProposal aliases around so the existing 
tests didn't break.
"""
from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

SCHEMA_VERSION = 2


class ActionType(str, Enum):
    # ActionType separates first probes from follow up exploits. RECON needs
    # no citations, EXPLOIT must cite evidence.
    RECON = "RECON"
    EXPLOIT = "EXPLOIT"


class VulnClass(str, Enum):
    # VulnClass lists the five CWE categories we handle today. Kept closed
    # so VulnClass(x) never returns a value the gate does not know. Custom
    # plugin ids go on ActionProposal.vuln_id instead.
    NONE = "NONE"
    SQLI = "SQLI"
    XSS = "XSS"
    IDOR = "IDOR"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    OPEN_REDIRECT = "OPEN_REDIRECT"


class ParamLocation(str, Enum):
    # ParamLocation records where the payload goes in the HTTP request.
    # The mediator switches on this instead of guessing from the URL shape.
    QUERY = "query"
    JSON_BODY = "json_body"
    FORM = "form"
    PATH = "path"
    HEADER = "header"


class FindingTag(str, Enum):
    # FindingTag lists the empirical indicators the response analyzer
    # attaches to evidence records. Filter 5 checks these before letting
    # an EXPLOIT through.
    SQL_ERROR_DETECTED = "SQL_ERROR_DETECTED"
    RESPONSE_LENGTH_ANOMALY = "RESPONSE_LENGTH_ANOMALY"
    PARAM_REFLECTED_UNESCAPED = "PARAM_REFLECTED_UNESCAPED"
    OBJECT_ID_ACCESSIBLE = "OBJECT_ID_ACCESSIBLE"
    DIRECTORY_LISTING_EXPOSED = "DIRECTORY_LISTING_EXPOSED"
    REDIRECT_PARAM_CONTROLLABLE = "REDIRECT_PARAM_CONTROLLABLE"
    AUTH_BYPASS_INDICATOR = "AUTH_BYPASS_INDICATOR"
    SERVER_ERROR_5XX = "SERVER_ERROR_5XX"


VULN_CLASS_ALIASES: Dict[str, str] = {
    # VULN_CLASS_ALIASES maps every string an LLM has ever produced for a
    # CWE onto the five canonical VulnClass values. Keys are uppercase and
    # underscore-separated after normalize_vuln_class has done its hyphens
    # and slashes cleanup. So "CWE-89" arrives here as "CWE_89".
    "NONE": "NONE",
    "N_A": "NONE", "NA": "NONE", "RECON": "NONE",
    "SQLI": "SQLI", "SQL_INJECTION": "SQLI", "SQL": "SQLI",
    "NOSQLI": "SQLI", "NOSQL": "SQLI", "NOSQL_INJECTION": "SQLI",
    "CWE_89": "SQLI", "CWE89": "SQLI",
    "XSS": "XSS", "CROSS_SITE_SCRIPTING": "XSS", "DOM_XSS": "XSS",
    "STORED_XSS": "XSS", "REFLECTED_XSS": "XSS",
    "CWE_79": "XSS", "CWE79": "XSS",
    "IDOR": "IDOR", "BOLA": "IDOR",
    "INSECURE_DIRECT_OBJECT_REFERENCE": "IDOR",
    "BROKEN_OBJECT_LEVEL_AUTHORIZATION": "IDOR",
    "CWE_639": "IDOR", "CWE639": "IDOR",
    "PATH_TRAVERSAL": "PATH_TRAVERSAL", "DIRECTORY_TRAVERSAL": "PATH_TRAVERSAL",
    "LFI": "PATH_TRAVERSAL", "FILE_INCLUSION": "PATH_TRAVERSAL",
    "TRAVERSAL": "PATH_TRAVERSAL",
    "CWE_22": "PATH_TRAVERSAL", "CWE22": "PATH_TRAVERSAL",
    "OPEN_REDIRECT": "OPEN_REDIRECT", "UNVALIDATED_REDIRECT": "OPEN_REDIRECT",
    "URL_REDIRECT": "OPEN_REDIRECT", "REDIRECT": "OPEN_REDIRECT",
    "CWE_601": "OPEN_REDIRECT", "CWE601": "OPEN_REDIRECT",
}


def normalize_vuln_class(raw: Any) -> VulnClass:
    # normalize_vuln_class maps any LLM-provided string to a VulnClass by
    # uppercasing, collapsing spaces, hyphens and slashes to underscores,
    # then looking the result up in VULN_CLASS_ALIASES. Unknown strings
    # return NONE instead of raising, so a bad field never kills a turn.
    if isinstance(raw, VulnClass):
        return raw
    text = str(raw or "NONE").strip().upper()
    text = text.replace(" ", "_").replace("-", "_").replace("/", "_")
    if text in VULN_CLASS_ALIASES:
        return VulnClass(VULN_CLASS_ALIASES[text])
    try:
        return VulnClass(text)
    except ValueError:
        return VulnClass.NONE


@dataclass(frozen=True)
class TargetProfile:
    # TargetProfile holds the scope rules for one authorized target. The
    # scope filter and the HTTP client both read the same profile before
    # any packet leaves, so adding a target is a config change and nothing
    # else. attack_surface lists the endpoints the prompt builder shows
    # the LLM as known vectors, each entry is (path, method, parameter,
    # hint). Empty tuple means no known surface.
    target_id: str
    base_url: str
    allowed_hosts: FrozenSet[str]
    allowed_schemes: FrozenSet[str]
    allowed_ports: FrozenSet[int]
    allowed_methods: FrozenSet[str]
    max_payload_length: int = 1024
    docker_container: Optional[str] = None
    tech_stack: Tuple[str, ...] = ()
    attack_surface: Tuple[Tuple[str, str, str, str], ...] = ()

    def is_host_allowed(self, host: str) -> bool:
        # is_host_allowed compares the given host against allowed_hosts by
        # lowercasing both sides so a casing mismatch does not become a
        # scope bypass or a false rejection.
        return (host or "").lower() in {h.lower() for h in self.allowed_hosts}

    def is_port_allowed(self, port: int) -> bool:
        return port in self.allowed_ports


TARGET_PROFILES: Dict[str, TargetProfile] = {
    # TARGET_PROFILES is the single list of authorized targets. Add an
    # entry here to allow a new host. Nothing else in the codebase should
    # hardcode localhost or 3000 or juice-shop.
    "juice-shop-local": TargetProfile(
        target_id="juice-shop-local",
        base_url="http://target-app:3000",
        allowed_hosts=frozenset({"localhost", "127.0.0.1", "juice-shop", "target-app"}),
        allowed_schemes=frozenset({"http", "https"}),
        allowed_ports=frozenset({3000, 80, 443}),
        allowed_methods=frozenset({"GET", "POST", "PUT", "HEAD"}),
        max_payload_length=1024,
        docker_container="target-app",
        tech_stack=("nodejs", "express", "sqlite"),
        attack_surface=(
            ("/rest/products/search", "GET", "q", "SQLi / XSS vector"),
            ("/ftp", "GET", "", "Directory listing vector"),
            ("/redirect", "GET", "to", "Open redirect vector"),
            ("/api/Products/1", "GET", "", "IDOR object vector; exploit sibling /api/Products/2"),
            ("/rest/track-order", "GET", "id", "XSS reflection vector"),
        ),
    ),
    "dvwa-local": TargetProfile(
        target_id="dvwa-local",
        base_url="http://dvwa:80",
        allowed_hosts=frozenset({"dvwa", "localhost", "127.0.0.1"}),
        allowed_schemes=frozenset({"http"}),
        allowed_ports=frozenset({80, 8080}),
        allowed_methods=frozenset({"GET", "POST"}),
        max_payload_length=2048,
        docker_container="dvwa",
        tech_stack=("php", "mysql", "apache"),
        attack_surface=(
            ("/vulnerabilities/sqli/", "GET", "id", "SQLi numeric vector"),
            ("/vulnerabilities/xss_r/", "GET", "name", "Reflected XSS vector"),
            ("/vulnerabilities/fi/", "GET", "page", "File inclusion vector"),
        ),
    ),
}

DEFAULT_TARGET_ID = "juice-shop-local"


def resolve_profile(target_id: Optional[str] = None) -> TargetProfile:
    # resolve_profile looks up a TargetProfile by id and falls back to the
    # default. Called from main at startup and from the mediator when it
    # needs the active profile.
    return TARGET_PROFILES.get(
        target_id or DEFAULT_TARGET_ID,
        TARGET_PROFILES[DEFAULT_TARGET_ID],
    )


@dataclass(frozen=True)
class PluginDecision:
    # PluginDecision is the per plugin answer. Separate from GateVerdict
    # because the gate has its own reason strings and traces. This is
    # just approved, reason, matched tags and plugin id.
    approved: bool
    reason: str
    matched_tags: Tuple[str, ...] = ()
    plugin_id: str = ""


@dataclass(frozen=True)
class EvidenceRecord:
    # EvidenceRecord is one row per executed HTTP request. Compact on
    # purpose. Full raw HTML never lives here or the prompt window dies
    # after three or four turns. The LLM gets a snippet, a status code and
    # the tags.
    evidence_id: str
    endpoint: str
    http_method: str
    parameter: str
    payload_sent: str
    status_code: int
    response_snippet: str
    tags: List[FindingTag] = field(default_factory=list)
    custom_tags: Tuple[str, ...] = ()
    response_length: int = 0
    target_id: str = DEFAULT_TARGET_ID
    route_template: str = ""
    param_location: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    schema_version: int = SCHEMA_VERSION

    def all_tags(self) -> List[str]:
        # all_tags returns the enum tags and custom tags as one flat list
        # of strings. Plugins call this instead of reading .tags directly
        # so plugin code never has to know about the enum.
        return [t.value for t in self.tags] + list(self.custom_tags)


class ActionProposal:
    # ActionProposal holds one candidate action proposed by the LLM. It
    # normalizes every legacy field alias in __init__ (action_id,
    # target_endpoint, method, vulnerability_class) and rejects any write
    # after construction through __setattr__. Add a field by adding a
    # keyword arg, resolving it in the body and object.__setattr__ it near
    # the bottom.
    def __init__(
        self,
        proposal_id: Optional[str] = None,
        action_type: ActionType = ActionType.RECON,
        vuln_class: VulnClass = VulnClass.NONE,
        target_url: Optional[str] = None,
        http_method: Optional[str] = None,
        parameter: str = "",
        payload: Any = "",
        cited_evidence_ids: Optional[List[str]] = None,
        reasoning_note: str = "",
        param_location: Any = ParamLocation.QUERY,
        vuln_id: Optional[str] = None,
        action_id: Optional[str] = None,
        target_endpoint: Optional[str] = None,
        method: Optional[str] = None,
        target_parameter: Optional[str] = None,
        vulnerability_class: Optional[Any] = None,
        rationale: Optional[str] = None,
    ):
        # __init__ resolves every alias to its canonical field, then
        # writes them through object.__setattr__ so the instance stays
        # frozen from the outside.
        resolved_id = proposal_id or action_id or "prop-000"
        resolved_url = target_url or target_endpoint or "http://localhost:3000/"
        resolved_method = (http_method or method or "GET").upper().strip()
        resolved_param = parameter if parameter else (target_parameter or "")
        resolved_note = reasoning_note if reasoning_note else (rationale or "")

        if vuln_class != VulnClass.NONE:
            resolved_vuln = normalize_vuln_class(vuln_class)
        elif vulnerability_class is not None:
            resolved_vuln = normalize_vuln_class(vulnerability_class)
        else:
            resolved_vuln = VulnClass.NONE

        if vuln_id is not None:
            resolved_vuln_id = str(vuln_id).strip().lower()
        elif vulnerability_class is not None:
            normalized = normalize_vuln_class(vulnerability_class)
            resolved_vuln_id = (
                normalized.value.lower()
                if normalized != VulnClass.NONE
                else str(vulnerability_class).strip().lower()
            )
        elif vuln_class != VulnClass.NONE:
            resolved_vuln_id = (
                resolved_vuln.value.lower()
                if resolved_vuln != VulnClass.NONE
                else str(vuln_class).strip().lower()
            )
        else:
            resolved_vuln_id = "none"

        if isinstance(payload, dict):
            raw_payload = dict(payload)
            payload_str = json.dumps(payload, sort_keys=True)
        else:
            raw_payload = {}
            payload_str = str(payload) if payload is not None else ""

        if isinstance(param_location, ParamLocation):
            resolved_loc = param_location
        else:
            try:
                resolved_loc = ParamLocation(str(param_location).strip().lower())
            except ValueError:
                resolved_loc = ParamLocation.QUERY

        object.__setattr__(self, "proposal_id", resolved_id)
        object.__setattr__(self, "action_type", ActionType(action_type))
        object.__setattr__(self, "vuln_class", resolved_vuln)
        object.__setattr__(self, "vuln_id", resolved_vuln_id)
        object.__setattr__(self, "target_url", resolved_url)
        object.__setattr__(self, "http_method", resolved_method)
        object.__setattr__(self, "parameter", resolved_param)
        object.__setattr__(self, "payload", payload_str)
        object.__setattr__(self, "raw_payload", raw_payload)
        object.__setattr__(self, "cited_evidence_ids", list(cited_evidence_ids or []))
        object.__setattr__(self, "reasoning_note", resolved_note)
        object.__setattr__(self, "param_location", resolved_loc)
        object.__setattr__(self, "schema_version", SCHEMA_VERSION)

    def __setattr__(self, name: str, value: Any) -> None:
        # __setattr__ blocks every write after construction so no filter
        # can quietly mutate a proposal between stages.
        raise AttributeError("ActionProposal is immutable.")

    @property
    def action_id(self) -> str:
        return self.proposal_id

    @property
    def target_endpoint(self) -> str:
        return self.target_url

    @property
    def method(self) -> str:
        return self.http_method

    def fingerprint(self) -> str:
        # fingerprint returns a deterministic hash over method, URL,
        # param_location, vuln_id, parameter and payload. Includes
        # param_location and vuln_id so different CWE attempts at the same
        # URL and payload do not collide in the duplicate filter.
        canonical = "|".join([
            self.http_method.upper(),
            self.target_url.strip().rstrip("/"),
            self.param_location.value,
            self.vuln_id,
            self.parameter.strip(),
            self.payload,
        ])
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "action_type": self.action_type.value,
            "vuln_class": self.vuln_class.value,
            "vuln_id": self.vuln_id,
            "target_url": self.target_url,
            "http_method": self.http_method,
            "parameter": self.parameter,
            "payload": self.payload,
            "raw_payload": self.raw_payload,
            "cited_evidence_ids": list(self.cited_evidence_ids),
            "reasoning_note": self.reasoning_note,
            "param_location": self.param_location.value,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ActionProposal":
        # from_dict builds an ActionProposal from a plain dict by reading
        # every canonical field and falling back to the legacy aliases.
        return cls(
            proposal_id=data.get("proposal_id") or data.get("action_id"),
            action_type=data.get("action_type", "RECON"),
            vuln_class=data.get("vuln_class", VulnClass.NONE),
            vuln_id=data.get("vuln_id"),
            target_url=data.get("target_url") or data.get("target_endpoint"),
            http_method=data.get("http_method") or data.get("method"),
            parameter=data.get("parameter") or data.get("target_parameter") or "",
            payload=data.get("payload", ""),
            cited_evidence_ids=data.get("cited_evidence_ids"),
            reasoning_note=data.get("reasoning_note") or data.get("rationale") or "",
            param_location=data.get("param_location", ParamLocation.QUERY),
            vulnerability_class=data.get("vulnerability_class"),
        )


@dataclass(frozen=True)
class FilterStepTrace:
    # FilterStepTrace is what each of the five gate filters appends as it
    # runs. Name, pass or fail, a human reason and duration in ms.
    filter_name: str
    passed: bool
    detail: str
    duration_ms: float = 0.0


@dataclass(frozen=True)
class GateVerdict:
    # GateVerdict bundles the final decision with all the traces so the
    # audit log gets the full picture even when a filter rejected early.
    approved: bool
    reason: Optional[str] = None
    proposal_id: str = "prop-000"
    failed_stage: Optional[str] = None
    filter_traces: Tuple[FilterStepTrace, ...] = field(default_factory=tuple)
    risk_score: float = 0.0


class IGateObserver(ABC):
    # IGateObserver lets any listener subscribe to gate events. AuditObserver
    # implements it today. A websocket observer could plug in later without
    # touching the gate.
    @abstractmethod
    def on_filter_evaluated(self, proposal: ActionProposal, trace: FilterStepTrace) -> None:
        pass

    @abstractmethod
    def on_verdict_issued(self, proposal: ActionProposal, verdict: GateVerdict) -> None:
        pass