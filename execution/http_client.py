"""Profile-scoped HTTP execution with independent, pluggable response tag extractors."""
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse, urlsplit, urljoin

import requests

from contracts.schemas import FindingTag, ParamLocation, TargetProfile, resolve_profile


class TagExtractor(ABC):
    name: str = ""
    applies_to_tech_stacks: tuple = ()

    # Most extractors work on any stack; specialized ones can opt into particular technologies.
    def matches_profile(self, profile: TargetProfile) -> bool:
        if not self.applies_to_tech_stacks:
            return True
        return bool(set(profile.tech_stack) & set(self.applies_to_tech_stacks))

    @abstractmethod
    def extract(
        self,
        status_code: int,
        body: str,
        headers: Dict[str, str],
        endpoint: str,
        payload_values: List[str],
        response_length: int,
    ) -> List[FindingTag]:
        pass


# Error strings vary across database drivers.
# Keep the matching logic in an extractor so it can evolve without changing how requests are sent.
class SqlErrorTagExtractor(TagExtractor):
    name = "sql_error"

    _PATTERNS = re.compile(
        r"(SQLITE_ERROR|SQLite3::|syntax error|mysql_fetch|You have an error in your SQL syntax"
        r"|ORA-\d{5}|PostgreSQL.*ERROR|PSQLException|unterminated quoted string"
        r"|Driver.*SQL[\-\_\ ]*Server|Unclosed quotation mark|SequelizeDatabaseError"
        r"|unrecognized token|incomplete input|MongoError|SQLGrammarException)",
        re.IGNORECASE,
    )

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        # One clear signature is enough to flag the response for further reasoning, not to claim a confirmed exploit.
        if self._PATTERNS.search(body or ""):
            return [FindingTag.SQL_ERROR_DETECTED]
        return []


class ResponseLengthAnomalyExtractor(TagExtractor):
    name = "response_length_anomaly"

    # This heuristic is intentionally coarse; it should be treated as a lead, not a vulnerability verdict.
    _SQL_TOKENS = ("'", "OR ", "UNION", "--", "1=1")

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        # Without a successful and reasonably large response there is no useful length signal here.
        if status_code != 200 or response_length <= 2500:
            return []
        for val in payload_values:
            if any(tok in val.upper() for tok in self._SQL_TOKENS):
                return [FindingTag.RESPONSE_LENGTH_ANOMALY]
        return []


class ReflectionTagExtractor(TagExtractor):
    name = "reflection"

    # Route hints supplement literal reflection checks for the local demo target.
    _SINK_PATHS = ("/track-order", "/search", "/feedback", "/profile")

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        path_lower = urlparse(endpoint).path.lower()
        for val in payload_values:
            if not val:
                continue
            # A raw echo of markup is interesting; the tag still needs to be interpreted alongside the route and response.
            has_special = any(ch in val for ch in ("<", ">", '"', "'"))
            if has_special and val in (body or ""):
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
            if any(ch in val for ch in ("<", ">")) and any(s in path_lower for s in self._SINK_PATHS):
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
            if "/track-order" in path_lower and len(val.strip()) > 0:
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
        return []


# Failed object requests are not a useful baseline for IDOR analysis.
class ObjectIdTagExtractor(TagExtractor):
    name = "object_id"

    _PATH_PATTERN = re.compile(r"/[a-z0-9_-]+/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{13,28})(?:/|$)")
    _QUERY_PATTERN = re.compile(
        r"[?&](?:id|user_id|basket_id|order_id|account_id|product_id)=\w+",
        re.IGNORECASE,
    )

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        if status_code != 200:
            return []
        path_lower = urlparse(endpoint).path.lower()
        if self._PATH_PATTERN.search(path_lower) or self._QUERY_PATTERN.search(endpoint.lower()):
            return [FindingTag.OBJECT_ID_ACCESSIBLE]
        return []


# Keep file exposure detection isolated: different target stacks can provide their own extractor later.
class DirectoryListingTagExtractor(TagExtractor):
    name = "directory_listing"

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        if status_code != 200:
            return []
        path_lower = urlparse(endpoint).path.lower()
        # Look for directory index markers as well as a few file names used by the lab.
        body_lower = (body or "").lower()
        if (
            path_lower.startswith("/ftp")
            or "index of /" in body_lower
            or ".md" in body_lower
            or ".bak" in body_lower
        ):
            return [FindingTag.DIRECTORY_LISTING_EXPOSED]
        return []


class RedirectTagExtractor(TagExtractor):
    name = "redirect"

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        path_lower = urlparse(endpoint).path.lower()
        # Do not resolve Location here. We only record an indicator; redirect following remains disabled in execution.
        location = (headers or {}).get("Location", "") or (headers or {}).get("location", "")
        if (
            status_code in {301, 302, 303, 307, 308}
            or "redirect" in path_lower
            or bool(location)
        ):
            return [FindingTag.REDIRECT_PARAM_CONTROLLABLE]
        return []


class FindingTagExtractorRegistry:
    def __init__(self):
        self._extractors: List[TagExtractor] = []

    # Registration order controls output order, which helps keep test output stable.
    def register(self, extractor: TagExtractor) -> "FindingTagExtractorRegistry":
        self._extractors.append(extractor)
        return self

    def extract_all(
        self,
        profile: TargetProfile,
        status_code: int,
        body: str,
        headers: Dict[str, str],
        endpoint: str,
        payload_values: List[str],
        response_length: int,
    ) -> List[FindingTag]:
        tags: List[FindingTag] = []
        seen = set()
        # Skip technology-specific logic when the active profile does not match.
        for ex in self._extractors:
            if not ex.matches_profile(profile):
                continue
            for tag in ex.extract(status_code, body, headers, endpoint, payload_values, response_length):
                # Different extractors can notice the same issue. Keep one copy of each tag.
                if tag not in seen:
                    seen.add(tag)
                    tags.append(tag)
        return tags


# Small detectors are easier to extend than one large response parser.
# The client gets its own registry, and tests can add extractors without changing the HTTP request logic.
def _default_registry() -> FindingTagExtractorRegistry:
    registry = FindingTagExtractorRegistry()
    registry.register(SqlErrorTagExtractor())
    registry.register(ResponseLengthAnomalyExtractor())
    registry.register(ReflectionTagExtractor())
    registry.register(ObjectIdTagExtractor())
    registry.register(DirectoryListingTagExtractor())
    registry.register(RedirectTagExtractor())
    return registry


class HTTPClient:
    """Dispatch approved requests while enforcing the active scope again at the socket boundary."""

    def __init__(
        self,
        target_base_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        session: Optional[requests.Session] = None,
        profile: Optional[TargetProfile] = None,
    ) -> None:
        # A caller may select the profile explicitly; otherwise use the active application configuration.
        self.profile = profile or resolve_profile()
        self.target_base_url = (target_base_url or self.profile.base_url).rstrip("/")
        # Fail during construction rather than discovering a bad base URL on the first outbound call.
        if not self.profile.is_url_allowed(self.target_base_url):
            raise ValueError("Executor base URL is not authorized by the active target profile")

        self.timeout_seconds = timeout_seconds
        self._session = session if session is not None else requests.Session()
        # A custom session is useful for tests, so only change proxy handling on sessions we create ourselves.
        if session is None:
            # Environment proxy settings could send lab traffic somewhere else.
            self._session.trust_env = False
        self._session.headers.update({"User-Agent": "SentinelGate-Executor/1.0"})
        self._extractor_registry = _default_registry()

    def resolve_url(self, endpoint: str) -> str:
        """Only return URLs explicitly covered by the profile, including after a local Docker rewrite."""
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError("Out-of-scope: missing request endpoint")
        raw = endpoint.strip()
        # Reject protocol-relative and backslash forms before joining a relative endpoint to the target base.
        if raw.startswith("//") or "\\" in raw:
            raise ValueError("Out-of-scope: ambiguous request URL")

        parts = urlsplit(raw)
        if parts.scheme or parts.netloc:
            url = raw
        else:
            url = urljoin(self.target_base_url + "/", raw.lstrip("/"))

        # Validate the resolved absolute URL; the endpoint is not trusted just because a gate preceded this call.
        if not self.profile.is_url_allowed(url):
            raise ValueError(f"Out-of-scope request URL: {url!r}")

        # Localhost is valid from the developer machine; inside the container the alias is target-app.
        target = urlsplit(url)
        base = urlsplit(self.target_base_url)
        # Juice Shop is reachable by different names inside and outside Docker.
        # Only rewrite the two loopback aliases for the local lab profile; a custom website should never be remapped silently.
        # The final URL is checked again below.
        if (
            self.profile.target_id == "juice-shop-local"
            and target.hostname in {"localhost", "127.0.0.1"}
            and base.hostname == "target-app"
            and target.scheme == base.scheme
            and target.port == base.port
        ):
            path = target.path or "/"
            url = self.target_base_url + path + (f"?{target.query}" if target.query else "")

        # Revalidate after the local rewrite; aliases do not bypass the configured origin policy.
        if not self.profile.is_url_allowed(url):
            raise ValueError("Out-of-scope final URL rejected by executor")
        return url

    @staticmethod
    def _normalize_payload(payload: Union[Dict[str, Any], str, None], parameter: str = "", endpoint: str = "") -> Dict[str, Any]:
        if isinstance(payload, dict):
            return dict(payload)
        if isinstance(payload, str) and parameter.strip() and payload:
            return {parameter.strip(): payload}
        return {}

    @classmethod
    def extract_finding_tags(
        cls,
        endpoint: str,
        status_code: int,
        response_body: str,
        payload_values: List[str],
        headers: Optional[Dict[str, str]] = None,
        response_length: int = 0,
    ) -> List[FindingTag]:
        """Expose standalone tag extraction for tests and API previews."""
        body = response_body or ""
        return _default_registry().extract_all(
            profile=resolve_profile(), status_code=status_code, body=body[:4000],
            headers=headers or {}, endpoint=endpoint, payload_values=payload_values,
            response_length=response_length or len(body),
        )

    def send_request(
        self,
        endpoint: str,
        method: str = "GET",
        payload: Union[Dict[str, Any], str, None] = None,
        parameter: str = "",
        param_location: Any = ParamLocation.QUERY,
    ) -> Dict[str, Any]:
        url = self.resolve_url(endpoint)
        # The mediator passes the method from the proposal, but execution rechecks its allowlist independently.
        upper_method = str(method).strip().upper()
        if upper_method not in {"GET", "HEAD", "POST", "PUT"} or upper_method not in self.profile.allowed_methods:
            raise ValueError(f"HTTP method {upper_method!r} is not authorized for this target")

        # Unknown locations must fail closed rather than turning a header or body into a query string.
        if isinstance(param_location, ParamLocation):
            loc = param_location
        else:
            try:
                loc = ParamLocation(str(param_location).strip().lower())
            except ValueError as exc:
                raise ValueError(f"Unsupported payload location {param_location!r}") from exc

        payload_dict = self._normalize_payload(payload, parameter=parameter)
        # A missing parameter name is not something the executor should invent.
        if isinstance(payload, str) and payload and not parameter and loc != ParamLocation.PATH:
            raise ValueError("Payload parameter missing; refusing to guess a query key")
        if loc == ParamLocation.PATH and payload_dict:
            raise ValueError("Path payload must already be part of the approved URL")

        # Bound the request body using the active profile, including when the caller bypasses the normal reasoning loop.
        encoded_size = len(str(payload_dict).encode("utf-8"))
        if encoded_size > self.profile.max_payload_length:
            raise ValueError("Outbound payload exceeds the target profile limit")

        payload_values = [str(v) for v in payload_dict.values() if v is not None]
        # Path-only probes still need a value for the response extractors to compare with the result.
        if not payload_values:
            tail = urlparse(url).path.rsplit("/", 1)[-1]
            if tail:
                payload_values.append(tail)

        # Redirects are a common way to leave an otherwise valid origin.
        # We can record the Location header, but the HTTP library must not automatically follow it.
        request_kwargs: Dict[str, Any] = {"timeout": self.timeout_seconds, "allow_redirects": False}
        if loc == ParamLocation.JSON_BODY:
            request_kwargs["json"] = payload_dict or None
        elif loc == ParamLocation.FORM:
            request_kwargs["data"] = payload_dict or None
        elif loc == ParamLocation.HEADER:
            allowed = {h.lower() for h in self.profile.allowed_header_names}
            # These headers can change routing or framing, so an explicit opt-in alone cannot permit them.
            protected = {"host", "content-length", "transfer-encoding", "connection", "proxy-authorization"}
            if any(key.lower() not in allowed or key.lower() in protected for key in payload_dict):
                raise ValueError("Header is not allowed by the target policy")
            request_kwargs["headers"] = {k: str(v) for k, v in payload_dict.items()}
        elif loc == ParamLocation.PATH:
            request_kwargs["params"] = None
        else:
            request_kwargs["params"] = payload_dict or None

        # Re-evaluate right before dispatch; no network call is allowed before this check.
        if not self.profile.is_url_allowed(url):
            raise ValueError("Out-of-scope URL before outbound request")

        # The gate measures each filter independently. Here we time the outbound request and return the duration with its result.
        start_perf = time.perf_counter()
        try:
            request_fn = getattr(self._session, upper_method.lower())
            response = request_fn(url, **request_kwargs)
            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            body = response.text or ""
            # Only compact response indicators are retained in the result handed to the evidence layer.
            tags = self._extractor_registry.extract_all(
                profile=self.profile,
                status_code=response.status_code,
                body=body[:4000],
                headers=dict(response.headers),
                endpoint=url,
                payload_values=payload_values,
                response_length=len(body),
            )
            return {
                "status_code": response.status_code,
                "response_data": body[:1000],
                "response_length": len(body),
                "duration_ms": elapsed_ms,
                "resolved_url": url,
                "tags": [tag.value for tag in tags],
            }
        # Transport failures are returned as an error result. The mediator must not convert them into empirical findings.
        except requests.exceptions.RequestException as exc:
            return {
                "status_code": 500,
                "error": str(exc),
                "response_data": "",
                "response_length": 0,
                "duration_ms": round((time.perf_counter() - start_perf) * 1000.0, 3),
                "resolved_url": url,
                "tags": [],
            }
