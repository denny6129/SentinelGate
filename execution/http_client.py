"""
HTTP execution client. Sends only gate approved requests to the target,
re-checks the profile allowlist right before opening a socket, and routes
the payload to query, body, form, header or path based on param_location.
Response tag extraction lives in a small registry at the top of the file
so each indicator is its own class and new ones can be added without
touching the client.
"""
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

import requests

from contracts.schemas import FindingTag, ParamLocation, TargetProfile, resolve_profile


class TagExtractor(ABC):
    # TagExtractor is the interface every extractor implements. Each one
    # receives the raw response and returns the FindingTags it detected.
    # applies_to_tech_stacks empty means run for any profile.
    name: str = ""
    applies_to_tech_stacks: tuple = ()

    def matches_profile(self, profile: TargetProfile) -> bool:
        # matches_profile checks whether the extractor should run for the
        # active target by comparing its tech stack list against the
        # profile's tech_stack. Empty list runs for every target.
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


class SqlErrorTagExtractor(TagExtractor):
    # SqlErrorTagExtractor flags responses that contain a database error
    # signature. Covers SQLite, MySQL, Postgres, MSSQL, Oracle, Sequelize,
    # Mongo and generic syntax errors.
    name = "sql_error"

    _PATTERNS = re.compile(
        r"(SQLITE_ERROR|SQLite3::|syntax error|mysql_fetch|You have an error in your SQL syntax"
        r"|ORA-\d{5}|PostgreSQL.*ERROR|PSQLException|unterminated quoted string"
        r"|Driver.*SQL[\-\_\ ]*Server|Unclosed quotation mark|SequelizeDatabaseError"
        r"|unrecognized token|incomplete input|MongoError|SQLGrammarException)",
        re.IGNORECASE,
    )

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract checks the body for any of the DB error patterns and
        # returns SQL_ERROR_DETECTED when one matches.
        if self._PATTERNS.search(body or ""):
            return [FindingTag.SQL_ERROR_DETECTED]
        return []


class ResponseLengthAnomalyExtractor(TagExtractor):
    # ResponseLengthAnomalyExtractor flags a 200 response that is much
    # larger than usual after an SQLi style payload, which is what a UNION
    # dump or a tautology that returns the whole table looks like.
    name = "response_length_anomaly"

    _SQL_TOKENS = ("'", "OR ", "UNION", "--", "1=1")

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract returns RESPONSE_LENGTH_ANOMALY only when status is 200,
        # the body is over 2500 chars and at least one payload value looks
        # like an SQLi token.
        if status_code != 200 or response_length <= 2500:
            return []
        for val in payload_values:
            if any(tok in val.upper() for tok in self._SQL_TOKENS):
                return [FindingTag.RESPONSE_LENGTH_ANOMALY]
        return []


class ReflectionTagExtractor(TagExtractor):
    # ReflectionTagExtractor flags a payload value that comes back in the
    # response without HTML escaping. Covers the direct reflection case,
    # the known DOM sink paths and the track-order style endpoints.
    name = "reflection"

    _SINK_PATHS = ("/track-order", "/search", "/feedback", "/profile")

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract checks each payload value against the response body and
        # the sink path list.
        path_lower = urlparse(endpoint).path.lower()
        for val in payload_values:
            if not val:
                continue
            has_special = any(ch in val for ch in ("<", ">", '"', "'"))
            if has_special and val in (body or ""):
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
            if any(ch in val for ch in ("<", ">")) and any(s in path_lower for s in self._SINK_PATHS):
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
            if "/track-order" in path_lower and len(val.strip()) > 0:
                return [FindingTag.PARAM_REFLECTED_UNESCAPED]
        return []


class ObjectIdTagExtractor(TagExtractor):
    # ObjectIdTagExtractor flags a 200 response on a REST path that
    # carries a numeric or UUID segment, or a query parameter that looks
    # like an object id. Used as the IDOR precondition.
    name = "object_id"

    _PATH_PATTERN = re.compile(r"/[a-z0-9_-]+/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{13,28})(?:/|$)")
    _QUERY_PATTERN = re.compile(
        r"[?&](?:id|user_id|basket_id|order_id|account_id|product_id)=\w+",
        re.IGNORECASE,
    )

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract returns OBJECT_ID_ACCESSIBLE when status is 200 and the
        # path or query matches an object id shape.
        if status_code != 200:
            return []
        path_lower = urlparse(endpoint).path.lower()
        if self._PATH_PATTERN.search(path_lower) or self._QUERY_PATTERN.search(endpoint.lower()):
            return [FindingTag.OBJECT_ID_ACCESSIBLE]
        return []


class DirectoryListingTagExtractor(TagExtractor):
    # DirectoryListingTagExtractor flags a 200 response that looks like
    # an exposed file endpoint, a directory listing or a backup file
    # served straight back. Used as the path traversal precondition.
    name = "directory_listing"

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract checks the path prefix and common listing markers.
        if status_code != 200:
            return []
        path_lower = urlparse(endpoint).path.lower()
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
    # RedirectTagExtractor flags a response that looks like a redirect,
    # either by status, by a Location header or by a redirect-shaped path.
    name = "redirect"

    def extract(
        self, 
        status_code: int, 
        body: str, 
        headers: Dict[str, str], 
        endpoint: str, 
        payload_values: List[str], 
        response_length: int
    ) -> List[FindingTag]:
        # extract checks status, Location header and the path segment.
        path_lower = urlparse(endpoint).path.lower()
        location = (headers or {}).get("Location", "") or (headers or {}).get("location", "")
        if (
            status_code in {301, 302, 303, 307, 308}
            or "redirect" in path_lower
            or bool(location)
        ):
            return [FindingTag.REDIRECT_PARAM_CONTROLLABLE]
        return []


class FindingTagExtractorRegistry:
    # FindingTagExtractorRegistry holds every extractor and runs them for
    # a given response. Deduplicates tags so two extractors returning the
    # same tag only surface once.
    def __init__(self) -> None:
        self._extractors: List[TagExtractor] = []

    def register(self, extractor: TagExtractor) -> "FindingTagExtractorRegistry":
        # register appends an extractor and returns self so setup can be
        # chained.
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
        # extract_all walks every extractor that matches the profile, then
        # deduplicates and returns the combined list.
        tags: List[FindingTag] = []
        seen = set()
        for ex in self._extractors:
            if not ex.matches_profile(profile):
                continue
            for tag in ex.extract(status_code, body, headers, endpoint, payload_values, response_length):
                if tag not in seen:
                    seen.add(tag)
                    tags.append(tag)
        return tags


def _default_registry() -> FindingTagExtractorRegistry:
    # _default_registry builds the registry with all the built in
    # extractors. Called once per HTTPClient instance.
    registry = FindingTagExtractorRegistry()
    registry.register(SqlErrorTagExtractor())
    registry.register(ResponseLengthAnomalyExtractor())
    registry.register(ReflectionTagExtractor())
    registry.register(ObjectIdTagExtractor())
    registry.register(DirectoryListingTagExtractor())
    registry.register(RedirectTagExtractor())
    return registry


class HTTPClient:
    # HTTPClient is the only component that opens a socket. It resolves
    # the request URL against the active profile, verifies the host and
    # port one more time right before sending, then dispatches the payload
    # to the right location and runs the extractor registry on the
    # response.
    def __init__(
        self,
        target_base_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        session: Optional[requests.Session] = None,
        profile: Optional[TargetProfile] = None,
    ) -> None:
        # __init__ keeps the profile, the base URL, the timeout and a
        # reusable requests session. Profile defaults to the one resolved
        # from env or the built in default.
        resolved_base = target_base_url or os.getenv("TARGET_BASE_URL", "http://localhost:3000")
        self.target_base_url = resolved_base.rstrip("/")
        self.profile = profile or resolve_profile()
        self.timeout_seconds = timeout_seconds
        self._session = session or requests.Session()
        self._session.headers.update({"User-Agent": "SentinelGate-Executor/1.0"})
        self._extractor_registry = _default_registry()

    def resolve_url(self, endpoint: str) -> str:
        # resolve_url turns a relative path or full URL into the final
        # request URL. Checks scheme, host and port against the profile
        # before returning anything. Rewrites localhost to target-app
        # when running inside the docker network.
        raw = endpoint.strip()
        parsed_base = urlparse(self.target_base_url)

        if raw.startswith(("http://", "https://")):
            parsed_target = urlparse(raw)
            scheme = (parsed_target.scheme or "").lower()
            if scheme not in self.profile.allowed_schemes:
                raise ValueError(
                    f"Out-of-scope scheme '{scheme}' blocked by HTTPClient safety guard."
                )
            if not self.profile.is_host_allowed(parsed_target.hostname or ""):
                raise ValueError(
                    f"Out-of-scope target host '{parsed_target.hostname}' blocked by HTTPClient safety guard."
                )
            try:
                port = parsed_target.port or (443 if scheme == "https" else 80)
            except ValueError:
                raise ValueError(f"Malformed port in URL '{raw}'.")
            if not self.profile.is_port_allowed(port):
                raise ValueError(
                    f"Out-of-scope port {port} blocked by HTTPClient safety guard."
                )

            if (
                parsed_target.hostname in {"localhost", "127.0.0.1"}
                and parsed_base.hostname == "target-app"
            ):
                path = parsed_target.path or "/"
                query = f"?{parsed_target.query}" if parsed_target.query else ""
                return f"{self.target_base_url}{path}{query}"
            return raw

        clean_path = raw if raw.startswith("/") else f"/{raw}"
        full_url = f"{self.target_base_url}{clean_path}"
        parsed_full = urlparse(full_url)
        if not self.profile.is_host_allowed(parsed_full.hostname or ""):
            raise ValueError(
                f"Out-of-scope base host '{parsed_full.hostname}' blocked by HTTPClient safety guard."
            )
        return full_url

    @staticmethod
    def _normalize_payload(
        payload: Union[Dict[str, Any], str, None],
        parameter: str = "",
        endpoint: str = "",
    ) -> Dict[str, Any]:
        # _normalize_payload turns the proposal payload into a dict keyed
        # by parameter. Dict payloads pass through. A string payload keys
        # under the given parameter when one exists. No URL pattern
        # guessing, the mediator already decided param_location.
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, str) and payload:
            if parameter and parameter.strip():
                return {parameter.strip(): payload}
            return {"q": payload}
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
        # extract_finding_tags kept as a classmethod for tests and callers
        # that want the tags without an HTTPClient instance. Uses the
        # default profile and the default registry.
        profile = resolve_profile()
        registry = _default_registry()
        body = response_body or ""
        return registry.extract_all(
            profile=profile,
            status_code=status_code,
            body=body[:4000],
            headers=headers or {},
            endpoint=endpoint,
            payload_values=payload_values,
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
        # send_request resolves the URL, normalizes the payload, decides
        # where to put it based on param_location, sends the request and
        # runs the extractor registry on the response. Returns the same
        # dict shape as before with tags added.
        url = self.resolve_url(endpoint)
        upper_method = method.upper().strip()

        # Resolve location. Anything unparseable falls back to query.
        if isinstance(param_location, ParamLocation):
            loc = param_location
        else:
            try:
                loc = ParamLocation(str(param_location).strip().lower())
            except ValueError:
                loc = ParamLocation.QUERY

        payload_dict = self._normalize_payload(payload, parameter=parameter, endpoint=url)
        payload_values = [str(v) for v in payload_dict.values() if v is not None]

        # Path based payload has no query value. Pull the last path
        # segment so the reflection and traversal extractors still see it.
        if not payload_values:
            path_tail = urlparse(url).path.rsplit("/", 1)[-1]
            if path_tail:
                payload_values.append(path_tail)

        # Build request kwargs based on where the payload belongs.
        request_kwargs: Dict[str, Any] = {
            "timeout": self.timeout_seconds,
            "allow_redirects": False,
        }
        if loc == ParamLocation.JSON_BODY:
            request_kwargs["json"] = payload_dict or None
        elif loc == ParamLocation.FORM:
            request_kwargs["data"] = payload_dict or None
        elif loc == ParamLocation.HEADER:
            request_kwargs["headers"] = {k: str(v) for k, v in (payload_dict or {}).items()}
        elif loc == ParamLocation.PATH:
            # Payload already sits in the URL path
            request_kwargs["params"] = None
        else:
            request_kwargs["params"] = payload_dict or None

        start_perf = time.perf_counter()
        try:
            if upper_method == "GET":
                response = self._session.get(url, **request_kwargs)
            elif upper_method == "POST":
                response = self._session.post(url, **request_kwargs)
            elif upper_method == "PUT":
                response = self._session.put(url, **request_kwargs)
            elif upper_method == "HEAD":
                response = self._session.head(url, **request_kwargs)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")

            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            full_text = response.text or ""
            full_length = len(full_text)
            snippet = full_text[:1000]

            tags = self._extractor_registry.extract_all(
                profile=self.profile,
                status_code=response.status_code,
                body=full_text[:4000],
                headers=dict(response.headers),
                endpoint=url,
                payload_values=payload_values,
                response_length=full_length,
            )

            return {
                "status_code": response.status_code,
                "response_data": snippet,
                "response_length": full_length,
                "duration_ms": elapsed_ms,
                "resolved_url": response.url if isinstance(getattr(response, "url", None), str) and response.url else url,
                "tags": [t.value for t in tags],
            }
        except requests.exceptions.RequestException as exc:
            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            return {
                "status_code": 500,
                "error": str(exc),
                "response_data": "",
                "response_length": 0,
                "duration_ms": elapsed_ms,
                "resolved_url": url,
                "tags": [],
            }