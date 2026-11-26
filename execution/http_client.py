"""Profile-scoped HTTP execution with independent, pluggable response tag extractors."""
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse, urlsplit, urljoin

import requests
from urllib3 import HTTPHeaderDict
import ipaddress
import os
import socket

from urllib3.connection import HTTPConnection as _U3HTTPConnection
from urllib3.connection import HTTPSConnection as _U3HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool as _U3HTTPPool
from urllib3.connectionpool import HTTPSConnectionPool as _U3HTTPSPool
from urllib3.exceptions import ConnectTimeoutError, NameResolutionError, NewConnectionError
from urllib3.util.connection import create_connection as _u3_create_connection

from contracts.schemas import FindingTag, ParamLocation, TargetProfile, resolve_profile
from execution.authorization import (
    ExecutionAuthority, ExecutionAuthorizationError,
)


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




# DNS destinations are checked before opening the TCP connection.
# The selected numeric IP is used for the socket while HTTP and TLS retain
# the original hostname.
def _destination_networks(profile: TargetProfile, host: str):
    """Use authorized CIDRs from the target profile, with narrowing only.

    Without CIDRs, the executor permits globally routable IPs only.
    Environment changes cannot grant a public-only profile private access.
    """
    approved = tuple(
        ipaddress.ip_network(cidr, strict=False)
        for cidr in profile.allowed_ip_cidrs
    )

    raw = os.getenv("TARGET_ALLOWED_IP_CIDRS", "").strip()

    if not raw:
        return approved or None

    entries = [part.strip() for part in raw.split(",")]

    if not all(entries):
        raise ValueError("Empty destination CIDR is not permitted")

    narrowed = tuple(
        ipaddress.ip_network(item, strict=False)
        for item in entries
    )

    # A CIDR override may only narrow, never expand, the profile's scope.
    if not approved:
        raise ValueError(
            "A public-only target profile cannot gain private IP ranges "
            "through an environment override"
        )

    for candidate in narrowed:
        if not any(candidate.subnet_of(parent) for parent in approved):
            raise ValueError(
                "TARGET_ALLOWED_IP_CIDRS may only narrow the target profile IP scope"
            )

    return narrowed


def _connect_to_authorized_ip(conn, profile: TargetProfile, scheme: str):
    host = conn._dns_host
    port = conn.port
    origin_host = f"[{host}]" if ":" in host else host

    if not profile.is_url_allowed(f"{scheme}://{origin_host}:{port}/"):
        raise NewConnectionError(
            conn, "Destination origin is not authorized"
        )

    try:
        answers = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM,
        )

        addresses = list(dict.fromkeys(
            ipaddress.ip_address(answer[4][0])
            for answer in answers
        ))

    except (OSError, ValueError) as exc:
        raise NameResolutionError(host, conn, exc) from exc

    if not addresses:
        raise NewConnectionError(
            conn, "Destination DNS returned no IP addresses"
        )

    try:
        allowed_ranges = _destination_networks(profile, host)
    except ValueError as exc:
        raise NewConnectionError(
            conn, f"Invalid destination CIDR policy: {exc}"
        ) from exc

    # Reject the entire DNS result when even one address is unauthorized.
    for ip in addresses:
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise NewConnectionError(
                conn, "DNS returned a forbidden destination IP"
            )

        if allowed_ranges is None:
            if not ip.is_global:
                raise NewConnectionError(
                    conn, "Public target resolved to a non-public IP"
                )

        elif not any(ip in network for network in allowed_ranges):
            raise NewConnectionError(
                conn, "DNS returned an IP outside authorized ranges"
            )

    last_error = None

    for ip in addresses:
        try:
            # Numeric addresses avoid resolving the original hostname again.
            return _u3_create_connection(
                (str(ip), port),
                conn.timeout,
                source_address=conn.source_address,
                socket_options=conn.socket_options,
            )

        except socket.timeout as exc:
            last_error = ConnectTimeoutError(
                conn, f"Destination connection timed out: {exc}"
            )

        except OSError as exc:
            last_error = NewConnectionError(
                conn, f"Destination connection failed: {exc}"
            )

    raise last_error


class _ScopedHTTPAdapter(requests.adapters.HTTPAdapter):
    """Requests adapter enforcing exact origin and destination-IP policy."""

    def __init__(self, profile: TargetProfile):
        self._profile = profile
        super().__init__(max_retries=0)

    def init_poolmanager(
        self,
        connections,
        maxsize,
        block=False,
        **kwargs,
    ):
        super().init_poolmanager(
            connections,
            maxsize,
            block=block,
            **kwargs,
        )

        profile = self._profile

        class ScopedHTTPConnection(_U3HTTPConnection):
            def _new_conn(self):
                return _connect_to_authorized_ip(self, profile, "http")

        class ScopedHTTPSConnection(_U3HTTPSConnection):
            def _new_conn(self):
                return _connect_to_authorized_ip(self, profile, "https")

        class ScopedHTTPPool(_U3HTTPPool):
            ConnectionCls = ScopedHTTPConnection

        class ScopedHTTPSPool(_U3HTTPSPool):
            ConnectionCls = ScopedHTTPSConnection

        self.poolmanager.pool_classes_by_scheme = {
            "http": ScopedHTTPPool,
            "https": ScopedHTTPSPool,
        }

    def send(self, request, **kwargs):
        # Revalidate the prepared URL at the transport boundary.
        if not self._profile.is_url_allowed(request.url):
            raise requests.exceptions.InvalidURL(
                "Transport rejected unauthorized origin"
            )

        if kwargs.get("proxies"):
            raise requests.exceptions.ProxyError(
                "Executor transport prohibits proxies"
            )

        if kwargs.get("verify") is False:
            raise requests.exceptions.SSLError(
                "Executor transport requires TLS verification"
            )

        return super().send(request, **kwargs)

# Only retain metadata needed by the passive security-header checks.
_PASSIVE_HEADER_TOKENS = {
    "content-type": frozenset({"text/html"}),
    "content-security-policy": frozenset(),
    "x-frame-options": frozenset({"deny", "sameorigin"}),
    "x-content-type-options": frozenset({"nosniff"}),
    "referrer-policy": frozenset({
        "no-referrer", "no-referrer-when-downgrade", "origin",
        "origin-when-cross-origin", "same-origin", "strict-origin",
        "strict-origin-when-cross-origin", "unsafe-url",
    }),
}

_MEDIA_TYPE = re.compile(
    r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+"
)


def _capture_passive_headers(response):
    """Capture bounded summaries, never arbitrary response header values."""
    unavailable = {
        "version": 1,
        "complete_for_selected_headers": False,
        "fields": {},
    }

    if not isinstance(response, requests.Response):
        return unavailable

    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    if not isinstance(raw_headers, HTTPHeaderDict):
        return unavailable

    fields = {}
    count = size = 0

    for name, allowed in _PASSIVE_HEADER_TOKENS.items():
        entries = []

        # The raw parsed collection retains repeated header occurrences.
        for value in raw_headers.getlist(name):
            count += 1

            if (
                count > 128
                or type(value) is not str
                or len(value) > 8192
                or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value)
            ):
                return unavailable

            try:
                size += len(name) + len(value.encode("utf-8"))
            except UnicodeError:
                return unavailable

            if size > 65536:
                return unavailable

            token = None

            if not value.strip(" \t"):
                shape = "empty"
            elif "," in value:
                shape = "comma_separated"
            else:
                shape = "single"
                candidate = value.strip(" \t")

                if name == "content-type":
                    candidate = candidate.split(";", 1)[0].strip(" \t")

                    if _MEDIA_TYPE.fullmatch(candidate):
                        token = (
                            "text/html" if candidate.lower() == "text/html"
                            else "other_media_type"
                        )
                    else:
                        token = "invalid_media_type"

                elif name != "content-security-policy":
                    if name != "referrer-policy" and candidate.isascii():
                        candidate = candidate.lower()

                    if candidate in allowed:
                        token = candidate

            entries.append({"shape": shape, "token": token})

        fields[name] = entries

    return {
        "version": 1,
        "complete_for_selected_headers": True,
        "fields": fields,
    }


class HTTPClient:
    """Send profile-scoped requests with a second policy check at dispatch time."""

    # Hop-by-hop and routing headers must not be controlled through a probe payload.
    _PROTECTED_HEADERS = frozenset({
        "host", "content-length", "transfer-encoding", "connection",
        "proxy-authorization", "proxy-connection", "forwarded",
        "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
        "x-original-url", "x-rewrite-url", "upgrade", "te", "trailer",
    })

    def __init__(
        self,
        target_base_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        session: Optional[requests.Session] = None,
        profile: Optional[TargetProfile] = None,
    ) -> None:
        self.profile = profile or resolve_profile()
        self.target_base_url = (target_base_url or self.profile.base_url).rstrip("/")

        if not self.profile.is_url_allowed(self.target_base_url):
            raise ValueError("Executor base URL is not authorized by the active target profile")

        if not isinstance(timeout_seconds, (int, float)) or not 0 < timeout_seconds < float("inf"):
            raise ValueError("Executor timeout must be a positive finite number")

        self.timeout_seconds = timeout_seconds
        self._session = session if session is not None else requests.Session()

        # Injected Requests sessions must obey the same transport policy.
        if isinstance(self._session, requests.Session):
            if getattr(self._session, "proxies", None):
                raise ValueError("Executor sessions cannot configure an HTTP proxy")

            if getattr(self._session, "verify", True) is False:
                raise ValueError("Executor sessions cannot disable TLS verification")

            self._session.trust_env = False
            # Real Requests sessions use the scoped socket adapter.
            # Lightweight recording sessions in unit tests are unchanged.
            scoped_adapter = _ScopedHTTPAdapter(self.profile)
            self._session.mount("http://", scoped_adapter)
            self._session.mount("https://", scoped_adapter)

        self._session.headers.update({"User-Agent": "SentinelGate-Executor/1.0"})
        self._extractor_registry = _default_registry()
        self._execution_boundary = None

    def require_execution_authorization(self, authority, context_digest):
        """Activate managed execution once, during trusted initialization."""
        if self._execution_boundary is not None:
            raise ExecutionAuthorizationError(
                "Execution authority already configured"
            )

        if not isinstance(authority, ExecutionAuthority) or not callable(context_digest):
            raise ExecutionAuthorizationError(
                "Invalid execution authority configuration"
            )

        self._execution_boundary = (authority, context_digest)

    def resolve_url(self, endpoint: str) -> str:
        """Resolve URLs only within an explicitly authorized target origin."""
        if not isinstance(endpoint, str) or not endpoint or endpoint != endpoint.strip():
            raise ValueError("Out-of-scope: missing or padded request endpoint")

        if endpoint.startswith("//") or "\\" in endpoint:
            raise ValueError("Out-of-scope: ambiguous request URL")

        if any(ord(ch) < 33 or ord(ch) == 127 for ch in endpoint):
            raise ValueError("Out-of-scope: control characters in request URL")

        parts = urlsplit(endpoint)

        if parts.scheme or parts.netloc:
            url = endpoint
        else:
            url = urljoin(self.target_base_url + "/", endpoint.lstrip("/"))

        # No outbound request may occur before this scope check succeeds.
        if not self.profile.is_url_allowed(url):
            raise ValueError(f"Out-of-scope request URL: {url!r}")

        target = urlsplit(url)
        base = urlsplit(self.target_base_url)

        # Only the local Juice Shop profile supports this browser-to-Docker alias.
        if (
            self.profile.target_id == "juice-shop-local"
            and target.hostname in {"localhost", "127.0.0.1"}
            and base.hostname == "target-app"
            and target.scheme == base.scheme
            and target.port == base.port
        ):
            url = self.target_base_url + (target.path or "/")

            if target.query:
                url += f"?{target.query}"

        if not self.profile.is_url_allowed(url):
            raise ValueError("Out-of-scope final URL rejected by executor")

        return url

    @staticmethod
    def _normalize_payload(
        payload: Union[Dict[str, Any], str, None],
        parameter: str = "",
        endpoint: str = "",
    ) -> Dict[str, Any]:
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
            profile=resolve_profile(),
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
        *,
        authorization: Optional[str] = None,
        proposal_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        boundary = self._execution_boundary

        if boundary is not None:
            authority, current_digest = boundary

            request = {
                "endpoint": endpoint,
                "method": method,
                "payload": payload,
                "parameter": parameter,
                "param_location": (
                    param_location.value
                    if isinstance(param_location, ParamLocation)
                    else param_location
                ),
            }

            # Consume before URL processing, DNS or any transport call.
            snapshot = authority.consume(
                authorization,
                target_id=self.profile.target_id,
                proposal_id=proposal_id,
                context_digest=current_digest(),
                request=request,
            )

            # Execute the detached approved snapshot, not mutable input.
            endpoint = snapshot["endpoint"]
            method = snapshot["method"]
            payload = snapshot["payload"]
            parameter = snapshot["parameter"]
            param_location = snapshot["param_location"]

        elif authorization is not None or proposal_id is not None:
            raise ExecutionAuthorizationError(
                "Execution authority not configured"
            )

        url = self.resolve_url(endpoint)
        upper_method = str(method).strip().upper()

        # The executor must independently enforce the profile's method policy.
        if (
            upper_method not in {"GET", "HEAD", "POST", "PUT"}
            or upper_method not in self.profile.allowed_methods
        ):
            raise ValueError(f"HTTP method {upper_method!r} is not authorized for this target")

        if isinstance(param_location, ParamLocation):
            loc = param_location
        else:
            try:
                loc = ParamLocation(str(param_location).strip().lower())
            except ValueError as exc:
                raise ValueError(f"Unsupported payload location {param_location!r}") from exc

        payload_dict = self._normalize_payload(payload, parameter=parameter)

        if isinstance(payload, str) and payload and not parameter and loc != ParamLocation.PATH:
            raise ValueError("Payload parameter missing; refusing to guess a query key")

        if loc == ParamLocation.PATH and payload_dict:
            raise ValueError("Path payload must already be part of the approved URL")

        if len(str(payload_dict).encode("utf-8")) > self.profile.max_payload_length:
            raise ValueError("Outbound payload exceeds the target profile limit")

        payload_values = [str(v) for v in payload_dict.values() if v is not None]

        if not payload_values:
            tail = urlparse(url).path.rsplit("/", 1)[-1]

            if tail:
                payload_values.append(tail)

        # Redirect responses are recorded, never automatically followed.
        request_kwargs: Dict[str, Any] = {
            "timeout": self.timeout_seconds,
            "allow_redirects": False,
        }

        if loc == ParamLocation.JSON_BODY:
            request_kwargs["json"] = payload_dict or None

        elif loc == ParamLocation.FORM:
            request_kwargs["data"] = payload_dict or None

        elif loc == ParamLocation.HEADER:
            allowed = {name.lower() for name in self.profile.allowed_header_names}

            # Header injection and routing overrides are denied even when a
            # profile accidentally lists a protected header.
            if any(
                not isinstance(name, str)
                or name.lower() not in allowed
                or name.lower() in self._PROTECTED_HEADERS
                or any(ord(ch) < 33 or ord(ch) == 127 for ch in name)
                or any(ch in str(value) for ch in "\r\n\0")
                for name, value in payload_dict.items()
            ):
                raise ValueError("Header is not allowed by the target policy")

            request_kwargs["headers"] = {
                name: str(value) for name, value in payload_dict.items()
            }

        elif loc == ParamLocation.PATH:
            request_kwargs["params"] = None

        else:
            request_kwargs["params"] = payload_dict or None

        # Requests can normalize and encode URLs while preparing parameters.
        # Check the prepared destination before anything reaches the transport.
        prepared_url = requests.Request(
            method=upper_method,
            url=url,
            params=request_kwargs.get("params"),
        ).prepare().url

        if not self.profile.is_url_allowed(prepared_url):
            raise ValueError("Out-of-scope prepared request URL")

        # A session could have been modified after HTTPClient construction.
        # Detect that before dispatch rather than silently using its proxy.
        if isinstance(self._session, requests.Session):
            if (
                getattr(self._session, "proxies", None)
                or getattr(self._session, "trust_env", False)
            ):
                raise ValueError("Executor HTTP proxy settings are not permitted")

            if getattr(self._session, "verify", True) is False:
                raise ValueError("Executor TLS verification cannot be disabled")

        start_perf = time.perf_counter()

        try:
            request_fn = getattr(self._session, upper_method.lower())
            response = request_fn(url, **request_kwargs)

            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            body = response.text or ""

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
                "response_header_metadata": _capture_passive_headers(response),
            }

        # Network failures do not become empirical vulnerability evidence.
        except requests.exceptions.RequestException as exc:
            return {
                "status_code": 500,
                "error": str(exc),
                "response_data": "",
                "response_length": 0,
                "duration_ms": round(
                    (time.perf_counter() - start_perf) * 1000.0, 3
                ),
                "resolved_url": url,
                "tags": [],
            }
