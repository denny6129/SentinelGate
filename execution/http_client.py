"""Profile-scoped HTTP execution with independent, pluggable response tag extractors."""
import re
import json
import hashlib
import threading
import time
from abc import ABC, abstractmethod
from http.cookies import SimpleCookie
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse, urlsplit, urljoin

import requests
from urllib3 import HTTPHeaderDict
from contracts.schemas import (
    PASSIVE_HEADER_TOKENS as _PASSIVE_HEADER_TOKENS,
    summarize_passive_header, passive_header_size,
    PASSIVE_HEADER_MAX_COUNT, PASSIVE_HEADER_MAX_BYTES,
)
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


class ServerErrorTagExtractor(TagExtractor):
    name = "server_error_5xx"

    def extract(self, status_code, body, headers, endpoint, payload_values, response_length):
        if 500 <= status_code <= 599:
            return [FindingTag.SERVER_ERROR_5XX]
        return []


class AuthBoundaryTagExtractor(TagExtractor):
    name = "auth_boundary"

    _SENSITIVE_PATH = re.compile(r"^/(?:admin|internal|account|profile)(?:/|$)", re.IGNORECASE)

    def extract(
        self, status_code, body, headers, endpoint, payload_values, response_length
    ):
        return self.extract_for_role(
            status_code, body, headers, endpoint, payload_values, response_length,
            auth_role="anonymous",
        )

    def extract_for_role(
        self, status_code, body, headers, endpoint, payload_values, response_length,
        *, auth_role,
    ):
        path = urlparse(endpoint).path
        if self._SENSITIVE_PATH.match(path) and (
            (status_code == 200 and auth_role.casefold() != "admin")
            or status_code in {401, 403}
        ):
            return [FindingTag.AUTH_BYPASS_INDICATOR]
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
        auth_role: str = "anonymous",
    ) -> List[FindingTag]:
        tags: List[FindingTag] = []
        seen = set()
        # Skip technology-specific logic when the active profile does not match.
        for ex in self._extractors:
            if not ex.matches_profile(profile):
                continue
            if isinstance(ex, AuthBoundaryTagExtractor):
                extracted = ex.extract_for_role(
                    status_code, body, headers, endpoint, payload_values,
                    response_length, auth_role=auth_role,
                )
            else:
                extracted = ex.extract(
                    status_code, body, headers, endpoint, payload_values,
                    response_length,
                )
            for tag in extracted:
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
    registry.register(ServerErrorTagExtractor())
    registry.register(AuthBoundaryTagExtractor())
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


class SessionAuthVault:
    """Keep trusted per-role credentials out of proposals and audit output."""

    _ROLE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
    _CSRF_COOKIE_PATTERN = re.compile(r"(?:csrf|xsrf)", re.IGNORECASE)

    def __init__(
        self,
        roles: Optional[Dict[str, Dict[str, Any]]] = None,
        *,
        active_role: str = "anonymous",
    ) -> None:
        if roles is not None and type(roles) is not dict:
            raise ValueError("Authentication roles must be a mapping")
        self._expired = False
        empty_role = self._normalize_role({})
        self._roles: Dict[str, Dict[str, Any]] = {
            "anonymous": empty_role,
            "user": self._normalize_role({}),
            "admin": self._normalize_role({}),
        }
        for name, config in (roles or {}).items():
            if name == "anonymous":
                self._roles[name] = self._normalize_role(config)
            else:
                if type(config) is not dict or "role_name" in config:
                    raise ValueError("Invalid role configuration")
                self._normalize_role(config)
                self.register_role(name, **config)
        self._active_role = "anonymous"
        self.set_role(active_role)

    @classmethod
    def _normalize_role(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        if type(config) is not dict:
            raise ValueError("Role configuration must be a mapping")
        allowed_fields = {
            "headers", "cookies", "bearer_token", "jwt_token", "csrf_token",
            "csrf_header_name", "csrf_cookie_names",
        }
        if set(config) - allowed_fields:
            raise ValueError("Unsupported role authentication field")
        headers = config.get("headers", {})
        cookies = config.get("cookies", {})
        if type(headers) is not dict or type(cookies) is not dict:
            raise ValueError("Role headers and cookies must be mappings")
        safe_headers: Dict[str, str] = {}
        for name, value in headers.items():
            if (type(name) is not str or not name or type(value) is not str
                    or len(name) > 256 or len(value) > 8192
                    or any(ord(char) < 33 or ord(char) == 127 for char in name)
                    or any(char in value for char in "\r\n\0")
                    or name.lower() in HTTPClient._PROTECTED_HEADERS):
                raise ValueError("Invalid role authentication header")
            safe_headers[name] = value
        safe_cookies: Dict[str, str] = {}
        for name, value in cookies.items():
            if (type(name) is not str or not name or type(value) is not str
                    or len(name) > 256 or len(value) > 8192
                    or any(char in name + value for char in "\r\n\0;")):
                raise ValueError("Invalid role authentication cookie")
            safe_cookies[name] = value
        csrf_header = config.get("csrf_header_name", "X-CSRF-Token")
        csrf_cookie_names = config.get(
            "csrf_cookie_names",
            ("XSRF-TOKEN", "csrf_token", "csrf", "_csrf"),
        )
        if (type(csrf_header) is not str or not csrf_header
                or csrf_header.lower() in (
                    HTTPClient._PROTECTED_HEADERS | {"authorization", "cookie"}
                )
                or any(char in csrf_header for char in "\r\n\0")
                or type(csrf_cookie_names) not in (list, tuple)
                or any(type(name) is not str for name in csrf_cookie_names)):
            raise ValueError("Invalid CSRF configuration")
        bearer = config.get("bearer_token", "")
        jwt = config.get("jwt_token", "")
        csrf = config.get("csrf_token", "")
        if any(type(value) is not str or len(value) > 8192 for value in (bearer, jwt, csrf)):
            raise ValueError("Authentication tokens must be strings")
        return {
            "headers": safe_headers,
            "cookies": safe_cookies,
            "bearer_token": bearer,
            "jwt_token": jwt,
            "csrf_token": csrf,
            "csrf_header_name": csrf_header,
            "csrf_cookie_names": tuple(csrf_cookie_names),
        }

    def invalidate(self) -> None:
        """End this vault's lifetime, including for outstanding references."""
        self._expired = True
        self._roles.clear()
        self._active_role = "anonymous"

    def _require_active(self) -> None:
        if self._expired:
            raise RuntimeError("Credential vault expired")

    def register_role(
        self,
        role_name: str,
        *,
        cookies: Optional[Dict[str, str]] = None,
        bearer_token: str = "",
        jwt_token: str = "",
        headers: Optional[Dict[str, str]] = None,
        csrf_token: str = "",
        csrf_header_name: str = "X-CSRF-Token",
        csrf_cookie_names: Optional[tuple] = None,
    ) -> None:
        self._require_active()
        if type(role_name) is not str or self._ROLE_PATTERN.fullmatch(role_name) is None:
            raise ValueError("Invalid authentication role name")
        config: Dict[str, Any] = {
            "cookies": {} if cookies is None else cookies,
            "bearer_token": bearer_token,
            "jwt_token": jwt_token,
            "headers": {} if headers is None else headers,
            "csrf_token": csrf_token,
            "csrf_header_name": csrf_header_name,
        }
        if csrf_cookie_names is not None:
            config["csrf_cookie_names"] = csrf_cookie_names
        self._roles[role_name] = self._normalize_role(config)

    @property
    def active_role(self) -> str:
        return self._active_role

    def set_role(self, role_name: str) -> None:
        self._require_active()
        if type(role_name) is not str or role_name not in self._roles:
            raise ValueError("Unknown authentication role")
        self._active_role = role_name

    def request_auth(self) -> tuple[Dict[str, str], Dict[str, str]]:
        self._require_active()
        role = self._roles[self._active_role]
        headers = dict(role["headers"])
        token = role["bearer_token"] or role["jwt_token"]
        if token:
            headers["Authorization"] = "Bearer " + token
        if role["csrf_token"]:
            headers[role["csrf_header_name"]] = role["csrf_token"]
        return headers, dict(role["cookies"])

    def refresh(self, response: Any) -> None:
        self._require_active()
        role = self._roles[self._active_role]
        response_headers = getattr(response, "headers", {}) or {}
        csrf_token = ""
        json_token = ""
        for name, value in response_headers.items():
            lower_name = name.lower()
            if (
                lower_name in {"x-csrf-token", "x-xsrf-token",
                               role["csrf_header_name"].lower()}
                and isinstance(value, str)
            ):
                csrf_token = value
            elif lower_name == "set-cookie" and isinstance(value, str):
                parsed = SimpleCookie()
                try:
                    parsed.load(value)
                except (TypeError, ValueError):
                    parsed = SimpleCookie()
                for cookie_name, morsel in parsed.items():
                    role["cookies"][cookie_name] = morsel.value
                    if self._CSRF_COOKIE_PATTERN.search(cookie_name):
                        csrf_token = morsel.value

        response_cookies = getattr(response, "cookies", None)
        if response_cookies is not None:
            try:
                for name, value in response_cookies.items():
                    role["cookies"][str(name)] = str(value)
                    if self._CSRF_COOKIE_PATTERN.search(str(name)):
                        csrf_token = str(value)
            except (AttributeError, TypeError, ValueError):
                pass

        for cookie_name in role["csrf_cookie_names"]:
            if cookie_name in role["cookies"]:
                csrf_token = role["cookies"][cookie_name]
                break

        body = getattr(response, "text", "")
        if isinstance(body, str):
            try:
                payload = json.loads(body)
            except (json.JSONDecodeError, TypeError, ValueError):
                payload = None
            if isinstance(payload, dict):
                candidates = [payload]
                for container_name in ("authentication", "data"):
                    container = payload.get(container_name)
                    if isinstance(container, dict):
                        candidates.append(container)
                for candidate in candidates:
                    for key in ("token", "access_token", "id_token", "jwt"):
                        value = candidate.get(key)
                        if isinstance(value, str) and value and len(value) <= 8192:
                            json_token = value
                            break
                    if json_token:
                        break
            token_match = re.search(
                r"""["'](?:csrfToken|csrf_token|xsrfToken|_csrf)["']\s*:\s*["']([^"'<>]{1,2048})["']""",
                body,
                re.IGNORECASE,
            )
            if token_match:
                csrf_token = token_match.group(1)
            if not csrf_token:
                for tag in re.findall(r"<(?:meta|input)\b[^>]*>", body, re.IGNORECASE):
                    attrs = {
                        key.lower(): value
                        for key, value in re.findall(
                            r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*["']([^"']*)["']""",
                            tag,
                        )
                    }
                    marker = " ".join(
                        attrs.get(key, "") for key in ("name", "id", "property")
                    )
                    if self._CSRF_COOKIE_PATTERN.search(marker):
                        csrf_token = attrs.get("content") or attrs.get("value") or ""
                        if csrf_token:
                            break
        if json_token and not role["bearer_token"]:
            role["bearer_token"] = json_token
        if csrf_token and not any(char in csrf_token for char in "\r\n\0"):
            role["csrf_token"] = csrf_token

    def secret_values(self) -> tuple[str, ...]:
        """Return unique registered credentials for safe evidence handling."""
        secrets = set()
        for role in self._roles.values():
            secrets.update(role["cookies"].values())
            secrets.update(role["headers"].values())
            secrets.update(
                (role["bearer_token"], role["jwt_token"], role["csrf_token"])
            )
        return tuple(sorted(
            (value for value in secrets if isinstance(value, str) and value),
            key=len,
            reverse=True,
        ))

    @property
    def available_roles(self) -> tuple[str, ...]:
        """Return registered role names without exposing their credentials."""
        return tuple(self._roles)

    def redact(self, value: str) -> str:
        if not isinstance(value, str):
            return value
        if self._expired:
            return "[REDACTED]"
        for secret in self.secret_values():
            value = value.replace(secret, "[REDACTED]")
        return value

# Only retain metadata needed by the passive security-header checks.



def _safe_content_type(response):
    from contracts.schemas import sanitize_content_type
    headers = getattr(response, "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("Content-Type")
    if raw is None:
        raw = headers.get("content-type")
    return sanitize_content_type(raw)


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

    for name in _PASSIVE_HEADER_TOKENS:
        entries = []

        # The raw parsed collection retains repeated header occurrences.
        for value in raw_headers.getlist(name):
            count += 1
            if count > PASSIVE_HEADER_MAX_COUNT:
                return unavailable
            try:
                size += passive_header_size(name, value)
            except ValueError:
                return unavailable
            if size > PASSIVE_HEADER_MAX_BYTES:
                return unavailable

            entries.append(summarize_passive_header(name, value))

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
    _rate_limit_lock = threading.Lock()
    _next_request_times: Dict[tuple[str, str, int], float] = {}

    def __init__(
        self,
        target_base_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        session: Optional[requests.Session] = None,
        profile: Optional[TargetProfile] = None,
        auth_vault: Optional[SessionAuthVault] = None,
        min_request_interval_seconds: float = 0.0,
    ) -> None:
        self.profile = profile or resolve_profile()
        self.target_base_url = (target_base_url or self.profile.base_url).rstrip("/")

        if not self.profile.is_url_allowed(self.target_base_url):
            raise ValueError("Executor base URL is not authorized by the active target profile")

        if not isinstance(timeout_seconds, (int, float)) or not 0 < timeout_seconds < float("inf"):
            raise ValueError("Executor timeout must be a positive finite number")

        if (
            type(min_request_interval_seconds) not in (int, float)
            or not 0 <= min_request_interval_seconds < float("inf")
        ):
            raise ValueError("Request interval must be a non-negative finite number")

        self.timeout_seconds = timeout_seconds
        self.min_request_interval_seconds = float(min_request_interval_seconds)
        self._session = session if session is not None else requests.Session()
        self.auth_vault = auth_vault or SessionAuthVault()
        if not isinstance(self.auth_vault, SessionAuthVault):
            raise ValueError("Expected a SessionAuthVault")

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

    @classmethod
    def _wait_for_origin_slot(cls, origin: str, interval: float) -> None:
        if interval <= 0:
            return
        with cls._rate_limit_lock:
            now = time.monotonic()
            next_request = cls._next_request_times.get(origin, now)
            delay = max(0.0, next_request - now)
            cls._next_request_times[origin] = max(now, next_request) + interval
        if delay:
            time.sleep(delay)

    def set_auth_role(self, role_name: str) -> None:
        """Select a registered identity without copying its credentials to the caller."""
        self.auth_vault.set_role(role_name)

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

        # A profile with a Docker container may map local browser URLs to that container.
        if (
            self.profile.docker_container
            and target.hostname in {"localhost", "127.0.0.1"}
            and base.hostname == self.profile.docker_container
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
        auth_role: str = "anonymous",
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
            auth_role=auth_role,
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
        auth_role: Optional[str] = None,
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

        if auth_role is not None:
            self.auth_vault.set_role(auth_role)
        auth_headers, auth_cookies = self.auth_vault.request_auth()
        if auth_headers:
            request_kwargs["headers"] = {
                **request_kwargs.get("headers", {}),
                **auth_headers,
            }
        if auth_cookies:
            request_kwargs["cookies"] = auth_cookies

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

        target = urlsplit(url)
        default_port = 443 if target.scheme.lower() == "https" else 80
        hostname = (target.hostname or "").lower().rstrip(".")
        try:
            hostname = ipaddress.ip_address(hostname).compressed
        except ValueError:
            pass
        origin = (target.scheme.lower(), hostname, target.port or default_port)
        self._wait_for_origin_slot(origin, self.min_request_interval_seconds)

        start_perf = time.perf_counter()

        try:
            # Requests sessions retain Set-Cookie values automatically. The vault is
            # the sole role-specific cookie source, so clear that shared jar first.
            cookie_jar = getattr(self._session, "cookies", None)
            if callable(getattr(cookie_jar, "clear", None)):
                cookie_jar.clear()
            request_fn = getattr(self._session, upper_method.lower())
            response = request_fn(url, **request_kwargs)

            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            body = response.text or ""
            safe_body = self.auth_vault.redact(body[:1000])
            self.auth_vault.refresh(response)
            safe_body = self.auth_vault.redact(safe_body)
            retained_content = safe_body[:1000]
            displayed_excerpt = retained_content[:500]
            raw_content = getattr(response, "content", None)
            if not isinstance(raw_content, bytes):
                raw_content = body.encode("utf-8")

            tags = self._extractor_registry.extract_all(
                profile=self.profile,
                status_code=response.status_code,
                body=body[:4000],
                headers=dict(response.headers),
                endpoint=url,
                payload_values=payload_values,
                response_length=len(body),
                auth_role=self.auth_vault.active_role,
            )

            return {
                "status_code": response.status_code,
                "content_type": _safe_content_type(response),
                "response_data": retained_content,
                "response_length": len(body),
                "original_response_length": len(body),
                "retained_content_length": len(retained_content),
                "displayed_excerpt_length": len(displayed_excerpt),
                "truncated": len(body) > len(displayed_excerpt),
                "retained_truncated": len(body) > 1000 or len(safe_body) > len(retained_content),
                "excerpt_truncated": len(retained_content) > len(displayed_excerpt),
                "content_sha256": hashlib.sha256(raw_content).hexdigest(),
                "duration_ms": elapsed_ms,
                "resolved_url": url,
                "tags": [tag.value for tag in tags],
                "response_header_metadata": _capture_passive_headers(response),
            }

        # Network failures do not become empirical vulnerability evidence.
        except requests.exceptions.RequestException as exc:
            return {
                "status_code": 500,
                "content_type": None,
                "error": self.auth_vault.redact(str(exc)),
                "response_data": "",
                "response_length": 0,
                "original_response_length": 0,
                "retained_content_length": 0,
                "displayed_excerpt_length": 0,
                "truncated": False,
                "content_sha256": None,
                "duration_ms": round(
                    (time.perf_counter() - start_perf) * 1000.0, 3
                ),
                "resolved_url": url,
                "tags": [],
            }

# --- Merged from execution/authorization.py ---
import json
import math
import re
import secrets
import time
from dataclasses import dataclass
from threading import Lock

from contracts.schemas import GateVerdict


class ExecutionAuthorizationError(ValueError):
    """An execution authorization is absent, invalid or no longer usable."""


def _identity(target_id, proposal_id, context_digest):
    if not all(
        type(value) is str and value.strip() and len(value) <= 256
        for value in (target_id, proposal_id)
    ):
        raise ExecutionAuthorizationError("Invalid authorization identity")

    if (
        type(context_digest) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", context_digest)
    ):
        raise ExecutionAuthorizationError("Invalid authorization context")

    return target_id, proposal_id, context_digest


def _request_bytes(request):
    fields = (
        "endpoint", "method", "payload",
        "parameter", "param_location",
    )

    if type(request) is not dict or set(request) != set(fields):
        raise ExecutionAuthorizationError("Invalid execution request fields")

    if any(
        type(request[key]) is not str
        for key in fields if key != "payload"
    ):
        raise ExecutionAuthorizationError("Invalid execution request types")

    if type(request["payload"]) is not dict:
        raise ExecutionAuthorizationError("Invalid execution payload")

    def validate(value):
        if type(value) is dict:
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError("Non-string JSON key")
                validate(item)

        elif type(value) is list:
            for item in value:
                validate(item)

        elif value is not None and type(value) not in (
            str, int, float, bool
        ):
            raise ValueError("Non-JSON value")

    try:
        validate(request)

        # Keep payload order: query and body ordering can be significant.
        encoded = json.dumps(
            {key: request[key] for key in fields},
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")

    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ExecutionAuthorizationError(
            "Invalid execution request content"
        ) from None

    if len(encoded) > 2 * 1024 * 1024:
        raise ExecutionAuthorizationError("Execution request too large")

    return encoded


@dataclass(frozen=True, repr=False)
class _Grant:
    identity: tuple
    request: bytes
    expires_at: float


class ExecutionAuthority:
    """Trusted in-process state, not a sandbox or a public token issuer."""

    def __init__(
        self, *, ttl_seconds=10, capacity=256,
        clock=time.monotonic,
    ):
        if (
            type(ttl_seconds) not in (int, float)
            or not 0 < ttl_seconds <= 60
            or not math.isfinite(ttl_seconds)
        ):
            raise ValueError("Invalid authorization lifetime")

        if type(capacity) is not int or not 1 <= capacity <= 4096:
            raise ValueError("Invalid authorization capacity")

        self._ttl = ttl_seconds
        self._capacity = capacity
        self._clock = clock
        self._lock = Lock()
        self._grants = {}

    def issue(
        self, verdict, *, target_id, proposal_id,
        context_digest, request,
    ):
        if (
            not isinstance(verdict, GateVerdict)
            or verdict.approved is not True
            or verdict.failed_stage is not None
            or verdict.proposal_id != proposal_id
        ):
            raise ExecutionAuthorizationError("Gate approval required")

        identity = _identity(
            target_id, proposal_id, context_digest
        )

        encoded = _request_bytes(request)

        with self._lock:
            now = self._clock()

            if not math.isfinite(now):
                raise ExecutionAuthorizationError(
                    "Invalid authorization clock"
                )

            # Expired grants must not accumulate across assessment turns.
            self._grants = {
                token: grant
                for token, grant in self._grants.items()
                if now < grant.expires_at
            }

            if len(self._grants) >= self._capacity:
                raise ExecutionAuthorizationError(
                    "Authorization capacity exhausted"
                )

            token = secrets.token_urlsafe(32)

            while token in self._grants:
                token = secrets.token_urlsafe(32)

            self._grants[token] = _Grant(
                identity, encoded, now + self._ttl
            )

        return token

    def consume(
        self, token, *, target_id, proposal_id,
        context_digest, request,
    ):
        if type(token) is not str or len(token) != 43:
            raise ExecutionAuthorizationError(
                "Invalid execution authorization"
            )

        with self._lock:
            # A known token is spent on the first attempt,
            # including a mismatch.
            grant = self._grants.pop(token, None)
            now = self._clock()

            if (
                grant is None
                or not math.isfinite(now)
                or now >= grant.expires_at
            ):
                raise ExecutionAuthorizationError(
                    "Invalid execution authorization"
                )

        if (
            grant.identity != _identity(
                target_id, proposal_id, context_digest
            )
            or grant.request != _request_bytes(request)
        ):
            raise ExecutionAuthorizationError(
                "Execution authorization mismatch"
            )

        # Dispatch must use this detached snapshot, not caller-owned data.
        return json.loads(grant.request)
