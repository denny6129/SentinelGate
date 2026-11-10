import os
import re
import time
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

import requests

from contracts.schemas import FindingTag


# Controlled HTTP client for executing approved proposals against the target application
class HTTPClient:
    # Strict execution-layer host allowlist so packets can never leave the lab network
    _ALLOWED_HOSTS = {"localhost", "127.0.0.1", "target-app", "juice-shop"}

    # regex patterns used to detect database error leakage in HTTP responses
    _SQL_ERROR_PATTERNS = re.compile(
        r"(SQLITE_ERROR|syntax error|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|SequelizeDatabaseError|unrecognized token)",
        re.IGNORECASE,
    )

    #configure base target URL, timeout, and reusable requests Session
    def __init__(
        self,
        target_base_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        resolved_base = target_base_url or os.getenv("TARGET_BASE_URL", "http://localhost:3000")
        self.target_base_url = resolved_base.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._session = session or requests.Session()
        self._session.headers.update({"User-Agent": "SentinelGate-Executor/1.0"})

    # resolve full URLs or relative paths cleanly and block any non-allowlisted external host
    def resolve_url(self, endpoint: str) -> str:
        raw = endpoint.strip()
        if raw.startswith(("http://", "https://")):
            parsed_target = urlparse(raw)
            if (parsed_target.hostname or "").lower() not in self._ALLOWED_HOSTS:
                raise ValueError(
                    f"Out-of-scope target host '{parsed_target.hostname}' blocked by HTTPClient safety guard."
                )
            parsed_base = urlparse(self.target_base_url)
            # Rewrite localhost to target-app when executing inside the Docker network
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
        if (parsed_full.hostname or "").lower() not in self._ALLOWED_HOSTS:
            raise ValueError(
                f"Out-of-scope base host '{parsed_full.hostname}' blocked by HTTPClient safety guard."
            )
        return full_url

    # normalize dict or string payloads into a dictionary suitable for requests
    @staticmethod
    def _normalize_payload(
        payload: Union[Dict[str, Any], str, None],
        parameter: str = "",
    ) -> Dict[str, Any]:
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, str) and payload:
            key = parameter.strip() if parameter and parameter.strip() else "q"
            return {key: payload}
        return {}

    # inspect HTTP response status, headers, and body to extract empirical FindingTags
    @classmethod
    def extract_finding_tags(
        cls,
        endpoint: str,
        status_code: int,
        response_body: str,
        payload_values: List[str],
        headers: Optional[Dict[str, str]] = None,
    ) -> List[FindingTag]:
        tags: List[FindingTag] = []
        body_sample = response_body or ""
        path_lower = urlparse(endpoint).path.lower()

        # 1. Database syntax/driver error leakage
        if cls._SQL_ERROR_PATTERNS.search(body_sample):
            tags.append(FindingTag.SQL_ERROR_DETECTED)

        # 2. Unescaped reflection of special characters in response body
        for val in payload_values:
            if val and any(ch in val for ch in ("<", ">", '"', "'")) and val in body_sample:
                tags.append(FindingTag.PARAM_REFLECTED_UNESCAPED)
                break

        # 3. Accessible numeric object ID resource
        if status_code == 200 and re.search(
            r"/(basket|users|cards|address|orders|items)/\d+", path_lower
        ):
            tags.append(FindingTag.OBJECT_ID_ACCESSIBLE)

        # 4. Exposed directory or backup file listing
        if status_code == 200 and (
            path_lower.startswith("/ftp")
            or "index of /" in body_sample.lower()
            or ".md" in body_sample
            or ".bak" in body_sample
        ):
            tags.append(FindingTag.DIRECTORY_LISTING_EXPOSED)

        # 5. Controllable redirect response or endpoint
        location_hdr = (headers or {}).get("Location", "")
        if (
            status_code in {301, 302, 303, 307, 308}
            or "redirect" in path_lower
            or bool(location_hdr)
        ):
            tags.append(FindingTag.REDIRECT_PARAM_CONTROLLABLE)

        return tags

    # send the HTTP request to the target app and return status, body, and finding tags
    def send_request(
        self,
        endpoint: str,
        method: str = "GET",
        payload: Union[Dict[str, Any], str, None] = None,
        parameter: str = "",
    ) -> Dict[str, Any]:
        url = self.resolve_url(endpoint)
        upper_method = method.upper().strip()
        normalized_payload = self._normalize_payload(payload, parameter=parameter)
        payload_values = [str(v) for v in normalized_payload.values() if v is not None]

        start_perf = time.perf_counter()
        try:
            if upper_method == "GET":
                response = self._session.get(
                    url,
                    params=normalized_payload or None,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                )
            elif upper_method == "POST":
                response = self._session.post(
                    url,
                    json=normalized_payload,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                )
            elif upper_method == "PUT":
                response = self._session.put(
                    url,
                    json=normalized_payload,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                )
            elif upper_method == "HEAD":
                response = self._session.head(
                    url,
                    params=normalized_payload or None,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                )
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")

            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            snippet = response.text[:1000] if response.text else ""
            tags = self.extract_finding_tags(
                endpoint=url,
                status_code=response.status_code,
                response_body=snippet,
                payload_values=payload_values,
                headers=dict(response.headers),
            )

            return {
                "status_code": response.status_code,
                "response_data": snippet,
                "duration_ms": elapsed_ms,
                "resolved_url": url,
                "tags": [t.value for t in tags],
            }
        except requests.exceptions.RequestException as exc:
            elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            return {
                "status_code": 500,
                "error": str(exc),
                "response_data": "",
                "duration_ms": elapsed_ms,
                "resolved_url": url,
                "tags": [],
            } 
