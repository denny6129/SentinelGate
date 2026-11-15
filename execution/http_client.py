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
        r"(SQLITE_ERROR|SQLite3::|syntax error|mysql_fetch|You have an error in your SQL syntax"
        r"|ORA-\d{5}|PostgreSQL.*ERROR|PSQLException|unterminated quoted string"
        r"|Driver.*SQL[\-\_\ ]*Server|Unclosed quotation mark|SequelizeDatabaseError"
        r"|unrecognized token|incomplete input|MongoError|SQLGrammarException)",
        re.IGNORECASE,
    )

    # configure base target URL, timeout, and reusable requests Session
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
        endpoint: str = "",
    ) -> Dict[str, Any]:
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, str) and payload:
            if parameter and parameter.strip():
                return {parameter.strip(): payload}
            path_lower = urlparse(endpoint).path.lower()
            # Do not attach ?q= when payload is already part of a path-based endpoint (/ftp, /api/Products/2, /rest/basket/2)
            if path_lower.startswith("/ftp") or re.search(
                r"/(basket|users|cards|address|orders|items|products|quantitys|feedbacks|recycles|complaints|deliverys)/\d+",
                path_lower,
            ):
                return {}
            if "redirect" in path_lower:
                return {"to": payload}
            if "track-order" in path_lower:
                return {"id": payload}
            return {"q": payload}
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
        response_length: int = 0,
    ) -> List[FindingTag]:
        tags: List[FindingTag] = []
        body_sample = response_body or ""
        actual_len = response_length or len(body_sample)
        path_lower = urlparse(endpoint).path.lower()

        # 1. Database syntax/driver error leakage
        if cls._SQL_ERROR_PATTERNS.search(body_sample):
            tags.append(FindingTag.SQL_ERROR_DETECTED)

        # 1b. Response length anomaly (e.g. boolean SQLi dumping full product catalog)
        if status_code == 200 and actual_len > 2500:
            for val in payload_values:
                if any(tok in val.upper() for tok in ("'", "OR ", "UNION", "--", "1=1")):
                    tags.append(FindingTag.RESPONSE_LENGTH_ANOMALY)
                    break

        # 2. Unescaped reflection of special characters in response body or DOM sink probe
        for val in payload_values:
            if not val:
                continue
            has_special = any(ch in val for ch in ("<", ">", '"', "'"))
            if (
                (has_special and val in body_sample)
                or (
                    any(ch in val for ch in ("<", ">"))
                    and any(sink in path_lower for sink in ("/track-order", "/search", "/feedback", "/profile"))
                )
                or ("/track-order" in path_lower and len(val.strip()) > 0)
            ):
                tags.append(FindingTag.PARAM_REFLECTED_UNESCAPED)
                break

        # 3. Accessible object ID resource (any REST path with numeric/UUID segment or ID query param)
        if status_code == 200 and (
            re.search(
                r"/[a-z0-9_-]+/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{13,28})(?:/|$)",
                path_lower,
            )
            or re.search(r"[?&](?:id|user_id|basket_id|order_id|account_id|product_id)=\w+", endpoint.lower())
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
        location_hdr = (headers or {}).get("Location", "") or (headers or {}).get("location", "")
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
        normalized_payload = self._normalize_payload(payload, parameter=parameter, endpoint=url)
        payload_values = [str(v) for v in normalized_payload.values() if v is not None]

        # If path-based payload was embedded directly in URL without query params, inspect the path segment too
        if not payload_values:
            path_tail = urlparse(url).path.rsplit("/", 1)[-1]
            if path_tail:
                payload_values.append(path_tail)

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
            full_text = response.text or ""
            full_length = len(full_text)
            snippet = full_text[:1000]
            tags = self.extract_finding_tags(
                endpoint=url,
                status_code=response.status_code,
                response_body=full_text[:4000],
                payload_values=payload_values,
                headers=dict(response.headers),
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
                "resolved_url": response.url if isinstance(getattr(response, "url", None), str) and response.url else url,
                "tags": [],
            }