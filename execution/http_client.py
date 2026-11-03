"""
execution/http_client.py  [MEMBRO 2]
--------------------------------------
Wrapper HTTP sottile, isolato dal resto della Execution Engine così da
poter essere sostituito con un trasporto fittizio nei test unitari senza
toccare la logica di dispatch per classe di vulnerabilità in engine.py.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

import requests


@dataclass(frozen=True)
class HttpResult:
    status_code: int
    headers: dict
    body: str
    elapsed_ms: float
    error: Optional[str] = None


class HttpClient:
    def __init__(self, timeout_seconds: float = 8.0) -> None:
        self._timeout = timeout_seconds
        self._session = requests.Session()

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        data: dict | str | None = None,
        json_body: dict | None = None,
        headers: dict | None = None,
    ) -> HttpResult:
        start = time.monotonic()
        try:
            resp = self._session.request(
                method=method.upper(),
                url=url,
                params=params,
                data=data,
                json=json_body,
                headers=headers,
                timeout=self._timeout,
                allow_redirects=False,
            )
            elapsed_ms = (time.monotonic() - start) * 1000
            return HttpResult(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body=resp.text[:20_000],  # tetto sulla dimensione salvata
                elapsed_ms=elapsed_ms,
            )
        except requests.RequestException as exc:
            elapsed_ms = (time.monotonic() - start) * 1000
            return HttpResult(status_code=-1, headers={}, body="", elapsed_ms=elapsed_ms, error=str(exc))
