"""
execution/session.py  [MEMBRO 2]
------------------------------------
Molti target di test (Juice Shop, DVWA, bWAPP) hanno endpoint protetti
da autenticazione: per sondarli davvero serve un login preliminare, poi
riusare il token/cookie ottenuto su tutte le richieste successive.

Questa interfaccia tiene quella logica fuori dall'Execution Engine (che
resta puro "trasporto") e dal Mediator (che non deve sapere nulla di
HTTP): l'Engine chiede semplicemente `auth_headers()` prima di ogni
richiesta e le allega, qualunque sia il meccanismo sotto.
"""
from __future__ import annotations

import logging
import threading
from typing import Callable, Protocol

import requests

logger = logging.getLogger("sentinelgate.execution.session")


class SessionProvider(Protocol):
    def auth_headers(self) -> dict:
        """Header (tipicamente Authorization) da allegare a ogni richiesta."""
        ...


class NullSession:
    """Nessuna autenticazione — default per probe anonimi."""

    def auth_headers(self) -> dict:
        return {}


class TokenLoginSession:
    """
    Fa login UNA SOLA VOLTA (POST a `login_url` con le credenziali fornite
    da configurazione, mai hardcoded), estrae un token da un punto
    qualsiasi della risposta JSON (`token_json_path`, es.
    `("authentication", "token")` per Juice Shop) e lo riusa per tutte le
    richieste successive. Se il login fallisce, NON solleva eccezioni:
    logga un warning e l'Execution Engine prosegue senza autenticazione
    (fail-open sull'auth, non sull'allowlist — quella resta sempre
    fail-closed in execution/engine.py).

    `http_post` è iniettabile per i test, di default è `requests.post`.
    """

    def __init__(
        self,
        login_url: str,
        email: str,
        password: str,
        token_json_path: tuple[str, ...],
        http_post: Callable = requests.post,
        timeout_seconds: float = 8.0,
    ) -> None:
        self._login_url = login_url
        self._email = email
        self._password = password
        self._token_json_path = token_json_path
        self._http_post = http_post
        self._timeout = timeout_seconds
        self._token: str | None = None
        self._lock = threading.Lock()

    def auth_headers(self) -> dict:
        with self._lock:
            if self._token is None:
                self._login()
            return {"Authorization": f"Bearer {self._token}"} if self._token else {}

    def _login(self) -> None:
        try:
            resp = self._http_post(
                self._login_url,
                json={"email": self._email, "password": self._password},
                timeout=self._timeout,
            )
            value = resp.json()
            for key in self._token_json_path:
                value = value[key]
            self._token = value
            logger.info("Login riuscito su %s", self._login_url)
        except Exception as exc:  # qualunque cosa vada storta nel login non deve bloccare la pipeline
            logger.warning(
                "Login fallito su %s (%s) — proseguo senza autenticazione", self._login_url, exc
            )
            self._token = None
