"""
config.py  [MEMBRO 2]
------------------------
Configurazione minima letta da variabili d'ambiente, pensata per
combaciare con `docker-compose.yml`: il target gira su un hostname
interno alla rete `sentinelgate-net` (es. `target-app`), quindi
l'allowlist e il base URL vanno parametrizzati, mai hardcoded.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    target_base_url: str
    allowed_hosts: frozenset[str]
    evidence_path: str
    audit_log_path: str
    http_timeout_seconds: float
    min_request_interval_seconds: float
    # Login opzionale: se login_url è vuoto, l'Execution Engine lavora
    # senza autenticazione (NullSession).
    login_url: str
    login_email: str
    login_password: str
    login_token_json_path: tuple[str, ...]


def load_settings() -> Settings:
    target_base_url = os.environ.get("SENTINELGATE_TARGET_URL", "http://target-app:3000")
    allowed_hosts_raw = os.environ.get("SENTINELGATE_ALLOWED_HOSTS", "target-app")
    token_path_raw = os.environ.get("SENTINELGATE_LOGIN_TOKEN_PATH", "")

    return Settings(
        target_base_url=target_base_url,
        allowed_hosts=frozenset(h.strip() for h in allowed_hosts_raw.split(",") if h.strip()),
        evidence_path=os.environ.get("SENTINELGATE_EVIDENCE_PATH", "./data/evidence.json"),
        audit_log_path=os.environ.get("SENTINELGATE_AUDIT_LOG_PATH", "./data/audit.jsonl"),
        http_timeout_seconds=float(os.environ.get("SENTINELGATE_HTTP_TIMEOUT", "8.0")),
        min_request_interval_seconds=float(os.environ.get("SENTINELGATE_MIN_REQUEST_INTERVAL", "0.0")),
        login_url=os.environ.get("SENTINELGATE_LOGIN_URL", ""),
        login_email=os.environ.get("SENTINELGATE_LOGIN_EMAIL", ""),
        login_password=os.environ.get("SENTINELGATE_LOGIN_PASSWORD", ""),
        login_token_json_path=tuple(p.strip() for p in token_path_raw.split(",") if p.strip()),
    )
