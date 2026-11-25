"""Internal, single-use authorization state for a trusted gate and executor."""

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
