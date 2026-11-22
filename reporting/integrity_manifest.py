"""Signed, explicit snapshots of one audit session's JSON files.

This detects differences relative to a previously trusted snapshot. A key
kept outside the audit directory protects the manifest from silent rewriting.
It is not a secure append-only log or proof of the origin of HTTP responses.
"""

from hashlib import sha256
from hmac import compare_digest, new as new_hmac
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, Optional, Union


MANIFEST_NAME = ".sentinelgate-integrity.manifest"
KEY_ENV = "SG_AUDIT_INTEGRITY_KEY"
_DOMAIN = b"SentinelGate audit manifest v1\x00"


def _encode(data: Any) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _secret(key: Optional[Union[str, bytes]]) -> bytes:
    if key is None:
        key = os.environ.get(KEY_ENV, "")

    if isinstance(key, str):
        key = key.encode("utf-8")

    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError(
            "An audit integrity key of at least 32 bytes is required; "
            "configure SG_AUDIT_INTEGRITY_KEY outside Git."
        )

    return key


def _files(directory: Path):
    if not directory.is_dir():
        raise OSError("Audit session folder does not exist")

    entries = []

    for entry in sorted(
        directory.iterdir(),
        key=lambda path: path.name,
    ):
        if not entry.name.endswith(".json"):
            continue

        if entry.is_symlink() or not entry.is_file():
            raise OSError("Unsafe JSON entry in audit session")

        blob = entry.read_bytes()

        entries.append({
            "name": entry.name,
            "sha256": sha256(blob).hexdigest(),
            "size_bytes": len(blob),
        })

    return entries


def _snapshot_payload(entries):
    return {
        "schema_version": 1,
        "algorithm": "HMAC-SHA256",
        "files": entries,
        "files_sha256": sha256(
            _encode(entries)
        ).hexdigest(),
    }


def seal_audit_directory(
    session_dir: Union[str, Path],
    key: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Seal once. Never automatically replace a baseline."""

    secret = _secret(key)
    directory = Path(session_dir)
    manifest_path = directory / MANIFEST_NAME

    if manifest_path.exists() or manifest_path.is_symlink():
        raise FileExistsError(
            "Audit session is already sealed; no overwrite"
        )

    entries = _files(directory)
    payload = _snapshot_payload(entries)

    signature = new_hmac(
        secret,
        _DOMAIN + _encode(payload),
        "sha256",
    ).hexdigest()

    content = json.dumps(
        {**payload, "signature": signature},
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
    ).encode("utf-8") + b"\n"

    descriptor = os.open(
        manifest_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())

    return {
        "state": "SEALED",
        "session_name": directory.name,
        "files_sealed": len(entries),
        "files_sha256": payload["files_sha256"],
        "manifest_name": MANIFEST_NAME,
    }


def verify_audit_directory(
    session_dir: Union[str, Path],
    key: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Verify a signed baseline; never write to disk."""

    directory = Path(session_dir)

    result = {
        "schema_version": "1.0",
        "session_name": directory.name,
        "manifest_name": MANIFEST_NAME,
        "state": "UNSEALED",
        "signature_valid": False,
        "files_sealed": 0,
        "files_checked": 0,
        "missing_files": [],
        "modified_files": [],
        "unexpected_files": [],
        "interpretation": (
            "VERIFIED means current JSON files match a "
            "key-authenticated snapshot. It does not prove "
            "event authenticity or prevent an attacker with "
            "the key from forging a new snapshot."
        ),
    }

    path = directory / MANIFEST_NAME

    if not directory.is_dir():
        result["state"] = "NO_SESSION"
        return result

    if path.is_symlink():
        result["state"] = "INVALID_MANIFEST"
        return result

    if not path.exists():
        return result

    try:
        signed = json.loads(
            path.read_text(encoding="utf-8")
        )

        if (
            not isinstance(signed, dict)
            or set(signed) != {
                "schema_version",
                "algorithm",
                "files",
                "files_sha256",
                "signature",
            }
        ):
            raise ValueError("Invalid manifest fields")

        if (
            type(signed["schema_version"]) is not int
            or signed["schema_version"] != 1
        ):
            raise ValueError("Invalid schema version")

        if signed["algorithm"] != "HMAC-SHA256":
            raise ValueError(
                "Unsupported signature algorithm"
            )

        items = signed["files"]

        if not isinstance(items, list):
            raise ValueError("Invalid files list")

        names = []

        for item in items:
            if (
                not isinstance(item, dict)
                or set(item) != {
                    "name",
                    "sha256",
                    "size_bytes",
                }
            ):
                raise ValueError("Invalid file entry")

            name = item["name"]

            if (
                not isinstance(name, str)
                or not name.endswith(".json")
                or not name
                or "/" in name
                or "\\" in name
                or name in (".", "..")
            ):
                raise ValueError("Unsafe file name")

            if (
                not isinstance(item["sha256"], str)
                or not re.fullmatch(
                    r"[0-9a-f]{64}",
                    item["sha256"],
                )
            ):
                raise ValueError("Invalid file digest")

            if (
                type(item["size_bytes"]) is not int
                or item["size_bytes"] < 0
            ):
                raise ValueError("Invalid file length")

            names.append(name)

        if names != sorted(set(names)):
            raise ValueError(
                "Unsorted or duplicate file entries"
            )

        if (
            not isinstance(signed["files_sha256"], str)
            or signed["files_sha256"]
                != sha256(_encode(items)).hexdigest()
        ):
            raise ValueError("Invalid aggregate digest")

        if (
            not isinstance(signed["signature"], str)
            or not re.fullmatch(
                r"[0-9a-f]{64}",
                signed["signature"],
            )
        ):
            raise ValueError("Invalid signature field")

    except (
        OSError,
        UnicodeError,
        ValueError,
        TypeError,
    ):
        result["state"] = "INVALID_MANIFEST"
        return result

    result["files_sealed"] = len(items)

    try:
        secret = _secret(key)

    except ValueError:
        result["state"] = "KEY_UNAVAILABLE"
        return result

    payload = {
        k: v
        for k, v in signed.items()
        if k != "signature"
    }

    computed = new_hmac(
        secret,
        _DOMAIN + _encode(payload),
        "sha256",
    ).hexdigest()

    if not compare_digest(
        computed,
        signed["signature"],
    ):
        result["state"] = "SIGNATURE_INVALID"
        return result

    result["signature_valid"] = True

    try:
        current_entries = _files(directory)

    except OSError:
        result["state"] = "READ_ERROR"
        return result

    result["files_checked"] = len(current_entries)

    sealed_map = {
        item["name"]: item
        for item in items
    }

    current_map = {
        item["name"]: item
        for item in current_entries
    }

    result["missing_files"] = sorted(
        sealed_map.keys() - current_map.keys()
    )

    result["unexpected_files"] = sorted(
        current_map.keys() - sealed_map.keys()
    )

    result["modified_files"] = sorted(
        name
        for name in sealed_map.keys() & current_map.keys()
        if sealed_map[name] != current_map[name]
    )

    result["state"] = (
        "MISMATCH"
        if (
            result["missing_files"]
            or result["unexpected_files"]
            or result["modified_files"]
        )
        else "VERIFIED"
    )

    return result
