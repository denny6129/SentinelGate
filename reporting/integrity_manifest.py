"""Signed, explicit snapshots of one audit session's covered files.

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


from reporting.publication import MANIFEST_LIMIT, mutation_blocker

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


def _files(directory: Path, version=2):
    from reporting.assessment_report import is_report_link

    entries = []

    def collect(folder):
        if is_report_link(folder):
            raise OSError("Unsafe archive directory")
        for entry in folder.iterdir():
            if is_report_link(entry):
                raise OSError("Unsafe archive link")
            if version == 2 and entry.is_dir():
                collect(entry)
                continue
            if not entry.name.endswith((".json",) if version == 1 else
                                       (".json", ".jsonl", ".html", ".sarif")):
                continue
            if not entry.is_file():
                raise OSError("Unsafe archive entry")
            digest = sha256()
            length = 0
            with entry.open("rb") as stream:
                while block := stream.read(65536):
                    digest.update(block)
                    length += len(block)
            entries.append({"name": entry.relative_to(directory).as_posix(),
                            "sha256": digest.hexdigest(), "size_bytes": length})

    collect(directory)
    return sorted(entries, key=lambda row: row["name"])


def _snapshot_payload(entries):
    return {
        "schema_version": 2,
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

    from reporting.publication import archive_lock, PENDING
    directory = Path(session_dir).absolute()
    with archive_lock(directory):
        if mutation_blocker([directory]) in {"PENDING", "DELETION_INCOMPLETE"}:
            raise ValueError("Incomplete report publication")
        return _seal(directory, _secret(key))


def _seal(directory, secret):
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

    from reporting.assessment_report import _publish
    from reporting.publication import sync_directory

    if len(content) > MANIFEST_LIMIT:
        raise ValueError("Oversized integrity manifest")
    _publish(manifest_path, content.decode("utf-8"), immutable=True)
    sync_directory(directory)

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
            "VERIFIED means current covered files match a "
            "key-authenticated snapshot. It does not prove "
            "event authenticity or prevent an attacker with "
            "the key from forging a new snapshot."
        ),
    }

    path = directory / MANIFEST_NAME

    if not directory.is_dir():
        result["state"] = "NO_SESSION"
        return result

    from reporting.publication import PENDING
    if mutation_blocker([directory]) in {"PENDING", "DELETION_INCOMPLETE"}:
        result["state"] = "INCOMPLETE"
        return result

    if path.is_symlink():
        result["state"] = "INVALID_MANIFEST"
        return result

    if not path.exists():
        return result

    try:
        with path.open("rb") as stream:
            raw = stream.read(MANIFEST_LIMIT + 1)
        if len(raw) > MANIFEST_LIMIT:
            raise ValueError("Oversized integrity manifest")
        signed = json.loads(raw.decode("utf-8"))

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
            or signed["schema_version"] not in (1, 2)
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
                or not name.endswith((".json", ".jsonl", ".html", ".sarif"))
                or any(part in {"", ".", ".."} for part in name.split("/"))
                or ":" in name
                or not name
                or (signed["schema_version"] == 1 and "/" in name)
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
        RecursionError,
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
    result["covered_files"] = names

    try:
        result["coverage"] = ("LEGACY_TOP_LEVEL_JSON" if signed["schema_version"] == 1
                              else "RECURSIVE_JSON_JSONL_HTML_SARIF")
        current_entries = _files(directory, signed["schema_version"])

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
