"""Read-only integrity status for existing SentinelGate audit sessions.

Never accepts arbitrary filesystem paths; never creates or seals a session.
"""

from pathlib import Path
import re
from typing import Optional, Union

from reporting.integrity_manifest import verify_audit_directory

_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_MAX_SESSIONS = 40


def list_session_integrity(
    audit_root: Union[str, Path],
    session: Optional[str] = None,
) -> dict:
    """Check up to 40 saved sessions, or one named session.

    A session name must be a single directory component.
    This function never writes to the audit directory.
    """

    if session is not None and (
        not isinstance(session, str)
        or _SESSION.fullmatch(session) is None
        or session in {".", ".."}
    ):
        raise ValueError("Invalid audit session name")

    root = Path(audit_root)

    if root.is_symlink():
        raise ValueError("Audit root may not be a symlink")

    if not root.exists():
        if session is not None:
            raise FileNotFoundError("Audit session not found")

        return {
            "schema_version": "1.0",
            "scope": "saved_audit_session_integrity",
            "total_sessions": 0,
            "inspected_sessions": 0,
            "truncated": False,
            "sessions": [],
        }

    if not root.is_dir():
        raise ValueError("Audit root is not a directory")

    folders = {
        item.name: item
        for item in root.iterdir()
        if (
            _SESSION.fullmatch(item.name)
            and item.name not in {".", ".."}
            and not item.is_symlink()
            and item.is_dir()
        )
    }

    if session is not None:
        if session not in folders:
            raise FileNotFoundError("Audit session not found")

        names = [session]

    else:
        names = sorted(
            folders,
            reverse=True,
        )[:_MAX_SESSIONS]

    rows = []

    for name in names:
        result = verify_audit_directory(
            folders[name]
        )

        rows.append({
            "session": name,
            "state": result["state"],
            "signature_valid": result["signature_valid"],
            "files_sealed": result["files_sealed"],
            "files_checked": result["files_checked"],
            "missing_files": result["missing_files"],
            "modified_files": result["modified_files"],
            "unexpected_files": result["unexpected_files"],
        })

    return {
        "schema_version": "1.0",
        "scope": "saved_audit_session_integrity",
        "total_sessions": len(folders),
        "inspected_sessions": len(rows),
        "truncated": (
            session is None
            and len(folders) > _MAX_SESSIONS
        ),
        "sessions": rows,
        "interpretation": (
            "Read-only integrity of existing audit folders. "
            "UNSEALED is not verified. A valid signature "
            "detects changes since sealing, not the truth "
            "of the original events."
        ),
    }


def read_offline_run_report(audit_root, run_id):
    """Read an existing offline journal; never create or resume a run."""
    import json
    from reporting.integrity_manifest import MANIFEST_NAME

    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Invalid run ID")

    root = Path(audit_root)
    folder = root / run_id

    if root.resolve(strict=True) != root or folder.is_symlink():
        raise ValueError("Unsafe audit path")
    if not folder.is_dir():
        raise FileNotFoundError("Run journal not found")
    if folder.resolve(strict=True) != folder:
        raise ValueError("Unsafe run directory")

    metadata = None
    decisions = []
    closed = 0
    targets = set()
    total_bytes = 0

    for entry in folder.iterdir():
        if entry.name != MANIFEST_NAME and entry.suffix != ".json":
            continue

        if entry.is_symlink() or not entry.is_file() or entry.resolve(strict=True) != entry:
            raise ValueError("Unsafe journal entry")

        size = entry.stat().st_size
        total_bytes += size

        if size > 1024 * 1024 or total_bytes > 32 * 1024 * 1024:
            raise ValueError("Journal exceeds report size limit")

        if entry.name == MANIFEST_NAME:
            continue

        event = json.loads(entry.read_text(encoding="utf-8"))

        if (not isinstance(event, dict) or event.get("run_id") != run_id
                or event.get("mode") != "offline"
                or event.get("observed_http_response") is not False):
            raise ValueError("Invalid or foreign run event")

        target_id = event.get("target_id")
        if not isinstance(target_id, str) or not target_id:
            raise ValueError("Invalid target ID")
        targets.add(target_id)

        status = event.get("status")

        if status == "RUN_CREATED" and metadata is None:
            metadata = event.get("metadata")
            if not isinstance(metadata, dict):
                raise ValueError("Invalid run metadata")
            if metadata.get("target_id") != event.get("target_id"):
                raise ValueError("Inconsistent target ID")
        elif status == "RUN_DECISION":
            decisions.append(event)
        elif status == "RUN_CLOSED":
            closed += 1
        else:
            raise ValueError("Unexpected run event")

    if metadata is None or closed > 1:
        raise ValueError("Incomplete or ambiguous run journal")

    keys = ("run_id", "target_id", "schema_version", "policy_digest")

    if (metadata.get("run_id") != run_id or metadata.get("mode") != "offline"
            or type(metadata.get("schema_version")) is not int
            or any(not isinstance(metadata.get(key), str) or not metadata[key]
                   for key in ("run_id", "target_id", "policy_digest"))
            or targets != {metadata["target_id"]}):
        raise ValueError("Invalid run metadata")

    counts = {"ALLOW": 0, "DENY": 0}

    for event in decisions:
        result = event.get("decision_result")
        if (not isinstance(result, dict)
                or event.get("target_id") != metadata["target_id"]
                or any(result.get(key) != metadata[key] for key in keys)
                or result.get("decision") not in ("ALLOW", "DENY")
                or result.get("approved") is not (result.get("decision") == "ALLOW")):
            raise ValueError("Inconsistent run decision")

        counts[result["decision"]] += 1

    integrity = verify_audit_directory(folder)

    return {
        **{key: metadata[key] for key in keys},
        "mode": "offline",
        "closed": bool(closed),
        "decision_events": len(decisions),
        "decision_counts": counts,
        "http_observed": 0,
        "integrity_state": integrity["state"],
        "signature_valid": integrity["signature_valid"],
    }
