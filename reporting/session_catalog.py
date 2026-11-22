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
