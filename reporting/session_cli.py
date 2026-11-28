"""Explicit operator CLI for saved SentinelGate audit sessions.

Run with: py -m reporting.session_cli list
          py -m reporting.session_cli verify SESSION_NAME
          py -m reporting.session_cli seal SESSION_NAME --confirm-seal
"""

import argparse
import json
from pathlib import Path
import time
from typing import Optional, Sequence

from dotenv import load_dotenv

from reporting.integrity_manifest import (
    seal_audit_directory,
    verify_audit_directory,
)
from reporting.session_catalog import (
    _SESSION,
    list_session_integrity,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MIN_IDLE_SECONDS = 600


def session_path(audit_root: Path, name: str) -> Path:
    """Accept only an existing direct-child session directory."""
    if (
        not isinstance(name, str)
        or name in {".", ".."}
        or _SESSION.fullmatch(name) is None
    ):
        raise ValueError(
            "Invalid session name (use a name from 'list')"
        )

    root = Path(audit_root)

    if root.is_symlink() or not root.is_dir():
        raise ValueError("Audit root is missing or unsafe")

    folder = root / name

    if folder.is_symlink():
        raise ValueError(
            "Symlinked audit sessions are not allowed"
        )

    if not folder.is_dir():
        raise FileNotFoundError("Audit session not found")

    if folder.resolve().parent != root.resolve():
        raise ValueError(
            "Session escaped the audit root"
        )

    return folder


def seal_saved_session(
    audit_root: Path,
    session: str,
    *,
    now: Optional[float] = None,
) -> dict:
    """Sign a nonempty session after ten minutes of inactivity.

    This is an inactivity check, not an exclusive writer lock.
    The campaign must have finished before sealing.
    """
    folder = session_path(audit_root, session)
    json_files = sorted(folder.glob("*.json"))

    if not json_files:
        raise ValueError(
            "Refusing to seal an empty session"
        )

    latest = folder.stat().st_mtime

    for path in json_files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(
                "Unsafe audit JSON entry"
            )

        latest = max(
            latest,
            path.stat().st_mtime,
        )

    clock = time.time() if now is None else now

    if clock - latest < MIN_IDLE_SECONDS:
        raise ValueError(
            "Session may still be active; "
            "wait for 10 minutes of inactivity"
        )

    return seal_audit_directory(folder)


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    audit_root: Optional[Path] = None,
) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read or explicitly seal SentinelGate audit sessions"
        )
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    commands.add_parser(
        "list",
        help="List recent sessions and their integrity states",
    )

    verify = commands.add_parser(
        "verify",
        help="Verify a saved session without writing",
    )

    verify.add_argument("session")

    seal = commands.add_parser(
        "seal",
        help="Sign a completed session once",
    )

    seal.add_argument("session")

    seal.add_argument(
        "--confirm-seal",
        action="store_true",
        required=True,
        help="Explicitly authorize creating the manifest",
    )

    retention = commands.add_parser("retention-check", help="Review one closed offline run without deleting it")
    retention.add_argument("run_id")
    retention.add_argument("--audit-root", type=Path, required=True)
    retention.add_argument("--older-than-days", type=int, required=True)

    args = parser.parse_args(argv)
    if args.command == "retention-check":
        from reporting.session_catalog import inspect_offline_retention
        try:
            output = inspect_offline_retention(args.audit_root, args.run_id,
                                               older_than_days=args.older_than_days)
        except (ValueError, OSError, RecursionError):
            parser.exit(2, "Offline retention check refused: invalid journal or retention input\n")
        print(json.dumps(output, indent=2, ensure_ascii=True))
        return 0

    # Environment variables take precedence over .env.
    # Never display the signing key.
    load_dotenv(
        PROJECT_ROOT / ".env",
        override=False,
    )

    root = (
        audit_root
        if audit_root is not None
        else PROJECT_ROOT / "audit_logs"
    )

    try:
        if args.command == "list":
            output = list_session_integrity(root)

        elif args.command == "verify":
            output = verify_audit_directory(
                session_path(root, args.session)
            )

        else:
            output = seal_saved_session(
                root,
                args.session,
            )

    except (
        ValueError,
        FileNotFoundError,
        OSError,
    ) as exc:
        parser.exit(
            2,
            f"Audit session operation refused: {exc}\n",
        )

    print(json.dumps(
        output,
        indent=2,
        ensure_ascii=False,
    ))

    if (
        args.command == "verify"
        and output["state"] != "VERIFIED"
    ):
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
