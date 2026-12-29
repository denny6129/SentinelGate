"""Recoverable publication of local report pairs under ordered archive locks."""

from contextlib import contextmanager, ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from uuid import uuid4

from sentinelgate.common import OrderedLock, ARCHIVE
PUBLICATION_LOCK = OrderedLock(ARCHIVE)
PENDING = ".sentinelgate-publication-pending"
REPORT = "sentinelgate-wstg-report.json"
ARCHIVE_PENDING = ".sentinelgate-archive-pending.json"
MIRROR_PENDING = ".sentinelgate-mirror-pending"
TRANSACTION_LIMIT = 16384
METADATA_LIMIT = 16 * 1024 * 1024
EVENT_LIMIT = 1024 * 1024
MANIFEST_LIMIT = 16 * 1024 * 1024


def pending_delete(folder):
    return folder.parent / ("." + folder.name + ".deleting")


def mutation_blocker(roots, *, allow=()):
    for root in roots:
        if os.path.lexists(pending_delete(root)):
            return "DELETION_INCOMPLETE"
        if os.path.lexists(root / MANIFEST_NAME):
            return "SEALED"
        for name in (PENDING, ARCHIVE_PENDING, MIRROR_PENDING):
            if name not in allow and os.path.lexists(root / name):
                return "PENDING"
    return None



def sync_directory(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def archive_lock(*directories):
    from reporting.assessment_report import check_report_path

    with PUBLICATION_LOCK, ExitStack() as stack:
        for directory in sorted(set(directories)):
            path = directory / ".sentinelgate-writer.lock"
            # Workspace archives must remain locked while both trees are
            # removed, including on Windows where open files cannot be deleted.
            if re.fullmatch(r"sg-[a-f0-9]{32}", directory.name):
                path = directory.parent / ("." + directory.name + ".writer.lock")
            check_report_path(path)
            handle = stack.enter_context(path.open("a+b"))
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _digest(path):
    from reporting.assessment_report import check_report_path
    check_report_path(path)
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError("Invalid publication artifact")
    digest = sha256()
    with path.open("rb") as stream:
        while block := stream.read(65536):
            digest.update(block)
    return digest.hexdigest()


def _layout(destination, mirror, revision, metadata):
    for path in dict.fromkeys((destination, mirror)):
        for ext in (".html", ".json"):
            history = path.parent / (path.stem + "_history")
            yield history / (path.stem + "-" + revision + ext), True
            yield path.with_suffix(ext), False
    yield mirror.parent / "errors-and-blocks.json", False
    if metadata:
        yield mirror.parent / "supervisor-session.json", False


def _read(marker):
    from reporting.assessment_report import check_report_path
    check_report_path(marker)
    with marker.open("rb") as stream:
        raw = stream.read(TRANSACTION_LIMIT + 1)
    if len(raw) > TRANSACTION_LIMIT:
        raise ValueError("Oversized publication transaction")
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("Invalid publication transaction")
    return record


def _check_unsealed(roots):
    if mutation_blocker(roots, allow=(PENDING, ARCHIVE_PENDING, MIRROR_PENDING)):
        raise ValueError("Cannot publish to a sealed archive or incomplete deletion")


def publication_event(directory, event, revision, classification=None):
    """Keep publication receipts independent of the decisions they describe."""
    from reporting.assessment_report import check_report_path
    if type(revision) is not int:
        return
    _check_unsealed([directory])
    path = directory / "publication-events.jsonl"
    check_report_path(path)
    line = json.dumps(dict(event=event, source_revision=revision, error=classification)).encode() + b"\n"
    with path.open("a+b") as stream:
        size = stream.tell()
        stream.seek(max(0, size - 512))
        tail = stream.read()
        if tail.endswith(line):
            return
        stream.write((b"\n" if tail and not tail.endswith(b"\n") else b"") + line)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(directory)


def _transaction_text(record):
    payload = json.dumps(record, sort_keys=True)
    return json.dumps(dict(record, checksum=sha256(payload.encode()).hexdigest()))


def _load_transaction(path):
    record = _read(path)
    checksum = record.pop("checksum", None)
    if checksum != sha256(json.dumps(record, sort_keys=True).encode()).hexdigest():
        raise ValueError("Invalid publication transaction checksum")
    return record


def _stage_path(path: Path, token: str, version: int = 2) -> Path:
    if version == 1:
        return path.with_name(f".{path.name}.{token}.stage")
    tag = sha256(path.name.encode("utf-8")).hexdigest()[:4]
    return path.with_name(f".sg-{token}-{tag}.stage")


def _staged_layout(destination, mirror, tx):
    seen = set()
    for path, immutable in _layout(destination, mirror, tx["proposed"], tx["metadata"]):
        stage = _stage_path(path, tx["id"], tx["version"])
        if stage in seen:
            raise ValueError("Duplicate publication stage path")
        seen.add(stage)
        yield path, immutable, stage


def _finish(destination, mirror, tx, *, recovering=True):
    roots = list(dict.fromkeys((destination.parent, mirror.parent)))
    _check_unsealed(roots)
    revision = tx.get("proposed")
    token = tx.get("id")
    if (type(tx.get("version")) is not int or tx["version"] not in (1, 2)
            or tx.get("state") not in ("PREPARING", "READY")
            or type(token) is not str or not re.fullmatch(r"[a-f0-9]{32}", token)
            or not re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-[a-f0-9]{8}", str(revision))
            or tx.get("destination") != destination.name or tx.get("mirror") != str(mirror)
            or not isinstance(tx.get("session_id"), str)
            or type(tx.get("metadata")) is not bool
            or not isinstance(tx.get("artifacts"), list)):
        raise ValueError("Invalid publication transaction")
    for root in roots[1:]:
        marker = root / PENDING
        if os.path.lexists(marker) and _read(marker) != {"version": tx["version"], "id": token}:
            raise ValueError("Conflicting publication markers")
    layout = list(_staged_layout(destination, mirror, tx))
    if len(layout) != len(tx["artifacts"]):
        raise ValueError("Incomplete publication inventory")
    ready = tx["state"] == "READY"
    entries = []
    pairs = {}
    for (path, immutable, stage), item in zip(layout, tx["artifacts"]):
        if not isinstance(item, dict) or item.get("path") != str(path):
            raise ValueError("Unexpected publication path")
        old, new = item.get("old"), item.get("new")
        if (not re.fullmatch("[a-f0-9]{64}", str(new)) or "old" not in item
                or (old is not None and not re.fullmatch("[a-f0-9]{64}", str(old)))
                or (path == destination and tx.get("previous") != old)
                or (immutable and old is not None)):
            raise ValueError("Invalid publication digest")
        if immutable or path in (destination, mirror, destination.with_suffix(".html"),
                                 mirror.with_suffix(".html")):
            if pairs.setdefault(path.suffix, new) != new:
                raise ValueError("Divergent report copies")
        current, staged = _digest(path), _digest(stage)
        if (current not in (old, new) or staged not in (None, new)
                or (not ready and current != old)):
            raise ValueError("Ambiguous report generation requires manual recovery")
        entries.append((path, stage, immutable, current, new if ready else old))
    if ready:
        # A missing stage can be reconstructed from a verified duplicate, even
        # across volumes. Validate all sources before installing any targets.
        from reporting.assessment_report import _publish
        sources = {}
        for path, stage, _, current, expected in entries:
            if current == expected:
                sources[expected] = path
            elif stage.exists():
                sources[expected] = stage
        if any(expected not in sources for *_, expected in entries):
            raise ValueError("Missing staged artifact requires manual recovery")
        for path, stage, _, current, expected in entries:
            if current != expected and not stage.exists():
                source = sources[expected]
                if source.stat().st_size > 64 * 1024 * 1024:
                    raise ValueError("Oversized recovery artifact")
                _publish(stage, source.read_bytes().decode("utf-8"), immutable=True)
                sync_directory(stage.parent)
        for path, stage, immutable, current, expected in entries:
            if current != expected:
                if immutable:
                    os.link(stage, path)
                else:
                    os.replace(stage, path)
                sync_directory(path.parent)
    for path, _, _, _, expected in entries:
        if _digest(path) != expected:
            raise ValueError("Publication verification failed")
    if ready:
        publication_event(destination.parent,
                          "REPORT_PUBLICATION_RECOVERED" if recovering else "REPORT_PUBLICATION_COMPLETED",
                          tx.get("source_revision"))
    elif recovering:
        publication_event(destination.parent, "REPORT_PUBLICATION_FAILED", tx.get("source_revision"),
                          "INTERRUPTED_PREPARATION")
    for _, stage, *_ in entries:
        stage.unlink(missing_ok=True)
    for root in reversed(roots):
        (root / PENDING).unlink(missing_ok=True)
        sync_directory(root)
    return "RECOVERED" if ready else "ROLLED_BACK"


def recover_publication(destination):
    from reporting.assessment_report import audit_report_dir

    destination = Path(destination).absolute()
    marker = destination.parent / PENDING
    if not os.path.lexists(marker):
        return None
    mirror = audit_report_dir(destination.parent) / REPORT
    with archive_lock(destination.parent, mirror.parent):
        if not os.path.lexists(marker):
            return None
        result = _finish(destination, mirror, _load_transaction(marker))
    _flush_metadata(destination.parent)
    return result


def _flush_metadata(folder):
    # Flush only after releasing both file locks. The report is already committed.
    from sentinelgate.archive_service import flush_deferred_metadata
    try:
        flush_deferred_metadata(folder)
    except (OSError, ValueError):
        import logging
        logging.getLogger(__name__).warning("Deferred metadata still pending for %s", folder.name)


def publish(destination, mirror, revision, session_id, json_text, html_text, diagnostics, source_revision=None):
    from reporting.assessment_report import _publish, check_report_path

    destination, mirror = destination.absolute(), mirror.absolute()
    roots = list(dict.fromkeys((destination.parent, mirror.parent)))
    for root in roots:
        check_report_path(root)
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
    with archive_lock(*roots):
        _check_unsealed(roots)
        marker = roots[0] / PENDING
        if os.path.lexists(marker):
            _finish(destination, mirror, _load_transaction(marker))
        if os.path.lexists(roots[-1] / PENDING):
            raise ValueError("Incomplete mirror publication")
        source = roots[0] / "supervisor-session.json"
        check_report_path(source)
        metadata = len(roots) > 1 and source.is_file()
        token = uuid4().hex
        tx = dict(version=2, id=token, session_id=session_id or roots[0].name,
                  previous=_digest(destination), proposed=revision, source_revision=source_revision, state="PREPARING",
                  destination=destination.name, mirror=str(mirror), metadata=metadata, artifacts=[])
        # A new revision can be allocated on a historical filename collision.
        # Keep v1/v2 derivation identical for all previously written markers.
        stages = []
        for path, immutable, stage in _staged_layout(destination, mirror, tx):
            old = _digest(path)
            if immutable and old is not None:
                raise FileExistsError("Revision already exists")
            path.parent.mkdir(mode=0o700, exist_ok=True)
            content = html_text if path.suffix == ".html" else json_text
            if path == mirror.parent / "errors-and-blocks.json":
                content = diagnostics
            elif path == mirror.parent / source.name:
                if source.stat().st_size > METADATA_LIMIT:
                    raise ValueError("Oversized session metadata")
                content = source.read_bytes().decode("utf-8")
            tx["artifacts"].append(dict(path=str(path), old=old,
                                        new=sha256(content.encode()).hexdigest()))
            stages.append((stage, content))
        marker_text = _transaction_text(tx)
        if len(marker_text.encode()) > TRANSACTION_LIMIT:
            raise ValueError("Oversized publication transaction")
        _publish(marker, marker_text, immutable=True)
        sync_directory(roots[0])
        try:
            for root in roots[1:]:
                _publish(root / PENDING, json.dumps(dict(version=2, id=token)), immutable=True)
                sync_directory(root)
            for (stage, content), item in zip(stages, tx["artifacts"]):
                _publish(stage, content, immutable=True)
                sync_directory(stage.parent)
                if _digest(stage) != item["new"]:
                    raise ValueError("Invalid staged report")
            tx["state"] = "READY"
            _publish(marker, _transaction_text(tx))
            sync_directory(roots[0])
        except BaseException:
            _finish(destination, mirror, _load_transaction(marker), recovering=False)
            raise
        _finish(destination, mirror, tx, recovering=False)
    _flush_metadata(destination.parent)

# --- Merged from reporting/integrity_manifest.py ---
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
