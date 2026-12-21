"""Local archive I/O. Reconciliation never starts a runner or replays decisions."""

import json
import logging
import os
from pathlib import Path
import re
from base64 import urlsafe_b64decode, urlsafe_b64encode

from reporting.assessment_report import _publish, check_report_path, audit_report_dir, mirror_supervisor_session
from reporting.integrity_manifest import MANIFEST_NAME, verify_audit_directory
from reporting.publication import (REPORT, PENDING, pending_delete, sync_directory, archive_lock, recover_publication,
                                   publication_event, _digest)
from reporting.session_catalog import (load_assessment_report_snapshot, OFFLINE_EVENT_MAX_BYTES,
                                       assessment_revisions)
from sentinelgate.supervisor import session_outcome

_LOGGER = logging.getLogger(__name__)


def publication_status(
    saved, accounting, invalid=False, receipt=None, *, session_state=None,
    editable=True,
):
    """Resolve publication truth once for live and catalog consumers."""
    revision = accounting.get("revision")
    source = saved.get("source_revision", (saved.get("progress_accounting") or {}).get("revision"))
    expected = accounting.get("archived_source_revision", revision)
    stale = not invalid and bool(source and revision and source != expected)
    status = "UNAVAILABLE" if invalid else "STALE" if stale else (
        "PUBLISHED" if saved else "UNPUBLISHED"
    )
    error = None
    if receipt and not invalid and receipt.get("event") == "REPORT_PUBLICATION_FAILED":
        failed_at = receipt.get("source_revision")
        if type(failed_at) is int and (not source or failed_at >= source):
            stale = True
            status = "FAILED"
            classification = receipt.get("error")
            error = classification if classification in (
                "INVALID_REPORT", "STORAGE_ERROR", "INTERRUPTED_PREPARATION",
                "INTERRUPTED_GENERATION") else "PUBLICATION_ERROR"
    retryable = session_state not in {
        None, "RUNNING", "PAUSED", "AWAITING_APPROVAL", "READY",
    } and editable
    return dict(
        publication_status=status,
        journal_revision=revision,
        published_revision=source,
        publication_error=error,
        report_stale=stale,
        publication_retry_eligible=bool(
            retryable and status in {"UNPUBLISHED", "FAILED", "STALE"}
        ),
    )


def _records(path, *, receipts=False):
    check_report_path(path)
    if not path.exists():
        return
    with path.open("rb") as stream:
        while raw := stream.readline(OFFLINE_EVENT_MAX_BYTES + 1):
            if len(raw) > OFFLINE_EVENT_MAX_BYTES:
                raise ValueError("Oversized journal record")
            try:
                row = json.loads(raw)
            except ValueError:
                # A torn final receipt is retained. The next append separates it
                # with a newline, so subsequent replay must also tolerate that fragment.
                if receipts and raw.startswith(b"{") and not raw.rstrip().endswith(b"}"):
                    continue
                raise ValueError("Invalid archive journal") from None
            if type(row) is not dict:
                raise ValueError("Invalid archive record")
            yield row


def reconcile(folder):
    folder = Path(folder).absolute()
    check_report_path(folder)
    path = folder / REPORT
    recovered = recover_publication(path)
    flush_deferred_metadata(folder)
    journal = folder / "evidence" / "session-events.jsonl"
    check_report_path(journal)
    if not journal.exists():
        if os.path.lexists(folder / "publication-events.jsonl"):
            raise ValueError("Missing source journal")
        return recovered
    if os.path.lexists(folder / MANIFEST_NAME):
        return recovered
    with archive_lock(folder):
        if os.path.lexists(folder / PENDING) or os.path.lexists(folder / MANIFEST_NAME):
            return recovered
        session = None
        revision = request = 0
        seen = set()
        generated = {}
        for row in _records(journal):
            revision += 1
            if revision == 1:
                session = row.get("session_id")
            if (not session or row.get("session_id") != session or row.get("revision") != revision
                    or type(row.get("data")) is not dict or not row.get("event_id")
                    or not isinstance(row["event_id"], str) or row["event_id"] in seen):
                raise ValueError("Inconsistent journal sequence")
            seen.add(row["event_id"])
            if row.get("event") == "REPORT_GENERATION_REQUESTED":
                request = revision
            if row.get("event") == "REPORT_GENERATED":
                generated[revision] = row["event_id"]
        if not request and not os.path.lexists(folder / "publication-events.jsonl"):
            return recovered  # Existing archives predate durable receipts.
        receipts = {}
        for row in _records(folder / "publication-events.jsonl", receipts=True):
            source = row.get("source_revision")
            event = row.get("event")
            if (type(source) is not int or not 1 <= source <= revision
                    or event not in {"REPORT_PUBLICATION_FAILED", "REPORT_PUBLICATION_COMPLETED",
                                     "REPORT_PUBLICATION_RECOVERED"}
                    or (event != "REPORT_PUBLICATION_FAILED" and source not in generated)):
                raise ValueError("Publication receipt conflicts with journal")
            receipts[source] = event
        committed = 0
        if path.exists():
            saved = load_assessment_report_snapshot(path)
            committed = saved.get("source_revision", (saved.get("progress_accounting") or {}).get("revision"))
            if (type(committed) is not int or saved.get("session_id") != session
                    or committed not in generated or saved.get("report_revision_id") != generated[committed]
                    or saved["progress_accounting"]["revision"] != committed):
                raise ValueError("Report does not belong to journal")
        if any(source > committed and event != "REPORT_PUBLICATION_FAILED"
               for source, event in receipts.items()):
            raise ValueError("Published generation missing")
        if committed:
            mirror = audit_report_dir(folder) / REPORT
            if os.path.lexists(mirror.parent / PENDING):
                raise ValueError("Pending mirror")
            for ext in (".json", ".html"):
                digest = _digest(path.with_suffix(ext))
                if not digest or digest != _digest(mirror.with_suffix(ext)):
                    raise ValueError("Unverified publication pair")
            if receipts.get(committed) not in {
                    "REPORT_PUBLICATION_COMPLETED", "REPORT_PUBLICATION_RECOVERED"}:
                publication_event(folder, "REPORT_PUBLICATION_RECOVERED", committed)
                recovered = "RECOVERED"
        latest = max(request, max(generated, default=0))
        if latest > committed and latest not in receipts:
            publication_event(folder, "REPORT_PUBLICATION_FAILED", latest, "INTERRUPTED_GENERATION")
            recovered = "INTERRUPTED_GENERATION"
        return recovered


def recover_workspace(root):
    errors = set()
    for folder in Path(root).glob("sg-*") if root else ():
        if not re.fullmatch(r"sg-[a-f0-9]{32}", folder.name):
            continue
        try:
            if pending_delete(folder).exists():
                raise ValueError("Incomplete deletion")
            result = reconcile(folder)
            if result:
                _LOGGER.warning("Report publication %s for %s", result, folder.name)
        except (OSError, ValueError, RecursionError):
            errors.add(folder.name)
            _LOGGER.error("Report publication requires manual recovery for %s", folder.name)
    return errors


from reporting.publication import (ARCHIVE_PENDING, MIRROR_PENDING, METADATA_LIMIT as _METADATA_LIMIT,
                                   mutation_blocker)


def _validate_metadata(folder, data):
    if not isinstance(data, dict):
        raise ValueError("Invalid supervisor metadata")
    # Earlier generic metadata users have no versioned session identity.
    if "run_id" in data or "version" in data:
        if (type(data.get("version")) is not int or data["version"] != 1
                or data.get("run_id") != folder.name.removeprefix("sg-")
                or any(type(data.get(k, 0)) is not int or data.get(k, 0) < 0
                       for k in ("turn_count", "observation_count"))
                or any(k in data and not isinstance(data[k], str)
                       for k in ("created_at", "updated_at", "status", "session_state"))):
            raise ValueError("Invalid supervisor metadata identity")
    elif not data:
        raise ValueError("Invalid supervisor metadata")
    elif (folder / "supervisor-session.json").exists():
        current = _read_metadata(folder / "supervisor-session.json")
        if "run_id" in current or "version" in current:
            raise ValueError("Missing supervisor metadata identity")


def _read_metadata(path):
    check_report_path(path)
    with path.open("rb") as stream:
        raw = stream.read(_METADATA_LIMIT + 1)
    if len(raw) > _METADATA_LIMIT:
        raise ValueError("Oversized supervisor metadata")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid supervisor metadata")
    return data


def _write_metadata(path, metadata):
    check_report_path(path)
    if not isinstance(metadata, dict):
        raise ValueError("Invalid supervisor metadata")
    text = json.dumps(metadata, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if len(text.encode("utf-8")) > _METADATA_LIMIT:
        raise ValueError("Oversized supervisor metadata")
    # _publish fsyncs a private temporary file before os.replace.
    _publish(path, text)
    sync_directory(path.parent)


def flush_deferred_metadata(run_dir):
    run_dir = Path(run_dir).absolute()
    if any(os.path.lexists(run_dir / name) for name in (ARCHIVE_PENDING, MIRROR_PENDING)):
        return _persist_metadata(run_dir, None)


def persist_supervisor_archive(run_dir, metadata):
    if not isinstance(metadata, dict):
        raise ValueError("Invalid supervisor metadata")
    return _persist_metadata(Path(run_dir).absolute(), metadata)


def _persist_metadata(run_dir, metadata):
    pending = run_dir / ARCHIVE_PENDING
    unsynced = run_dir / MIRROR_PENDING
    with archive_lock(run_dir):
        blocker = mutation_blocker([run_dir], allow=(ARCHIVE_PENDING, MIRROR_PENDING))
        if blocker == "SEALED":
            return "SKIPPED_SEALED"
        if blocker == "DELETION_INCOMPLETE":
            raise ValueError("Incomplete archive deletion")
        deferred = None
        if os.path.lexists(pending):
            deferred = _read_metadata(pending)
            _validate_metadata(run_dir, deferred)
        if metadata is not None:
            _validate_metadata(run_dir, metadata)
        if blocker:
            if metadata is not None:
                _write_metadata(pending, metadata)
            return "DEFERRED_PENDING_PUBLICATION"
        if deferred is None and metadata is None and not os.path.lexists(unsynced):
            return None
        if (run_dir / REPORT).is_file():
            _publish(unsynced, "pending")
            sync_directory(run_dir)
        if deferred is not None:
            write_archive_metadata(run_dir, deferred)
            pending.unlink()
            sync_directory(run_dir)
        if metadata is not None:
            write_archive_metadata(run_dir, metadata)
    if os.path.lexists(unsynced):
        try:
            mirror_supervisor_session(run_dir)
            if os.path.lexists(unsynced):
                return "DEFERRED_PENDING_MIRROR"
        except (OSError, ValueError):
            _LOGGER.warning("Mirror synchronization pending for %s", run_dir.name)
            return "DEFERRED_PENDING_MIRROR"
    return "PERSISTED"


def write_archive_metadata(run_dir, metadata):
    _write_metadata(run_dir / "supervisor-session.json", metadata)


def _supervisor_session_state(
    status, *, running=False, report_available=False, awaiting_approval=False,
    paused=False,
):
    if running:
        if paused:
            return "PAUSED"
        if awaiting_approval:
            return "AWAITING_APPROVAL"
        return "RUNNING"
    if status in {"RUNNING", "PAUSED", "AWAITING_APPROVAL", "running", "paused", "starting"}:
        return "INTERRUPTED"
    if status in {
        "CREATED", "READY",
        "BUDGET_EXHAUSTED", "COMPLETED", "FAILED", "INTERRUPTED", "STOPPED",
    }:
        return status
    if status == "failed":
        return "FAILED"
    if status in {"terminated", "killed", "stopped"}:
        return "STOPPED"
    if status == "interrupted":
        return "INTERRUPTED"
    if status == "max_turns":
        return "BUDGET_EXHAUSTED"
    if status in {"provider_complete", "completed"}:
        return "COMPLETED"
    if status in {"idle", "created"}:
        return "CREATED"
    if status in {"starting", "ready"}:
        return "READY"
    return "INTERRUPTED"


def _decode_catalog_cursor(cursor):
    if cursor is None or cursor == "":
        return None
    try:
        encoded = cursor.encode("ascii")
        payload = json.loads(
            urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4)).decode("utf-8")
        )
    except (UnicodeError, ValueError):
        raise ValueError("Invalid report cursor") from None
    if (type(payload) is not dict or set(payload) != {"created_at", "run_id"}
            or not isinstance(payload["created_at"], str)
            or not isinstance(payload["run_id"], str)
            or not re.fullmatch(r"[0-9a-f]{32}", payload["run_id"])):
        raise ValueError("Invalid report cursor")
    return payload["created_at"], payload["run_id"]


def _encode_catalog_cursor(created_at, run_id):
    payload = json.dumps(
        {"created_at": created_at or "", "run_id": run_id},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    return urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _safe_catalog_candidates(root, recovery_errors, logged):
    candidates = []
    unreadable = 0
    for run_dir in root.iterdir():
        match = re.fullmatch(r"sg-([0-9a-f]{32})", run_dir.name)
        if not match or run_dir.is_symlink() or not run_dir.is_dir():
            continue
        run_id = match.group(1)
        metadata_path = run_dir / "supervisor-session.json"
        report_path = run_dir / REPORT
        unsafe = (
            metadata_path.is_symlink()
            or report_path.is_symlink()
            or run_dir.is_symlink()
            or not run_dir.is_dir()
        )
        metadata = {}
        if metadata_path.is_file() and not unsafe:
            try:
                check_report_path(metadata_path)
                metadata = _read_metadata(metadata_path)
                _validate_metadata(run_dir, metadata)
                if metadata.get("version") != 1 or metadata.get("run_id") != run_id:
                    raise ValueError("Invalid supervisor metadata identity")
            except (OSError, ValueError, RecursionError):
                unsafe = True
        if unsafe:
            unreadable += 1
            if run_id not in logged:
                logged.add(run_id)
                _LOGGER.warning(
                    "Skipping unreadable supervisor archive metadata for run %s",
                    run_id,
                )
            continue
        if not metadata and not report_path.is_file():
            continue
        created_at = metadata.get("created_at")
        if not isinstance(created_at, str):
            created_at = ""
        candidates.append((created_at, run_id, run_dir, metadata))
    candidates.sort(key=lambda row: (row[0], row[1]), reverse=True)
    return candidates, unreadable


def _supervisor_archive_entry(
    run_dir, metadata, current_dir, running, state, recovery_errors,
):
    run_id = run_dir.name.removeprefix("sg-")
    report_path = run_dir / REPORT
    report_available = report_path.is_file() and run_dir.name not in recovery_errors
    target_id = metadata.get("target_id")
    observation_count = metadata.get("observation_count", 0)
    turn_count = metadata.get("turn_count", 0)
    if type(observation_count) is not int or observation_count < 0:
        observation_count = 0
    if type(turn_count) is not int or turn_count < 0:
        turn_count = 0
    review = {}
    evidence_dir = run_dir / "evidence"
    accounting = {}
    saved = {}
    revision_count = 0
    snapshot_status = "LEGACY_UNVERSIONED"
    report_history = []
    current_immutable_id = None
    history_expected_count = 0
    history_copy_count = 0
    report_unreadable = False
    invalid = run_dir.name in recovery_errors
    if invalid:
        snapshot_status = "UNAVAILABLE"
        history_status_override = "UNAVAILABLE"
    else:
        history_status_override = None
    if report_available:
        try:
            from reporting.session_catalog import assessment_snapshot_status
            saved = load_assessment_report_snapshot(report_path)
            snapshot_status, history_expected_count, history_copy_count = (
                assessment_snapshot_status(report_path)
            )
            history_paths = assessment_revisions(report_path)
            report_history = [
                {
                    "immutable_id": path.stem.removeprefix(
                        report_path.stem + "-"
                    ),
                    "report_revision_id": item.get("report_revision_id"),
                    "source_revision": item.get(
                        "source_revision",
                        (item.get("progress_accounting") or {}).get("revision"),
                    ),
                }
                for path in history_paths
                if path.parent.name.endswith("_history")
                for item in (load_assessment_report_snapshot(path),)
            ]
            revision_count = len(report_history)
            if report_history and snapshot_status == "VALIDATED":
                current_immutable_id = report_history[-1]["immutable_id"]
        except (OSError, ValueError):
            saved = {}
            report_available = False
            snapshot_status = "UNAVAILABLE"
            report_history = []
            report_unreadable = True
    if evidence_dir.is_dir() and not evidence_dir.is_symlink() and run_dir.name not in recovery_errors:
        from evidence_store.repository import EvidenceRepository

        repository = EvidenceRepository(storage_dir=str(evidence_dir), rebuild_projection=False)
        accounting = repository.get_session_accounting()
        if accounting["revision"]:
            review = repository.review_projection()
        if accounting["revision"]:
            observation_count = accounting["persisted_observations"]
        else:
            observation_count = len(repository.get_evidence_records(
                target_id=target_id if isinstance(target_id, str) else None
            ))
    status = metadata.get("session_state") or metadata.get("status", "")
    is_current_run = current_dir == run_dir
    current_thread = is_current_run and running
    session_state = _supervisor_session_state(
        status,
        running=bool(current_thread),
        report_available=report_available,
        awaiting_approval=bool(is_current_run and state == "AWAITING_APPROVAL"),
        paused=bool(is_current_run and state == "PAUSED"),
    )
    if not current_thread:
        current_snapshot = saved.get("progress_accounting")
        if (saved.get("report_revision_id") and isinstance(current_snapshot, dict)
                and type(current_snapshot.get("persisted_observations")) is int
                and current_snapshot.get("revision") == accounting.get(
                    "archived_source_revision", accounting.get("revision"))
                and saved.get("lifecycle") in {
                    "BUDGET_EXHAUSTED", "FAILED", "STOPPED", "INTERRUPTED", "COMPLETED",
                }):
            observation_count = accounting["persisted_observations"]
            session_state = saved["lifecycle"]
    archive = None
    if report_available:
        try:
            mirror = audit_report_dir(run_dir)
            if mirror.is_dir():
                archive = str(mirror)
        except (OSError, ValueError):
            pass
    integrity = verify_audit_directory(run_dir)
    receipt = None
    if not invalid and not current_thread:
        try:
            for record in _records(run_dir / "publication-events.jsonl", receipts=True):
                receipt = record
        except (OSError, ValueError, RecursionError):
            invalid = True
    engagement = saved.get("engagement")
    current_stage = review.get(
        "current_stage",
        engagement.get("stage") if isinstance(engagement, dict) else None,
    )
    review_state = review.get("review_state", saved.get("review_state", "UNKNOWN"))
    publication = publication_status(
        saved, accounting, invalid or report_unreadable, receipt,
        session_state=session_state,
        editable=current_stage != "SIGNED_OFF_AND_ARCHIVED",
    )
    history_status = history_status_override or (
        "UNAVAILABLE" if report_unreadable
        else "COMPLETE" if snapshot_status == "VALIDATED"
        else "NONE" if not history_expected_count and not history_copy_count
        else "PARTIAL" if history_copy_count
        else "MISSING"
    )
    orphan_reasons = []
    if snapshot_status == "UNAVAILABLE" or not report_available:
        orphan_reasons.append("SNAPSHOT_UNAVAILABLE")
    if history_status in {"UNAVAILABLE", "MISSING"}:
        orphan_reasons.append("REPORT_HISTORY_UNAVAILABLE")
    if publication["publication_status"] in {"UNAVAILABLE", "UNPUBLISHED", "FAILED"}:
        orphan_reasons.append("PUBLICATION_UNAVAILABLE")
    if invalid or run_dir.name in recovery_errors:
        orphan_reasons.append("RECOVERY_REQUIRED")
    is_orphan = bool(orphan_reasons) and not current_thread
    cleanup_eligible = bool(is_orphan and current_stage != "SIGNED_OFF_AND_ARCHIVED")
    return {
        "run_id": run_id,
        "current_snapshot": {
            "immutable_id": current_immutable_id,
            "report_revision_id": saved.get("report_revision_id"),
            "source_revision": saved.get(
                "source_revision",
                (saved.get("progress_accounting") or {}).get("revision"),
            ),
        } if saved else None,
        "snapshot_status": snapshot_status,
        "history_status": history_status,
        "history_expected_count": history_expected_count,
        "history_copy_count": history_copy_count,
        "report_history": report_history,
        "is_orphan": is_orphan,
        "orphan_reasons": orphan_reasons,
        "cleanup_eligible": cleanup_eligible,
        "current_stage": current_stage,
        "review_state": review_state,
        "archive_integrity": ("LEGACY_VERIFIED" if integrity["state"] == "VERIFIED"
                              and integrity.get("coverage") == "LEGACY_TOP_LEVEL_JSON"
                              else integrity["state"]),
        "archive_recovery_required": bool(
            invalid
            or run_dir.name in recovery_errors
            or any(os.path.lexists(run_dir / name)
                   for name in (ARCHIVE_PENDING, MIRROR_PENDING))
        ),
        "archive_coverage": integrity.get("coverage"),
        "integrity_deferred": False,
        **publication,
        "report_covered": report_path.name in integrity.get("covered_files", []),
        "audit_report_dir": archive,
        "revision_count": revision_count,
        "termination_reason": saved.get("termination_reason")
            if session_state == saved.get("lifecycle")
            else session_outcome([], session_state)["termination_reason"],
        "assessment_completeness": (saved.get("assessment_completeness") or "INCOMPLETE")
            if session_state == "COMPLETED" and not publication["report_stale"] else "INCOMPLETE",
        "target_id": target_id if isinstance(target_id, str) else None,
        "status": session_state,
        "turn_count": turn_count,
        "observation_count": observation_count,
        "accounting": accounting,
        "metadata_pending": any(os.path.lexists(run_dir / name)
                                for name in (ARCHIVE_PENDING, MIRROR_PENDING)),
        "report_available": report_available,
        "created_at": metadata.get("created_at"),
    }


def supervisor_report_catalog(
    root, current_dir, running, state, recovery_errors,
    invalid_archive_metadata_logged, *, cursor=None, page_size=100,
):
    root = Path(root)
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise OSError("Unsafe supervisor archive directory")
    if type(page_size) is not int or not 1 <= page_size <= 100:
        raise ValueError("Invalid report page size")
    all_candidates, unreadable = _safe_catalog_candidates(
        root, recovery_errors, invalid_archive_metadata_logged
    )
    candidates = list(all_candidates)
    after = _decode_catalog_cursor(cursor)
    if after is not None:
        candidates = [row for row in candidates if (row[0], row[1]) < after]
    page = candidates[:page_size]
    reports = []
    for _, _, run_dir, metadata in page:
        try:
            reports.append(_supervisor_archive_entry(
                run_dir, metadata, current_dir, running, state, recovery_errors
            ))
        except (OSError, ValueError, RecursionError):
            unreadable += 1
            run_id = run_dir.name.removeprefix("sg-")
            if run_id not in invalid_archive_metadata_logged:
                invalid_archive_metadata_logged.add(run_id)
                _LOGGER.warning(
                    "Skipping unreadable supervisor archive metadata for run %s",
                    run_id,
                )
    next_cursor = None
    if len(candidates) > page_size:
        created_at, run_id, _, _ = page[-1]
        next_cursor = _encode_catalog_cursor(created_at, run_id)
    active = None
    active_path = Path(current_dir) if current_dir is not None else None
    if active_path is not None and all(row[2] != active_path for row in page):
        selected = next((row for row in all_candidates if row[2] == active_path), None)
        if selected is not None:
            try:
                active = _supervisor_archive_entry(
                    active_path, selected[3], current_dir, running, state,
                    recovery_errors,
                )
            except (OSError, ValueError, RecursionError):
                unreadable += 1
                run_id = active_path.name.removeprefix("sg-")
                if run_id not in invalid_archive_metadata_logged:
                    invalid_archive_metadata_logged.add(run_id)
                    _LOGGER.warning(
                        "Skipping unreadable supervisor archive metadata for run %s",
                        run_id,
                    )
    return {
        "reports": reports,
        "total_count": len(all_candidates),
        "cursor": next_cursor,
        "integrity_deferred": len(all_candidates) > len(page),
        "unreadable_count": unreadable,
        "recovery_notice": (
            f"{unreadable} unreadable supervisor archive folder(s) were safely omitted."
            if unreadable else None
        ),
        "active_report": active,
    }


def supervisor_archive_reports(root, current_dir, running, state, recovery_errors,
                               invalid_archive_metadata_logged):
    return supervisor_report_catalog(
        root, current_dir, running, state, recovery_errors,
        invalid_archive_metadata_logged,
    )["reports"]


def diagnose_saved_run(run_dir, *, recovery_errors=()):
    """Inspect a saved run directory and return structured orphan diagnostics."""
    from reporting.assessment_report import is_report_link
    from reporting.session_catalog import assessment_snapshot_status

    run_dir = Path(run_dir).absolute()
    run_id = run_dir.name.removeprefix("sg-")
    reasons = []
    if not re.fullmatch(r"sg-[0-9a-f]{32}", run_dir.name):
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["INVALID_RUN_ID"],
            "deletable": False,
            "detail": "Run directory name is not a valid SentinelGate run identifier.",
        }
    try:
        check_report_path(run_dir)
    except (OSError, ValueError):
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["UNSAFE_PATH"],
            "deletable": False,
            "detail": "Run directory failed path safety validation.",
        }
    if not run_dir.exists():
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["REPORT_NOT_FOUND"],
            "deletable": False,
            "detail": "Run directory does not exist.",
        }
    if not run_dir.is_dir() or run_dir.is_symlink() or run_dir.resolve() != run_dir:
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["UNSAFE_PATH"],
            "deletable": False,
            "detail": "Run directory is not a safe real directory.",
        }
    if any(is_report_link(child) for child in run_dir.rglob("*")):
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["UNSAFE_ARCHIVE_ENTRY"],
            "deletable": False,
            "detail": "Run directory contains symbolic links or junctions.",
        }
    archived = False
    journal = run_dir / "evidence" / "session-events.jsonl"
    if journal.is_file() and not journal.is_symlink():
        try:
            from evidence_store.repository import EvidenceRepository
            repo = EvidenceRepository(storage_dir=str(journal.parent), rebuild_projection=False)
            archived = repo.is_archived()
        except (OSError, ValueError, RecursionError):
            reasons.append("JOURNAL_UNREADABLE")
    if archived:
        return {
            "run_id": run_id,
            "is_orphan": False,
            "orphan_reasons": ["SESSION_ARCHIVED"],
            "deletable": False,
            "detail": "Signed and archived reviews are protected from cleanup.",
        }
    if run_dir.name in set(recovery_errors or ()):
        reasons.append("RECOVERY_REQUIRED")
    if os.path.lexists(pending_delete(run_dir)):
        reasons.append("INCOMPLETE_DELETION")
    metadata_path = run_dir / "supervisor-session.json"
    if metadata_path.exists():
        try:
            _validate_metadata(run_dir, _read_metadata(metadata_path))
        except (OSError, ValueError, RecursionError):
            reasons.append("METADATA_INVALID")
    report_path = run_dir / REPORT
    if not report_path.is_file():
        reasons.append("SNAPSHOT_UNAVAILABLE")
        reasons.append("PUBLICATION_UNAVAILABLE")
    else:
        try:
            load_assessment_report_snapshot(report_path)
            snap_status, expected_count, copy_count = assessment_snapshot_status(report_path)
            if snap_status == "UNAVAILABLE":
                reasons.append("SNAPSHOT_UNAVAILABLE")
            elif expected_count and copy_count < expected_count:
                reasons.append("REPORT_HISTORY_UNAVAILABLE")
            elif snap_status == "LEGACY_UNVERSIONED" and not (report_path.parent / (report_path.stem + "_history")).is_dir():
                reasons.append("REPORT_HISTORY_UNAVAILABLE")
        except (OSError, ValueError, RecursionError):
            reasons.append("SNAPSHOT_UNAVAILABLE")
    try:
        mirror = audit_report_dir(run_dir)
        if mirror.exists() and (mirror.is_symlink() or not mirror.is_dir() or mirror.resolve() != mirror):
            reasons.append("MIRROR_UNSAFE")
        elif (report_path.is_file() and mirror.exists() and not (mirror / REPORT).is_file()):
            reasons.append("PUBLICATION_UNAVAILABLE")
    except (OSError, ValueError):
        reasons.append("MIRROR_UNAVAILABLE")
    for marker_name in (PENDING, ARCHIVE_PENDING, MIRROR_PENDING):
        if os.path.lexists(run_dir / marker_name):
            reasons.append("PUBLICATION_MARKER_PRESENT")
            break
    reasons = list(dict.fromkeys(reasons))
    is_orphan = bool(reasons)
    detail = (
        "Orphan run eligible for cleanup due to: " + ", ".join(reasons) + "."
        if is_orphan
        else "Run has a valid snapshot, report history, and publication state."
    )
    return {
        "run_id": run_id,
        "is_orphan": is_orphan,
        "orphan_reasons": reasons,
        "deletable": is_orphan and "MIRROR_UNSAFE" not in reasons,
        "detail": detail,
    }


def cleanup_orphan_run(
    root,
    run_id,
    *,
    recovery_errors=None,
    action="delete",
    reason="",
):
    """Safely delete or archive an orphan saved run whose snapshot/history/publication is unavailable."""
    import shutil
    from datetime import datetime, timezone
    from reporting.assessment_report import is_report_link

    if action not in {"delete", "archive"}:
        raise ValueError("INVALID_CLEANUP_ACTION")
    if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
        raise FileNotFoundError("REPORT_NOT_FOUND")
    root = Path(root).absolute()
    run_dir = root / f"sg-{run_id}"
    if not run_dir.exists():
        raise FileNotFoundError("REPORT_NOT_FOUND")
    diag = diagnose_saved_run(run_dir, recovery_errors=recovery_errors or ())
    if "SESSION_ARCHIVED" in diag["orphan_reasons"]:
        raise PermissionError("SESSION_ARCHIVED")
    if not diag["is_orphan"]:
        raise RuntimeError("NOT_AN_ORPHAN_RUN")
    if not diag["deletable"]:
        raise PermissionError("ARCHIVE_RECOVERY_REQUIRED")

    folders = []
    try:
        mirror = audit_report_dir(run_dir)
    except (OSError, ValueError):
        mirror = None
    for folder in dict.fromkeys(item for item in (mirror, run_dir) if item is not None):
        if not folder.exists():
            continue
        if not folder.is_dir() or folder.is_symlink() or folder.resolve() != folder:
            raise PermissionError("ARCHIVE_RECOVERY_REQUIRED")
        if any(is_report_link(child) for child in folder.rglob("*")):
            raise PermissionError("ARCHIVE_RECOVERY_REQUIRED")
        folders.append(folder)

    safe_reason = str(reason or "").strip()[:500] or diag["detail"]
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    marker = pending_delete(run_dir)
    removed_paths = []
    archived_paths = []
    with archive_lock(*folders):
        if action == "archive":
            archive_root = root / ".orphan_archive"
            archive_root.mkdir(parents=True, exist_ok=True)
            dest = archive_root / f"sg-{run_id}-{timestamp}"
            dest.mkdir(parents=True, exist_ok=False)
            for idx, folder in enumerate(folders):
                target_name = "primary" if folder == run_dir else f"mirror-{idx}"
                shutil.move(str(folder), str(dest / target_name))
                archived_paths.append(str(dest / target_name))
            receipt = {
                "run_id": run_id,
                "action": "archive",
                "archived_at": datetime.now(timezone.utc).isoformat(),
                "orphan_reasons": diag["orphan_reasons"],
                "diagnostic_reason": safe_reason,
                "archived_paths": archived_paths,
            }
            (dest / "cleanup-receipt.json").write_text(
                json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
            )
            if os.path.lexists(marker):
                marker.unlink()
            sync_directory(archive_root)
            sync_directory(root)
        else:
            for folder in folders:
                shutil.rmtree(folder)
                removed_paths.append(str(folder))
                sync_directory(folder.parent)
            if os.path.lexists(marker):
                marker.unlink()
                sync_directory(marker.parent)
    if recovery_errors is not None:
        recovery_errors.discard(run_dir.name)
    return {
        "ok": True,
        "run_id": run_id,
        "action": action,
        "orphan_reasons": diag["orphan_reasons"],
        "diagnostic_reason": safe_reason,
        "detail": diag["detail"],
        "removed_paths": removed_paths,
        "archived_paths": archived_paths,
    }
