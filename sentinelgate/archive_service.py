"""Local archive I/O. Reconciliation never starts a runner or replays decisions."""

import json
import logging
import os
from pathlib import Path
import re

from reporting.assessment_report import _publish, check_report_path, audit_report_dir, mirror_supervisor_session
from reporting.integrity_manifest import MANIFEST_NAME
from reporting.publication import (REPORT, PENDING, pending_delete, sync_directory, archive_lock, recover_publication,
                                   publication_event, _digest)
from reporting.session_catalog import (load_assessment_report_snapshot, OFFLINE_EVENT_MAX_BYTES,
                                       assessment_revisions)
from sentinelgate.supervisor import session_outcome

_LOGGER = logging.getLogger(__name__)


def publication_status(saved, accounting, invalid=False, receipt=None):
    revision = accounting.get("revision")
    source = saved.get("source_revision", (saved.get("progress_accounting") or {}).get("revision"))
    stale = invalid or bool(revision and source != accounting.get("archived_source_revision", revision))
    status = ("UNAVAILABLE" if invalid else "STALE" if stale else
              "PUBLISHED" if saved else "UNPUBLISHED")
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
    return dict(publication_status=status, journal_revision=revision, published_revision=source,
                publication_error=error, report_stale=stale)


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
    if status in {
        "CREATED", "READY", "RUNNING", "AWAITING_APPROVAL", "PAUSED",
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
    if paused or status == "paused":
        return "PAUSED"
    if awaiting_approval:
        return "AWAITING_APPROVAL"
    if running:
        return "RUNNING"
    if status in {"idle", "created"}:
        return "CREATED"
    if status in {"starting", "ready"}:
        return "READY"
    return "INTERRUPTED"


def supervisor_archive_reports(root, current_dir, running, state, recovery_errors,
                               invalid_archive_metadata_logged):
    root = Path(root)
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise OSError("Unsafe supervisor archive directory")
    reports = []
    for run_dir in root.iterdir():
        match = re.fullmatch(r"sg-([0-9a-f]{32})", run_dir.name)
        if not match or run_dir.is_symlink() or not run_dir.is_dir():
            continue
        run_id = match.group(1)
        metadata_path = run_dir / "supervisor-session.json"
        report_path = run_dir / "sentinelgate-wstg-report.json"
        if metadata_path.is_symlink() or report_path.is_symlink():
            _LOGGER.error("Unsafe supervisor archive file for run %s", run_id)
            reports.append({
                "run_id": run_id,
                "status": "FAILED",
                "turn_count": 0,
                "observation_count": 0,
                "report_available": False,
            })
            continue
        report_available = report_path.is_file() and run_dir.name not in recovery_errors
        metadata = {}
        if metadata_path.is_file():
            try:
                check_report_path(metadata_path)
                metadata = _read_metadata(metadata_path)
                _validate_metadata(run_dir, metadata)
            except (OSError, ValueError, RecursionError):
                if run_id not in invalid_archive_metadata_logged:
                    invalid_archive_metadata_logged.add(run_id)
                    _LOGGER.warning(
                        "Skipping unreadable supervisor archive metadata for run %s",
                        run_id,
                    )
                continue
            if (
                type(metadata) is not dict
                or metadata.get("version") != 1
                or metadata.get("run_id") != run_id
            ):
                if run_id not in invalid_archive_metadata_logged:
                    invalid_archive_metadata_logged.add(run_id)
                    _LOGGER.warning(
                        "Skipping invalid supervisor archive metadata for run %s",
                        run_id,
                    )
                continue
        if not metadata and not report_available and run_dir.name not in recovery_errors:
            continue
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
        if report_available:
            try:
                saved = load_assessment_report_snapshot(report_path)
                revision_count = len(assessment_revisions(report_path))
            except (OSError, ValueError):
                saved = {}
                report_available = False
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
            awaiting_approval=bool(
                is_current_run
                and state == "AWAITING_APPROVAL"
            ),
            paused=bool(
                is_current_run and state == "PAUSED"
            ),
        )
        if not current_thread:
            current_snapshot = saved.get("progress_accounting")
            if (saved.get("report_revision_id") and isinstance(current_snapshot, dict)
                    and type(current_snapshot.get("persisted_observations")) is int
                    and current_snapshot.get("revision") == accounting.get("archived_source_revision", accounting.get("revision"))
                    and saved.get("lifecycle") in {"BUDGET_EXHAUSTED", "FAILED", "STOPPED",
                                                   "INTERRUPTED", "COMPLETED"}):
                observation_count = accounting["persisted_observations"]
                session_state = saved["lifecycle"]
            elif status in {"RUNNING", "PAUSED", "AWAITING_APPROVAL", "running", "starting"}:
                session_state = "INTERRUPTED"
        archive = None
        if report_available:
            try:
                mirror = audit_report_dir(run_dir)
                if mirror.is_dir():
                    archive = str(mirror)
            except (OSError, ValueError):
                pass
        from reporting.integrity_manifest import verify_audit_directory
        integrity = verify_audit_directory(run_dir)
        receipt = None
        invalid = run_dir.name in recovery_errors
        if not invalid and not current_thread:
            try:
                for record in _records(run_dir / "publication-events.jsonl", receipts=True):
                    receipt = record
            except (OSError, ValueError, RecursionError):
                invalid = True
        publication = publication_status(saved, accounting, invalid, receipt)
        reports.append({
            "run_id": run_id,
            "current_stage": review.get("current_stage"),
            "review_state": review.get("review_state", saved.get("review_state", "UNKNOWN")),
            "archive_integrity": ("LEGACY_VERIFIED" if integrity["state"] == "VERIFIED"
                                  and integrity.get("coverage") == "LEGACY_TOP_LEVEL_JSON"
                                  else integrity["state"]),
            "archive_coverage": integrity.get("coverage"),
            **publication,
            "report_covered": report_path.name in integrity.get("covered_files", []),
            "audit_report_dir": archive,
            "revision_count": revision_count,
            "termination_reason": saved.get("termination_reason") if session_state == saved.get("lifecycle")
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
        })
    return sorted(
        reports,
        key=lambda item: item.get("created_at") or "",
        reverse=True,
    )[:100]
