"""Kill a separate writer at filesystem durability boundaries."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from reporting.assessment_report import audit_report_dir, build_verified_findings_report, persist_verified_findings_report
from reporting.publication import PENDING, REPORT, recover_publication

CHILD = """
import os, sys
from reporting import publication
from reporting.assessment_report import build_verified_findings_report, persist_verified_findings_report

original = publication.sync_directory
step = 0

def stop_at_boundary(path):
    global step
    original(path)
    step += 1
    if step == int(sys.argv[2]):
        os._exit(73)

publication.sync_directory = stop_at_boundary
persist_verified_findings_report(build_verified_findings_report([], [], target_id="new"), sys.argv[1])
"""


@pytest.mark.parametrize("boundary", range(1, 23))
def test_crash(tmp_path, monkeypatch, boundary):
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / REPORT
    history = persist_verified_findings_report(build_verified_findings_report([], [], target_id="old"), path)
    previous = {p: p.read_bytes() for p in history.iterdir()}
    process = subprocess.run([sys.executable, "-c", CHILD, str(path), str(boundary)],
                             cwd=Path(__file__).parents[1], timeout=30)
    assert process.returncode == 73
    recover_publication(path)
    assert recover_publication(path) is None
    mirror = audit_report_dir(path.parent) / REPORT
    for filename in (path, mirror):
        assert not (filename.parent / PENDING).exists()
        assert filename.read_bytes() == path.read_bytes()
        assert filename.with_suffix(".html").read_bytes() == path.with_suffix(".html").read_bytes()
    assert json.loads(path.read_bytes())["target_id"] == ("old" if boundary < 12 else "new")
    assert all(p.read_bytes() == data for p, data in previous.items())
    assert not list(tmp_path.rglob("*.stage"))


def test_ambiguous_transaction_is_retained(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / REPORT
    persist_verified_findings_report(build_verified_findings_report([], [], target_id="old"), path)
    result = subprocess.run([sys.executable, "-c", CHILD, str(path), "12"],
                            cwd=Path(__file__).parents[1], timeout=30)
    assert result.returncode == 73
    marker = path.parent / PENDING
    original = marker.read_bytes()
    path.write_bytes(b"unexpected")
    with pytest.raises(ValueError, match="Ambiguous"):
        recover_publication(path)
    assert marker.read_bytes() == original and path.read_bytes() == b"unexpected"


def test_startup_reconciles_both_receipt_gaps(tmp_path, monkeypatch):
    from evidence_store.repository import EvidenceRepository
    from sentinelgate.archive_service import recover_workspace
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    folder = tmp_path / ("sg-" + "a" * 32)
    repo = EvidenceRepository(storage_dir=str(folder / "evidence"))
    repo.append_session_event({"event": "REPORT_GENERATION_REQUESTED"})
    source = repo.append_session_event({"event": "REPORT_GENERATED"})
    report = build_verified_findings_report([], [], target_id="sample")
    report.update(session_id=source["session_id"], report_revision_id=source["event_id"],
                  source_revision=2, progress_accounting={"revision": 2},
                  report_revision_history=[dict(event_id=source["event_id"],
                    report_revision_id=source["event_id"], session_revision=2)],
                  evidence_inventory={"observations": []})
    persist_verified_findings_report(report, folder / REPORT)
    receipts = folder / "publication-events.jsonl"
    receipts.write_bytes(b'{"event":')
    repo.append_session_event({"event": "REPORT_GENERATION_REQUESTED"})
    journal = folder / "evidence" / "session-events.jsonl"
    original = journal.read_bytes()
    assert recover_workspace(tmp_path) == set()
    from sentinelgate.archive_service import supervisor_archive_reports
    entry, = supervisor_archive_reports(tmp_path, None, False, None, set(), set())
    assert entry["publication_status"] == "FAILED"
    assert entry["report_stale"] and entry["journal_revision"] == 3 and entry["published_revision"] == 2
    repaired = receipts.read_bytes()
    assert repaired.startswith(b'{"event":')
    assert [json.loads(row)["event"] for row in repaired.splitlines()[1:]] == [
        "REPORT_PUBLICATION_RECOVERED", "REPORT_PUBLICATION_FAILED"]
    assert recover_workspace(tmp_path) == set()
    assert receipts.read_bytes() == repaired and journal.read_bytes() == original
    receipts.write_bytes(repaired + b'{"event":"REPORT_PUBLICATION_COMPLETED","source_revision":99}\n')
    assert recover_workspace(tmp_path) == {folder.name}
    assert journal.read_bytes() == original
