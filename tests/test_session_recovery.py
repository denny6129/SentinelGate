"""Fault injection for durable state and protected archives."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from evidence_store.repository import EvidenceRepository, JournalWriteError
from reporting import publication as pub
from reporting import assessment_report as reports
from reporting.session_catalog import load_assessment_report_snapshot, assessment_revisions
from sentinelgate import archive_service as service
from sentinelgate.supervisor import SupervisorSession


def test_committed_projection_pending(tmp_path, monkeypatch):
    repo = EvidenceRepository(str(tmp_path))
    session = SupervisorSession(evidence_repository=repo)
    def unavailable():
        raise PermissionError()
    monkeypatch.setattr(repo, "_write_session_state", unavailable)
    state = session.record_event("SESSION_CREATED")
    assert state["commit_status"] == "COMMITTED_PROJECTION_PENDING"
    assert len(state["history"]) == 1
    restored = EvidenceRepository(str(tmp_path))
    assert restored.load_session_events() == repo.load_session_events()
    assert json.loads((tmp_path / "session-state.json").read_bytes())["revision"] == 1


def test_uncertain_append(tmp_path, monkeypatch):
    repo = EvidenceRepository(str(tmp_path))
    session = SupervisorSession(evidence_repository=repo)
    def uncertain(fd):
        raise OSError()
    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", uncertain)
        with pytest.raises(JournalWriteError, match="APPEND_UNCERTAIN"):
            session.record_event("SESSION_CREATED")
    assert len(session.snapshot()["history"]) == len(repo.load_session_events()) == 1
    with pytest.raises(JournalWriteError, match="APPEND_UNCERTAIN"):
        repo.append_session_event({"event": "SESSION_CREATED"})
    assert EvidenceRepository(str(tmp_path)).load_session_events() == repo.load_session_events()


def test_writer_conflict(tmp_path):
    repo = EvidenceRepository(str(tmp_path))
    repo.append_session_event({"event": "SESSION_CREATED"})
    child = """
import sys
from evidence_store.repository import EvidenceRepository, JournalWriteError
repo = EvidenceRepository(sys.argv[1], rebuild_projection=False)
try:
    repo.append_session_event({"event":"SESSION_ACTIVITY"})
except JournalWriteError as exc:
    sys.exit(73 if exc.outcome == "PRECOMMIT_FAILED" else 74)
"""
    with pub.archive_lock(tmp_path):
        process = subprocess.run([sys.executable, "-c", child, str(tmp_path)],
                                 cwd=Path(__file__).parents[1], timeout=15)
    assert process.returncode == 73
    assert repo.append_session_event({"event": "SESSION_ACTIVITY"})["revision"] == 2


def test_event_limits(tmp_path):
    repo = EvidenceRepository(str(tmp_path))
    with pytest.raises(ValueError, match="Oversized"):
        repo.append_session_event({"event": "X", "message": "?" * pub.EVENT_LIMIT})
    path = tmp_path / "session-events.jsonl"
    path.write_bytes(b"x" * (pub.EVENT_LIMIT + 1))
    with pytest.raises(ValueError, match="Oversized"):
        EvidenceRepository(str(tmp_path))
    assert path.stat().st_size == pub.EVENT_LIMIT + 1


def test_mirror_retry_and_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    folder = tmp_path / ("sg-" + "a" * 32)
    reports.persist_verified_findings_report(reports.build_verified_findings_report([], []),
                                              folder / pub.REPORT)
    data = dict(version=1, run_id="a"*32, status="completed", note="x" * (1024*1024))
    with monkeypatch.context() as patch:
        def fail(*args):
            raise OSError()
        patch.setattr(service, "mirror_supervisor_session", fail)
        assert service.persist_supervisor_archive(folder, data) == "DEFERRED_PENDING_MIRROR"
    assert (folder / pub.MIRROR_PENDING).exists()
    assert service.flush_deferred_metadata(folder) == "PERSISTED"
    assert not (folder / pub.MIRROR_PENDING).exists()
    assert service.supervisor_archive_reports(tmp_path, None, False, None, set(), set())[0]["run_id"] == data["run_id"]
    path = folder / "supervisor-session.json"
    assert path.read_bytes() == (reports.audit_report_dir(folder) / path.name).read_bytes()
    pending = folder / pub.ARCHIVE_PENDING
    pending.write_text(json.dumps(dict(data, run_id="b"*32)))
    with pytest.raises(ValueError, match="identity"):
        service.flush_deferred_metadata(folder)
    assert pending.exists() and json.loads(path.read_bytes()) == data


def test_marker_size_and_real_collision(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / pub.REPORT
    mirror = reports.audit_report_dir(path.parent) / pub.REPORT
    with pytest.raises(ValueError, match="Oversized publication"):
        pub.publish(path, mirror, "20261217T120000000000Z-00000001", "x"*16384, "{}", "", "{}")
    with pytest.raises(ValueError, match="Duplicate publication"):
        pub.publish(path, mirror, "20261217T120000000000Z-0000ab8b", "id", "{}", "", "{}")
    assert not (path.parent / pub.PENDING).exists() and not list(tmp_path.rglob("*.stage"))


@pytest.mark.parametrize("contents", [
    b"{",
    json.dumps({"version": 1, "run_id": "b" * 32}).encode(),
])
def test_invalid_archive_metadata_is_retained(tmp_path, contents):
    folder = tmp_path / ("sg-" + "a" * 32)
    folder.mkdir()
    path = folder / "supervisor-session.json"
    path.write_bytes(contents)
    logged = set()

    assert service.supervisor_archive_reports(tmp_path, None, False, None, set(), logged) == []
    assert service.supervisor_archive_reports(tmp_path, None, False, None, set(), logged) == []
    assert path.read_bytes() == contents
    assert logged == {"a" * 32}


def test_order_and_aggregates(tmp_path):
    path = tmp_path / pub.REPORT
    folder = tmp_path / (path.stem + "_history")
    folder.mkdir()
    report = reports.build_verified_findings_report([], [])
    history = []
    for i, suffix in enumerate(["z", "a"], 1):
        history.append(dict(session_revision=i, report_revision_id=suffix, event_id=suffix))
        report.update(session_id="test", source_revision=i, report_revision_id=suffix,
                      report_revision_history=history, progress_accounting={"revision": i},
                      evidence_inventory={"observations": []})
        (folder / (path.stem + "-" + suffix + ".json")).write_text(json.dumps(report))
    path.write_text(json.dumps(report))
    assert [load_assessment_report_snapshot(item)["source_revision"]
            for item in assessment_revisions(path)] == [1, 2]
    report["coverage_counts"]["NOT_ASSESSED"] = 0
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="aggregates"):
        load_assessment_report_snapshot(path)


def test_delete_protected_and_partial(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from tests.test_supervised_workspace import _runtime_test_app
    from reporting.integrity_manifest import MANIFEST_NAME
    import shutil

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    app, broker = _runtime_test_app(tmp_path)
    run_id = "a" * 32
    folder = broker.root / ("sg-" + run_id)
    reports.persist_verified_findings_report(reports.build_verified_findings_report([], []),
                                              folder / pub.REPORT)
    mirror = reports.audit_report_dir(folder)
    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}
    url = "/api/v1/supervisor/reports/" + run_id
    with TestClient(app, base_url=origin, headers=headers) as client:
        for root, name in ((mirror, MANIFEST_NAME), (folder, MANIFEST_NAME),
                           (mirror, pub.ARCHIVE_PENDING), (folder, pub.PENDING),
                           (folder, pub.ARCHIVE_PENDING), (folder, pub.MIRROR_PENDING),
                           (folder, "supervisor-session.json")):
            marker = root / name
            marker.write_bytes(b"{")
            assert client.delete(url).status_code == 409
            assert folder.exists() and mirror.exists()
            marker.unlink()
        original = shutil.rmtree

        def remove(path, *args, **kwargs):
            if path == folder:
                raise PermissionError()
            return original(path, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(shutil, "rmtree", remove)
            assert client.delete(url).status_code == 503
        assert folder.exists() and not mirror.exists() and pub.pending_delete(folder).exists()
        assert client.delete(url).status_code == 409


@pytest.mark.parametrize("removed", ["primary", "mirror"])
def test_partial_archive_deletion_is_retained(tmp_path, monkeypatch, removed):
    import shutil
    from fastapi.testclient import TestClient
    from tests.test_supervised_workspace import _runtime_test_app

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    app, broker = _runtime_test_app(tmp_path)
    run_id = "a" * 32
    folder = broker.root / ("sg-" + run_id)
    reports.persist_verified_findings_report(reports.build_verified_findings_report([], []),
                                              folder / pub.REPORT)
    mirror = reports.audit_report_dir(folder)
    removed_path = folder if removed == "primary" else mirror
    retained_path = mirror if removed == "primary" else folder
    shutil.rmtree(removed_path)
    marker = pub.pending_delete(folder)
    marker.touch()
    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}

    with TestClient(app, base_url=origin, headers=headers) as client:
        assert client.delete("/api/v1/supervisor/reports/" + run_id).status_code == 409

    assert not removed_path.exists() and retained_path.exists() and marker.exists()


def test_completion_requires_resolved_coverage():
    from sentinelgate.supervisor import session_outcome
    events = [dict(event="EXECUTION_OUTCOME", lifecycle="COMPLETED"), dict(event="REVIEW_COMPLETED")]
    counts = dict(evaluated_controls=97, wstg_total=97, coverage_resolved=True)
    assert session_outcome(events, accounting=counts)["assessment_completeness"] == "COMPLETE"
    for partial in ({}, dict(counts, evaluated_controls=96), dict(counts, coverage_resolved=False)):
        assert session_outcome(events, accounting=partial)["assessment_completeness"] == "INCOMPLETE"


def test_shutdown_independent_cleanup(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from tests.test_supervised_workspace import (
        _runtime_test_app, _managed_runtime_fixtures, _start_managed_runtime,
    )
    app, broker = _runtime_test_app(tmp_path)
    container, docker, process, headers, body = _managed_runtime_fixtures(tmp_path, monkeypatch, broker)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        _start_managed_runtime(client, headers, body)
        process.terminate.side_effect = RuntimeError()
    assert any(call.args[0][1:] == ["rm", "-f", container] for call in docker.call_args_list)
