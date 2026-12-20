"""Kill a separate writer at filesystem durability boundaries."""

import json
from pathlib import Path
import subprocess
import sys
from copy import deepcopy

import pytest

import os

from evidence_store.repository import EvidenceRepository, JournalWriteError
from reporting import assessment_report as reports
from reporting import publication as pub
from reporting.session_catalog import (
    assessment_revisions, assessment_snapshot_status,
    load_assessment_report_snapshot,
)
from sentinelgate import archive_service as service
from sentinelgate.supervisor import SupervisorSession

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


def test_deep_stage_path(tmp_path):
    from reporting.publication import _stage_path
    path = tmp_path.joinpath(*(["directory"] * 27), REPORT)
    stage = _stage_path(path, "a" * 32)
    assert len(str(stage)) > 260 and len(stage.name) == 47
    try:
        stage.parent.mkdir(parents=True)
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 206:
            pytest.skip("Windows MAX_PATH is unavailable for the deep fixture")
        raise
    stage.write_bytes(b"test")
    assert stage.read_bytes() == b"test"


def test_legacy_ready_recovery(tmp_path, monkeypatch):
    from reporting import publication as pub
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / REPORT
    result = subprocess.run([sys.executable, "-c", CHILD, str(path), "12"],
                            cwd=Path(__file__).parents[1], timeout=30)
    assert result.returncode == 73
    marker = path.parent / PENDING
    tx = pub._load_transaction(marker)
    assert tx["version"] == 2 and tx["state"] == "READY"
    tx["version"] = 1
    for item in tx["artifacts"]:
        target = Path(item["path"])
        pub._stage_path(target, tx["id"]).rename(target.with_name(f".{target.name}.{tx['id']}.stage"))
    marker.write_text(pub._transaction_text(tx))
    (Path(tx["mirror"]).parent / PENDING).write_text(json.dumps(dict(version=1, id=tx["id"])))
    assert recover_publication(path) == "RECOVERED"
    assert json.loads(path.read_bytes())["target_id"] == "new"
    assert not list(tmp_path.rglob("*.stage"))


def test_stage_collision(tmp_path, monkeypatch):
    from reporting import publication as pub
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    monkeypatch.setattr(pub, "_stage_path", lambda path, *_: path.parent / ".same.stage")
    path = tmp_path / "run" / REPORT
    with pytest.raises(ValueError, match="Duplicate publication stage"):
        persist_verified_findings_report(build_verified_findings_report([], [], target_id="sample"), path)
    assert not path.exists() and not (path.parent / PENDING).exists()


def test_recovery_retains_colliding_stages(tmp_path, monkeypatch):
    from reporting import publication as pub
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / REPORT
    result = subprocess.run([sys.executable, "-c", CHILD, str(path), "12"],
                            cwd=Path(__file__).parents[1], timeout=30)
    assert result.returncode == 73
    marker = path.parent / PENDING
    original = marker.read_bytes()
    staged = {p: p.read_bytes() for p in tmp_path.rglob("*.stage")}
    assert staged
    monkeypatch.setattr(pub, "_stage_path", lambda path, *_: path.parent / ".same.stage")
    with pytest.raises(ValueError, match="Duplicate publication stage"):
        recover_publication(path)
    assert marker.read_bytes() == original and not path.exists()
    assert {p: p.read_bytes() for p in tmp_path.rglob("*.stage")} == staged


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
    catalog = service.supervisor_report_catalog(
        tmp_path, None, False, None, set(), logged
    )
    assert catalog["reports"] == [] and catalog["unreadable_count"] == 1
    assert "safely omitted" in catalog["recovery_notice"]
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


def test_snapshot_recomputes_family_summary_and_rejects_fabricated_completion(tmp_path):
    from contracts.schemas import EvidenceRecord
    from reporting.assessment_report import WSTG_CHILD_CONTROLS, WSTG_CONTROLS

    base = reports.build_verified_findings_report([], [])
    tampered = deepcopy(base)
    fabricated = {
        "wstg_control_evaluations": 97,
        "evaluated_controls": 97,
        "evaluated_wstg_controls": 97,
        "wstg_total": 97,
        "coverage_percent": 100.0,
        "coverage_resolved": True,
    }
    tampered["wstg_coverage_matrix"]["summary"].update(fabricated)
    tampered["executive_summary"].update(fabricated)
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="coverage summary"):
        load_assessment_report_snapshot(path)

    empty = deepcopy(base)
    empty["coverage_ledger"] = []
    empty["wstg_coverage_matrix"]["controls"] = []
    empty["coverage_counts"] = {key: 0 for key in empty["coverage_counts"]}
    path.write_text(json.dumps(empty), encoding="utf-8")
    with pytest.raises(ValueError, match="control ledger"):
        load_assessment_report_snapshot(path)

    evaluations = []
    records = []
    for index, control in enumerate(sorted(WSTG_CHILD_CONTROLS)):
        evidence_id = f"ev-{index:03d}"
        records.append(EvidenceRecord(
            evidence_id=evidence_id,
            endpoint=f"/fixture/{index}",
            route_template=f"/fixture/{index}",
            http_method="GET",
            parameter="",
            payload_sent="",
            status_code=200,
            response_snippet="observed",
            target_id="fixture",
            content_sha256="a" * 64,
            retained_content_sha256="a" * 64,
        ))
        evaluations.append({
            "target_id": "fixture",
            "control_id": control,
            "status": "NOT_OBSERVED",
            "evidence_ids": [evidence_id],
            "decision_ids": [],
            "asset_identity": {"route": f"/fixture/{index}", "auth_role": None},
        })
    partial = reports.build_verified_findings_report(
        [], records, target_id="fixture", control_evaluations=evaluations
    )
    path.write_text(json.dumps(partial), encoding="utf-8")
    loaded = load_assessment_report_snapshot(path)
    assert loaded["wstg_coverage_matrix"]["summary"]["wstg_total"] == (
        len(WSTG_CONTROLS) - len(WSTG_CHILD_CONTROLS)
    ) == 97
    assert loaded["wstg_coverage_matrix"]["summary"]["evaluated_controls"] == 2
    assert loaded["assessment_completeness"] in (None, "INCOMPLETE")


def test_snapshot_reports_missing_partial_and_full_history(tmp_path):
    path = tmp_path / REPORT
    history_dir = tmp_path / "sentinelgate-wstg-report_history"
    legacy = reports.build_verified_findings_report([], [], target_id="legacy")
    path.write_text(json.dumps(legacy), encoding="utf-8")
    assert assessment_snapshot_status(path)[0] == "LEGACY_UNVERSIONED"
    older_schema = deepcopy(legacy)
    for row in older_schema["coverage_ledger"]:
        row.pop("direct_status", None)
        row.pop("partial", None)
        row.pop("current_statuses", None)
    older_schema["wstg_coverage_matrix"]["controls"] = older_schema["coverage_ledger"]
    path.write_text(json.dumps(older_schema), encoding="utf-8")
    assert load_assessment_report_snapshot(path) == older_schema

    first = deepcopy(legacy)
    first.update(
        session_id="session",
        source_revision=1,
        report_revision_id="event-1",
        report_revision_history=[{
            "event_id": "event-1",
            "report_revision_id": "event-1",
            "session_revision": 1,
        }],
        progress_accounting={"revision": 1},
        evidence_inventory={"observations": []},
    )
    current = deepcopy(first)
    current.update(source_revision=2, report_revision_id="event-2")
    current["report_revision_history"].append({
        "event_id": "event-2",
        "report_revision_id": "event-2",
        "session_revision": 2,
    })
    current["progress_accounting"]["revision"] = 2
    path.write_text(json.dumps(current), encoding="utf-8")
    assert assessment_snapshot_status(path)[0] == "LEGACY_INCOMPLETE"

    history_dir.mkdir()
    (history_dir / "sentinelgate-wstg-report-one.json").write_text(
        json.dumps(first), encoding="utf-8"
    )
    (history_dir / "sentinelgate-wstg-report-one.html").write_text(
        "<html></html>", encoding="utf-8"
    )
    assert assessment_snapshot_status(path)[0] == "LEGACY_INCOMPLETE"
    (history_dir / "sentinelgate-wstg-report-two.json").write_text(
        json.dumps(current), encoding="utf-8"
    )
    (history_dir / "sentinelgate-wstg-report-two.html").write_text(
        "<html></html>", encoding="utf-8"
    )
    path.with_suffix(".html").write_text("<html></html>", encoding="utf-8")
    assert assessment_snapshot_status(path)[0] == "VALIDATED"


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
            rejected = client.delete(url)
            assert rejected.status_code == 409
            assert rejected.json()["detail"]["code"] in {
                "ARCHIVE_RECOVERY_REQUIRED", "SESSION_ARCHIVED"
            }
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
        rejected = client.delete(
            "/api/v1/supervisor/reports/" + run_id
        )
        assert rejected.status_code == 409
        assert rejected.json()["detail"]["code"] == "ARCHIVE_RECOVERY_REQUIRED"

    assert not removed_path.exists() and retained_path.exists() and marker.exists()


def test_recovery_required_catalog_entry_remains_visible_and_protected(
    tmp_path, monkeypatch
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from reporting.publication import REPORT, pending_delete
    from sentinelgate.connected_ui import ConnectedJobs
    from sentinelgate.supervised_workspace import mount_supervised_workspace

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    run_id = "c" * 32
    run_dir = broker.root / ("sg-" + run_id)
    run_dir.mkdir()
    (run_dir / "supervisor-session.json").write_text(
        json.dumps({
            "version": 1,
            "run_id": run_id,
            "status": "INTERRUPTED",
            "turn_count": 1,
            "observation_count": 0,
            "created_at": "2026-01-01T00:00:00+00:00",
        }),
        encoding="utf-8",
    )
    (run_dir / REPORT).write_text("{}", encoding="utf-8")
    marker = pending_delete(run_dir)
    marker.touch()
    app = FastAPI()
    mount_supervised_workspace(app, broker, lambda request: None)

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        report = client.get("/api/v1/supervisor/reports").json()["reports"][0]
        assert report["run_id"] == run_id
        assert report["archive_recovery_required"] is True
        assert report["snapshot_status"] == report["history_status"] == "UNAVAILABLE"
        rejected = client.delete(
            "/api/v1/supervisor/reports/" + run_id,
            headers={
                "Origin": "http://127.0.0.1:8000",
                "X-SG-Operator-Token": broker.token,
            },
        )
        assert rejected.status_code == 409
        assert rejected.json()["detail"]["code"] == "ARCHIVE_RECOVERY_REQUIRED"

    assert run_dir.exists() and marker.exists()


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
