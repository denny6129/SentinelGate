"""Offline release acceptance. No provider, network or signing key configuration required."""

import json

import pytest

from reporting import assessment_report as reports
from reporting.control_catalog import TITLES
from reporting.integrity_manifest import seal_audit_directory, verify_audit_directory
from reporting.sarif import render_sarif
from reporting.session_catalog import ASSESSMENT_REPORT_MAX_BYTES, load_assessment_report_snapshot
from sentinelgate.governance import ProgressMonitor
from sentinelgate.supervisor import SupervisorSession, session_outcome


def test_pause_survives_resolution_and_budget_events():
    calls = []
    session = SupervisorSession(decision_callback=lambda *a, **k: calls.append(a))
    session.checkpoint("one", {})
    session.decide("", "pause", session.revision)
    with pytest.raises(ValueError):
        session.decide("one", "approve", session.revision)
    with pytest.raises(ValueError):
        session.checkpoint("two", {})
    session.decide("one", "reject", session.revision)
    session.record_event("BUDGET_AMENDED")
    assert session.state == "PAUSED" and not calls and not session.pending
    assert session.resume(session.revision)["state"] == "RUNNING"
    diagnostics = reports._report_diagnostics({"event_timeline": session.history})
    assert diagnostics["counts"]["human_rejections"] == 1


def test_monitor_and_partial_signoff():
    monitor = ProgressMonitor()
    counts = dict(model_attempts=0, policy_rejections=0, persisted_observations=0,
                  wstg_control_evaluations=0, verified_findings=0)
    for i in range(6):
        previous = counts
        counts = dict(counts, model_attempts=i + 1, policy_rejections=i + 1)
        result = monitor.observe(previous, counts)
        if i < 5:
            assert not result
    assert result["classification"] == "REPEATED_POLICY_REJECTION"
    assert result["model_attempts"] == 6
    events = [{"event": "EXECUTION_OUTCOME", "status": "max_turns"},
              {"event": "REVIEW_COMPLETED", "reason": "Partial evidence reviewed"}]
    outcome = session_outcome(events)
    assert outcome["review_state"] == "SIGNED_OFF"
    assert outcome["assessment_completeness"] == "INCOMPLETE"
    assert outcome["termination_reason"] == "BUDGET_EXHAUSTED"
    assert session_outcome(events + [{"event": "REVIEW_REOPENED"}])["review_state"] == "OPEN"


def test_catalog_and_sarif():
    assert set(TITLES) == set(reports.WSTG_CONTROLS)
    report = reports.build_verified_findings_report([], [])
    assert len(report["coverage_ledger"]) == 107
    assert sum(report["coverage_counts"].values()) == 97
    assert render_sarif(report)["runs"][0]["results"] == []
    finding = dict(finding_id="finding-1", severity="HIGH", cwe_id="CWE-269",
                   wstg_category="WSTG-ATHZ-03", evidence_ids=["ev-001"], remediation="PRIVATE")
    report.update(verified_findings=[finding], finding_count=1)
    with pytest.raises(ValueError):
        render_sarif(report)
    report["evidence_inventory"] = {"observations": [{"evidence_id": "ev-001"}]}
    output = render_sarif(report)
    assert "PRIVATE" not in json.dumps(output)
    result = output["runs"][0]["results"][0]
    assert result["level"] == "error" and "locations" not in result
    assert output == render_sarif(report)


def test_sealed_nested_history_and_journal(tmp_path):
    key = b"x" * 32
    history = tmp_path / "report_history"
    history.mkdir()
    revision = history / "one.json"
    revision.write_bytes(b"{}")
    ledger = tmp_path / "session-events.jsonl"
    ledger.write_bytes(b"1\n2\n")
    seal_audit_directory(tmp_path, key)
    assert verify_audit_directory(tmp_path, key)["state"] == "VERIFIED"
    ledger.write_bytes(b"2\n1\n")
    revision.unlink()
    (history / "two.html").write_bytes(b"extra")
    result = verify_audit_directory(tmp_path, key)
    assert result["modified_files"] == [ledger.name]
    assert result["missing_files"] == ["report_history/one.json"]
    assert result["unexpected_files"] == ["report_history/two.html"]


@pytest.mark.parametrize("fail_at", range(1, 12))
def test_publication_rollback(tmp_path, monkeypatch, fail_at):
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    path = tmp_path / "run" / "report.json"
    report = reports.build_verified_findings_report([], [])
    (tmp_path / "run").mkdir()
    (path.parent / "supervisor-session.json").write_bytes(b"{}")
    reports.persist_verified_findings_report(report, path)

    def contents():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    before = contents()
    original = reports._publish
    count = 0

    def fail(*args, **kwargs):
        nonlocal count
        count += 1
        if count == fail_at:
            raise OSError("storage failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(reports, "_publish", fail)
    with pytest.raises(OSError):
        reports.persist_verified_findings_report(dict(report, target_id="changed"), path)
    assert contents() == before


def test_snapshot_rejects_bad_schema_and_oversize(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b'{"version":99}')
    with pytest.raises(ValueError, match="Unsupported"):
        load_assessment_report_snapshot(path)
    with path.open("wb") as stream:
        stream.truncate(ASSESSMENT_REPORT_MAX_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds"):
        load_assessment_report_snapshot(path)


def test_guardless_dashboard_refuses_effectful_session():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sentinelgate.supervised_workspace import mount_supervisor_dashboard

    app = FastAPI()
    session = SupervisorSession(decision_callback=lambda *args: None)
    mount_supervisor_dashboard(app, session)
    with TestClient(app) as client:
        assert client.get("/api/v1/supervisor").status_code == 403
        assert client.post("/api/v1/supervisor/checkpoint", json={}).status_code == 403
    assert not session.pending


def test_incomplete_publication_and_malformed_revisions(tmp_path):
    from reporting.publication import PENDING

    path = tmp_path / "report.json"
    report = reports.build_verified_findings_report([], [], target_id="sample")
    report.update(session_id="test", report_revision_id="one",
                  report_revision_history=[{"event_id": "one", "report_revision_id": "one",
                                            "session_revision": 5}],
                  progress_accounting={"revision": 6}, evidence_inventory={"observations": []})
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="sequence"):
        load_assessment_report_snapshot(path)
    report["progress_accounting"]["revision"] = 5
    report["coverage_ledger"][0]["evidence_ids"] = ["missing"]
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="Missing evidence"):
        load_assessment_report_snapshot(path)
    (tmp_path / PENDING).write_text("one", encoding="utf-8")
    with pytest.raises(ValueError, match="Incomplete report publication"):
        load_assessment_report_snapshot(path)
