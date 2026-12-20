"""Offline release acceptance. No provider, network or signing key configuration required."""

import importlib
import hashlib
import json
import os

import pytest

from pathlib import Path
from zipfile import ZipFile

from demos import release_smoke as artifacts, release_smoke as smoke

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


def test_distinct_policy_streak():
    m = ProgressMonitor()
    before = dict(model_attempts=0, policy_rejections=0, persisted_observations=0,
                  wstg_control_evaluations=0, verified_findings=0)
    for turn in range(6):
        result = m.observe(before, dict(before, policy_rejections=int(turn == 5)))
    assert result["classification"] == "NO_NEW_EVIDENCE"
    assert result["consecutive_policy_rejections"] == 1


def test_live_session_state_and_publication_freshness_are_shared(tmp_path):
    from sentinelgate import archive_service as service

    for stored in ("RUNNING", "PAUSED", "AWAITING_APPROVAL"):
        assert service._supervisor_session_state(
            stored, running=True, paused=True
        ) == "PAUSED"
        assert service._supervisor_session_state(
            stored, running=True, paused=False, awaiting_approval=True
        ) == "AWAITING_APPROVAL"
        assert service._supervisor_session_state(stored) == "INTERRUPTED"

    saved = {"source_revision": 4}
    published = service.publication_status(
        saved, {"revision": 5, "archived_source_revision": 4},
        session_state="STOPPED",
    )
    assert published["publication_status"] == "PUBLISHED"
    assert not published["report_stale"]
    failed = service.publication_status(
        saved, {"revision": 6},
        receipt={"event": "REPORT_PUBLICATION_FAILED", "source_revision": 6},
        session_state="STOPPED",
    )
    assert failed["publication_status"] == "FAILED"
    assert failed["publication_retry_eligible"]
    unavailable = service.publication_status(
        saved, {"revision": 6}, invalid=True, session_state="STOPPED"
    )
    assert unavailable["publication_status"] == "UNAVAILABLE"
    assert not unavailable["report_stale"]


def test_report_catalog_pages_timestamp_ties_before_reading_reports(tmp_path):
    from sentinelgate import archive_service as service

    created_at = "2026-12-20T00:00:00+00:00"
    folders = {}
    for value in range(102):
        run_id = f"{value:032x}"
        folder = tmp_path / ("sg-" + run_id)
        folder.mkdir()
        (folder / "supervisor-session.json").write_text(
            json.dumps({
                "version": 1,
                "run_id": run_id,
                "status": "completed",
                "created_at": created_at,
            }),
            encoding="utf-8",
        )
        folders[run_id] = folder

    first = service.supervisor_report_catalog(
        tmp_path, folders["00000000000000000000000000000000"],
        False, "IDLE", set(), set(), page_size=100,
    )
    assert first["total_count"] == 102
    assert len(first["reports"]) == 100 and first["integrity_deferred"]
    assert first["active_report"]["run_id"] == (
        "00000000000000000000000000000000"
    )
    assert first["reports"][0]["run_id"] == "00000000000000000000000000000065"
    assert first["reports"][-1]["run_id"] == "00000000000000000000000000000002"

    second = service.supervisor_report_catalog(
        tmp_path, None, False, None, set(), set(),
        cursor=first["cursor"], page_size=100,
    )
    assert second["total_count"] == 102
    assert [row["run_id"] for row in second["reports"]] == [
        "00000000000000000000000000000001",
        "00000000000000000000000000000000",
    ]
    assert second["cursor"] is None


@pytest.mark.parametrize("event", ["CONTROL_EVALUATION", "FINDING_WITHDRAWN", "REMEDIATION_REVIEWED"])
def test_review_digest_replay(tmp_path, event):
    from evidence_store.repository import EvidenceRepository
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    session = SupervisorSession(evidence_repository=repo)
    session.record_event("SESSION_CREATED", policy_revision="a")
    session.record_event("REVIEW_COMPLETED")
    session.record_event("REPORT_GENERATED")
    assert session.snapshot()["review_state"] == "SIGNED_OFF"
    assert repo.load_session_events()[1]["data"]["review_digest"] == repo.review_projection()["review_digest"]
    repo.append_session_event({"event": event, "subject_id": "sample"})
    assert session.snapshot()["review_state"] == "OPEN"
    (tmp_path / "session-state.json").write_text("{}", encoding="utf-8")
    restarted = EvidenceRepository(storage_dir=str(tmp_path))
    assert restarted.review_projection() == repo.review_projection()
    state = json.loads((tmp_path / "session-state.json").read_bytes())
    assert state["review_state"] == "OPEN" and state["projection_revision"] == 4


def _release_dependency(module):
    if os.getenv("SG_REQUIRE_RELEASE_CHECKS") != "1":
        return pytest.importorskip(module)
    try:
        return importlib.import_module(module)
    except ImportError:
        pytest.fail(f"SG_REQUIRE_RELEASE_CHECKS=1 requires {module}", pytrace=False)


def test_sarif_schema_and_rules():
    from pathlib import Path
    validator = _release_dependency("jsonschema")
    schema = json.loads((Path(__file__).parent / "schemas/sarif-schema-2.1.0.json").read_bytes())
    report = reports.build_verified_findings_report([], [])
    validator.validate(render_sarif(report), schema)
    row = dict(finding_id="b", severity="HIGH", cwe_id="CWE-269",
               wstg_category="WSTG-ATHZ-03", evidence_ids=["ev-001"])
    report.update(verified_findings=[row, dict(row, finding_id="a")], finding_count=2,
                  evidence_inventory={"observations": [{"evidence_id": "ev-001"}]})
    log = render_sarif(report)
    validator.validate(log, schema)
    assert len(log["runs"][0]["tool"]["driver"]["rules"]) == 1
    report["verified_findings"].reverse()
    assert render_sarif(report) == log
    row["wstg_category"] = "WSTG-ABCD-99"
    with pytest.raises(ValueError):
        render_sarif(report)


def test_sealing_pending_or_interrupted(tmp_path, monkeypatch):
    from reporting.publication import PENDING
    from reporting.integrity_manifest import MANIFEST_NAME
    marker = tmp_path / PENDING
    marker.write_text("invalid")
    with pytest.raises(ValueError):
        seal_audit_directory(tmp_path, b"x"*32)
    assert verify_audit_directory(tmp_path)["state"] == "INCOMPLETE"
    marker.unlink()
    def fail(*args, **kwargs):
        raise OSError("interrupted")
    monkeypatch.setattr(reports, "_publish", fail)
    with pytest.raises(OSError):
        seal_audit_directory(tmp_path, b"x"*32)
    assert not (tmp_path / MANIFEST_NAME).exists()


def test_delayed_decision_is_reserved():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    entered, finish = Event(), Event()

    def delayed(*args, **kwargs):
        entered.set()
        assert finish.wait(5)
        return {}

    session = SupervisorSession(decision_callback=delayed)
    session.checkpoint("one", {})
    revision = session.revision
    with ThreadPoolExecutor(2) as pool:
        future = pool.submit(session.decide, "one", "approve", revision)
        try:
            assert entered.wait(2)
            assert pool.submit(session.snapshot).result(timeout=2)["decision_in_progress"]
            with pytest.raises(ValueError):
                session.decide("one", "approve", revision)
        finally:
            finish.set()
        future.result()
    assert not session.pending


def test_sarif_tools_readback(tmp_path):
    loader = _release_dependency("sarif.loader")
    report = reports.build_verified_findings_report([], [])
    row = dict(finding_id="b", severity="HIGH", cwe_id="CWE-269",
               wstg_category="WSTG-ATHZ-03", evidence_ids=["ev-001"])
    report.update(verified_findings=[row], finding_count=1,
                  evidence_inventory={"observations": [{"evidence_id": "ev-001"}]})
    path = tmp_path / "report.sarif"
    path.write_text(json.dumps(render_sarif(report)), encoding="utf-8")
    assert loader.load_sarif_file(str(path)).get_result_count() == 1


def test_canary_in_review_and_publication(tmp_path, monkeypatch):
    from evidence_store.repository import EvidenceRepository
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    canary = "synthetic-private-note-8102"
    repo = EvidenceRepository(storage_dir=str(tmp_path / "run"), secret_provider=lambda: (canary,))
    session = SupervisorSession(evidence_repository=repo)
    session.record_event("REVIEW_COMPLETED", reason=canary)
    report = repo.redact(dict(reports.build_verified_findings_report([], []),
                             target_id=canary, source_revision=1))
    reports.persist_verified_findings_report(report, tmp_path / "run" / "report.json")
    assert canary not in json.dumps(render_sarif(report))
    assert canary not in json.dumps(repo.redact(session.snapshot()))
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert canary.encode() not in path.read_bytes()
    receipt = json.loads((tmp_path / "run" / "publication-events.jsonl").read_bytes())
    assert receipt["event"] == "REPORT_PUBLICATION_COMPLETED"


def test_dashboard_refresh_and_neutral_focus():
    import re
    from pathlib import Path
    html = (Path(__file__).parents[1] / "sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "$('approve').focus" not in html and "$('proposal-heading').focus" in html
    assert "refreshFlight.epoch===refreshEpoch" in html
    assert "runState?.journal_revision>snapshot.runner?.journal_revision" in html
    for label in ("staleReport", "publishedReport", "republish", "reviewRevisions"):
        assert len(re.findall(rf"(?<![A-Za-z]){label}:'", html)) == 2


def test_dashboard_action_badges_and_evidence_payload():
    from pathlib import Path
    from contracts.schemas import EvidenceRecord

    html = (Path(__file__).parents[1] / "sentinelgate/assets/supervised.html").read_text(
        encoding="utf-8"
    )
    assert "function renderActionLabels(container,actionType,assessmentStage)" in html
    assert 'id="pending-action-labels" class="action-labels"' in html
    assert 'id="evidence-action-labels" class="action-labels"' in html
    assert all(f".action-badge[data-action={name}]" in html for name in (
        "RECON", "ENUMERATION", "VERIFICATION", "EXPLOIT"
    ))
    assert html.count("actionTypeLabel:'") == 2
    assert html.count("actionTypeUnlabeled:'") == 2
    assert html.count("assessmentStageLabel:'") == 2
    assert "#121212" not in html
    assert "html{container-type:inline-size;min-height:100%;" in html
    assert "scroll-padding-top:var(--header-offset,6rem);background:var(--page)" in html
    assert "min-height:100dvh;margin:0;padding:0;background:var(--page)" in html
    assert "min-height:100dvh" in html

    # New operator-facing labels must be dictionary lookups, not runtime literals.
    runtime_js = html.split("const I18N={", 1)[1].split("\n};", 1)[1]
    operator_labels = (
        "Reports & Saved Runs", "Persist provider and role credentials",
        "Session expired", "Current snapshot", "Snapshot verified",
        "Publication is stale",
        "Read-only revision", "Integrity checks are deferred for older saved runs.",
    )
    for label in operator_labels:
        assert f"'{label}'" not in runtime_js
        assert f'"{label}"' not in runtime_js

    record = EvidenceRecord(
        evidence_id="ev-001", endpoint="/", http_method="GET", parameter="",
        payload_sent="", status_code=200, response_snippet="observed",
        target_id="dashboard-test",
    )

    class Repository:
        def load_session_events(self):
            return [{
                "event_id": "event-001", "revision": 1,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "session_id": "session-001", "event": "EXECUTION_OUTCOME",
                "data": {
                    "target_id": "dashboard-test", "status": "EXECUTED",
                    "evidence_id": "ev-001",
                    "proposal_metadata": {
                        "action_type": "RECON",
                        "declared_weakness": "NONE",
                        "http_method": "GET",
                    },
                },
            }]

        def get_control_evaluations(self, **_kwargs):
            return []

        def get_evidence_records(self, **_kwargs):
            return [record]

        def get_application_inventory(self, **_kwargs):
            return []

        def get_session_accounting(self, **_kwargs):
            return {}

        def get_evidence_integrity(self, **_kwargs):
            return {}

    context = reports.build_repository_report_context(
        Repository(), target_id="dashboard-test", authorized_scope={},
        policy_config={}, provider_model_metadata={}, lifecycle="RUNNING",
    )
    assert context["context"]["evidence_inventory"]["observations"][0]["action_type"] == "RECON"


def test_legacy_manifest_coverage(tmp_path):
    import hmac
    from reporting import integrity_manifest as integrity
    key = b"x" * 32
    (tmp_path / "report.json").write_bytes(b"{}")
    (tmp_path / "report.html").write_bytes(b"old")
    payload = integrity._snapshot_payload(integrity._files(tmp_path, 1))
    payload["schema_version"] = 1
    signature = hmac.new(key, integrity._DOMAIN + integrity._encode(payload), "sha256").hexdigest()
    (tmp_path / integrity.MANIFEST_NAME).write_text(json.dumps(dict(payload, signature=signature)))
    result = verify_audit_directory(tmp_path, key)
    assert result["state"] == "VERIFIED"
    assert result["covered_files"] == ["report.json"]
    assert result["coverage"] == "LEGACY_TOP_LEVEL_JSON"


def test_translation_keys_match():
    from pathlib import Path
    import re
    html = (Path(__file__).parents[1] / "sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    translations = html.split("const I18N={")[1].split("\n};")[0]
    english, italian = translations.split("  en:{")[1].split("  it:{")
    keys = r"(?:^|,|\n)\s*(\w+):"
    assert set(re.findall(keys, english)) == set(re.findall(keys, italian))
    from contracts.schemas import AssessmentStage
    assert {stage.value for stage in AssessmentStage} | {
        "stageLabel", "stageHistory", "stageRevision", "archiveReview", "confirmArchive"
    } <= set(re.findall(keys, english))
    assert "$('stage-status').focus()" in html


def test_failed_publication_is_separate_from_saved_review(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from sentinelgate import autonomous_runner as runner
    from evidence_store.repository import EvidenceRepository
    repo = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    session = SupervisorSession(evidence_repository=repo)
    session.record_event("SESSION_CREATED")
    session.record_event("REVIEW_COMPLETED")
    before = repo.load_session_events()
    def fail(*args):
        raise OSError("synthetic-private-diagnostic")
    subject = SimpleNamespace(report_out=tmp_path / "report.json", evidence_repository=repo,
                              _report_snapshot=lambda: {"source_revision": 2})
    monkeypatch.setattr(runner, "persist_verified_findings_report", fail)
    with pytest.raises(OSError):
        runner.SupervisedAssessmentRunner._export_report(subject)
    assert repo.load_session_events() == before
    assert session.snapshot()["review_state"] == "SIGNED_OFF"
    assert json.loads((tmp_path / "publication-events.jsonl").read_bytes()) == {
        "event": "REPORT_PUBLICATION_FAILED", "source_revision": 2, "error": "STORAGE_ERROR"}


def test_lock_order_and_callback_boundary():
    from sentinelgate.locking import OrderedLock, WORKSPACE, RUNNER, SUPERVISOR, LEDGER, ARCHIVE, require_unlocked
    locks = [OrderedLock(rank) for rank in (WORKSPACE, RUNNER, SUPERVISOR, LEDGER, ARCHIVE)]
    for lower, upper in zip(locks, locks[1:]):
        with lower, upper:
            with pytest.raises(RuntimeError, match="Callback"):
                require_unlocked()
        with upper, pytest.raises(RuntimeError, match="order"):
            with lower:
                pytest.fail("inversion admitted")
    require_unlocked()


def test_monitor_transition_counters():
    monitor = ProgressMonitor(limit=2)
    base = dict(model_attempts=1, policy_rejections=0, persisted_observations=0,
                wstg_control_evaluations=0, verified_findings=0)
    failed = dict(base, provider_failures=1, invalid_outputs=1, human_rejections=1)
    assert monitor.observe(base, failed) is None
    blocked = dict(failed, policy_rejections=1)
    assert monitor.observe(failed, blocked)["classification"] == "NO_NEW_EVIDENCE"
    repeat = dict(blocked, policy_rejections=2)
    assert monitor.observe(blocked, repeat)["classification"] == "REPEATED_POLICY_REJECTION"
    assert monitor.observe(repeat, dict(repeat, persisted_observations=1)) is None
    assert monitor.last_progress and monitor.policy_streak == monitor.unsuccessful == 0
    assert (monitor.provider_failures, monitor.invalid_outputs, monitor.interventions) == (1, 1, 1)


def test_capacity_includes_fixed_messages_and_output():
    from reasoning.llm_adapter import validate_context_capacity, ProviderConfigurationError
    from types import SimpleNamespace
    messages = [{"role": "system", "content": "synthetic-private-rule"},
                {"role": "user", "content": "mandatory"}]
    tokenizer = SimpleNamespace(encode=lambda text: list(text))
    counts = validate_context_capacity(messages, 1000, 100, tokenizer)
    capacity = counts["input_units"] + 100
    assert validate_context_capacity(messages, capacity, 100, tokenizer) == dict(counts, capacity=capacity)
    with pytest.raises(ProviderConfigurationError) as error:
        validate_context_capacity(messages, capacity - 1, 100, tokenizer)
    assert "synthetic-private-rule" not in repr(error.value)


def test_origin_and_historical_redaction(tmp_path, monkeypatch, caplog):
    import threading
    from types import SimpleNamespace
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sentinelgate import supervised_workspace as workspace
    from reporting.publication import REPORT
    canary = "synthetic-private-archive-token"
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    run_id = "a" * 32
    dest = tmp_path / ("sg-" + run_id) / REPORT
    report = reports.build_verified_findings_report([], [], target_id=canary)
    reports.persist_verified_findings_report(report, dest)
    original = dest.read_bytes()
    broker = SimpleNamespace(root=tmp_path, port=8000, token=canary, lock=threading.RLock())
    app = FastAPI()
    workspace.mount_supervised_workspace(app, broker, lambda request: None)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        for headers in ([("origin", "https://foreign.invalid")],
                        [("origin", "http://127.0.0.1:8000")] * 2,
                        [("sec-fetch-site", "cross-site")]):
            assert client.post("/api/v1/supervisor/checkpoint", headers=headers, json={}).status_code == 403
        url = "/api/v1/supervisor/reports/" + run_id
        for fmt in ("json", "html", "sarif"):
            response = client.get(url + "?format=" + fmt)
            assert response.status_code == 200 and canary not in response.text
        def broken(*args):
            raise OSError(canary)
        monkeypatch.setattr(workspace, "load_assessment_report_snapshot", broken)
        response = client.get(url)
        assert response.status_code == 503
        assert canary not in response.text + caplog.text
        assert dest.read_bytes() == original


def test_catalog_hierarchy_and_mapping_constraints():
    ledger = reports.build_verified_findings_report([], [])["coverage_ledger"]
    assert {row["control_id"] for row in ledger} == set(TITLES)
    assert sum(row["parent"] is None for row in ledger) == 97
    assert sum(len(row["children"]) for row in ledger) == 10
    for row in ledger:
        assert row["category_name"] and row["title"] == TITLES[row["control_id"]]
        assert row["mapping_status"] == ("REVIEW_REQUIRED" if row["associations"] else "UNMAPPED")
        assert all(item["cwe"] not in {"CWE-16", "CWE-840"} for item in row["associations"])


def test_http_attempts_and_preflight_refusal(monkeypatch):
    from pathlib import Path
    from dataclasses import replace
    import httpx
    from reasoning import llm_adapter as adapter
    from contracts.schemas import load_target_profile
    profile = replace(load_target_profile(Path(__file__).parents[1] / "docs/examples/supervised/profile.json"),
                      base_url="http://fixture.test:8765", allowed_hosts=frozenset({"fixture.test"}),
                      allowed_origins=frozenset({"http://fixture.test:8765"}),
                      allowed_ip_cidrs=frozenset({"192.0.2.0/24"}))
    calls = []

    def respond(request):
        calls.append(request.method)
        if len(calls) == 1:
            return httpx.Response(400, json={"error": {"message": "synthetic-private-diagnostic"}})
        return httpx.Response(200, json={"model": "fixture",
            "choices": [{"message": {"role": "assistant", "content": '{"outcome":"COMPLETE"}'},
                         "finish_reason": "stop"}]})

    monkeypatch.setattr(adapter, "_build_provider_http_client",
                        lambda *_: httpx.Client(transport=httpx.MockTransport(respond)))
    client = adapter.OllamaLLMAdapter(profile=profile)
    try:
        assert client.generate_supervised_decision([])[0] is None
        assert client.transport_attempts == len(calls) == 2
        client.context_capacity = client.max_output_tokens
        with pytest.raises(adapter.ProviderConfigurationError):
            client.generate_supervised_decision([])
        assert len(calls) == 2
    finally:
        client.client.close()


def test_archive_replays_from_journal_and_blocks_changes(tmp_path):
    from evidence_store.repository import EvidenceRepository
    repo = EvidenceRepository(storage_dir=str(tmp_path))
    session = SupervisorSession(evidence_repository=repo)
    session.record_event("SESSION_CREATED")
    assert session.snapshot()["current_stage"] == "PLANNING"
    session.record_event("AUTHORIZATION_CONFIRMED", target_id="sample")
    session.record_event("EXECUTION_OUTCOME", lifecycle="STOPPED")
    assert not session.snapshot()["stage_readiness"]["can_archive"]
    session.record_event("REVIEW_COMPLETED", reviewer_id="authenticated-supervisor-operator")
    state = repo.review_projection()
    assert state["current_stage"] == "REVIEW_AND_REPORTING"
    transition = dict(event="STAGE_TRANSITIONED", from_stage=state["current_stage"],
                      to_stage="SIGNED_OFF_AND_ARCHIVED", target_id="sample", source_revision=4,
                      reviewer_id="authenticated-supervisor-operator", review_digest=state["review_digest"],
                      content_revision=state["content_revision"], report_revision_id="sample")
    for invalid in (dict(reviewer_id=""), dict(source_revision=3), dict(review_digest="stale"),
                    dict(target_id="different"), dict(to_stage="PLANNING")):
        with pytest.raises(ValueError):
            repo.append_session_event({**transition, **invalid})
    repo.append_session_event(transition)
    journal = (tmp_path / "session-events.jsonl").read_bytes()
    restored = EvidenceRepository(storage_dir=str(tmp_path))
    assert restored.review_projection() == repo.review_projection()
    archived = restored.review_projection()
    assert archived["current_stage"] == transition["to_stage"]
    assert archived["review_state"] == "SIGNED_OFF"
    assert archived["allowed_action_types"] == []
    assert [entry["revision"] for entry in archived["stage_history"]] == [2, 3, 5]
    for event in ("REVIEW_REOPENED", "SESSION_CONTINUED", "SESSION_ACTIVITY"):
        with pytest.raises(ValueError, match="read-only"):
            restored.append_session_event({"event": event})
    assert journal == (tmp_path / "session-events.jsonl").read_bytes()


def test_runner_rejects_offline_sessions_before_start(tmp_path):
    from types import SimpleNamespace
    from evidence_store.repository import EvidenceRepository
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner

    repo = EvidenceRepository(storage_dir=str(tmp_path))
    subject = SimpleNamespace(evidence_repository=repo)
    repo.append_session_event({"event": "SESSION_CREATED"})
    with pytest.raises(ValueError, match="Planning prohibits execution"):
        SupervisedAssessmentRunner.run(subject)
    repo.append_session_event({"event": "EXECUTION_OUTCOME", "lifecycle": "FAILED"})
    with pytest.raises(ValueError, match="closed for execution"):
        SupervisedAssessmentRunner.run(subject)
    assert len(repo.load_session_events()) == 2


def test_offline_action_summary_preserves_journal_and_report():
    actions = ("RECON", "ENUMERATION", "VERIFICATION", "EXPLOIT")
    metadata = dict(version=1, declared_weakness="SQLI", http_method="GET",
                    parameter_location="query", parameter_present=True,
                    payload_present=False, citation_count=1)
    event = dict(status="RUN_DECISION", decision_result={"decision": "DENY"})
    events = [dict(event, proposal_metadata=dict(metadata, action_type=name)) for name in actions]
    events.append(event)
    original = json.dumps(events)
    overview = reports.build_assessment_overview(events)
    assert json.dumps(events) == original
    assert all(row["execution_authorized"] is False for row in overview["rows"])
    report = dict(assessment_overview=overview, run_id="offline", target_id="test",
                  policy_digest="a" * 64, integrity_state="UNKNOWN", closed=True)
    snapshot = json.dumps(report)
    html = reports.render_assessment_html(report)
    assert json.dumps(report) == snapshot
    for name in (*actions, "UNAVAILABLE"):
        assert f"<td>{name}</td><td>1</td>" in html
    for invalid in ("", "VERIFY", "UNKNOWN", None):
        with pytest.raises(ValueError, match="Invalid proposal report metadata"):
            reports.build_assessment_overview([dict(event, proposal_metadata=dict(metadata, action_type=invalid))])


def test_sdist_manifest_includes_release_inputs():
    from pathlib import Path
    root = Path(__file__).parents[1]
    rules = (root / "MANIFEST.in").read_text(encoding="utf-8").splitlines()
    assert {"include tests/schemas/*.json", "include tests/__init__.py",
            "graft docs", "graft demos", "include requirements.txt",
            "include requirements-docker.lock"} <= set(rules)


@pytest.mark.parametrize("version,stage,error", [
    ("1.2.3rc4", "install", OSError),
    ("1.2.3rc40", "wheel_metadata", RuntimeError),
])
def test_release_smoke_failure_receipt(tmp_path, monkeypatch, version, stage, error):
    from pathlib import Path
    from zipfile import ZipFile
    from demos import release_smoke

    wheel = tmp_path / "sentinelgate-1.2.3rc4-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr("sentinelgate-1.2.3rc4.dist-info/METADATA",
                         f"Metadata-Version: 2.1\nName: sentinelgate\nVersion: {version}\n\n")
    output = tmp_path / "receipt"
    targets = []

    def fail_install(command, **kwargs):
        target = Path(command[command.index("--target") + 1])
        target.mkdir()
        targets.append(target)
        raise OSError("synthetic-private-diagnostic")

    monkeypatch.setattr(release_smoke.subprocess, "run", fail_install)
    with pytest.raises(error):
        release_smoke.exercise(wheel, output)
    raw = (output / "release-smoke.json").read_text(encoding="utf-8")
    receipt = json.loads(raw)
    assert receipt["status"] == "FAILED"
    assert receipt["failed_stage"] == stage
    assert receipt["error_type"] == error.__name__
    assert "synthetic-private-diagnostic" not in raw
    assert receipt["temporary_install_removed"] is True
    assert len(targets) == (1 if stage == "install" else 0)
    assert all(not target.parent.exists() for target in targets)


@pytest.mark.parametrize("directory", ["Scripts", "bin"])
def test_release_smoke_uses_target_launchers(tmp_path, monkeypatch, directory):
    from subprocess import CompletedProcess
    from demos import release_smoke

    installed = tmp_path / "installed"
    scripts = installed / directory
    scripts.mkdir(parents=True)
    calls = []

    def run(command, *, cwd, env, check, **kwargs):
        assert cwd == tmp_path and check
        assert env["PYTHONPATH"] == str(installed)
        calls.append(command)
        stdout = "sentinelgate 1.2.3rc4\n" if command[1] == "--version" else "--workspace"
        return CompletedProcess(command, 0, stdout)

    monkeypatch.setattr(release_smoke.subprocess, "run", run)
    release_smoke.check_launchers(installed, tmp_path, {}, "1.2.3rc4")
    suffix = ".exe" if os.name == "nt" else ""
    assert calls == [[str(scripts / ("sentinelgate" + suffix)), "--version"],
                     [str(scripts / ("sentinelgate-api" + suffix)), "--help"]]


def test_source_allowlist(tmp_path):
    path = tmp_path / "source.zip"
    artifacts.source_zip(Path(__file__).parents[1], path, "0.1.0rc7")
    rows = artifacts.inventory(path, "0.1.0rc7")
    assert len(artifacts.SOURCE) == 99
    assert len(rows) == len(artifacts.SOURCE)
    assert all(len(row["sha256"]) == 64 for row in rows)
    assert {"Dockerfile", "docker-compose.yml", ".dockerignore", "tests/test_standard_chain.py",
            "tests/schemas/sarif-schema-2.1.0.json"} <= artifacts.SOURCE
    assert "COPY . ." not in (Path(__file__).parents[1] / "Dockerfile").read_text()


def test_release_runtime_equivalence_rejects_modified_member(tmp_path):
    root = Path(__file__).parents[1]
    source = tmp_path / "source.zip"
    wheel = tmp_path / "sentinelgate-0.1.0rc7-py3-none-any.whl"
    artifacts.source_zip(root, source, "0.1.0rc7")
    with ZipFile(wheel, "x") as archive:
        for name in sorted(artifacts.RUNTIME):
            archive.writestr(name, (root / name).read_bytes())
        metadata = "sentinelgate-0.1.0rc7.dist-info/"
        for name in artifacts.METADATA:
            archive.writestr(metadata + name, b"release-test")
    result = artifacts.compare_runtime_members(
        {"source": source, "wheel": wheel}, "0.1.0rc7"
    )
    assert result["comparisons"][0]["members_compared"] == len(artifacts.RUNTIME)

    wheel.unlink()
    with ZipFile(wheel, "x") as archive:
        for name in sorted(artifacts.RUNTIME):
            content = b"modified" if name == "sentinelgate/cli.py" else (root / name).read_bytes()
            archive.writestr(name, content)
        metadata = "sentinelgate-0.1.0rc7.dist-info/"
        for name in artifacts.METADATA:
            archive.writestr(metadata + name, b"release-test")
    with pytest.raises(ValueError, match="Modified runtime member"):
        artifacts.compare_runtime_members(
            {"source": source, "wheel": wheel}, "0.1.0rc7"
        )


def test_release_runtime_receipt_records_exact_dependencies_and_digest(tmp_path):
    from demos import release_smoke

    root = Path(__file__).parents[1]
    dependencies = release_smoke.dependency_set(root)
    assert dependencies["build_requires"] == ["setuptools>=70.1"]
    wheel = tmp_path / "sentinelgate-1.2.3rc4-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr("sentinelgate-1.2.3rc4.dist-info/METADATA",
                         "Metadata-Version: 2.1\nName: sentinelgate\nVersion: 1.2.3rc4\n\n")
    expected = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert expected == release_smoke.digest(wheel)
    with pytest.raises(RuntimeError, match="Wheel SHA256 mismatch"):
        release_smoke.exercise(
            wheel, tmp_path / "out", expected_version="1.2.3rc4",
            expected_wheel_sha256="0" * 64,
        )
    receipt = json.loads((tmp_path / "out" / "release-smoke.json").read_bytes())
    assert receipt["failed_stage"] == "wheel_metadata"
    assert receipt["expected_wheel_sha256"] == "0" * 64
    assert receipt["wheel_sha256"] == expected


def test_launcher_diagnostics_are_independent(tmp_path, monkeypatch):
    from subprocess import CompletedProcess
    from demos import release_smoke

    installed = tmp_path / "installed"
    scripts = installed / ("Scripts" if os.name == "nt" else "bin")
    scripts.mkdir(parents=True)
    calls = []

    def run(command, **kwargs):
        calls.append(command[1])
        stdout = "sentinelgate 1.2.3rc4\n" if command[1] == "--version" else "--workspace"
        return CompletedProcess(command, 0, stdout)

    monkeypatch.setattr(release_smoke.subprocess, "run", run)
    release_smoke.check_launcher(
        installed, tmp_path, {}, "1.2.3rc4", "sentinelgate", "--version",
        target_install=True,
    )
    assert calls == ["--version"]
    monkeypatch.setattr(
        release_smoke.subprocess, "run",
        lambda command, **kwargs: CompletedProcess(command, 0, "not help"),
    )
    with pytest.raises(RuntimeError, match="sentinelgate-api --help"):
        release_smoke.check_launcher(
            installed, tmp_path, {}, "1.2.3rc4", "sentinelgate-api", "--help",
            target_install=True,
        )


@pytest.mark.parametrize("extra", [
    ".env", ".env.local", ".git/config", ".vscode/settings.json", ".sentinelgate/data",
    "audit_logs/x", "dist/x", "build/x", "x.egg-info/a", "__pycache__/x",
    ".pytest_cache/x", "release-smoke-out/a", "a.log", "../x", "other.json",
])
def test_reject_before_read(tmp_path, monkeypatch, extra):
    path = tmp_path / "candidate.zip"
    with ZipFile(path, "x") as archive:
        archive.writestr("sentinelgate-1/docs/" + extra, b"")
    monkeypatch.setattr(ZipFile, "open", lambda *a, **k: pytest.fail("read before validation"))
    with pytest.raises(ValueError, match="Unexpected"):
        artifacts.inventory(path, "1")


@pytest.mark.parametrize("name,folder,version,expected", [
    ("other", "sentinelgate-1", "1", "1"), ("sentinelgate", "other-1", "1", "1"),
    ("sentinelgate", "sentinelgate-1", "1", "2"),
    ("sentinelgate", "sentinelgate-1", "1\\nVersion: 1", "1"),
])
def test_wheel_identity(tmp_path, name, folder, version, expected):
    wheel = tmp_path / "sentinelgate-1-py3-none-any.whl"
    with ZipFile(wheel, "x") as archive:
        archive.writestr(folder + ".dist-info/METADATA", f"Name: {name}\\nVersion: {version}\\n")
    with pytest.raises(RuntimeError):
        smoke.wheel_version(wheel, expected)


@pytest.mark.parametrize("receipt_failure", [True, False])
def test_interrupt_receipt(tmp_path, monkeypatch, capsys, receipt_failure):
    def interrupt(*args):
        raise KeyboardInterrupt("private fixture")
    monkeypatch.setattr(smoke, "wheel_version", interrupt)
    if receipt_failure:
        monkeypatch.setattr(smoke.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("private fixture")))
    output = tmp_path / "out"
    with pytest.raises(KeyboardInterrupt):
        smoke.exercise(tmp_path / "x", output, expected_version="1")
    raw = capsys.readouterr().err
    assert "private fixture" not in raw
    result = json.loads(raw)
    assert result["status"] == "INTERRUPTED" and result["failed_stage"] == "wheel_metadata"
    if receipt_failure:
        assert result["receipt_error"] == "OSError" and not list(output.iterdir())
    else:
        assert json.loads((output / "release-smoke.json").read_bytes()) == result
