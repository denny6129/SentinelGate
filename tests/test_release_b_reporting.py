import hashlib
from html.parser import HTMLParser
import json

import pytest

from evidence_store.repository import EvidenceRepository
from reporting.assessment_report import (
    ASSESSMENT_REPORT_SECTIONS,
    WSTG_CONTROLS,
    WSTG_CHILD_CONTROLS,
    build_verified_findings_report,
    persist_verified_findings_report,
)


def _repository_with_observation(
    path, *, target_id="target-a", evidence_id="ev-001", auth_role=None
):
    repository = EvidenceRepository(storage_dir=str(path))
    repository.enable_session_ledger()
    repository.save_http_observation({
        "evidence_id": evidence_id,
        "action_id": "action-1",
        "proposal_id": "proposal-1",
        "target_id": target_id,
        "auth_role": auth_role,
        "endpoint": "/search",
        "http_method": "GET",
        "status": "EXECUTED",
        "observed_http_response": True,
        "evidence_provenance": "HTTP_RESPONSE",
        "execution_result": {
            "status_code": 200,
            "response_data": "observed",
            "response_length": 8,
            "original_response_length": 8,
            "retained_content_length": 8,
            "displayed_excerpt_length": 8,
            "truncated": False,
            "tags": [],
        },
    })
    return repository


def test_persistent_control_ledger_transitions_and_zero_finding_status(tmp_path):
    repository = _repository_with_observation(tmp_path / "ledger")
    first = repository.record_control_evaluation(
        target_id="target-a",
        asset_identity="/search",
        control_id="WSTG-INPV-05.1",
        status="OBSERVED",
        evidence_ids=["ev-001"],
        reason="A response was retained for manual evaluation.",
    )
    assert first["previous_status"] == "NOT_ASSESSED"
    assert first["revision"] == 1

    with pytest.raises(ValueError, match="requires supporting evidence"):
        repository.record_control_evaluation(
            target_id="target-a",
            asset_identity="/search",
            control_id="WSTG-INPV-05.1",
            status="NOT_OBSERVED",
            reason="No matching behavior was identified.",
        )
    repository.append_session_event({
        "event": "POLICY_APPROVED",
        "decision_id": "action-1",
        "target_id": "target-a",
    })
    with pytest.raises(ValueError, match="independently recorded finding"):
        repository.record_control_evaluation(
            target_id="target-a",
            asset_identity="/search",
            control_id="WSTG-INPV-05.1",
            status="VERIFIED",
            evidence_ids=["ev-001"],
            decision_ids=["action-1"],
            reviewer_id="operator",
            reason="Model claim only.",
        )

    second = repository.record_control_evaluation(
        target_id="target-a",
        asset_identity="/search",
        control_id="WSTG-INPV-05.1",
        status="INCONCLUSIVE",
        evidence_ids=["ev-001"],
        reason="The observation does not resolve the control outcome.",
    )
    assert second["previous_status"] == "OBSERVED"
    assert second["revision"] == 2

    reloaded = EvidenceRepository(storage_dir=str(tmp_path / "ledger"))
    assert [item["status"] for item in reloaded.get_control_evaluations(
        target_id="target-a"
    )] == ["OBSERVED", "INCONCLUSIVE"]
    report = build_verified_findings_report(
        [],
        reloaded.get_evidence_records(target_id="target-a"),
        target_id="target-a",
        coverage_statuses=reloaded.get_control_coverage_statuses("target-a"),
        control_evaluations=reloaded.get_control_evaluations(target_id="target-a"),
    )
    control = next(
        row for row in report["coverage_ledger"]
        if row["control_id"] == "WSTG-INPV-05.1"
    )
    assert report["finding_count"] == 0
    assert control["status"] == "INCONCLUSIVE"
    with pytest.raises(ValueError, match="reviewed control evaluation"):
        build_verified_findings_report(
            [{
                "finding_id": "model-claim",
                "verified": True,
                "vuln_class": "SQLI",
                "evidence_ids": ["ev-001"],
                "target_id": "target-a",
            }],
            reloaded.get_evidence_records(target_id="target-a"),
            target_id="target-a",
            control_evaluations=[],
        )


def test_control_ledger_validates_verified_refs_and_applicability(tmp_path):
    repository = _repository_with_observation(tmp_path / "verified")
    repository.append_session_event({
        "event": "FINDING_VERIFIED",
        "target_id": "target-a",
        "finding_id": "finding-1",
        "finding_verified": True,
        "verification_status": "VERIFIED",
        "evidence_ids": ["ev-001"],
    })
    verified = repository.record_control_evaluation(
        target_id="target-a",
        asset_identity="/search",
        control_id="WSTG-INPV-05",
        status="VERIFIED",
        evidence_ids=["ev-001"],
        decision_ids=["finding-1"],
        reviewer_id="authenticated-operator",
        reason="Independently reviewed finding.",
    )
    assert verified["status"] == "VERIFIED"
    with pytest.raises(ValueError, match="applicability justification"):
        repository.record_control_evaluation(
            target_id="target-a",
            asset_identity="/search",
            control_id="WSTG-APIT-01",
            status="NOT_APPLICABLE",
            reason="No API context.",
        )


def test_parent_child_coverage_aggregates_without_double_counting():
    report = build_verified_findings_report(
        [],
        [],
        target_id="target-a",
        coverage_statuses={
            "WSTG-INPV-05.1": "OBSERVED",
            "WSTG-INPV-05.2": "INCONCLUSIVE",
        },
    )
    parent = next(
        row for row in report["coverage_ledger"]
        if row["control_id"] == "WSTG-INPV-05"
    )
    assert parent["aggregate"] is True
    assert parent["status"] == "INCONCLUSIVE"
    assert sum(report["coverage_counts"].values()) == (
        len(WSTG_CONTROLS) - len(WSTG_CHILD_CONTROLS)
    )
    assert report["coverage_counts"]["INCONCLUSIVE"] == 1
    child = next(
        row for row in report["coverage_ledger"]
        if row["control_id"] == "WSTG-INPV-05.1"
    )
    assert child["status"] == "OBSERVED"
    assert child["counted_in_summary"] is False


def test_corrupt_and_truncated_session_records_recover_and_report_integrity(tmp_path):
    path = tmp_path / "recovery"
    repository = _repository_with_observation(path)
    log_path = path / "session-events.jsonl"
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    evidence_event = next(item for item in events if item["data"].get("evidence_id") == "ev-001")
    evidence_event["data"]["execution_result"]["response_data"] = "tampered"
    log_path.write_text(
        "\n".join(json.dumps(item) for item in events)
        + '\n{"truncated":',
        encoding="utf-8",
    )

    recovered = EvidenceRepository(storage_dir=str(path))
    assert recovered.load_session_events()
    assert recovered.get_evidence_records() == []
    assert "INVALID_EVIDENCE_RECORD" in recovered.get_evidence_integrity()["integrity_issues"]
    assert "CORRUPTED_SESSION_EVENT" in recovered.get_evidence_integrity()["integrity_issues"]
    recovered.append_session_event({"event": "RECOVERY_CHECK"})

    after_recovery = EvidenceRepository(storage_dir=str(path))
    assert any(
        item["event"] == "RECOVERY_CHECK"
        for item in after_recovery.load_session_events()
    )
    assert "CORRUPTED_SESSION_EVENT" in after_recovery.get_evidence_integrity()["integrity_issues"]


def test_evidence_and_inventory_references_are_session_and_target_scoped(tmp_path):
    first = _repository_with_observation(tmp_path / "session-one")
    second = EvidenceRepository(storage_dir=str(tmp_path / "session-two"))
    with pytest.raises(ValueError, match="missing or foreign evidence"):
        second.record_control_evaluation(
            target_id="target-a",
            asset_identity="/search",
            control_id="WSTG-INPV-05.1",
            status="OBSERVED",
            evidence_ids=["ev-001"],
            reason="Foreign session evidence is not available here.",
        )
    with pytest.raises(ValueError, match="missing or foreign evidence"):
        first.record_control_evaluation(
            target_id="target-b",
            asset_identity="/search",
            control_id="WSTG-INPV-05.1",
            status="OBSERVED",
            evidence_ids=["ev-001"],
            reason="Evidence belongs to another target.",
        )
    role_repository = _repository_with_observation(
        tmp_path / "role-session", auth_role="member"
    )
    with pytest.raises(ValueError, match="evidence roles"):
        role_repository.record_control_evaluation(
            target_id="target-a",
            asset_identity={"route": "/search", "auth_role": "administrator"},
            control_id="WSTG-ATHZ-04",
            status="OBSERVED",
            evidence_ids=["ev-001"],
            reason="A cross-role evaluation is rejected.",
        )

    first.set_secret_provider(lambda: ("inventory-secret",))
    inventory = first.save_application_inventory(
        target_id="target-a",
        inventory_type="route_manifest",
        content='{"routes":["/search"],"token":"inventory-secret"}',
        context_status="unevaluated",
    )
    assert inventory["operator_supplied"] is True
    assert inventory["context_status"] == "unevaluated"
    assert "inventory-secret" not in inventory["content"]
    assert first.get_application_inventory(target_id="target-a")[0]["content_sha256"] == (
        hashlib.sha256(inventory["content"].encode("utf-8")).hexdigest()
    )
    with pytest.raises(ValueError, match="explicitly redacted"):
        first.save_application_inventory(
            target_id="target-a",
            inventory_type="redacted_http_capture",
            content="capture",
        )


def test_duplicate_evidence_identifiers_are_rejected(tmp_path):
    repository = _repository_with_observation(tmp_path / "duplicates")
    duplicate = {
        "evidence_id": "ev-001",
        "action_id": "action-2",
        "proposal_id": "proposal-2",
        "target_id": "target-a",
        "endpoint": "/search",
        "http_method": "GET",
        "status": "EXECUTED",
        "observed_http_response": True,
        "evidence_provenance": "HTTP_RESPONSE",
        "execution_result": {"status_code": 200, "response_data": "other"},
    }
    with pytest.raises(ValueError, match="Duplicate evidence record ID"):
        repository.save_http_observation(duplicate)


class _ReportSectionParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.current = None
        self.values = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "pre" and "data-report-section" in attributes:
            self.current = attributes["data-report-section"]
            self.values[self.current] = []

    def handle_endtag(self, tag):
        if tag == "pre":
            self.current = None

    def handle_data(self, data):
        if self.current is not None:
            self.values[self.current].append(data)


def test_report_html_is_escaped_and_semantically_matches_saved_json(tmp_path):
    hostile = '</pre><script>alert("x")</script><img src=x onerror=alert(1)>'
    report = build_verified_findings_report(
        [],
        [],
        target_id="target-a",
        report_context={
            "session_id": "session-1",
            "authorized_scope": {"operator_note": hostile},
            "policy_config": {"name": hostile},
            "assessment_limitations": [hostile],
        },
    )
    destination = tmp_path / "assessment.json"
    persist_verified_findings_report(report, destination)
    saved = json.loads(destination.read_text(encoding="utf-8"))
    html = destination.with_suffix(".html").read_text(encoding="utf-8")
    parser = _ReportSectionParser()
    parser.feed(html)

    assert set(parser.values) == set(ASSESSMENT_REPORT_SECTIONS)
    for section in ASSESSMENT_REPORT_SECTIONS:
        assert json.loads("".join(parser.values[section])) == saved[section]
    assert "&lt;script&gt;" in html
    assert "<script>alert" not in html
