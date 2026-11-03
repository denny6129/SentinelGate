from contracts.models import ActionProposal, EvidenceRecord, GateVerdict, VulnClass
from evidence_store.audit_logger import AuditLogger
from evidence_store.store import EvidenceStore


def make_record(eid: str) -> EvidenceRecord:
    return EvidenceRecord(evidence_id=eid, endpoint="http://target-app:3000/", finding_type="XSS", artifact={})


def test_store_save_and_get_roundtrip():
    store = EvidenceStore()
    store.save(make_record("EV-001"))

    assert store.get("EV-001").endpoint == "http://target-app:3000/"
    assert store.get("EV-missing") is None


def test_store_get_many_filters_unknown_ids():
    store = EvidenceStore()
    store.save(make_record("EV-001"))
    store.save(make_record("EV-002"))

    found = store.get_many(["EV-001", "EV-999", "EV-002"])

    assert {r.evidence_id for r in found} == {"EV-001", "EV-002"}


def test_store_persists_to_disk_and_reloads(tmp_path):
    path = tmp_path / "evidence.json"
    store = EvidenceStore(persist_path=path)
    store.save(make_record("EV-001"))

    reloaded = EvidenceStore(persist_path=path)

    assert reloaded.get("EV-001") is not None


def test_audit_logger_records_both_outcomes(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path)
    proposal = ActionProposal(
        target="http://target-app:3000/",
        vuln_class=VulnClass.SQLI,
        payload="' OR 1=1 --",
        cited_evidence_ids=(),
    )

    audit.log_verdict(proposal, GateVerdict(True, None, "ok", proposal.proposal_id))
    audit.log_verdict(proposal, GateVerdict(False, "ScopeAndSafetyHandler", "fuori allowlist", proposal.proposal_id))

    rejections = audit.recent_rejections("http://target-app:3000/")
    assert len(rejections) == 1
    assert rejections[0]["verdict"]["reason"] == "fuori allowlist"
