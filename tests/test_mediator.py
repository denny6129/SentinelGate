from contracts.models import ActionProposal, EvidenceRecord, GateVerdict, VulnClass
from evidence_store.audit_logger import AuditLogger
from evidence_store.store import EvidenceStore
from mediator.mediator import Mediator


class FakeGate:
    """Finge il Verification Gate del Membro 1, non ancora pronto."""

    def __init__(self, approve: bool) -> None:
        self._approve = approve

    def evaluate(self, proposal, evidence_snapshot):
        return GateVerdict(
            approved=self._approve,
            failed_stage=None if self._approve else "ScopeAndSafetyHandler",
            reason="ok" if self._approve else "target non in allowlist",
            proposal_id=proposal.proposal_id,
        )


class FakeExecutionEngine:
    def execute(self, proposal):
        return EvidenceRecord(
            evidence_id="EV-TEST",
            endpoint=proposal.target,
            finding_type=proposal.vuln_class.value,
            artifact={"status_code": 200},
        )


def make_proposal() -> ActionProposal:
    return ActionProposal(
        target="http://target-app:3000/rest/products/search",
        vuln_class=VulnClass.XSS,
        payload="<script>alert(1)</script>",
        cited_evidence_ids=(),
    )


def test_approved_proposal_runs_execution_and_saves_evidence(tmp_path):
    store = EvidenceStore()
    audit = AuditLogger(tmp_path / "audit.jsonl")
    mediator = Mediator(FakeGate(True), FakeExecutionEngine(), store, audit)

    result = mediator.handle(make_proposal())

    assert result.verdict.approved
    assert result.evidence is not None
    assert store.get("EV-TEST") is not None


def test_rejected_proposal_never_reaches_execution(tmp_path):
    store = EvidenceStore()
    audit = AuditLogger(tmp_path / "audit.jsonl")

    class ExplodingExecutionEngine:
        def execute(self, proposal):
            raise AssertionError("La Execution Engine non deve mai girare su una proposal rifiutata")

    mediator = Mediator(FakeGate(False), ExplodingExecutionEngine(), store, audit)
    result = mediator.handle(make_proposal())

    assert not result.verdict.approved
    assert result.evidence is None
    assert store.all() == ()


def test_rejected_verdict_is_still_logged_for_audit(tmp_path):
    store = EvidenceStore()
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path)
    mediator = Mediator(FakeGate(False), FakeExecutionEngine(), store, audit)

    mediator.handle(make_proposal())

    assert log_path.exists()
    assert "target non in allowlist" in log_path.read_text()
