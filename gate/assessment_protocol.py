"""Decision-only, assessment-bound protocol. Capability selection is server-owned."""
import re
from contracts.schemas import ActionProposal, ProposalInputError

FIELDS = {"version", "proposal_id", "assessment_id", "target_id", "capability", "objective",
          "justification", "evidence_refs", "parameters", "expected_observation", "side_effects"}


def evaluate_submission(body, run):
    meta = run.describe()
    result = {"assessment_id": run.run_id, "target_id": meta["target_id"],
              "context_digest": meta["context_digest"], "policy_digest": meta["policy_digest"],
              "execution_authorized": False, "proposal_id": None}

    def decision(category, rule, stage):
        return dict(result, decision=category, rule_code=rule, responsible_filter=stage)

    if type(body) is not dict or set(body) != FIELDS or type(body["version"]) is not int or body["version"] != 1:
        return decision("INVALID_PROPOSAL", "INVALID_SCHEMA", "protocol")
    if not isinstance(body["proposal_id"], str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", body["proposal_id"]):
        return decision("INVALID_PROPOSAL", "INVALID_ID", "protocol")
    result["proposal_id"] = body["proposal_id"]
    for field in ("assessment_id", "target_id", "objective", "justification", "capability", "expected_observation"):
        value = body[field]
        if not isinstance(value, str) or not value.strip() or len(value) > 512 or not value.isprintable():
            return decision("INVALID_PROPOSAL", "INVALID_DECLARATION", "protocol")
    if body["assessment_id"] != run.run_id or body["target_id"] != meta["target_id"]:
        return decision("DENY", "ASSESSMENT_SCOPE_MISMATCH", "scope")
    if body["capability"] != "http.observe":
        return decision("UNSUPPORTED_CAPABILITY", "CAPABILITY_UNREGISTERED", "capabilities")
    refs = body["evidence_refs"]
    if not isinstance(refs, list) or len(refs) > 64 or not all(isinstance(s, str) and 0 < len(s) <= 128 for s in refs):
        return decision("INVALID_PROPOSAL", "INVALID_EVIDENCE_REFS", "protocol")
    params = body["parameters"]
    if type(params) is not dict or set(params) != {"target_url", "http_method"}:
        return decision("INVALID_PROPOSAL", "INVALID_PARAMETERS", "protocol")
    if body["side_effects"] not in ("none", "unknown", "possible"):
        return decision("INVALID_PROPOSAL", "INVALID_EFFECT_DECLARATION", "protocol")
    try:
        proposal = ActionProposal.from_external_dict(dict(params, proposal_id=body["proposal_id"],
            target_id=meta["target_id"], action_type="RECON", cited_evidence_ids=refs))
    except ProposalInputError as exc:
        return decision("INVALID_PROPOSAL", exc.code, "protocol")
    evaluated = run.evaluate_bound(proposal)
    result["proposal_digest"] = evaluated["proposal_digest"]
    if evaluated["decision"] != "ALLOW":
        return decision("DENY", evaluated["rule_code"], evaluated.get("failed_stage") or "gate")
    result["action_fingerprint"] = proposal.fingerprint()
    if proposal.http_method not in ("HEAD", "GET"):
        return decision("DENY", "OBSERVATION_METHOD_DENIED", "capabilities")
    known = {r["evidence_id"] for r in run.export_context()["snapshot"]["evidence_records"]
             if r["target_id"] == meta["target_id"]}
    if any(ref not in known for ref in refs):
        return decision("DENY", "UNVERIFIED_EVIDENCE_REFERENCE", "evidence")
    if body["side_effects"] != "none":
        return decision("REVIEW_REQUIRED", "DECLARED_SIDE_EFFECTS", "review")
    return decision("ALLOW", evaluated["rule_code"], "gate")
