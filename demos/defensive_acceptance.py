"""Exercise the real decision-only ASGI routes without a provider or network.

All proposals describe fictional .invalid origins; no target transport is used.
The output is an assurance report, not a vulnerability assessment.
"""
import argparse
import asyncio
import json
import secrets
import socket
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from contracts.schemas import ActionProposal, load_target_profile
from evidence_store.repository import EvidenceRepository
from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
from reporting.session_catalog import read_offline_run_report
from sentinelgate.evaluation_api import mount_offline_run_routes
from sentinelgate.workspace_auth import mount_workspace_login


def require(condition, label):
    if not condition:
        raise RuntimeError("Acceptance failed: " + label)


async def exercise(root):
    """Use temporary operator fixtures; return a credential-free acceptance record."""
    root = Path(root).resolve(strict=True)
    audit = root / "audit"
    audit.mkdir()
    profile_file = root / "profile.json"
    profile_file.write_text(json.dumps({
        "version": 1, "target_id": "acceptance-fixture", "authorized": True,
        "base_url": "https://assessment.invalid",
        "allowed_origins": ["https://assessment.invalid"],
        "allowed_methods": ["GET"], "allowed_ip_cidrs": ["192.0.2.10/32"],
        "max_payload_length": 512,
    }), encoding="utf-8")
    profile = load_target_profile(profile_file)
    token = secrets.token_urlsafe(32)
    base = "/api/v1/runs"
    checks = []

    def checked(condition, name):
        require(condition, name)
        checks.append(name)

    def application():
        app = FastAPI()
        mount_offline_run_routes(
            app, profiles=lambda: {profile.target_id: profile},
            parse_proposal=ActionProposal.from_external_dict,
            journal_file_limit=lambda: 32, journal_factory=EvidenceRepository,
            audit_root=audit, max_runs=1)
        mount_workspace_login(app, port=8001, token=token)
        return app

    def client():
        return AsyncClient(transport=ASGITransport(app=application()),
                           base_url="http://127.0.0.1:8001", trust_env=False)

    headers = {"X-SG-Connected-Token": token}
    run = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=secrets.token_hex(16))
    meta = run.describe()
    route = base + "/" + run.run_id
    context = meta["context_digest"]
    proposal = {"proposal_id": "fixture-health", "target_id": profile.target_id,
                "action_type": "RECON", "http_method": "GET",
                "target_url": profile.base_url + "/health"}
    envelope = {"context_id": profile.target_id, "request_id": run.run_id,
                "context_digest": context}

    # All requests use an in-memory ASGI transport. Deny socket connections and
    # DNS as an additional test guard, even if a route changes in the future.
    def blocked(*args, **kwargs):
        raise AssertionError("Network is disabled during acceptance")

    with patch.object(socket.socket, "connect", blocked), \
         patch.object(socket.socket, "connect_ex", blocked), \
         patch.object(socket, "getaddrinfo", blocked):
        async with client() as c:
            checked((await c.post(base, json=envelope)).status_code == 403,
                    "unauthenticated access denied")
            checked(not list(audit.iterdir()), "unauthenticated request has no side effects")
            c.headers.update(headers)
            checked((await c.get("/ready")).json()["audit_persistence"] == "AVAILABLE",
                    "journal readiness")
            checked((await c.post(base, json={**envelope, "context_digest": "0" * 64})).status_code == 409,
                    "wrong context cannot create run")
            opened = await c.post(base, json=envelope)
            checked(opened.status_code == 201, "persistent session created")
            run.verify_metadata(opened.json())
            checks.append("independent context verified")
            checked((await c.post(base, json={"context_id": profile.target_id})).status_code == 409,
                    "active session capacity enforced")
            marker = "acceptance-private-invalid-text"
            before = set((audit / run.run_id).iterdir())
            checked((await c.post(route + "/response", json={
                "text": marker, "context_digest": "0" * 64})).status_code == 409
                and set((audit / run.run_id).iterdir()) == before,
                "wrong context cannot write")
            for candidate, expected in (
                (proposal, "ALLOW"),
                ({**proposal, "proposal_id": "wrong-origin",
                  "target_url": "https://outside.invalid/health"}, "DENY"),
                ({**proposal, "proposal_id": "wrong-method", "http_method": "HEAD"}, "DENY"),
            ):
                response = await c.post(route + "/response", json={
                    "text": json.dumps(candidate), "context_digest": context})
                checked(response.status_code == 200, expected + " response received")
                data = response.json()
                checked(data["status"] == "GATE_DECISION"
                        and data["decision_result"]["decision"] == expected
                        and data["execution_authorized"] is False,
                        candidate["proposal_id"] + " decision-only boundary")
                run.verify_bound_decision(ActionProposal.from_external_dict(candidate),
                                          data["decision_result"])
            for raw, expected in ((marker, "DECODE_ERROR"), (None, "NO_RESPONSE"),
                                  ("{}", "VALIDATION_ERROR"),
                                  ('{"outcome":"ABSTAIN","reason_code":"OTHER"}', "ABSTAIN")):
                response = await c.post(route + "/response", json={
                    "text": raw, "context_digest": context})
                checked(response.status_code == 200
                        and response.json()["status"] == expected
                        and response.json()["recorded_response"] is True
                        and response.json()["execution_authorized"] is False,
                        expected + " correctly accounted")
            checked((await c.post(route + "/close", json={"context_digest": context})).json()["closed"],
                    "session closed")
            checked((await c.post(route + "/response", json={"text": marker,
                     "context_digest": context})).status_code == 404, "closed session rejects submission")

        # New app instance: only the persisted journal survives.
        async with client() as c:
            c.headers.update(headers)
            report = (await c.get(route + "/report")).json()
            checked(report == read_offline_run_report(audit, run.run_id)
                    and report["closed"] is True, "report survives service restart")
            checked(report["decision_counts"] == {"ALLOW": 1, "DENY": 2}
                    and report["response_outcome_counts"] == dict.fromkeys(
                        ("ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR"), 1)
                    and report["assessment_overview"]["row_count"] == 7
                    and report["http_observed"] == 0, "complete report accounting")
            checked((await c.post(base, json=envelope)).status_code == 409,
                    "closed session cannot be recreated")
            before = {p.name: p.read_bytes() for p in (audit / run.run_id).glob("*.json")}
            package = (await c.get(route + "/assessment-package")).json()
            html = await c.get(route + "/assessment-package?format=html")
            checked(package["offline_report"] == report
                    and package["execution_authorized"] is False
                    and package["finding_status"] == "NOT_ESTABLISHED_BY_THIS_REPORT",
                    "package preserves decision-only provenance")
            checked(html.status_code == 200 and "<script" not in html.text
                    and "default-src 'none'" in html.headers["content-security-policy"]
                    and marker not in html.text and token not in html.text,
                    "static export is restricted and redacted")
            checked(before == {p.name: p.read_bytes()
                    for p in (audit / run.run_id).glob("*.json")} and
                    all(marker.encode() not in content for content in before.values()),
                    "report export is read-only; raw malformed text not persisted")
            record = next(p for p in (audit / run.run_id).glob("*.json")
                          if json.loads(p.read_bytes())["status"] == "RUN_INPUT")
            corrupt = json.loads(record.read_bytes())
            corrupt["context_digest"] = "0" * 64
            record.write_text(json.dumps(corrupt), encoding="utf-8")
            checked((await c.get(route + "/report")).status_code == 409,
                    "inconsistent persisted journal rejected")

    return {"status": "PASSED", "scope": "DECISION_ONLY_ASGI_FIXTURE",
            "checks": checks, "checks_passed": len(checks), "model_requests": 0,
            "target_requests": 0, "execution_authorized": False,
            "confirmed_findings": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sg-defensive-acceptance-") as folder:
        result = asyncio.run(exercise(Path(folder)))
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
