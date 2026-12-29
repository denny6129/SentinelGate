"""Bounded decision-only HTTP sessions, independent of the lab demo runtime."""

import json
import os
import pathlib
import threading
from typing import Any

from fastapi import Body, HTTPException

_OFFLINE_MAX_BODY_BYTES = 8 * 1024 * 1024
_OFFLINE_MAX_CONCURRENT_REQUESTS = 16


class _OfflineRequestBodyLimit:
    """Bound HTTP request bytes before FastAPI decodes JSON or calls a route."""

    def __init__(self, app, *, max_bytes=_OFFLINE_MAX_BODY_BYTES,
                 max_concurrent=_OFFLINE_MAX_CONCURRENT_REQUESTS):
        if type(max_concurrent) is not int or max_concurrent <= 0:
            raise ValueError("max_concurrent must be a positive integer")
        self._slots = threading.BoundedSemaphore(max_concurrent)
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if not self._slots.acquire(blocking=False):
            from fastapi.responses import JSONResponse
            response = JSONResponse({"detail": {"code": "REQUEST_CAPACITY_REACHED"}},
                                    status_code=503, headers={"Retry-After": "1"})
            await response(scope, receive, send)
            return
        try:
            await self._serve_http(scope, receive, send)
        finally:
            self._slots.release()

    async def _serve_http(self, scope, receive, send):
        from fastapi.responses import JSONResponse

        async def reject(status, code):
            response = JSONResponse({"detail": {"code": code}}, status_code=status)
            await response(scope, receive, send)

        lengths = [value for name, value in scope.get("headers", ())
                   if name.lower() == b"content-length"]
        declared = None
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                await reject(400, "INVALID_CONTENT_LENGTH")
                return
            digits = lengths[0].lstrip(b"0") or b"0"
            if len(digits) > len(str(self.max_bytes)) or int(digits) > self.max_bytes:
                await reject(413, "REQUEST_BODY_TOO_LARGE")
                return
            declared = int(digits)

        # Count actual chunks even when Content-Length is absent or incorrect.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(chunk) > self.max_bytes - len(body):
                await reject(413, "REQUEST_BODY_TOO_LARGE")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if declared is not None and declared != len(body):
            await reject(400, "INVALID_CONTENT_LENGTH")
            return

        async def buffered_receive():
            if body is not None:
                return consume_body()
            return await receive()

        def consume_body():
            nonlocal body
            data = bytes(body)
            body = None
            return {"type": "http.request", "body": data, "more_body": False}

        await self.app(scope, buffered_receive, send)


_OFFLINE_MAX_JOURNAL_FILES = 4096


def _offline_audit_decision(result):
    # Persist decision identity and stage outcomes, not proposal-controlled text.
    keys = ("run_id", "target_id", "schema_version", "decision", "approved",
            "rule_code", "failed_stage", "policy_digest", "context_digest", "proposal_digest")
    return {**{key: result[key] for key in keys if key in result},
            "trace": [{"stage": step["stage"], "passed": step["passed"]}
                      for step in result["trace"]]}

def _offline_audit_batch(result):
    rows = []
    for row in result["rows"]:
        decision = row["decision_result"]
        saved = {"row": row["row"], "status": row["status"], "error": row["error"],
                 "decision_result": _offline_audit_decision(decision) if decision is not None else None}
        if "proposal_metadata" in row:
            saved["proposal_metadata"] = row["proposal_metadata"]
        rows.append(saved)
    return {**{key: result[key] for key in ("run", "counts", "identity", "provenance")},
            "rows": rows}

def mount_offline_run_routes(application, *, profiles, parse_proposal,
                             journal_file_limit, journal_factory,
                             max_runs=64, audit_root=None):
    """Bounded local registry of decision-only runs."""
    from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun
    from contracts.schemas import ProposalInputError

    if audit_root is not None:
        audit_root = pathlib.Path(audit_root)
        if not audit_root.is_absolute() or not audit_root.is_dir():
            raise ValueError("Run audit root must be an existing absolute directory")
        audit_root = audit_root.resolve(strict=True)

    runs = {}
    lock = threading.RLock()
    root = "/api/v1/runs"

    def persist(journal, run, status, **fields):
        if journal is None:
            return
        from evidence_store.repository import AuditSizeLimitError
        from reporting.session_catalog import OFFLINE_EVENT_MAX_BYTES, OFFLINE_JOURNAL_MAX_BYTES
        from reporting.publication import MANIFEST_NAME

        # All callers hold the run registry lock. Count committed files on disk,
        # including after restoration, and reserve one event and its bytes for closure.
        reserve = 0 if status == "RUN_CLOSED" else OFFLINE_EVENT_MAX_BYTES
        file_limit = journal_file_limit() - (status != "RUN_CLOSED")
        available = OFFLINE_JOURNAL_MAX_BYTES - reserve
        count = 0
        try:
            if available <= 0 or file_limit <= 0:
                raise AuditSizeLimitError("Journal budget exhausted")
            with os.scandir(journal.storage_dir) as entries:
                for entry in entries:
                    if not (entry.name.endswith(".json") or entry.name == MANIFEST_NAME):
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        raise OSError("Unsafe journal entry")
                    size = entry.stat(follow_symlinks=False).st_size
                    available -= size
                    count += 1
                    if size > OFFLINE_EVENT_MAX_BYTES or available <= 0 or count >= file_limit:
                        raise AuditSizeLimitError("Journal budget exhausted")
            journal.save_evidence({
                "status": status, "mode": "offline", "run_id": run.run_id,
                "target_id": run.describe()["target_id"],
                "observed_http_response": False, **fields,
            }, max_serialized_bytes=min(available, OFFLINE_EVENT_MAX_BYTES))
        except AuditSizeLimitError as exc:
            raise HTTPException(507, detail={"code": "RUN_JOURNAL_LIMIT_REACHED"}) from exc
        except OSError as exc:
            raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc

    def field(body, name, kind):
        if not isinstance(body, dict) or set(body) != {name}:
            raise HTTPException(400, detail={"code": "INVALID_RUN_ENVELOPE"})
        value = body[name]
        if not isinstance(value, kind) or (kind is str and not value.strip()):
            raise HTTPException(400, detail={"code": "INVALID_" + name.upper()})
        return value

    def lookup(run_id, remove=False):
        with lock:
            entry = runs.get(run_id)
            if entry is None:
                raise HTTPException(404, detail={"code": "UNKNOWN_RUN_ID"})
            if remove:
                run, journal = entry
                persist(journal, run, "RUN_CLOSED")
                del runs[run_id]
            return entry

    def selected_profile(body):
        context_id = field(body, "context_id", str)
        profile = profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})

        return profile

    def check_capacity():
        if len(runs) >= max_runs:
            raise HTTPException(409, detail={"code": "RUN_LIMIT_REACHED"})

    @application.get("/ready")
    def readiness():
        from fastapi.responses import JSONResponse
        from tempfile import TemporaryDirectory

        if audit_root is None:
            return {"status": "ready", "audit_persistence": "DISABLED"}
        # Exercise creation, write, flush, publication and cleanup on the
        # actual filesystem without producing journal events.
        with lock:
            try:
                if audit_root.resolve(strict=True) != audit_root or not audit_root.is_dir():
                    raise OSError("Unsafe audit root")
                with TemporaryDirectory(prefix=".sg-readiness-", dir=audit_root) as directory:
                    staged = pathlib.Path(directory) / "staged"
                    with staged.open("xb") as stream:
                        stream.write(b"sentinelgate-readiness")
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.replace(staged, staged.with_name("published"))
            except (OSError, RuntimeError):
                return JSONResponse({"status": "not_ready", "audit_persistence": "UNAVAILABLE"},
                                    status_code=503)
        return {"status": "ready", "audit_persistence": "AVAILABLE"}

    @application.post(root, status_code=201)
    def create_run(body: Any = Body(...)):
        import re
        from reporting.session_catalog import read_offline_run_report

        request_id = None
        expected_context = None
        if isinstance(body, dict) and "request_id" in body:
            if set(body) not in ({"context_id", "request_id"},
                                 {"context_id", "request_id", "context_digest"}):
                raise HTTPException(400, detail={"code": "INVALID_RUN_ENVELOPE"})
            request_id = body["request_id"]
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                raise HTTPException(400, detail={"code": "INVALID_REQUEST_ID"})
            if "context_digest" in body:
                expected_context = body["context_digest"]
                if type(expected_context) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_context):
                    raise HTTPException(400, detail={"code": "INVALID_CONTEXT_DIGEST"})
            if audit_root is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            body = {"context_id": body["context_id"]}
        context_id = field(body, "context_id", str)
        with lock:
            if request_id is not None:
                existing = runs.get(request_id)
                if existing is not None:
                    metadata = existing[0].describe()
                    if metadata["target_id"] != context_id:
                        raise HTTPException(409, detail={"code": "REQUEST_ID_CONFLICT"})
                    if expected_context is not None and metadata["context_digest"] != expected_context:
                        raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
                    return metadata
                folder = audit_root / request_id
                if folder.exists() or folder.is_symlink():
                    try:
                        report = read_offline_run_report(audit_root, request_id)
                    except (OSError, ValueError, RecursionError) as exc:
                        raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc
                    if report["target_id"] != context_id:
                        raise HTTPException(409, detail={"code": "REQUEST_ID_CONFLICT"})
                    if report["closed"]:
                        code = "RUN_ALREADY_CLOSED"
                    elif report["integrity_state"] != "UNSEALED":
                        code = "RUN_REPORT_ONLY"
                    else:
                        code = "RUN_RESTORE_REQUIRED"
                    raise HTTPException(409, detail={"code": code, "run_id": request_id})
            profile = selected_profile(body)
            check_capacity()
            run = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=request_id)
            if expected_context is not None and run.describe()["context_digest"] != expected_context:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
            journal = None
            if audit_root is not None:
                folder = audit_root / run.run_id
                try:
                    folder.mkdir(exist_ok=False)
                except OSError as exc:
                    raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc
                try:
                    journal = journal_factory(storage_dir=str(folder))
                    persist(journal, run, "RUN_CREATED", metadata=run.describe(),
                            context=run.export_context())
                except (OSError, HTTPException) as exc:
                    # Only remove our newly created folder, and only if empty.
                    # Preserve partial or ambiguous records for operator inspection.
                    try:
                        folder.rmdir()
                    except OSError:
                        pass
                    if isinstance(exc, HTTPException):
                        raise
                    raise HTTPException(503, detail={"code": "RUN_AUDIT_WRITE_FAILED"}) from exc
            runs[run.run_id] = (run, journal)

        return run.describe()

    @application.post(root + "/{run_id}/restore")
    def restore_run(run_id: str, body: Any = Body(...)):
        from reporting.session_catalog import restore_offline_run

        if audit_root is None:
            raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"})

        profile = selected_profile(body)
        with lock:
            if run_id in runs:
                raise HTTPException(409, detail={"code": "RUN_ALREADY_ACTIVE"})
            check_capacity()

            try:
                run = restore_offline_run(audit_root, run_id, profile)
                journal = journal_factory(storage_dir=str(audit_root / run_id))
                if journal.get_evidence_records():
                    raise ValueError("Unexpected citable evidence")
            except FileNotFoundError as exc:
                raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"}) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc

            runs[run_id] = (run, journal)
        return run.describe()

    @application.get(root + "/catalog")
    def saved_report_catalog():
        from fastapi.responses import JSONResponse
        from reporting.session_catalog import list_offline_report_candidates
        if audit_root is None:
            raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"})
        with lock:
            try:
                value = list_offline_report_candidates(audit_root)
            except (OSError, RuntimeError, ValueError) as exc:
                raise HTTPException(503, detail={"code": "REPORT_CATALOG_UNAVAILABLE"}) from exc
        return JSONResponse(value, headers={"Cache-Control": "no-store"})

    @application.get(root + "/{run_id}/report")
    def get_run_report(run_id: str):
        from reporting.session_catalog import read_offline_run_report

        if audit_root is None:
            raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"})

        with lock:
            try:
                return read_offline_run_report(audit_root, run_id)
            except FileNotFoundError as exc:
                raise HTTPException(404, detail={"code": "RUN_JOURNAL_NOT_FOUND"}) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(409, detail={"code": "INVALID_RUN_JOURNAL"}) from exc

    @application.get(root + "/{run_id}/assessment-package")
    def assessment_package(run_id: str, format: str = "json"):
        from fastapi.responses import HTMLResponse, JSONResponse
        from reporting.assessment_report import build_assessment_package, render_assessment_html
        from sentinelgate.workbench import read_managed_observation_catalog
        if format not in ("json", "html"):
            raise HTTPException(400, detail={"code": "INVALID_REPORT_FORMAT"})
        report = get_run_report(run_id)
        directory = getattr(application.state, "managed_report_directory", None)
        catalog = None
        if directory is not None:
            try:
                catalog = read_managed_observation_catalog(directory)
            except (OSError, RuntimeError, ValueError):
                pass  # An unavailable independent snapshot never erases a journal.
        package = build_assessment_package(report, catalog)
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if format == "json":
            return JSONResponse(package, headers=headers)
        headers.update({"Content-Disposition": f'attachment; filename="sentinelgate-assessment-{run_id}.html"',
                        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
        return HTMLResponse(render_assessment_html(report, package=package), headers=headers)

    @application.get(root + "/{run_id}")
    def get_run(run_id: str):
        return lookup(run_id)[0].describe()

    @application.delete(root + "/{run_id}")
    def delete_run(run_id: str):
        lookup(run_id, remove=True)
        return {"run_id": run_id, "deleted": True}

    @application.post(root + "/{run_id}/close")
    def close_pinned_run(run_id: str, body: Any = Body(...)):
        """Close only the operator-pinned persistent run, without retrying."""
        with lock:
            run, journal = lookup(run_id)
            if field(body, "context_digest", str) != run.describe()["context_digest"]:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
            if journal is None or audit_root is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            lookup(run_id, remove=True)
            return {"run_id": run_id, "context_digest": run.describe()["context_digest"],
                    "closed": True, "execution_authorized": False}

    @application.post(root + "/{run_id}/batch")
    def evaluate_batch(run_id: str, body: Any = Body(...)):
        from reasoning.llm_adapter import evaluate_model_output

        with lock:
            run, journal = lookup(run_id)
            if (not isinstance(body, dict)
                    or set(body) not in ({"text", "format"}, {"text", "format", "model_id"})):
                raise HTTPException(400, detail={"code": "INVALID_BATCH_ENVELOPE"})
            if (not isinstance(body["text"], str)
                    or body["format"] not in ("json", "jsonl")):
                raise HTTPException(400, detail={"code": "INVALID_BATCH_INPUT"})
            try:
                result = evaluate_model_output(
                    run, body["text"], format=body["format"], model_id=body.get("model_id")
                )
            except ValueError as exc:
                raise HTTPException(400, detail={"code": "INVALID_BATCH_INPUT"}) from exc
            except RuntimeError as exc:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_CHANGED"}) from exc

            if journal is not None:
                encoded = json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8")
                if len(encoded) > 512 * 1024:
                    raise HTTPException(413, detail={"code": "BATCH_RESULT_TOO_LARGE"})
                persist(journal, run, "RUN_BATCH", audit_detail="STRUCTURED_V1",
                        batch_result=_offline_audit_batch(result))
            return result

    @application.post(root + "/{run_id}/evaluate")
    def evaluate_run(run_id: str, body: Any = Body(...)):
        return record_decision(run_id, body)

    def record_decision(run_id, body, source=None):
        with lock:
            run, journal = lookup(run_id)
            if isinstance(body, dict) and set(body) == {"proposal", "context_digest"}:
                expected = body["context_digest"]
                if type(expected) is not str or expected != run.describe()["context_digest"]:
                    raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
                if journal is None or audit_root is None:
                    raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
                body = {"proposal": body["proposal"]}
            try:
                proposal = parse_proposal(field(body, "proposal", dict))
            except ProposalInputError as exc:
                raise HTTPException(400, detail={
                    "code": exc.code,
                    "field": exc.field,
                    "message": str(exc),
                }) from exc

            try:
                result = run.evaluate_bound(proposal)
            except RuntimeError as exc:
                raise HTTPException(
                    409, detail={"code": "RUN_CONTEXT_CHANGED"}
                ) from exc

            persist(journal, run, "RUN_DECISION", audit_detail="STRUCTURED_V1",
                    decision_result=_offline_audit_decision(result),
                    proposal_fingerprint=proposal.fingerprint(),
                    proposal_metadata=proposal.report_metadata(), **({"response_source": source} if source else {}))
            return result

    @application.post(root + "/{run_id}/submission")
    def submit_assessment_proposal(run_id: str, body: Any = Body(...)):
        return record_submission(run_id, body)

    def record_submission(run_id, body, source=None):
        from hashlib import sha256
        with lock:
            run, journal = lookup(run_id)
            if journal is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            try:
                signature = sha256(json.dumps([body, source], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
                result = evaluate_submission(body, run)
            except (ValueError, RecursionError, UnicodeError) as exc:
                raise HTTPException(400, detail={"code": "INVALID_PROPOSAL_ENCODING"}) from exc
            except RuntimeError as exc:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_CHANGED"}) from exc
            result["submission_digest"] = signature
            if source:
                result["response_source"] = source
            prior = get_run_report(run_id).get("submission_history", [])
            for previous in prior:
                if previous["submission_digest"] == signature:
                    return previous
            if result["proposal_id"] and any(r["proposal_id"] == result["proposal_id"] for r in prior):
                result.update(decision="DENY", rule_code="PROPOSAL_ID_CONFLICT", responsible_filter="duplicates")
            elif result["decision"] == "ALLOW" and result.get("action_fingerprint") and any(
                r.get("action_fingerprint") == result["action_fingerprint"] and r["decision"] == "ALLOW" for r in prior
            ):
                result.update(decision="DENY", rule_code="DUPLICATE_PROPOSAL", responsible_filter="duplicates")
            if result["decision"] != "INVALID_PROPOSAL":
                result["declarations"] = {key: body[key] for key in
                    ("objective", "justification", "expected_observation", "capability", "side_effects")
                    if isinstance(body[key], str) and len(body[key]) <= 512}
            persist(journal, run, "PROTOCOL_DECISION", result=result)
            return result

    @application.post(root + "/{run_id}/operator-review")
    def record_operator_review(run_id: str, body: Any = Body(...)):
        if not getattr(application.state, "operator_review_enabled", False):
            raise HTTPException(403, detail={"code": "AUTHENTICATED_WORKSPACE_REQUIRED"})
        if not isinstance(body, dict) or set(body) != {"submission_digest", "disposition"} or (
                body["disposition"] not in ("acknowledged", "rejected")):
            raise HTTPException(400, detail={"code": "INVALID_REVIEW"})
        with lock:
            run, journal = lookup(run_id)
            report = get_run_report(run_id)
            if not any(row["submission_digest"] == body["submission_digest"] and row["decision"] == "REVIEW_REQUIRED"
                       for row in report.get("submission_history", [])):
                raise HTTPException(409, detail={"code": "NO_PENDING_REVIEW"})
            for reviewed in report.get("operator_reviews", []):
                if reviewed["submission_digest"] == body["submission_digest"]:
                    if reviewed["disposition"] != body["disposition"]:
                        raise HTTPException(409, detail={"code": "ALREADY_REVIEWED"})
                    return reviewed
            review = dict(body, execution_authorized=False)
            persist(journal, run, "OPERATOR_REVIEW", review=review)
            return review

    @application.post(root + "/{run_id}/provider-response")
    def import_provider_response(run_id: str, body: Any = Body(...)):
        from reasoning.offline import extract_answer
        if not isinstance(body, dict) or set(body) != {"format", "response", "context_digest"}:
            raise HTTPException(400, detail={"code": "INVALID_PROVIDER_ENVELOPE"})
        try:
            answer = extract_answer(body["format"], body["response"])
        except ValueError as exc:
            raise HTTPException(400, detail={"code": "INVALID_PROVIDER_RESPONSE"}) from exc
        import re
        payload = body["response"]
        reported = payload.get("model", payload.get("modelVersion")) if isinstance(payload, dict) else None
        source = {"format": body["format"], "provenance": "IMPORTED_UNVERIFIED",
                  "reported_model": reported if isinstance(reported, str) and re.fullmatch(r"[a-zA-Z0-9_./:-]{1,128}", reported) else None}
        from reasoning.llm_adapter import _load_model_json
        try:
            candidate = _load_model_json(answer)
        except (ValueError, RecursionError):
            candidate = None
        if isinstance(candidate, dict) and ("assessment_id" in candidate or "capability" in candidate):
            with lock:
                run, _ = lookup(run_id)
                if body["context_digest"] != run.describe()["context_digest"]:
                    raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
                return record_submission(run_id, candidate, source)
        return record_response(run_id, {"text": answer, "context_digest": body["context_digest"]}, source)

    @application.post(root + "/{run_id}/passive-review")
    def record_passive_review(run_id: str, body: Any = Body(...)):
        from sentinelgate.passive_assessment import assess_captures
        if not isinstance(body, dict) or set(body) not in (
                {"context_digest", "captures"}, {"context_digest", "captures", "responses"},
                {"context_digest", "captures", "adaptive_responses"}):
            raise HTTPException(400, detail={"code": "INVALID_CAPTURE_ENVELOPE"})
        with lock:
            run, journal = lookup(run_id)
            if journal is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            meta = run.describe()
            profile = profiles().get(meta["target_id"])
            if profile is None or body["context_digest"] != meta["context_digest"]:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
            try:
                if "adaptive_responses" in body:
                    from sentinelgate.passive_assessment import review_capture_loop
                    from sentinelgate.passive_assessment import _digest
                    review = review_capture_loop(profile, body["captures"], model_responses=body["adaptive_responses"])
                    if review["context_digest"] != meta["context_digest"]:
                        raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
                    receipt = {"context_digest": meta["context_digest"], "report_sha256": _digest(review),
                               "turn_count": len(review["turns"]), "status": review["status"],
                               "capture_count": len(review["evidence"]), "pending_count": len(review["pending"])}
                    if receipt not in get_run_report(run_id).get("capture_replays", []):
                        persist(journal, run, "CAPTURE_REPLAY", receipt=receipt)
                    return review
                review = assess_captures(profile, body["captures"], model_responses=body.get("responses"))
            except (TypeError, ValueError, RecursionError) as exc:
                raise HTTPException(400, detail={"code": "INVALID_CAPTURE"}) from exc
            if review["context_digest"] != meta["context_digest"]:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
            # Redacted summaries, independent checks and per-observation model claims share
            # one atomic event. Raw captures and model responses stay outside the journal.
            if review not in get_run_report(run_id).get("passive_reviews", []):
                persist(journal, run, "PASSIVE_REVIEW", review=review)
            return review

    @application.post(root + "/{run_id}/tool-evidence")
    def import_tool_evidence(run_id: str, body: Any = Body(...)):
        from reporting.session_catalog import import_export
        if not isinstance(body, dict) or set(body) not in ({"format", "source", "context_digest"}, {"format", "source", "context_digest", "proposal_digest"}):
            raise HTTPException(400, detail={"code": "INVALID_TOOL_ENVELOPE"})
        with lock:
            run, journal = lookup(run_id)
            if journal is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            digest = run.describe()["context_digest"]
            if body["context_digest"] != digest:
                raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
            try:
                record = import_export(body["format"], body["source"])
            except ValueError as exc:
                raise HTTPException(400, detail={"code": "INVALID_TOOL_EXPORT"}) from exc
            report = get_run_report(run_id)
            if "proposal_digest" in body:
                known = {item["proposal_digest"] for item in report.get("direct_decision_bindings", [])}
                known.update(item["proposal_digest"] for item in report.get("submission_history", []) if "proposal_digest" in item)
                if type(body["proposal_digest"]) is not str or body["proposal_digest"] not in known:
                    raise HTTPException(409, detail={"code": "UNKNOWN_DECISION_BINDING"})
                record["proposal_digest"] = body["proposal_digest"]
            existing = report.get("tool_imports", [])
            if record not in existing:
                persist(journal, run, "TOOL_IMPORT", context_digest=digest, tool_record=record)
            return {"run_id": run_id, "tool_record": record, "execution_authorized": False}

    @application.post(root + "/{run_id}/review")
    def review_recorded_response(run_id: str, body: Any = Body(...)):
        """Recheck an exact recorded proposal without granting execution authority."""
        from reasoning.llm_adapter import normalize_scenario_response
        from reporting.session_catalog import read_offline_run_review

        with lock:
            run, journal = lookup(run_id)
            if journal is None or audit_root is None:
                raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            normalized = normalize_scenario_response(field(body, "text", str))
            proposal = normalized["proposal"]
            if proposal is None:
                raise HTTPException(400, detail={"code": "REVIEW_REQUIRES_PROPOSAL"})
            metadata = run.describe()
            profile = profiles().get(metadata["target_id"])
            try:
                if profile is None or profile.authorized is not True:
                    raise ValueError("Current authorization unavailable")
                current = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=run_id)
                if current.describe() != metadata or current.export_context() != run.export_context():
                    raise ValueError("Current policy differs from pinned context")
                digest = proposal.integrity_digest()
                report, matches = read_offline_run_review(audit_root, run_id, digest)
                if (report["closed"] or report["integrity_state"] != "UNSEALED"
                        or any(report.get(k) != metadata[k] for k in
                               ("run_id", "target_id", "schema_version", "policy_digest", "context_digest"))):
                    raise ValueError("Current journal differs from pinned context")
                decision = current.evaluate_bound(proposal)
                # Compare the persisted rule identity and stage outcomes, not only
                # the ALLOW/DENY label. The public report format remains unchanged.
                expected = json.dumps(_offline_audit_decision(decision), sort_keys=True, allow_nan=False)
                recorded = {json.dumps(_offline_audit_decision(row), sort_keys=True, allow_nan=False)
                            for row in matches}
            except (OSError, ValueError, TypeError, RuntimeError, KeyError, RecursionError) as exc:
                raise HTTPException(409, detail={"code": "REVIEW_CONTEXT_UNAVAILABLE"}) from exc
            status = ("NO_MATCHING_PROPOSAL" if not recorded else
                      "CONFLICTING_JOURNAL_DECISIONS" if len(recorded) != 1 else
                      "MATCHING_RECORDED_DECISION" if expected in recorded else
                      "DECISION_MISMATCH")
            return {"status": status, "run_id": run_id, "target_id": metadata["target_id"],
                    "context_digest": metadata["context_digest"], "proposal_digest": digest,
                    "policy_digest": metadata["policy_digest"], "decision": decision["decision"],
                    "rule_code": decision["rule_code"], "integrity_state": report["integrity_state"],
                    "execution_authorized": False, "observed_http_response": False}

    @application.post(root + "/{run_id}/response")
    def evaluate_response_text(run_id: str, body: Any = Body(...)):
        return record_response(run_id, body)

    def record_response(run_id, body, source=None):
        """Normalize external model text using the same contract as the reference client."""
        from reasoning.llm_adapter import normalize_scenario_response

        with lock:
            run, journal = lookup(run_id)
            if (not isinstance(body, dict)
                    or set(body) not in ({"text"}, {"text", "context_digest"})
                    or (not isinstance(body["text"], str)
                        and not (body["text"] is None and "context_digest" in body))):
                raise HTTPException(400, detail={"code": "INVALID_RESPONSE_ENVELOPE"})
            pinned = "context_digest" in body
            metadata = run.describe()
            if pinned:
                if (type(body["context_digest"]) is not str
                        or body["context_digest"] != metadata["context_digest"]):
                    raise HTTPException(409, detail={"code": "RUN_CONTEXT_MISMATCH"})
                if journal is None or audit_root is None:
                    raise HTTPException(409, detail={"code": "PERSISTENCE_REQUIRED"})
            result = normalize_scenario_response(body["text"])
            proposal = result.pop("proposal")
            result.update(decision_result=None, execution_authorized=False)
            if proposal is not None:
                envelope = {"proposal": proposal.to_external_dict()}
                if pinned:
                    envelope["context_digest"] = metadata["context_digest"]
                result["decision_result"] = record_decision(run_id, envelope, source)
                result["status"] = "GATE_DECISION"
            elif pinned:
                # Record only normalized outcome metadata, never raw model text.
                persist(journal, run, "RUN_INPUT", context_digest=metadata["context_digest"],
                        **({"response_source": source} if source else {}),
                        input_outcome={key: result[key] for key in ("status", "reason_code", "error")})
                result.update(recorded_response=True, run_id=run_id,
                              context_digest=metadata["context_digest"])
            return result

# --- Merged from gate/assessment_protocol.py ---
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
