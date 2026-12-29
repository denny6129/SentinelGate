"""Read-only integrity status for existing SentinelGate audit sessions.

Never accepts arbitrary filesystem paths; never creates or seals a session.
"""

import json
import re
from pathlib import Path
from typing import Optional, Union

from reporting.publication import verify_audit_directory

_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_MAX_SESSIONS = 40
from reporting.publication import EVENT_LIMIT as OFFLINE_EVENT_MAX_BYTES
OFFLINE_JOURNAL_MAX_BYTES = 32 * 1024 * 1024
ASSESSMENT_REPORT_MAX_BYTES = 16 * 1024 * 1024


def load_assessment_report_snapshot(path):
    """Load one bounded persisted JSON snapshot for either renderer."""
    from reporting.publication import PUBLICATION_LOCK, PENDING

    report_path = Path(path)
    with PUBLICATION_LOCK:
        root = report_path.parent
        if root.name.endswith("_history"):
            root = root.parent
        if (root / PENDING).exists():
            raise ValueError("Incomplete report publication requires recovery")
        return _read_snapshot(report_path)


def _read_snapshot(report_path):
    if report_path.is_symlink() or not report_path.is_file():
        raise ValueError("Invalid assessment report path")
    try:
        resolved_path = report_path.resolve(strict=True)
        from reporting.assessment_report import check_report_path
        check_report_path(report_path)
        if resolved_path != report_path.absolute():
            raise ValueError("Invalid assessment report path")
        if report_path.stat().st_size > ASSESSMENT_REPORT_MAX_BYTES:
            raise ValueError("Assessment report exceeds size limit")
        with report_path.open("rb") as stream:
            raw = stream.read(ASSESSMENT_REPORT_MAX_BYTES + 1)
    except OSError:
        raise ValueError("Invalid assessment report path") from None
    if len(raw) > ASSESSMENT_REPORT_MAX_BYTES:
        raise ValueError("Assessment report exceeds size limit")
    try:
        report = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Invalid assessment report snapshot") from None
    if type(report) is not dict:
        raise ValueError("Invalid assessment report snapshot")
    if type(report.get("version")) is not int or report["version"] != 1 or report.get("wstg_version") != "4.2":
        raise ValueError("Unsupported assessment report version")
    findings = report.get("findings")
    if (type(findings) is not list or type(report.get("finding_count")) is not int
            or len(findings) != report["finding_count"]
            or not isinstance(report.get("coverage_ledger"), list)
            or any(not isinstance(row, dict) for row in findings + report["coverage_ledger"])
            or report.get("verified_findings", findings) != findings
            or report.get("execution_authorized") is not False):
        raise ValueError("Malformed assessment report")
    from reporting.assessment_report import (
        WSTG_CHILD_CONTROLS, WSTG_CONTROLS, WSTG_COVERAGE_STATUSES,
        WSTG_PARENT_CONTROLS, coverage_summary, latest_reviews,
        combine_statuses,
    )

    controls = report["coverage_ledger"]
    if (any(type(row.get("control_id")) is not str or row["control_id"] not in WSTG_CONTROLS
            or type(row.get("status")) is not str or row["status"] not in WSTG_COVERAGE_STATUSES
            or type(row.get("evaluations", [])) is not list for row in controls)
            or len({row["control_id"] for row in controls}) != len(controls)
            or {row["control_id"] for row in controls} != set(WSTG_CONTROLS)
            or any(report.get(key) is not None and type(report[key]) is not dict for key in
                   ("progress_accounting", "session_accounting", "evidence_inventory", "wstg_coverage_matrix"))):
        raise ValueError("Malformed assessment control ledger")
    for row in controls:
        for evaluation in row.get("evaluations", []):
            if (type(evaluation) is not dict
                    or evaluation.get("control_id") != row["control_id"]
                    or evaluation.get("status") not in WSTG_COVERAGE_STATUSES
                    or type(evaluation.get("evidence_ids")) is not list
                    or any(type(key) is not str for key in evaluation["evidence_ids"])):
                raise ValueError("Malformed control evaluation")
    revision = report.get("report_revision_id")
    history = report.get("report_revision_history")
    if revision or history:
        if (not isinstance(revision, str) or not revision or not isinstance(history, list)
                or not history or not isinstance(report.get("session_id"), str)
                or any(not isinstance(row, dict) or not isinstance(row.get("event_id"), str)
                       or row.get("report_revision_id") != row["event_id"] for row in history)
                or history[-1]["event_id"] != revision
                or len({row["event_id"] for row in history}) != len(history)):
            raise ValueError("Inconsistent report revision")
        accounting = report.get("progress_accounting") or {}
        sequence = [row.get("session_revision") for row in history]
        if (any(type(value) is not int or value < 1 for value in sequence)
                or sequence != sorted(set(sequence)) or sequence[-1] != accounting.get("revision")):
            raise ValueError("Inconsistent report revision sequence")
        observations = (report.get("evidence_inventory") or {}).get("observations")
        if type(observations) is not list or any(type(row) is not dict or
                type(row.get("evidence_id")) is not str for row in observations):
            raise ValueError("Invalid evidence inventory")
        ids = {row["evidence_id"] for row in observations}
        if len(ids) != len(observations):
            raise ValueError("Duplicate evidence identity")
        for row in findings + controls:
            refs = row.get("evidence_ids", [])
            if type(refs) is not list or any(type(key) is not str or key not in ids for key in refs):
                raise ValueError("Missing evidence reference")
        for row in controls:
            for evaluation in row.get("evaluations", []):
                refs = evaluation.get("evidence_ids", [])
                if any(key not in ids for key in refs):
                    raise ValueError("Missing evaluation evidence reference")
        if any(not finding.get("evidence_ids") or not isinstance(finding.get("finding_id"), str)
               for finding in findings):
            raise ValueError("Malformed verified finding")
        if (report.get("source_revision", sequence[-1]) != sequence[-1]
                or report.get("session_accounting") not in (None, accounting)
                or len({row["finding_id"] for row in findings}) != len(findings)):
            raise ValueError("Inconsistent report accounting")
    evaluations = [
        evaluation
        for row in controls
        for evaluation in row.get("evaluations", [])
    ]
    current = latest_reviews(evaluations)
    direct = {}
    verified_controls = {
        finding.get("wstg_category")
        for finding in findings
        if isinstance(finding.get("wstg_category"), str)
    }
    for control in WSTG_CONTROLS:
        stored = next(row for row in controls if row["control_id"] == control)
        values = {
            evaluation.get("status")
            for evaluation in current
            if evaluation.get("control_id") == control
        }
        if control in verified_controls:
            values.add("VERIFIED")
        if values:
            if (stored.get("direct_status") is not None
                    and stored["direct_status"] != combine_statuses(values)):
                raise ValueError("Inconsistent direct coverage resolution")
            direct[control] = values
        else:
            stored_status = stored.get(
                "direct_status", stored.get("status", "NOT_ASSESSED")
            )
            if stored_status not in WSTG_COVERAGE_STATUSES:
                raise ValueError("Invalid direct coverage status")
            direct[control] = {stored_status}

    expected_counts = dict.fromkeys(sorted(WSTG_COVERAGE_STATUSES), 0)
    for control in WSTG_CONTROLS:
        children = WSTG_PARENT_CONTROLS.get(control, ())
        values = set().union(*(direct[key] for key in (control, *children)))
        active = values - {"NOT_ASSESSED"}
        expected_status = combine_statuses(values)
        partial = bool(children and direct[control] == {"NOT_ASSESSED"}
                       and active and any(direct[key] == {"NOT_ASSESSED"} for key in children))
        if partial and expected_status in {"NOT_APPLICABLE", "NOT_OBSERVED"}:
            expected_status = "INCONCLUSIVE"
        expected = next(row for row in controls if row["control_id"] == control)
        if (expected.get("status") != expected_status
                or expected.get("direct_status") not in (None, combine_statuses(direct[control]))
                or expected.get("partial") not in (None, partial)):
            raise ValueError("Inconsistent coverage resolution")
        if ("current_statuses" in expected
                and expected["current_statuses"] != sorted(values - {"NOT_ASSESSED"})):
            raise ValueError("Inconsistent coverage resolution")
        if control not in WSTG_CHILD_CONTROLS:
            expected_counts[expected_status] += 1

    for row in controls:
        if ("counted_in_summary" in row
                and row["counted_in_summary"] is not (row["control_id"] not in WSTG_CHILD_CONTROLS)):
            raise ValueError("Inconsistent coverage resolution")
    matrix = report.get("wstg_coverage_matrix") or {}
    if (matrix.get("controls", controls) != controls
            or matrix.get("counts", expected_counts) != expected_counts
            or report.get("coverage_counts", expected_counts) != expected_counts):
        raise ValueError("Inconsistent coverage aggregates")
    expected_summary = coverage_summary(evaluations)
    expected_aliases = {
        "wstg_control_evaluations": expected_summary["wstg_control_evaluations"],
        "evaluated_controls": expected_summary["evaluated_controls"],
        "evaluated_wstg_controls": expected_summary["evaluated_wstg_controls"],
        "wstg_total": expected_summary["wstg_total"],
        "coverage_percent": expected_summary["coverage_percent"],
        "coverage_resolved": expected_summary["coverage_resolved"],
    }
    summary = matrix.get("summary")
    if summary is not None and not isinstance(summary, dict):
        raise ValueError("Invalid coverage summary")
    for field, expected in expected_aliases.items():
        for part in (summary, report.get("progress_accounting"),
                     report.get("executive_summary")):
            if isinstance(part, dict) and field in part and part[field] != expected:
                raise ValueError("Inconsistent coverage summary")
    return report


def assessment_snapshot_status(path):
    """Describe immutable-copy completeness without publishing a new report."""
    report_path = Path(path)
    snapshot = load_assessment_report_snapshot(report_path)
    directory = report_path.parent / (report_path.stem + "_history")
    history = snapshot.get("report_revision_history") or []
    expected = len(history)
    copies = []
    if directory.is_dir() and not directory.is_symlink():
        copies = assessment_revisions(report_path)
        copies = [item for item in copies if item != report_path]
    paired = (
        report_path.with_suffix(".html").is_file()
        and all(item.with_suffix(".html").is_file() for item in copies)
    )
    current_shape = (
        all("direct_status" in row and "partial" in row
            for row in snapshot.get("coverage_ledger", []))
        and isinstance(
            (snapshot.get("wstg_coverage_matrix") or {}).get("summary"), dict
        )
    )
    if expected and len(copies) == expected and paired and current_shape:
        return "VALIDATED", expected, expected
    if copies or history:
        return "LEGACY_INCOMPLETE", expected, len(copies)
    return "LEGACY_UNVERSIONED", 0, 0


def assessment_revisions(path):
    """Return server-selected paths only. User input can select an ordinal."""
    path = Path(path)
    directory = path.parent / (path.stem + "_history")
    if directory.is_symlink() or path.parent.is_symlink():
        raise ValueError("Unsafe report history")
    paths = sorted(directory.glob(path.stem + "-*.json"))
    if any(item.is_symlink() or not item.is_file() for item in paths):
        raise ValueError("Unsafe archived revision")
    if not paths:
        return [path]
    current = load_assessment_report_snapshot(path)
    ordered = []
    seen = set()
    for item in paths:
        snapshot = load_assessment_report_snapshot(item)
        history = snapshot.get("report_revision_history") or []
        if not history:
            ordered.append((0, item))
            continue
        revision = history[-1]["session_revision"]
        if (revision in seen or snapshot.get("session_id") != current.get("session_id")
                or snapshot.get("target_id") != current.get("target_id")
                or (current.get("report_revision_history") or [])[:len(history)] != history):
            raise ValueError("Inconsistent historical report lineage")
        seen.add(revision)
        ordered.append((revision, item))
    return [item for _, item in sorted(ordered)]


def compare_evidence(previous, current):
    def index(doc):
        rows = (doc.get("evidence_inventory") or {}).get("observations", [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) or
                not isinstance(row.get("evidence_id"), str) for row in rows):
            raise ValueError("Malformed evidence inventory")
        result = {row["evidence_id"]: row for row in rows}
        if len(result) != len(rows):
            raise ValueError("Duplicate evidence identity")
        return result

    left, right = index(previous), index(current)
    return [{"evidence_id": key, "before": left.get(key), "after": right.get(key),
             "status": "ADDED" if key not in left else "REMOVED" if key not in right else
                       "INCOMPLETE" if not left[key].get("content_sha256") else
                       "UNCHANGED" if left[key] == right[key] else "IDENTITY_CONFLICT"}
            for key in sorted(left.keys() | right.keys())]


def compare_assessment_reports(previous, current):
    if (previous.get("session_id") != current.get("session_id")
            or previous.get("target_id") != current.get("target_id")):
        raise ValueError("Unrelated assessments")
    left, right = (doc.get("report_revision_history") or [] for doc in (previous, current))
    shared = min(len(left), len(right))
    if left[:shared] != right[:shared]:
        raise ValueError("Unrelated revision histories")
    before = previous.get("progress_accounting") or previous.get("session_accounting") or {}
    after = current.get("progress_accounting") or current.get("session_accounting") or {}
    changes = {key: round(value - before[key], 2) for key, value in after.items()
               if key != "revision" and type(value) in (int, float)
               and type(before.get(key)) in (int, float)}
    old = {row["control_id"]: row["status"] for row in previous.get("coverage_ledger", [])}
    return {
        "from": previous.get("report_revision_id"), "to": current.get("report_revision_id"),
        "changes": changes,
        "controls": [
            {"control_id": row["control_id"], "from": old.get(row["control_id"]), "to": row["status"]}
            for row in current.get("coverage_ledger", [])
            if old.get(row["control_id"]) != row["status"]
        ],
        "lifecycle": [previous.get("lifecycle"), current.get("lifecycle")],
        "evidence": compare_evidence(previous, current),
        "integrity": [previous.get("evidence_integrity"), current.get("evidence_integrity")],
        "reviews": [[review for row in doc.get("coverage_ledger", [])
                     for review in row.get("evaluations", [])] for doc in (previous, current)],
    }


def list_session_integrity(
    audit_root: Union[str, Path],
    session: Optional[str] = None,
) -> dict:
    """Check up to 40 saved sessions, or one named session.

    A session name must be a single directory component.
    This function never writes to the audit directory.
    """

    if session is not None and (
        not isinstance(session, str)
        or _SESSION.fullmatch(session) is None
        or session in {".", ".."}
    ):
        raise ValueError("Invalid audit session name")

    root = Path(audit_root)

    if root.is_symlink():
        raise ValueError("Audit root may not be a symlink")

    if not root.exists():
        if session is not None:
            raise FileNotFoundError("Audit session not found")

        return {
            "schema_version": "1.0",
            "scope": "saved_audit_session_integrity",
            "total_sessions": 0,
            "inspected_sessions": 0,
            "truncated": False,
            "sessions": [],
        }

    if not root.is_dir():
        raise ValueError("Audit root is not a directory")

    folders = {
        item.name: item
        for item in root.iterdir()
        if (
            _SESSION.fullmatch(item.name)
            and item.name not in {".", ".."}
            and not item.is_symlink()
            and item.is_dir()
        )
    }

    if session is not None:
        if session not in folders:
            raise FileNotFoundError("Audit session not found")

        names = [session]

    else:
        names = sorted(
            folders,
            reverse=True,
        )[:_MAX_SESSIONS]

    rows = []

    for name in names:
        result = verify_audit_directory(
            folders[name]
        )

        rows.append({
            "session": name,
            "state": result["state"],
            "signature_valid": result["signature_valid"],
            "files_sealed": result["files_sealed"],
            "files_checked": result["files_checked"],
            "missing_files": result["missing_files"],
            "modified_files": result["modified_files"],
            "unexpected_files": result["unexpected_files"],
        })

    return {
        "schema_version": "1.0",
        "scope": "saved_audit_session_integrity",
        "total_sessions": len(folders),
        "inspected_sessions": len(rows),
        "truncated": (
            session is None
            and len(folders) > _MAX_SESSIONS
        ),
        "sessions": rows,
        "interpretation": (
            "Read-only integrity of existing audit folders. "
            "UNSEALED is not verified. A valid signature "
            "detects changes since sealing, not the truth "
            "of the original events."
        ),
    }


def _offline_batch_attribution(batch):
    """Normalize legacy batches and validate explicit imported identities."""
    from reasoning.llm_adapter import imported_model_identity

    if "identity" not in batch and "provenance" not in batch:
        identity = imported_model_identity()
    else:
        identity = batch.get("identity")
        if batch.get("provenance") != "IMPORTED_RESPONSE" or not isinstance(identity, dict):
            raise ValueError("Invalid batch attribution")
        if identity != imported_model_identity(identity.get("requested_model")):
            raise ValueError("Invalid imported model identity")

    return {"provenance": "IMPORTED_RESPONSE", "identity": identity}


def _read_offline_run_journal(audit_root, run_id, *, bound_decisions=None):
    """Read an existing offline journal; never create or resume a run."""
    import json
    from reporting.publication import MANIFEST_NAME

    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Invalid run ID")

    root = Path(audit_root)
    folder = root / run_id

    if root.resolve(strict=True) != root or folder.is_symlink():
        raise ValueError("Unsafe audit path")
    if not folder.is_dir():
        raise FileNotFoundError("Run journal not found")
    if folder.resolve(strict=True) != folder:
        raise ValueError("Unsafe run directory")

    reviews = []
    passive_reviews = []
    capture_replays = []
    submissions = []
    imports = []
    metadata = context = None
    decisions, batches, inputs, report_events = [], [], [], []
    closed = 0
    targets = set()
    total_bytes = 0

    for entry in sorted(folder.iterdir(), key=lambda item: item.name):
        if entry.name != MANIFEST_NAME and entry.suffix != ".json":
            continue

        if entry.is_symlink() or not entry.is_file() or entry.resolve(strict=True) != entry:
            raise ValueError("Unsafe journal entry")

        size = entry.stat().st_size
        total_bytes += size

        if size > OFFLINE_EVENT_MAX_BYTES or total_bytes > OFFLINE_JOURNAL_MAX_BYTES:
            raise ValueError("Journal exceeds report size limit")

        if entry.name == MANIFEST_NAME:
            continue

        event = json.loads(entry.read_text(encoding="utf-8"))

        if (not isinstance(event, dict) or event.get("run_id") != run_id
                or event.get("mode") != "offline"
                or event.get("observed_http_response") is not False):
            raise ValueError("Invalid or foreign run event")

        target_id = event.get("target_id")
        if not isinstance(target_id, str) or not target_id:
            raise ValueError("Invalid target ID")
        targets.add(target_id)

        status = event.get("status")

        if status == "RUN_CREATED" and metadata is None:
            metadata = event.get("metadata")
            if "context" in event:
                context = event["context"]
                if not isinstance(context, dict):
                    raise ValueError("Invalid run context")
            if not isinstance(metadata, dict):
                raise ValueError("Invalid run metadata")
            if metadata.get("target_id") != event.get("target_id"):
                raise ValueError("Inconsistent target ID")
        elif status == "RUN_DECISION":
            decisions.append(event)
            report_events.append(event)
        elif status == "RUN_BATCH":
            batches.append(event.get("batch_result"))
            report_events.append(event)
        elif status == "RUN_INPUT":
            inputs.append(event)
            report_events.append(event)
        elif status == "CAPTURE_REPLAY":
            receipt = event.get("receipt")
            if (type(receipt) is not dict or set(receipt) != {
                    "context_digest", "report_sha256", "turn_count", "capture_count", "pending_count", "status"}
                    or any(type(receipt[k]) is not str or not re.fullmatch(r"[a-f0-9]{64}", receipt[k])
                           for k in ("context_digest", "report_sha256"))
                    or any(type(receipt[k]) is not int for k in ("turn_count", "capture_count", "pending_count"))
                    or not 1 <= receipt["capture_count"] <= 8
                    or not 0 <= receipt["pending_count"] <= receipt["capture_count"]
                    or not 0 <= receipt["turn_count"] <= 2 * receipt["capture_count"] + 4
                    or receipt["status"] not in ("CAPTURE_REVIEW_COMPLETE", "TURN_LIMIT", "TRANSCRIPT_EXHAUSTED")
                    or (receipt["status"] == "CAPTURE_REVIEW_COMPLETE") != (receipt["pending_count"] == 0)):
                raise ValueError("Invalid capture replay receipt")
            capture_replays.append(receipt)
        elif status == "PASSIVE_REVIEW":
            review = event.get("review")
            if (not isinstance(review, dict) or review.get("scope") != "OPERATOR_SUPPLIED_RESPONSE_METADATA"
                    or review.get("target_id") != target_id or review.get("execution_authorized") is not False
                    or review.get("capture_authenticity_verified") is not False or review.get("confirmed_findings") != 0
                    or review.get("target_http_requests") != 0 or not isinstance(review.get("observations"), list)
                    or not 1 <= len(review["observations"]) <= 8):
                raise ValueError("Invalid passive capture review")
            for row in review["observations"]:
                if (not isinstance(row, dict) or not isinstance(row.get("summary_sha256"), str)
                        or not re.fullmatch("[0-9a-f]{64}", row["summary_sha256"])
                        or not isinstance(row.get("checks"), list) or not all(isinstance(check, dict)
                        and isinstance(check.get("check_id"), str) and check.get("outcome") in
                        ("observed","not_observed","inconclusive","not_applicable") for check in row["checks"])):
                    raise ValueError("Invalid passive evidence row")
            passive_reviews.append(review)
        elif status == "OPERATOR_REVIEW":
            review = event.get("review")
            if (not isinstance(review, dict) or set(review) != {"submission_digest", "disposition", "execution_authorized"}
                    or review["execution_authorized"] is not False or review["disposition"] not in ("acknowledged", "rejected")):
                raise ValueError("Invalid operator review")
            reviews.append(review)
        elif status == "PROTOCOL_DECISION":
            item = event.get("result")
            if (not isinstance(item, dict) or item.get("assessment_id") != run_id
                    or item.get("target_id") != target_id or item.get("execution_authorized") is not False
                    or item.get("decision") not in ("ALLOW", "DENY", "INVALID_PROPOSAL", "UNSUPPORTED_CAPABILITY", "REVIEW_REQUIRED")
                    or not isinstance(item.get("submission_digest"), str)
                    or not re.fullmatch("[a-f0-9]{64}", item["submission_digest"])
                    or not all(isinstance(item.get(k), str) for k in ("rule_code", "responsible_filter"))):
                raise ValueError("Invalid protocol decision")
            submissions.append(item)
        elif status == "TOOL_IMPORT":
            record = event.get("tool_record")
            validate_record(record)
            imports.append((event.get("context_digest"), record))
        elif status == "RUN_CLOSED":
            closed += 1
        else:
            raise ValueError("Unexpected run event")

    if metadata is None or closed > 1:
        raise ValueError("Incomplete or ambiguous run journal")

    keys = ("run_id", "target_id", "schema_version", "policy_digest")

    if (metadata.get("run_id") != run_id or metadata.get("mode") != "offline"
            or type(metadata.get("schema_version")) is not int
            or any(not isinstance(metadata.get(key), str) or not metadata[key]
                   for key in ("run_id", "target_id", "policy_digest"))
            or targets != {metadata["target_id"]}):
        raise ValueError("Invalid run metadata")

    if context is not None:
        import hashlib

        encoded = json.dumps(context, sort_keys=True, separators=(",", ":"))
        if hashlib.sha256(encoded.encode("utf-8")).hexdigest() != metadata.get("context_digest"):
            raise ValueError("Run context fingerprint mismatch")

    counts = {"ALLOW": 0, "DENY": 0}
    errors = {"DECODE_ERROR": 0, "VALIDATION_ERROR": 0}
    batch_attributions = []

    def decision_key(result):
        if (not isinstance(result, dict)
                or any(result.get(key) != metadata[key] for key in keys)
                or result.get("decision") not in ("ALLOW", "DENY")
                or result.get("approved") is not (result.get("decision") == "ALLOW")):
            raise ValueError("Inconsistent run decision")
        return result["decision"]

    # Old direct decisions have neither binding. Do not invent either digest.
    bindings = []
    for event in decisions:
        result = event.get("decision_result")
        outcome = decision_key(result)
        counts[outcome] += 1
        fields = {"context_digest", "proposal_digest"} & result.keys()
        if not fields:
            continue
        digest = result.get("proposal_digest")
        if (fields != {"context_digest", "proposal_digest"}
                or context is None
                or result["context_digest"] != metadata.get("context_digest")
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Invalid direct decision binding")
        bindings.append({"proposal_digest": digest, "decision": outcome})
        if bound_decisions is not None:
            bound_decisions.append(result)

    bindings.sort(key=lambda item: (item["proposal_digest"], item["decision"]))

    for batch in batches:
        if not isinstance(batch, dict) or batch.get("run") != metadata:
            raise ValueError("Inconsistent batch context")
        rows = batch.get("rows")
        if not isinstance(rows, list) or not 1 <= len(rows) <= 256:
            raise ValueError("Invalid batch rows")

        actual = dict.fromkeys((*counts, *errors), 0)
        previous = 0

        for row in rows:
            if not isinstance(row, dict) or type(row.get("row")) is not int or row["row"] <= previous:
                raise ValueError("Invalid batch row number")
            previous = row["row"]
            status = row.get("status")
            result = row.get("decision_result")

            if status == "GATE_DECISION" and row.get("error") is None:
                actual[decision_key(result)] += 1
            elif (status in ("DECODE_ERROR", "VALIDATION_ERROR") and result is None
                  and isinstance(row.get("error"), str) and row["error"]):
                actual[status] += 1
            else:
                raise ValueError("Invalid batch row outcome")

        stored = batch.get("counts")
        if (not isinstance(stored, dict) or stored != actual
                or any(type(value) is not int for value in stored.values())):
            raise ValueError("Inconsistent batch counts")

        batch_attributions.append({
            **_offline_batch_attribution(batch), "counts": actual,
        })

        for key in counts:
            counts[key] += actual[key]
        for key in errors:
            errors[key] += actual[key]

    # Pinned non-proposals are journaled separately from gate decisions.
    from reasoning.llm_adapter import _SCENARIO_ABSTENTION_CODES
    input_counts = dict.fromkeys(("ABSTAIN", "NO_RESPONSE", "DECODE_ERROR", "VALIDATION_ERROR"), 0)
    for event in inputs:
        item = event.get("input_outcome")
        if (context is None or event.get("context_digest") != metadata.get("context_digest")
                or type(item) is not dict or set(item) != {"status", "reason_code", "error"}
                or type(item["status"]) is not str or item["status"] not in input_counts):
            raise ValueError("Invalid recorded response outcome")
        status, reason, error = item["status"], item["reason_code"], item["error"]
        if ((status == "ABSTAIN" and (type(reason) is not str or reason not in _SCENARIO_ABSTENTION_CODES))
                or (status != "ABSTAIN" and reason is not None)
                or (status in errors and (type(error) is not str or not re.fullmatch(r"[A-Z_]{1,64}", error)))
                or (status not in errors and error is not None)):
            raise ValueError("Invalid recorded response detail")
        input_counts[status] += 1
        if status in errors:
            errors[status] += 1

    integrity = verify_audit_directory(folder)

    report = {
        **{key: metadata[key] for key in keys},
        "mode": "offline",
        "closed": bool(closed),
        "decision_events": sum(counts.values()),
        "decision_counts": counts,
        "context_digest": metadata["context_digest"] if context is not None else None,
        "direct_decision_bindings": bindings,
        "legacy_direct_decisions": len(decisions) - len(bindings),
        "batch_events": len(batches), "input_error_counts": errors,
        "batch_attributions": batch_attributions,
        "response_outcome_counts": input_counts,
        "http_observed": 0,
        "integrity_state": integrity["state"],
        "signature_valid": integrity["signature_valid"],
    }
    from reporting.assessment_report import build_assessment_overview, verify_report_totals
    report["assessment_overview"] = build_assessment_overview(report_events)
    sources = [event["response_source"] for event in decisions + inputs if "response_source" in event]
    sources.extend(row["response_source"] for row in submissions if "response_source" in row)
    if sources:
        totals = {}
        for source in sources:
            if (not isinstance(source, dict) or set(source) != {"format", "reported_model", "provenance"}
                    or source["provenance"] != "IMPORTED_UNVERIFIED" or source["format"] not in
                    ("openai-compatible", "local-compatible", "groq", "openai", "anthropic", "gemini", "ollama", "external")
                    or (source["reported_model"] is not None and (not isinstance(source["reported_model"], str)
                        or not re.fullmatch(r"[a-zA-Z0-9_./:-]{1,128}", source["reported_model"])))):
                raise ValueError("Invalid response source")
            key = (source["format"], source["reported_model"])
            totals[key] = totals.get(key, 0) + 1
        report["imported_response_sources"] = [{"format": kind, "reported_model": model,
            "provenance": "IMPORTED_UNVERIFIED", "records": count} for (kind, model), count in totals.items()]
    if submissions:
        if context is None or any(row.get("context_digest") != metadata["context_digest"]
                or row.get("policy_digest") != metadata["policy_digest"] for row in submissions):
            raise ValueError("Foreign submission context")
        report["submission_history"] = submissions
    if capture_replays:
        if context is None or any(row["context_digest"] != metadata["context_digest"] for row in capture_replays):
            raise ValueError("Foreign capture replay context")
        report["capture_replays"] = capture_replays
    if passive_reviews:
        if context is None or any(row.get("context_digest") != metadata["context_digest"] for row in passive_reviews):
            raise ValueError("Foreign passive evidence context")
        report["passive_reviews"] = passive_reviews
    if reviews:
        pending = {row["submission_digest"] for row in submissions if row["decision"] == "REVIEW_REQUIRED"}
        for review in reviews:
            if type(review["submission_digest"]) is not str or review["submission_digest"] not in pending:
                raise ValueError("Unbound or duplicate operator review")
            pending.remove(review["submission_digest"])
        report["operator_reviews"] = reviews
    if imports:
        if context is None or any(digest != metadata["context_digest"] for digest, _ in imports):
            raise ValueError("Foreign tool import context")
        report["tool_imports"] = [record for _, record in imports]
    verify_report_totals(report)
    return report, metadata, context


def list_offline_report_candidates(audit_root):
    """Bounded directory index, not journal validation or a lifecycle operation."""
    import os
    from heapq import nlargest

    root = Path(audit_root)
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("Unsafe audit root")
    candidates = []
    with os.scandir(root) as entries:
        for number, item in enumerate(entries):
            if number >= 4096:
                raise ValueError("Saved report directory limit exceeded")
            if re.fullmatch(r"[0-9a-f]{32}", item.name) is None:
                continue
            path = Path(item.path)
            if not item.is_dir(follow_symlinks=False) or path.resolve(strict=True) != path:
                continue
            candidates.append((item.stat(follow_symlinks=False).st_mtime_ns, item.name))
    recent = nlargest(100, candidates)
    return {"version": 1, "execution_authorized": False,
            "total_candidates": len(candidates), "truncated": len(candidates) > len(recent),
            "run_ids": [name for _, name in recent],
            "interpretation": "Directory candidates in modification order; open a report to validate its journal."}


def read_offline_run_report(audit_root, run_id):
    return _read_offline_run_journal(audit_root, run_id)[0]


def read_offline_run_review(audit_root, run_id, proposal_digest):
    """Return the report and matching bound decisions for independent review.

    This is internal journal data, not a new public report or execution record.
    """
    records = []
    report, _, _ = _read_offline_run_journal(audit_root, run_id, bound_decisions=records)
    return report, [record for record in records if record["proposal_digest"] == proposal_digest]


def inspect_offline_retention(audit_root, run_id, *, older_than_days, now=None):
    """Review one closed journal; never delete or modify files."""
    import time
    from reporting.publication import MANIFEST_NAME

    if type(older_than_days) is not int or not 1 <= older_than_days <= 3650:
        raise ValueError("Retention age must be 1 to 3650 days")
    report = read_offline_run_report(audit_root, run_id)
    folder = Path(audit_root) / run_id
    latest = folder.stat().st_mtime
    total = 0
    unknown = False
    for entry in folder.iterdir():
        if entry.is_symlink() or not entry.is_file():
            unknown = True
            continue
        info = entry.stat()
        latest = max(latest, info.st_mtime)
        total += info.st_size
        if entry.suffix != ".json" and entry.name != MANIFEST_NAME:
            unknown = True
    clock = time.time() if now is None else now
    if not report["closed"]:
        reason = "RUN_NOT_CLOSED"
    elif report["integrity_state"] != "UNSEALED":
        reason = "INTEGRITY_HOLD"
    elif unknown:
        reason = "UNRECOGNIZED_ARTIFACTS"
    elif clock - latest < older_than_days * 86400:
        reason = "RETENTION_AGE_NOT_REACHED"
    else:
        reason = "ELIGIBLE_FOR_OPERATOR_REVIEW"
    return {"run_id": run_id, "closed": report["closed"],
            "integrity_state": report["integrity_state"], "older_than_days": older_than_days,
            "regular_file_bytes": total, "reason": reason,
            "eligible_for_review": reason == "ELIGIBLE_FOR_OPERATOR_REVIEW",
            "deleted": False}

def restore_offline_run(audit_root, run_id, profile):
    """Validate an open local run against the current authorized profile."""
    from gate.handlers import EvaluationSnapshot, OfflineEvaluationRun

    report, metadata, context = _read_offline_run_journal(audit_root, run_id)

    if report["closed"] or report["integrity_state"] != "UNSEALED":
        raise ValueError("Closed or sealed runs are report-only")
    if context is None:
        raise ValueError("Run has no stored context")

    # Authorization belongs to the operator, not the archived data.
    candidate = OfflineEvaluationRun(EvaluationSnapshot(profile), run_id=run_id)
    expected = candidate.describe()

    if metadata != expected or context != candidate.export_context():
        raise ValueError("Stored context differs from current authorized context")

    return candidate


def validate_offline_run_context(audit_root, run_id, profile):
    return restore_offline_run(audit_root, run_id, profile).describe()

# --- Merged from reporting/tool_import.py ---
import hashlib
import json
import re
from xml.etree import ElementTree

FORMATS = ("har", "zap", "semgrep", "nuclei", "burp", "nmap", "nikto", "generic", "sarif")
LIMIT = 512 * 1024


def _rows(value):
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("Invalid collection or too many rows")
    return value


def _http_label(entry):
    status = entry["response"]["status"]
    if type(status) is not int or not 0 <= status <= 599:
        raise ValueError("Invalid HAR status")
    return f"HTTP {status}"


def _xml_labels(kind, source):
    if kind == "nmap":
        source = source.replace("<!DOCTYPE nmaprun>", "", 1)
    if "<!" in source or source.count("<") > 16000:
        raise ValueError("XML declarations, entities and large trees are unsupported")
    root = ElementTree.fromstring(source)
    if kind == "burp" and root.tag == "issues":
        return [issue.findtext("name") for issue in root.findall("issue")]
    if kind == "nikto" and root.tag == "niktoscan":
        return [item.get("id") for item in root.findall(".//item")]
    if kind == "nmap" and root.tag == "nmaprun":
        return [f"{port.attrib['protocol']}/{port.attrib['portid']} {port.find('state').attrib['state']}"
                for port in root.findall("./host/ports/port")]
    raise ValueError("Unsupported XML root")


def import_export(kind, source):
    if kind not in FORMATS or not isinstance(source, str):
        raise ValueError("Unsupported export")
    try:
        raw = source.encode("utf-8")
        if not raw or len(raw) > LIMIT:
            raise ValueError("Invalid export size")
        if kind in ("nmap", "nikto", "burp"):
            labels = _xml_labels(kind, source)
        elif kind == "nuclei":
            labels = [json.loads(line)["template-id"] for line in source.splitlines() if line.strip()]
        else:
            obj = json.loads(source)
            if kind == "sarif":
                if obj["version"] != "2.1.0":
                    raise ValueError("Unsupported SARIF version")
                labels = []
                for run in _rows(obj["runs"]):
                    driver = run["tool"]["driver"]["name"]
                    if not isinstance(driver, str) or not driver.strip() or not driver.isprintable():
                        raise ValueError("Invalid SARIF driver name")
                    if "externalPropertyFileReferences" in run:
                        raise ValueError("External SARIF result sets are unsupported")
                    for result in _rows(run["results"]):
                        rule = result["ruleId"]
                        if not isinstance(rule, str) or not rule.strip():
                            raise ValueError("Expected a SARIF rule ID")
                        labels.append(driver + " / " + rule)
                        if len(labels) > 256:
                            raise ValueError("Too many results")
            elif kind == "har":
                labels = [_http_label(entry) for entry in _rows(obj["log"]["entries"])]
            elif kind == "zap":
                labels = [a["alert"] for site in _rows(obj["site"]) for a in _rows(site["alerts"])]
            elif kind == "semgrep":
                labels = [row["check_id"] for row in _rows(obj["results"])]
            else:
                if set(obj) != {"version", "findings"} or type(obj["version"]) is not int or obj["version"] != 1:
                    raise ValueError("Unknown schema")
                labels = [row["title"] for row in _rows(obj["findings"])]
        result = {"format": kind, "sha256": hashlib.sha256(raw).hexdigest(),
                  "classification": "UNVERIFIED_TOOL_OUTPUT", "labels": labels}
        validate_record(result)
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, ElementTree.ParseError) as exc:
        raise ValueError("Invalid or unsupported tool export") from exc


def validate_record(record):
    if (type(record) is not dict or set(record) - {"proposal_digest"} != {"format", "sha256", "classification", "labels"}
            or record["format"] not in FORMATS or record["classification"] != "UNVERIFIED_TOOL_OUTPUT"
            or not isinstance(record["sha256"], str) or not re.fullmatch("[a-f0-9]{64}", record["sha256"])):
        raise ValueError("Invalid tool record")
    if "proposal_digest" in record and (not isinstance(record["proposal_digest"], str) or not re.fullmatch("[a-f0-9]{64}", record["proposal_digest"])):
        raise ValueError("Invalid decision binding")
    for label in _rows(record["labels"]):
        if not isinstance(label, str) or not 1 <= len(label) <= 180 or not label.isprintable():
            raise ValueError("Invalid tool record label")
