"""Command-line access to the existing offline contracts and evaluator."""

import argparse
import json
import sys
from importlib.metadata import PackageNotFoundError, version


def _emit(data, stream=None):
    print(json.dumps(data, sort_keys=True, ensure_ascii=True, indent=2),
          file=stream if stream is not None else sys.stdout)


def _report_output(data, path):
    from pathlib import Path

    if path is None:
        _emit(data)
        return 0

    content = json.dumps(data, sort_keys=True, ensure_ascii=True,
                         indent=2, allow_nan=False) + "\n"

    destination = Path(path)
    created = False

    # Exclusive creation prevents accidental destruction of experiment inputs.
    try:
        with destination.open("x", encoding="utf-8", newline="\n") as stream:
            created = True
            stream.write(content)
    except OSError:
        if created:
            try:
                destination.unlink()
            except OSError:
                pass
        _emit({"error": "REPORT_WRITE_FAILED"}, sys.stderr)
        return 2

    return 0


def _profile_catalog(paths):
    from contracts.schemas import load_target_profile

    if not 1 <= len(paths) <= 64:
        raise ValueError("Expected 1 to 64 profiles")

    profiles = {}
    for path in paths:
        profile = load_target_profile(path)
        if profile.target_id in profiles:
            raise ValueError("Duplicate target profile")
        profiles[profile.target_id] = profile

    return profiles


def _run_experiment_command(args):
    from contracts.schemas import _read_contract_json
    from reasoning.llm_adapter import replay_scenario_files
    from reporting.audit_report import compare_scenario_reports, replay_scenario_experiment

    try:
        if args.command == "replay":
            report = replay_scenario_files(
                args.suite, _profile_catalog(args.profile),
                args.responses, model_id=args.model_id
            )

        elif args.command == "experiment":
            models = dict(args.model)

            if len(models) != len(args.model):
                raise ValueError("Duplicate model identity")

            report = replay_scenario_experiment(args.suite, args.profile, models)

        else:
            if not 2 <= len(args.reports) <= 32:
                raise ValueError("Expected 2 to 32 reports")

            reports = [
                _read_contract_json(path, kind="report", limit=16 * 1024 * 1024)
                for path in args.reports
            ]

            report = compare_scenario_reports(reports)

    except (OSError, ValueError, RecursionError):
        _emit({"error": "INVALID_EXPERIMENT_INPUT", "command": args.command}, sys.stderr)
        return 2

    return _report_output(report, args.out)


def _add_experiment_commands(commands):
    replay = commands.add_parser("replay", help="Replay recorded answers for one model")

    experiment = commands.add_parser(
        "experiment", help="Compare recorded answers for multiple models"
    )

    compare = commands.add_parser("compare", help="Compare compatible replay reports")

    for command in (replay, experiment):
        command.add_argument("--profile", action="append", required=True)
        command.add_argument("--suite", required=True)

    replay.add_argument("--responses", required=True)
    replay.add_argument("--model-id", required=True)

    experiment.add_argument(
        "--model", action="append", nargs=2,
        metavar=("ID", "FILE"), required=True
    )

    compare.add_argument("reports", nargs="+")

    for command in (replay, experiment, compare):
        command.add_argument("--out", help="Write a new JSON report instead of printing it")


def _response_command(args):
    import os
    from pathlib import Path
    from sentinelgate.client import assess_response, evaluate_response, review_response

    if args.command == "assess" and args.out is not None and (Path(args.out).exists() or Path(args.out).is_symlink()):
        _emit({"error": "REPORT_ALREADY_EXISTS"}, sys.stderr)
        return 2

    # Bound the input before decoding, including files supplied by a model runner.
    try:
        with Path(args.response).open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
    except OSError:
        result = {"status": "INPUT_ERROR", "error": "RESPONSE_READ_FAILED"}
    else:
        if len(raw) > 1024 * 1024:
            result = {"status": "DECODE_ERROR", "error": "RESPONSE_TOO_LARGE"}
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeError:
                result = {"status": "DECODE_ERROR", "error": "INVALID_UTF8"}
            else:
                try:
                    options = dict(run_id=args.run_id, port=args.port, timeout=args.timeout,
                                   workspace_token=os.getenv("SG_WORKSPACE_TOKEN") or None)
                    if args.command in ("review", "assess"):
                        operation = assess_response if args.command == "assess" else review_response
                        result = operation(text, context_digest=args.context_digest, **options)
                    else:
                        result = evaluate_response(text, context_id=args.context_id, **options)
                except ValueError:
                    result = {"status": "INPUT_ERROR", "error": "INVALID_CLIENT_OPTIONS"}
    result["execution_authorized"] = False
    if args.command == "assess":
        result.setdefault("decision_result", None)
        result.setdefault("review_result", None)
        if _report_output(result, args.out):
            return 2
        return 0 if result["status"] in ("ASSESSMENT_REVIEWED", "ABSTAIN") else 2
    if args.command == "review":
        result.setdefault("review_result", None)
        if _report_output(result, args.out):
            return 2
        return 0 if result["status"] == "MATCHING_RECORDED_DECISION" else 2
    result.setdefault("decision_result", None)
    _emit(result)
    return 0 if result["status"] in ("GATE_DECISION", "ABSTAIN") else 2


def _assessment_session_command(args):
    import os
    from pathlib import Path
    from contracts.schemas import load_target_profile
    from sentinelgate.client import AssessmentSession, assess_transcript, validate_transcript

    if args.out is not None and (Path(args.out).exists() or Path(args.out).is_symlink()):
        _emit({"error": "REPORT_ALREADY_EXISTS"}, sys.stderr)
        return 2
    try:
        profile = load_target_profile(args.profile)
        session = AssessmentSession(profile, run_id=args.run_id, port=args.port,
                                    timeout=args.timeout,
                                    workspace_token=os.getenv("SG_WORKSPACE_TOKEN") or None)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        _emit({"error": "INVALID_SESSION_OPTIONS"}, sys.stderr)
        return 2
    if args.operation == "transcript":
        try:
            with Path(args.responses).open("rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("Oversized transcript")
            responses = json.loads(raw.decode("utf-8-sig"))
            validate_transcript(responses)
        except (OSError, ValueError, TypeError, RecursionError):
            _emit({"error": "INVALID_TRANSCRIPT_FILE"}, sys.stderr)
            return 2
        result = assess_transcript(session, responses)
    elif args.operation == "start":
        result = session.start()
    elif args.operation == "report":
        result = session.report()
    else:
        if args.operation == "submit":
            try:
                with Path(args.response).open("rb") as stream:
                    raw = stream.read(1024 * 1024 + 1)
                if len(raw) > 1024 * 1024:
                    raise ValueError("Oversized input")
                text = raw.decode("utf-8-sig")
            except (OSError, ValueError):
                _emit({"error": "INVALID_RESPONSE_FILE"}, sys.stderr)
                return 2
        result = session.attach()
        if result["status"] == "SESSION_READY":
            result = session.assess(text) if args.operation == "submit" else session.close()
    if _report_output(result, args.out):
        return 2
    return 0 if result["status"] in ("SESSION_READY", "RUN_REPORT", "RUN_CLOSED",
                                     "ASSESSMENT_REVIEWED", "ABSTAIN", "TRANSCRIPT_VERIFIED") else 2


def _supervise_command(args):
    # Refuse before constructing clients, threads or persistent state.
    _emit({"error": "SUPERVISE_DISABLED",
           "message": "Use sentinelgate-api with --workspace, --workspace-login, "
                      "--allow-profile-registration and --supervised-headers."}, sys.stderr)
    return 2


def main(argv=None):
    # Session operations retain their existing parser and safeguards.
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["supervised-headers"]:
        from sentinelgate.supervised import main as supervised_main
        return supervised_main(argv[1:])
    if argv[:1] == ["session"]:
        return session_main(argv[1:])

    parser = argparse.ArgumentParser(prog="sentinelgate")

    try:
        release = version("sentinelgate")
    except PackageNotFoundError:
        release = "source checkout (not installed)"

    parser.add_argument("--version", action="version", version="%(prog)s " + release)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("supervised-headers", help="Open the human-operated live header-check dashboard")
    commands.add_parser("session", help="Manage saved audit sessions")

    profile = commands.add_parser("profile", help="Inspect authorized target profiles")
    profile_commands = profile.add_subparsers(dest="operation", required=True)
    for operation, help_text in (
        ("schema", "Export the versioned profile JSON Schema"),
        ("template", "Generate an unauthorized starter profile"),
    ):
        command = profile_commands.add_parser(operation, help=help_text)
        command.add_argument("--out", help="Write a new JSON file instead of printing it")
    validate = profile_commands.add_parser("validate", help="Validate a profile without network access")
    validate.add_argument("path")

    evaluate = commands.add_parser("evaluate", help="Evaluate a proposal offline, without execution")
    evaluate.add_argument("--profile", required=True)
    evaluate.add_argument("--proposal", required=True)
    submit = commands.add_parser("submit", help="Submit model response text to the local decision-only service")
    destination = submit.add_mutually_exclusive_group(required=True)
    destination.add_argument("--context-id")
    destination.add_argument("--run-id")
    submit.add_argument("--response", required=True, help="UTF-8 model response file")
    submit.add_argument("--port", type=int, default=8000)
    submit.add_argument("--timeout", type=float, default=5.0)
    review = commands.add_parser("review", help="Review an exact recorded proposal, without execution")
    review.add_argument("--run-id", required=True)
    review.add_argument("--context-digest", required=True, help="Pinned digest from the recorded decision")
    review.add_argument("--response", required=True, help="Original UTF-8 model response file")
    review.add_argument("--port", type=int, default=8000)
    review.add_argument("--timeout", type=float, default=5.0)
    review.add_argument("--out", help="Write a new private review JSON file")
    assess = commands.add_parser("assess", help="Record and review one response in a pinned run")
    assess.add_argument("--run-id", required=True)
    assess.add_argument("--context-digest", required=True, help="Operator-selected run context digest")
    assess.add_argument("--response", required=True, help="Original UTF-8 model response file")
    assess.add_argument("--port", type=int, default=8000)
    assess.add_argument("--timeout", type=float, default=5.0)
    assess.add_argument("--out", help="Write a new private assessment JSON file")
    assessment_session = commands.add_parser(
        "assessment-session", help="Manage a pinned, decision-only assessment session")
    operations = assessment_session.add_subparsers(dest="operation", required=True)
    for operation in ("start", "submit", "report", "close", "transcript"):
        command = operations.add_parser(operation)
        command.add_argument("--profile", required=True, help="Operator-selected authorized profile")
        command.add_argument("--run-id", required=True, help="Operator-selected 32-character hexadecimal ID")
        command.add_argument("--port", type=int, default=8000)
        command.add_argument("--timeout", type=float, default=5.0)
        command.add_argument("--out", help="Write a new private JSON result file")
        if operation == "submit":
            command.add_argument("--response", required=True, help="Original UTF-8 response file")
        if operation == "transcript":
            command.add_argument("--responses", required=True, help="JSON array of original response strings or null")
    report = commands.add_parser("assessment-report", help="Render a saved decision-only assessment journal")
    report.add_argument("--audit-root", required=True, help="Trusted absolute audit directory")
    report.add_argument("--run-id", required=True)
    report.add_argument("--format", choices=("json", "html"), default="json")
    report.add_argument("--connected-journal", help="Reconcile a complete private connected responses.jsonl")
    report.add_argument("--managed-audit", help="Trusted absolute managed audit directory (read only)")
    report.add_argument("--out", help="Create a new report file; never overwrite")
    passive = commands.add_parser("passive-assessment", help="Review captured HTTP metadata without target traffic")
    passive.add_argument("--profile", required=True)
    passive.add_argument("--observations", required=True)
    passive.add_argument("--adaptive", action="store_true",
                         help="Let the model select and review local captures turn by turn")
    passive.add_argument("--turn-log", help="New private JSONL journal for adaptive decisions and feedback")
    passive.add_argument("--review-capture", action="append", default=[], metavar="ID",
                         help="Require a terminal decision before releasing this capture to the configured model")
    model = passive.add_mutually_exclusive_group()
    model.add_argument("--provider", help="Operator-approved provider configuration")
    model.add_argument("--stdio-model", action="store_true", help="Exchange adaptive JSON turns on standard input/output")
    model.add_argument("--model-responses", help="JSON array of original model response strings or null")
    passive.add_argument("--env-file", help="Private provider environment file")
    passive.add_argument("--out", help="Create a new private report")
    _add_experiment_commands(commands)
    verify = commands.add_parser("verify-connected", help="Check a saved connected journal offline")
    verify.add_argument("path", help="Private responses.jsonl file")
    verify.add_argument("--out", help="Write a new summary JSON file")
    supervise = commands.add_parser(
        "supervise",
        help="Deprecated and disabled. Use the authenticated sentinelgate-api workspace",
    )
    supervise.add_argument("--target-url", required=True)
    supervise.add_argument("--allowed-cidr", action="append", required=True)
    supervise.add_argument("--model")
    supervise.add_argument(
        "--provider",
        choices=("deterministic", "mock", "ollama", "openai-compatible", "groq"),
        default="deterministic",
    )
    supervise.add_argument("--provider-url")
    supervise.add_argument("--tools-dir")
    supervise.add_argument("--max-turns", type=int, default=10)
    supervise.add_argument("--port", type=int, default=8000)
    supervise.add_argument("--report-out")
    args = parser.parse_args(argv)

    if args.command == "supervise":
        return _supervise_command(args)

    if args.command == "passive-assessment":
        from pathlib import Path
        from contracts.schemas import load_target_profile, _read_contract_json
        from sentinelgate.passive_assessment import assess_captures, prepare_observations
        provider = None
        try:
            if args.turn_log and not args.adaptive:
                raise ValueError("Turn journal requires adaptive mode")
            if args.review_capture and not (args.out or args.turn_log):
                raise ValueError("Restricted capture review requires an output path")
            if args.review_capture and not (args.adaptive and args.provider and sys.stdin.isatty() and sys.stderr.isatty()):
                raise ValueError("Capture review requires an interactive operator and configured model")
            profile = load_target_profile(args.profile)
            captures = _read_contract_json(args.observations, kind="observations", limit=1024 * 1024)
            prepare_observations(profile, captures)
            if args.out and Path(args.out).exists():
                raise ValueError("Report already exists")
            responses = None
            reviewer = None
            if args.stdio_model:
                if not args.adaptive or not args.out:
                    raise ValueError("External turn exchange requires --adaptive and --out")
                from sentinelgate.passive_assessment import stdio_reviewer
                reviewer = stdio_reviewer
            if args.model_responses:
                responses = _read_contract_json(args.model_responses, kind="model responses", limit=256 * 1024)
                if type(responses) is not list:
                    raise ValueError("Expected model response array")
            if args.env_file and not args.provider:
                raise ValueError("Provider configuration required")
            if args.provider:
                from sentinelgate.client import _model_text, _provider_key, _local_secrets
                from reasoning.llm_adapter import build_configured_provider
                config = _read_contract_json(args.provider, kind="provider", limit=65536)
                if type(config) is not dict or config.get("kind") not in (
                        "groq", "openai-compatible", "openai", "anthropic", "gemini", "ollama"):
                    raise ValueError("Unknown passive provider")
                key = None if config["kind"] == "ollama" else _provider_key(config, args.env_file)
                secrets = tuple(filter(None, (key, *_local_secrets())))
                # Only redacted summaries are sent. Reject accidental credential reuse
                # in the operator-controlled model/provider configuration or target identifier.
                values = (json.dumps(config, ensure_ascii=False), profile.target_id)
                if any(secret in value for secret in secrets for value in values):
                    raise ValueError("Credential must remain private")
                if config["kind"] in ("groq", "openai-compatible"):
                    provider = build_configured_provider(config, profile=profile, credential=key)
                    if args.adaptive:
                        provider.max_output_tokens = 2048
                    reviewer = lambda messages: _model_text(provider, messages)[0]
                else:
                    from reasoning.offline import native_reviewer
                    reviewer = native_reviewer(config, profile, key)
            if args.adaptive:
                from sentinelgate.passive_assessment import review_capture_loop
                def approve(turn, target, identifier, digest):
                    ticket = f"y{turn}"
                    print(f"Gate REVIEW_REQUIRED: operator-restricted capture. Turn {turn}. "
                          f"Release redacted summary {identifier} from {target} to "
                          f"{config['kind']} model {config['model']}? SHA-256 {digest}. "
                          f"Type '{ticket}' to release it, or press Enter to decline.",
                          file=sys.stderr, flush=True)
                    return input().strip().lower() == ticket

                if reviewer is None and responses is None:
                    raise ValueError("Choose a model response source")
                from uuid import uuid4
                import os
                log_path = args.turn_log or (args.out + ".turns.jsonl" if args.out else None)
                if log_path is None:
                    log_path = f"capture-turns-{uuid4().hex}.jsonl"
                    print(f"Turn journal: {log_path}", file=sys.stderr)
                if args.out and Path(log_path).resolve() == Path(args.out).resolve():
                    raise ValueError("Report and turn journal need different paths")
                with open(log_path, "x", encoding="utf-8",
                          opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                    def record(event, feedback):
                        record = {"target_id": profile.target_id, "event": event, "feedback": feedback}
                        stream.write(json.dumps(record, ensure_ascii=True, allow_nan=False) + "\n")
                        stream.flush()
                        os.fsync(stream.fileno())

                    report = review_capture_loop(profile, captures, model_responses=responses, reviewer=reviewer,
                                                 restricted_ids=args.review_capture,
                                                 operator=approve if args.review_capture else None,
                                                 record_turn=record, paired=bool(args.provider))
            else:
                report = assess_captures(profile, captures, model_responses=responses, reviewer=reviewer)
            if args.provider:
                report["requested_model"] = config["model"]
                report["provider_kind"] = config["kind"]
                if any(secret in json.dumps(report, ensure_ascii=False) for secret in secrets):
                    raise ValueError("Credential found in report")
            return _report_output(report, args.out) or (
                0 if report["status"] in ("PASSIVE_REVIEW_COMPLETE", "CAPTURE_REVIEW_COMPLETE") else 2)
        except (OSError, ValueError, TypeError, RuntimeError, RecursionError):
            _emit({"error": "PASSIVE_ASSESSMENT_UNAVAILABLE"}, sys.stderr)
            return 2
        finally:
            if provider is not None:
                provider.client.close()

    if args.command == "verify-connected":
        from reporting.audit_report import verify_connected_report
        try:
            report = verify_connected_report(args.path)
        except (OSError, ValueError, TypeError, RecursionError):
            _emit({"error": "INVALID_CONNECTED_JOURNAL"}, sys.stderr)
            return 2
        return _report_output(report, args.out)

    if args.command == "assessment-report":
        from pathlib import Path
        from reporting.session_catalog import read_offline_run_report
        from reporting.assessment_report import (render_assessment_html, build_assessment_package,
                                                 build_connected_assessment_package)
        try:
            audit_root = Path(args.audit_root)
            if args.out and Path(args.out).resolve().is_relative_to(audit_root.resolve()):
                raise ValueError("Report output must be outside the audit root")
            report = read_offline_run_report(audit_root, args.run_id)
            package = None
            if args.managed_audit:
                from sentinelgate.workbench import read_managed_observation_catalog
                managed = Path(args.managed_audit)
                if args.out and Path(args.out).resolve().is_relative_to(managed.resolve()):
                    raise ValueError("Report output must be outside the managed audit root")
                catalog = read_managed_observation_catalog(managed)
            else:
                catalog = None
            if args.connected_journal:
                package = build_connected_assessment_package(report, args.connected_journal, catalog)
            elif catalog is not None:
                package = build_assessment_package(report, catalog)
            mismatch = (args.connected_journal and
                        package["connected_review"]["status"] != "MATCHING_RECORDED_TRANSCRIPT")
            if args.format == "json":
                return _report_output(report if package is None else package, args.out) or (2 if mismatch else 0)
            if not args.out:
                raise ValueError("HTML requires a new output file")
            content = render_assessment_html(report, package=package)
            destination = Path(args.out)
            created = False
            try:
                with destination.open("x", encoding="utf-8", newline="\n") as stream:
                    created = True
                    stream.write(content)
            except OSError:
                if created:
                    try:
                        destination.unlink()
                    except OSError:
                        pass
                raise
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError, KeyError):
            _emit({"error": "ASSESSMENT_REPORT_UNAVAILABLE"}, sys.stderr)
            return 2
        return 2 if mismatch else 0

    if args.command == "assessment-session":
        return _assessment_session_command(args)

    if args.command in ("submit", "review", "assess"):
        return _response_command(args)

    if args.command in ("replay", "experiment", "compare"):
        return _run_experiment_command(args)

    if args.command == "profile" and args.operation in ("schema", "template"):
        from contracts.schemas import target_profile_schema

        schema = target_profile_schema()
        if args.operation == "schema":
            return _report_output(schema, args.out)
        # Deliberately invalid until the operator supplies scope and authorization.
        return _report_output({
            "version": schema["properties"]["version"]["const"],
            "target_id": "replace-me",
            "base_url": "https://replace-me.invalid",
            "authorized": False,
            "allowed_origins": ["https://replace-me.invalid"],
            "allowed_methods": ["GET"],
            "max_payload_length": 512,
        }, args.out)

    from contracts.schemas import ActionProposal, ProposalInputError, load_target_profile, _read_contract_json
    from gate.handlers import EvaluationSnapshot, evaluate_preview

    try:
        target = load_target_profile(args.path if args.command == "profile" else args.profile)
    except (OSError, ValueError, RecursionError):
        _emit({"error": "INVALID_PROFILE"}, sys.stderr)
        return 2

    if args.command == "profile":
        _emit({"valid": True, "target_id": target.target_id, "mode": "offline"})
        return 0

    try:
        raw = _read_contract_json(args.proposal, kind="proposal", limit=1024 * 1024)
        proposal = ActionProposal.from_external_dict(raw)
    except ProposalInputError as exc:
        _emit({"error": exc.code, "field": exc.field}, sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        _emit({"error": "INVALID_PROPOSAL_FILE"}, sys.stderr)
        return 2

    # DENY is a successful evaluation, not a CLI execution error.
    _emit(evaluate_preview(proposal, EvaluationSnapshot(target)))
    return 0

# --- Merged from reporting/session_cli.py ---
import argparse
import json
from pathlib import Path
import time
from typing import Optional, Sequence

from dotenv import load_dotenv

from reporting.publication import (
    seal_audit_directory,
    verify_audit_directory,
)
from reporting.session_catalog import (
    _SESSION,
    list_session_integrity,
)

_SESSION_PROJECT_ROOT = Path(__file__).resolve().parent.parent
MIN_IDLE_SECONDS = 600


def session_path(audit_root: Path, name: str) -> Path:
    """Accept only an existing direct-child session directory."""
    if (
        not isinstance(name, str)
        or name in {".", ".."}
        or _SESSION.fullmatch(name) is None
    ):
        raise ValueError(
            "Invalid session name (use a name from 'list')"
        )

    root = Path(audit_root)

    if root.is_symlink() or not root.is_dir():
        raise ValueError("Audit root is missing or unsafe")

    folder = root / name

    if folder.is_symlink():
        raise ValueError(
            "Symlinked audit sessions are not allowed"
        )

    if not folder.is_dir():
        raise FileNotFoundError("Audit session not found")

    if folder.resolve().parent != root.resolve():
        raise ValueError(
            "Session escaped the audit root"
        )

    return folder


def seal_saved_session(
    audit_root: Path,
    session: str,
    *,
    now: Optional[float] = None,
) -> dict:
    """Sign a nonempty session after ten minutes of inactivity.

    This is an inactivity check, not an exclusive writer lock.
    The campaign must have finished before sealing.
    """
    folder = session_path(audit_root, session)
    json_files = sorted(folder.glob("*.json"))

    if not json_files:
        raise ValueError(
            "Refusing to seal an empty session"
        )

    latest = folder.stat().st_mtime

    for path in json_files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(
                "Unsafe audit JSON entry"
            )

        latest = max(
            latest,
            path.stat().st_mtime,
        )

    clock = time.time() if now is None else now

    if clock - latest < MIN_IDLE_SECONDS:
        raise ValueError(
            "Session may still be active; "
            "wait for 10 minutes of inactivity"
        )

    return seal_audit_directory(folder)


def session_main(
    argv: Optional[Sequence[str]] = None,
    *,
    audit_root: Optional[Path] = None,
) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read or explicitly seal SentinelGate audit sessions"
        )
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    commands.add_parser(
        "list",
        help="List recent sessions and their integrity states",
    )

    verify = commands.add_parser(
        "verify",
        help="Verify a saved session without writing",
    )

    verify.add_argument("session")

    seal = commands.add_parser(
        "seal",
        help="Sign a completed session once",
    )

    seal.add_argument("session")

    seal.add_argument(
        "--confirm-seal",
        action="store_true",
        required=True,
        help="Explicitly authorize creating the manifest",
    )

    retention = commands.add_parser("retention-check", help="Review one closed offline run without deleting it")
    retention.add_argument("run_id")
    retention.add_argument("--audit-root", type=Path, required=True)
    retention.add_argument("--older-than-days", type=int, required=True)

    args = parser.parse_args(argv)
    if args.command == "retention-check":
        from reporting.session_catalog import inspect_offline_retention
        try:
            output = inspect_offline_retention(args.audit_root, args.run_id,
                                               older_than_days=args.older_than_days)
        except (ValueError, OSError, RecursionError):
            parser.exit(2, "Offline retention check refused: invalid journal or retention input\n")
        print(json.dumps(output, indent=2, ensure_ascii=True))
        return 0

    # Environment variables take precedence over .env.
    # Never display the signing key.
    load_dotenv(
        _SESSION_PROJECT_ROOT / ".env",
        override=False,
    )

    root = (
        audit_root
        if audit_root is not None
        else _SESSION_PROJECT_ROOT / "audit_logs"
    )

    try:
        if args.command == "list":
            output = list_session_integrity(root)

        elif args.command == "verify":
            output = verify_audit_directory(
                session_path(root, args.session)
            )

        else:
            output = seal_saved_session(
                root,
                args.session,
            )

    except (
        ValueError,
        FileNotFoundError,
        OSError,
    ) as exc:
        parser.exit(
            2,
            f"Audit session operation refused: {exc}\n",
        )

    print(json.dumps(
        output,
        indent=2,
        ensure_ascii=False,
    ))

    if (
        args.command == "verify"
        and output["state"] != "VERIFIED"
    ):
        return 1

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
