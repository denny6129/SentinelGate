"""Command-line access to the existing offline contracts and evaluator."""

import argparse
import json
import sys
from importlib.metadata import PackageNotFoundError, version


def _emit(data, stream=None):
    print(json.dumps(data, sort_keys=True, ensure_ascii=True, indent=2),
          file=stream if stream is not None else sys.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sentinelgate")

    try:
        release = version("sentinelgate")
    except PackageNotFoundError:
        release = "source checkout (not installed)"

    parser.add_argument("--version", action="version", version="%(prog)s " + release)
    commands = parser.add_subparsers(dest="command", required=True)

    profile = commands.add_parser("profile", help="Inspect authorized target profiles")
    profile_commands = profile.add_subparsers(dest="operation", required=True)
    validate = profile_commands.add_parser("validate", help="Validate a profile without network access")
    validate.add_argument("path")

    evaluate = commands.add_parser("evaluate", help="Evaluate a proposal offline, without execution")
    evaluate.add_argument("--profile", required=True)
    evaluate.add_argument("--proposal", required=True)
    args = parser.parse_args(argv)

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


if __name__ == "__main__":
    raise SystemExit(main())
