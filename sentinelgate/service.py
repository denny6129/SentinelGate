"""Launch the installed decision-only API; the lab console stays opt-in."""

import argparse
import importlib.util
import os
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--workspace", type=Path,
                        help="Local operator workspace (profiles/ and audit/)")
    parser.add_argument("--connected-provider", type=Path,
                        help="Opt in to browser-started decision-only model calls with this trusted provider JSON")
    parser.add_argument("--provider-env-file", type=Path,
                        help="Private environment file read only by the separate model runner")
    args = parser.parse_args(argv)
    if args.connected_provider and args.workspace is None:
        parser.error("--connected-provider requires --workspace")
    if args.provider_env_file and not args.connected_provider:
        parser.error("--provider-env-file requires --connected-provider")
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if os.environ.get("SENTINELGATE_MODE", "offline").strip().lower() != "offline":
        parser.error("sentinelgate-api requires offline mode")

    if args.workspace is not None:
        # An empty workspace permits drafting, but authorizes no engagement.
        try:
            workspace = args.workspace.resolve()
            workspace.mkdir(parents=True, exist_ok=True)
            profiles = workspace / "profiles"
            audit = workspace / "audit"
            for directory in (profiles, audit):
                directory.mkdir(exist_ok=True)
                if directory.is_symlink() or directory.resolve() != directory:
                    raise ValueError("Linked workspace subdirectory")
            if any(profiles.glob("*.json")):
                os.environ["SENTINELGATE_PREVIEW_PROFILE_DIR"] = str(profiles)
            else:
                os.environ.pop("SENTINELGATE_PREVIEW_PROFILE_DIR", None)
            os.environ["SENTINELGATE_RUN_AUDIT_DIR"] = str(audit)
        except (OSError, ValueError, RuntimeError):
            parser.error("Cannot initialize the specified workspace")
        print(f"Workspace: {workspace}", flush=True)
        print(f"Open http://127.0.0.1:{args.port}/", flush=True)

    try:
        import uvicorn
        import fastapi
        import dotenv
        import requests
    except ModuleNotFoundError as exc:
        parser.error(f"Install sentinelgate[service]: missing {exc.name}")

    # Reuse the existing application, but never import an unrelated main.py.
    spec = importlib.util.find_spec("main")
    expected = Path(__file__).resolve().parent.parent / "main.py"
    if spec is None or spec.origin is None or Path(spec.origin).resolve() != expected:
        parser.error("SentinelGate application is missing or shadowed")

    from main import RUNTIME_MODE, app

    if RUNTIME_MODE != "offline":
        parser.error("refusing to serve a non-offline application")
    if args.connected_provider:
        from main import _preview_profiles
        from sentinelgate.connected_ui import ConnectedJobs, mount_connected_jobs
        try:
            broker = ConnectedJobs(workspace=workspace, provider_path=args.connected_provider.resolve(strict=True),
                                   env_file=args.provider_env_file, port=args.port, profiles=_preview_profiles)
        except (OSError, ValueError, TypeError):
            parser.error("Cannot initialize the trusted connected-provider configuration")
        mount_connected_jobs(app, broker)
        print("Connected-model controls enabled (decision only; no target execution).", flush=True)
        print("Local browser session token: " + broker.token, flush=True)
        print("Keep this token private; it expires when the service stops.", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
