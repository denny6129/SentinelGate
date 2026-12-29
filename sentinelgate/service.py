"""Launch the authenticated local workspace for human-supervised assessments."""

import argparse
import importlib.util
import os
import secrets
import subprocess
import threading
import webbrowser
from pathlib import Path

def _desktop_workspace():
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "SentinelGate"
    else:
        root = Path.home() / ".local" / "share" / "SentinelGate"
    # Reuse the current project's established workspace, rather than silently
    # moving existing evidence or creating a second empty catalog.
    legacy = root / "Phase21Workspace"
    return legacy if legacy.is_dir() else root / "Workspace"


def launch_desktop(argv=None):
    parser = argparse.ArgumentParser(description="Open the local SentinelGate workspace")
    parser.add_argument("--workspace", type=Path, default=_desktop_workspace())
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-clipboard", action="store_true")
    args = parser.parse_args(argv)
    # Desktop launch never inherits demo mode or activates target execution.
    os.environ["SENTINELGATE_MODE"] = "offline"
    workspace = args.workspace.resolve()
    providers = workspace / "providers"
    try:
        providers.mkdir(parents=True, exist_ok=True, mode=0o700)
        if providers.is_symlink() or providers.resolve() != providers:
            raise ValueError("Linked provider directory")
    except (OSError, ValueError, RuntimeError):
        parser.error("Cannot initialize the private provider directory")
    options = ["--workspace", str(workspace), "--port", str(args.port),
               "--provider-directory", str(providers), "--workspace-login",
               "--allow-profile-registration", "--managed-backend-status", "--supervised-headers",
               "--shutdown-on-cleanup"]
    env_file = Path(__file__).resolve().parent.parent / ".env"
    managed_audit = env_file.parent / "audit_logs"
    if managed_audit.is_dir() and not managed_audit.is_symlink():
        options.extend(["--managed-audit-directory", str(managed_audit)])
    if env_file.is_file():
        options.extend(["--provider-env-file", str(env_file)])
    if not args.no_browser:
        options.append("--open-browser")
    if not args.no_clipboard and os.name == "nt":
        options.append("--copy-token")
    print(f"Trusted provider directory: {providers}", flush=True)
    print(f"Private provider environment file (if present): {env_file}", flush=True)
    return main(options)


def _desktop_ready(port, token, *, open_browser, copy_token):
    if copy_token and token and os.name == "nt":
        try:
            clip = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "clip.exe"
            subprocess.run([str(clip)], input=token.encode("ascii"),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=5)
            print("Session token copied to clipboard. Paste into Unlock workspace. Clear clipboard afterwards.", flush=True)
        except (OSError, subprocess.SubprocessError):
            print("Clipboard unavailable; use the token printed in the terminal.", flush=True)
    if open_browser:
        url = f"http://127.0.0.1:{port}/"
        if token:
            url += "#token=" + token
        try:
            if webbrowser.open(url):
                return
        except (OSError, webbrowser.Error):
            pass
        print(f"Open manually: {url}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--workspace", type=Path,
                        help="Local operator workspace (profiles/ and audit/)")
    parser.add_argument("--connected-provider", type=Path, action="append",
                        help="Opt in to browser-started decision-only model calls with this trusted provider JSON")
    parser.add_argument("--provider-directory", type=Path,
                        help="Load operator-approved provider JSON files from this local directory")
    parser.add_argument("--workspace-login", action="store_true",
                        help="Require local session authentication even without connected providers")
    parser.add_argument("--managed-audit-directory", type=Path,
                        help="Opt in to metadata-only review of existing local managed audit files")
    parser.add_argument("--supervised-headers", action="store_true")
    parser.add_argument("--shutdown-on-cleanup", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--managed-backend-status", action="store_true",
                        help="Opt in to a read-only health check of the local managed backend")
    parser.add_argument("--provider-env-file", type=Path,
                        help="Private environment file read only by the separate model runner")
    parser.add_argument("--allow-profile-registration", action="store_true",
                        help="Opt in to authenticated, append-only offline profile registration")
    parser.add_argument("--open-browser", action="store_true")
    parser.add_argument("--copy-token", action="store_true")
    args = parser.parse_args(argv)
    if args.provider_directory is not None:
        try:
            directory = args.provider_directory.resolve(strict=True)
            if not directory.is_dir() or args.provider_directory.is_symlink():
                raise ValueError("Invalid provider directory")
            entries = sorted(directory.glob("*.json"))
            if any(p.is_symlink() or not p.is_file() or p.resolve() != p for p in entries):
                raise ValueError("Invalid provider files")
            args.connected_provider = [*(args.connected_provider or []), *entries]
        except (OSError, ValueError, RuntimeError):
            parser.error("Cannot load the operator-approved provider directory")
    if args.managed_audit_directory is not None:
        if not args.workspace_login:
            parser.error("--managed-audit-directory requires --workspace-login")
        path = args.managed_audit_directory.absolute()
        if not path.is_dir() or path.is_symlink() or path.resolve() != path:
            parser.error("Invalid managed audit directory")
        args.managed_audit_directory = path
    if args.supervised_headers and not (args.workspace_login and args.allow_profile_registration):
        parser.error("--supervised-headers requires workspace login and profile registration")
    if args.managed_backend_status and not args.workspace_login:
        parser.error("--managed-backend-status requires --workspace-login")
    if args.workspace_login and args.workspace is None:
        parser.error("--workspace-login requires --workspace")
    if args.allow_profile_registration and args.workspace is None:
        parser.error("--allow-profile-registration requires --workspace")
    if args.connected_provider and args.workspace is None:
        parser.error("--connected-provider requires --workspace")
    if args.provider_env_file and not (args.connected_provider or args.allow_profile_registration):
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
    token = None
    if args.connected_provider or args.allow_profile_registration:
        import main as application
        from sentinelgate.connected_ui import ConnectedJobs, ProfileRegistration, mount_connected_jobs
        registration = None
        if args.allow_profile_registration:
            def publish(mapping):
                application._FILE_PREVIEW_PROFILES = mapping
            registration = ProfileRegistration(profiles, application._preview_profiles,
                                               publish, application.TARGET_PROFILES)
        try:
            providers = [p.resolve(strict=True) for p in (args.connected_provider or [])]
            broker = ConnectedJobs(workspace=workspace, provider_path=providers[0] if providers else None,
                                   additional_providers=providers[1:],
                                   env_file=args.provider_env_file, port=args.port, profiles=application._preview_profiles,
                                   register_profile=registration)
        except (OSError, ValueError, TypeError):
            parser.error("Cannot initialize the trusted connected-provider configuration")
        broker.workspace_login = True
        mount_connected_jobs(app, broker, supervised_headers=args.supervised_headers)
        token = broker.token
        if args.supervised_headers:
            app.state.supervised_landing = True
        if providers:
            print("Connected-model controls enabled.", flush=True)
        else:
            print("No provider configured yet. Register an authorized policy or use manual evaluation. "
                  "Save a trusted provider configuration and restart to enable model calls.", flush=True)
    if args.workspace_login or token is not None:
        from sentinelgate.workspace_auth import mount_workspace_login
        token = token or secrets.token_urlsafe(32)
        mount_workspace_login(app, port=args.port, token=token)
        print("Local browser session token: " + token, flush=True)
        print("Keep this token private; it expires when the service stops.", flush=True)
    if args.managed_audit_directory is not None:
        from sentinelgate.workbench import mount_managed_observation_catalog
        mount_managed_observation_catalog(app, args.managed_audit_directory)
        print("Local managed audit review enabled (read only).", flush=True)
    if args.managed_backend_status:
        from sentinelgate.workbench import mount_managed_backend_status
        mount_managed_backend_status(app)
    if args.open_browser or args.copy_token or args.shutdown_on_cleanup:
        # Uvicorn sets started only after binding the listening socket. Never
        # open a browser (or copy a token) for a failed or conflicting launch.
        class DesktopServer(uvicorn.Server):
            async def request_shutdown(self):
                self.should_exit = True

            async def startup(self, sockets=None):
                if args.shutdown_on_cleanup:
                    # Uvicorn copies lifespan state only to requests it serves.
                    self.lifespan.state["shutdown_desktop_server"] = self.request_shutdown
                await super().startup(sockets=sockets)
                if self.started and (args.open_browser or args.copy_token):
                    threading.Thread(target=_desktop_ready, args=(args.port, token),
                                     kwargs={"open_browser": args.open_browser,
                                             "copy_token": args.copy_token}, daemon=True).start()

        DesktopServer(uvicorn.Config(app, host="127.0.0.1", port=args.port)).run()
    else:
        uvicorn.run(app, host="127.0.0.1", port=args.port)
    return 0

# --- Merged from sentinelgate/launcher.py ---
import argparse
import os
import socket
import subprocess
import sys
from pathlib import Path


_REPOSITORY_ROOT = Path(__file__).resolve().parent.parent


def _available_local_port(start, attempts=1):
    for port in range(start, start + attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            try:
                listener.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    return None


def launch_main(argv=None):
    parser = argparse.ArgumentParser(
        description="Open the local SentinelGate dashboard"
    )
    parser.add_argument(
        "--stop",
        action="store_true",
        help="Stop Compose services without deleting their volumes",
    )
    parser.add_argument(
        "--native",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Local dashboard port",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        help="Local operator workspace directory",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open the dashboard automatically",
    )
    parser.add_argument(
        "--no-clipboard",
        action="store_true",
        help="Do not copy the local session token to the clipboard",
    )
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)

    if args.stop:
        try:
            result = subprocess.run(
                ["docker", "compose", "down"],
                cwd=_REPOSITORY_ROOT,
                check=False,
            )
        except FileNotFoundError:
            parser.error("Docker CLI not found. Install Docker Desktop and start it.")
        if result.returncode == 0:
            print("Compose services have been stopped.")
        return result.returncode

    os.environ["SENTINELGATE_EXIT_ON_CLOSE"] = "1"

    port = args.port
    if port is None:
        port = _available_local_port(8000, attempts=11)
        if port is None:
            parser.error("No available local dashboard port between 8000 and 8010.")
        if port != 8000:
            print(f"Port 8000 is busy; opening the dashboard on port {port}.")
    options = ["--port", str(port)]
    if args.workspace is not None:
        options.extend(["--workspace", str(args.workspace)])
    if args.no_browser:
        options.append("--no-browser")
    if args.no_clipboard:
        options.append("--no-clipboard")
    return launch_desktop(options)

if __name__ == "__main__":
    raise SystemExit(main())
