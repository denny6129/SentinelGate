"""Launch the authenticated SentinelGate dashboard."""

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


def main(argv=None):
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

    from sentinelgate.service import launch_desktop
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
