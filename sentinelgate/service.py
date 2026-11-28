"""Launch the installed decision-only API; the lab console stays opt-in."""

import argparse
import importlib.util
import os
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if os.environ.get("SENTINELGATE_MODE", "offline").strip().lower() != "offline":
        parser.error("sentinelgate-api requires offline mode")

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
    uvicorn.run(app, host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
