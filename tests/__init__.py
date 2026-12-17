# SentinelGate

import atexit
import os
from pathlib import Path
import shutil
import tempfile


_test_state = Path(tempfile.mkdtemp(prefix="sentinelgate-tests-")).resolve()
os.environ.setdefault("SENTINELGATE_CONFIG_DIR", str(_test_state))
os.environ.setdefault("AUDIT_LOG_DIR", str(_test_state / "audit_logs"))
os.environ.setdefault("LLM_PROVIDER_MODE", "mock")
atexit.register(shutil.rmtree, _test_state, ignore_errors=True)
