# SentinelGate

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-009688)
![OWASP WSTG v4.2](https://img.shields.io/badge/OWASP_WSTG-v4.2-253E81)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-6554C0)

SentinelGate is human-in-the-loop workspace for AI-assisted web security pentesting. It places a 5-stage deterministic policy gate between the LLM and live HTTP requests—checking syntax, authorized scope, duplicate actions, evidence citations, and vulnerability-specific rules—and requires step-by-step human approval by default before anything runs.

Its FastAPI dashboard works with local or cloud models (Ollama, LM Studio, or OpenAI-compatible APIs), keeps AI suggestions strictly unverified until reviewed against recorded evidence, and exports snapshots as OWASP WSTG v4.2 HTML/JSON reports alongside verified-only SARIF 2.1.0 findings.


## Features

- **Human approval gate** — Require a reviewer to approve each proposed action with **Double-Check Every Step**.
- **Deterministic policy filters** — Check proposals against the authorized scope, permitted actions, and evidence requirements independently of the model.
- **Local and cloud models** — Use Ollama, connect to LM Studio through its local OpenAI-compatible server, or choose a hosted OpenAI-compatible API.
- **Stall and loop suspension** — Pause after six consecutive attempts with no new observations, control evaluations, or verified findings.
- **Role-aware evidence** — Keep observations associated with their roles and import redacted route manifests for offline inventory review.
- **Reporting and integrity** — Export HTML and JSON from the same saved snapshot, share verified findings as SARIF 2.1.0, and check audit files against HMAC-SHA256 manifests.

## Quick Start

Install Git and Python 3.11 or newer. Clone the repository and enter the project directory.

```sh
git clone https://github.com/denny6129/SentinelGate.git
cd SentinelGate
```

Create a virtual environment and install the dependencies for your platform.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in place of `python` for installation, launch, and tests.

### Linux and macOS

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Launch the dashboard

```sh
python main.py
```

The launcher opens [http://127.0.0.1:8000/](http://127.0.0.1:8000/) in your browser. If port 8000 is busy, use the URL printed in the terminal. The launcher tries ports 8001 through 8010.

On **Unlock workspace**, paste the session token printed in the terminal into **Workspace session token**. Keep the token private. You can reuse it after a page reload until you stop the service with Ctrl+C.

Use `python main.py --no-clipboard` to prevent automatic copying of the token.

## Usage

1. **Target** — Register the exact origin covered by your authorization and confirm permission to review it.
2. **AI Setup** — Select a provider and model, then choose **Test AI Connection** to check the configuration.
3. **Policy** — Choose a review mode. The default, **Double-Check Every Step**, requires approval for each action.
4. **Approval** — Review the pending proposal and its supporting evidence. Approve, reject, or pause the review.
5. **Reports** — Review control coverage and verified findings, then export HTML, JSON, or SARIF. Controls without evaluation evidence remain `NOT_ASSESSED`.

See the [WSTG report status guide](docs/QUICKSTART.md#owasp-wstg-v42-report-statuses) for the meaning of each status and the [assessment interchange guide](docs/ASSESSMENT-INTERCHANGE.md) for report formats and saved sessions.

## Project Structure

```text
SentinelGate/
├── contracts/                # Shared schemas and target profiles
├── demos/                    # Examples and smoke checks
├── docs/                     # Guides and example data
├── evidence_store/           # Evidence storage and audit records
├── execution/                # HTTP client and request handling
├── gate/                     # Policy checks and verification strategies
├── mediator/                 # Workflow coordination
├── reasoning/                # Model adapters and proposal handling
├── reporting/                # Reports, SARIF exports, and integrity manifests
├── sentinelgate/             # Dashboard, services, CLI, and session management
│   └── assets/               # Web interface files
├── tests/                    # Test suite and reference schemas
├── docker-compose.yml        # Local lab services
├── Dockerfile                # Container build
├── main.py                   # Dashboard entry point
├── pyproject.toml            # Package metadata and dependencies
├── requirements-docker.lock  # Pinned container dependencies
└── requirements.txt          # Development and test dependencies
```

## Review and publication

The workspace supports one trusted local operator. Review sign-off covers a specific journal digest.
Signing a partial review leaves the assessment incomplete. A stale report means current decisions
may be missing from the export. Use **Regenerate report** after resolving a publication failure.

See [Session recovery and archive integrity](docs/SESSION-RECOVERY.md) for publication states,
manual recovery, coverage limits, and Windows verification.

## Running Tests

`tests/__init__.py` automatically isolates `SENTINELGATE_CONFIG_DIR`, `AUDIT_LOG_DIR`, and `LLM_PROVIDER_MODE=mock` in a temporary directory, so from an active virtual environment you can run the offline suite directly:

```sh
python -m pytest -q
```

For release checks, set `SG_REQUIRE_RELEASE_CHECKS=1` so missing `jsonschema` or `sarif-tools` fails SARIF validation instead of skipping it.

**Windows PowerShell** (uses a short `--basetemp` path to avoid Windows `MAX_PATH` limits and shared-temp permission errors):

```powershell
$state = "C:\sg-t"
Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$state\cfg","$state\aud" | Out-Null
$env:SENTINELGATE_CONFIG_DIR = "$state\cfg"
$env:AUDIT_LOG_DIR = "$state\aud"
$env:SG_REQUIRE_RELEASE_CHECKS = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:LLM_PROVIDER_MODE = "mock"
python -m pytest -q -rs --tb=short -p no:cacheprovider --basetemp "$state\p"
python -m pytest -q tests/test_release_governance.py -p no:cacheprovider --basetemp "$state\p"
Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
Remove-Item Env:SENTINELGATE_CONFIG_DIR,Env:AUDIT_LOG_DIR,Env:SG_REQUIRE_RELEASE_CHECKS,Env:PYTHONDONTWRITEBYTECODE,Env:LLM_PROVIDER_MODE -ErrorAction SilentlyContinue
```

**Linux and macOS:**

```sh
SG_REQUIRE_RELEASE_CHECKS=1 PYTHONDONTWRITEBYTECODE=1 \
  python -m pytest -q -rs --tb=short -p no:cacheprovider
```

The FastAPI/OpenAPI API version is `1.0.0`; that is independent of the
SentinelGate package release version `0.1.0rc7`.

Optional integrations are disabled by default (remaining skips on unprivileged Windows come from symlink privileges and `MAX_PATH` fixtures). Set the corresponding environment variable before running pytest:

- `SG_DOCKER_TESTS=1` enables Docker API checks (requires a running Docker engine).
- `SG_DOCKER_RECON=1` runs a live reconnaissance request against Juice Shop.
- `SG_VERIFY_DOCKER_ISOLATION=1` inspects the running Docker lab.
- `SG_GROQ_TEST=1` enables live Groq tests (requires provider credentials and may incur API charges).
- `SG_LIVE_CAPTURE_REVIEW=1` (with `SG_CAPTURE_PROVIDER`) runs live-provider capture review inference.

## Disclaimer

Use SentinelGate only on systems you own or have explicit permission to assess. Keep reviews within the authorized scope and check reports for sensitive information before sharing them.
