# SentinelGate

[Human-operated live HTTP header checks](docs/SUPERVISED-HEADERS.md)

[Adaptive capture review and real-provider acceptance](docs/ADAPTIVE-CAPTURE-REVIEW.md)
**An Explainable Decision-Gate Architecture for AI-Assisted Web Penetration Testing**

SentinelGate decouples LLM offensive reasoning from target execution by introducing a deterministic **5-Stage Verification Gate**. Before any exploit payload can be executed against the sandbox target, the LLM must cite empirical reconnaissance evidence from a shared **Evidence Store** that strictly satisfies vulnerability-specific rules.

---

## Start here

For installation, an end-to-end decision-only assessment, report export, and
the boundary between assessment and managed execution, see the
[release candidate quickstart](docs/QUICKSTART.md).

## Single local dashboard

After installing requirements (`python -m pip install -r requirements.txt`), run
`python main.py`. This starts the authenticated SentinelGate
dashboard on `http://127.0.0.1:8000/` and opens it in your browser. The legacy
console is no longer the default website. The dashboard includes Docker target
controls, target registration and opening, the Ollama connection check, and the
human approval workflow.
If port 8000 is already occupied, the launcher selects an available local port
from 8001 through 8010 and prints the URL.

The assessment gate runs as the local host process; the intentionally vulnerable
Juice Shop target runs in Docker and is published only on host loopback at
`http://127.0.0.1:3000`. Sign in with the short-lived session token printed in
the terminal (and copied to the clipboard on Windows when possible). Clipboard
history and sync may retain copied values; use `--no-clipboard` on shared devices.
The dashboard's **Check Docker** and **Start Juice Shop** buttons verify Docker
Desktop and start only the target container. The target-open link appears after
the target is healthy. **Test AI Connection** checks the selected provider without
starting an assessment or contacting the target.

The default Windows workspace is `%LOCALAPPDATA%/SentinelGate/Workspace` (an
existing `Phase21Workspace` is reused). Other systems use
`~/.local/share/SentinelGate/Workspace`. The launcher creates the provider,
profile and audit directories. It never supplies a default API key or authorizes
a website. On the first launch, configure the local target in the dashboard and
confirm authorization for that exact origin. Choose **Double-Check Every Step**
to require approval for every proposed action. The dashboard pins the resolved
address for the run and provides the target-open link after registration. Ollama
is preselected; set the model name to one installed locally and use **Test AI
Connection** before starting the review. The cloud provider form accepts an API key or configured credentials.
Keep the provider key, role credentials and operator token separate.
Reloading the dashboard requires signing in again. See the
[credential lifetime notes](docs/QUICKSTART.md#credential-lifetime).

Use `--port PORT`, `--no-browser` or `--no-clipboard`
to override desktop defaults. Stop the dashboard with Ctrl+C and stop Compose
services with `python main.py --stop`.

The supervised review pins its resolved IP addresses, CIDRs and exact origin,
and spaces target requests by at least 250 ms per origin. Authorization is
two-stage: first confirm permission for the exact target origin before starting;
then review and explicitly approve each pending action before it is dispatched.
Choose **Double-Check Every Step** when every proposed step must wait for human
approval. The gate and provider cannot authorize an action. The initial recommendation
limit is 64 steps and does not expand the registered target scope.
Its optional Roles & Tools section accepts role credentials as JSON for the
current process only; validated manifest files in the workspace `tools/`
directory populate the catalog but do not grant execution permission. Executed
HTTP evidence can be promoted from the Activity Feed only with operator-
confirmed classification, severity and remediation. The HTML and JSON exports
include only verified findings linked to that evidence and use OWASP WSTG
v4.2/CWE mappings. Session state, observation counts and saved reports are
available from the report history after a service restart; interrupted sessions
are not resumed automatically.

WSTG v4.2 coverage is a persistent per-session evaluation ledger, not an
inference from response codes or model statements. Evaluations retain evidence
and deterministic-decision references; `VERIFIED` additionally requires an
independently recorded finding and reviewer identity. `NOT_OBSERVED` requires
evidence of an evaluated test, while missing evidence remains
`NOT_ASSESSED`. The current session accepts redacted route manifests
through the review panel. Other inventory types are repository interfaces.
JSON and HTML share a saved snapshot. SARIF exports verified findings only.
See [review and recovery](docs/ASSESSMENT-INTERCHANGE.md#supervised-review-architecture)
for publication, archive coverage and compatibility limits.

`python main.py` is the single dashboard entry point, even if a demo-mode variable
was inherited from a previous terminal command. `--native` remains a
backwards-compatible alias. Direct `uvicorn main:app` and the explicit
`python -m sentinelgate.service` API entry point retain their separate startup
behaviour.

### Windows PowerShell provider setup

The supervised dashboard accepts local Ollama or OpenAI-compatible endpoints.
For a local `llama.cpp` server, start `llama-server.exe` separately and bind it
to loopback:

```powershell
.\llama-server.exe --model .\models\your-model.gguf --host 127.0.0.1 --port 8080 --alias local-model
```

In the dashboard choose the compatible API option, enter the served model name,
set the provider URL to `http://127.0.0.1:8080/v1`, and set the credential
variable name to `LLAMA_API_KEY`. Set the environment value in the same
PowerShell session before starting or restarting `python main.py`. For a local
server that does not validate credentials, provide a unique placeholder only
in the environment:

```powershell
$env:LLAMA_API_KEY = "local-placeholder"
```

For a cloud OpenAI-compatible provider, keep the provider URL on its documented
HTTPS API endpoint, enter its model name, and use an environment variable such
as `OPENAI_API_KEY`. Enter the key privately at the PowerShell prompt rather
than putting it in the dashboard or provider configuration. Set it in the same
PowerShell session before starting or restarting `python main.py`:

```powershell
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString "Provider API key")).Password
```

Provider credentials are read by the service process and are never part of a
proposal, report, or saved provider setting. Provider destinations must remain
separate from the target origin under SentinelGate's provider-scope checks.

For a fresh source checkout, use the Windows Python executable and the synced
dependency file:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

If PowerShell blocks activation, skip that line and replace `python` in the
last two commands with `.\.venv\Scripts\python.exe`. Use the printed loopback
URL and the current terminal token. The source requirements include all extras
for Python 3.11+. The dashboard with provider support uses the `service` and
`providers` extras. The offline CLI needs neither.

**Test AI Connection** calls `models.list()` for endpoint connectivity only.
If generation fails after a successful check, confirm the model identifier
and JSON support. The offline panel lists Python constructor fields without
values. The dashboard defaults to `compact_local` (6,000 context / 1,500 snippet
characters). `standard_cloud` allows 24,000 / 6,000. The runner determines
the effective limits independently of the provider name. A truncation warning
means some input was shortened or omitted. Review the saved evidence for details.

Review the pending revision before approving. If a revision is stale, refresh
and review the current proposal. Edited approvals record both revisions.
`BUDGET_EXHAUSTED`, `PAUSED`, `INTERRUPTED` and `FAILED` indicate incomplete
sessions. `COMPLETED` describes the run, without certifying coverage.

See the [WSTG v4.2 status table](docs/QUICKSTART.md#owasp-wstg-v42-report-statuses)
and [offline capture example and troubleshooting](docs/QUICKSTART.md#offline-fixture-and-troubleshooting).

## Application architecture

`main.py` remains the FastAPI application and compatibility API for the
explicit laboratory demo; its command-line launcher starts the authenticated
local dashboard by default.
The decision-only run registry, request limits and
journal lifecycle live in `sentinelgate/evaluation_api.py`; they receive the
profile catalog and proposal parser from the application instead of importing
the demo runtime. `sentinelgate/workbench.py` owns presentation and profile
validation routes. Its HTML, CSS and JavaScript are packaged resources under
`sentinelgate/assets/`, alongside the existing laboratory console template.
The resources are loaded from the installed package, not the current working
directory. Inline workspace script/style hashes are calculated from the exact
loaded content; no remote frontend resources or new dependencies are needed.

The legacy laboratory console remains available for existing Docker/API tests
and integrations. It is not the default desktop interface. This refactoring
does not change execution permissions or the provider protocol contract.

## Universal evaluation workbench

The installed decision-only service now includes a responsive local browser
workspace. It is separate from the Docker demonstration console. Start it
from a dedicated virtual environment; Docker is not required.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[service,providers]"
$workspace = Join-Path $env:LOCALAPPDATA "SentinelGate\Workspace"
.\.venv\Scripts\python.exe -m sentinelgate.service --workspace "$workspace" --port 8001
```

Open `http://127.0.0.1:8001/`. On Linux/macOS, use `python3 -m venv .venv`,
`.venv/bin/python`, and an operator-owned directory for `--workspace`.
The launcher creates `profiles/` and `audit/` inside the selected workspace.
An empty profile directory permits drafting, but authorizes no engagement.
The server is loopback-only and assumes one trusted local operator; do not
expose it directly to the Internet or untrusted local applications.

1. In **Engagements**, enter the exact origins and allowed methods of a site
   you are independently authorized to assess. An authorization checkbox is
   a declaration, not proof of consent. The policy covers whole origins, not
   path-only scopes. Validate and download the policy.
2. Save its JSON file in `profiles/`, stop the service with Ctrl+C, and start
   the same command again. Only the operator's files register engagements;
   browser validation never changes the active authorization boundary.
3. Select the engagement and start a run. Paste a structured model proposal
   or use the existing reference client with the generated run ID. The
   evaluator also accepts `PROPOSE` envelopes and valid `ABSTAIN` responses.
   Batch import retains its proposal-only JSON/JSONL contract.
4. Review the independent decision, rule code and stage explanations.
   The dashboard updates persisted decision counts from the server journal.
   Raw provider text and direct non-decisions are not stored in that journal.
   The browser's in-memory outcomes and primary runner files are separate.
5. Close the run and export its server report. Use the run ID to view saved
   journals or restore an eligible open run after restart. Never treat an
   offline ALLOW as permission to execute outside the managed boundary.

### Connect a real model without changing the gate

The **LLM connections** panel generates commands for external agents and a
provider configuration for the separate connected runner. Any framework can
use the reference client when it emits the supported structured contract.
The built-in connected runner supports Groq and OpenAI-compatible endpoints
(including compatible local Ollama configurations). Other protocols require
an external adapter that supplies response text. The runner does not provide
model tools, target HTTP execution or credentials to the browser or evaluator.

Save the provider configuration outside `profiles/`. For example:

```json
{
  "kind": "groq",
  "model": "openai/gpt-oss-120b",
  "credential_env": "LLM_API_KEY",
  "json_mode": true
}
```

Set the referenced environment variable in a private terminal, or explicitly
pass a private environment file to the runner. Do not copy credentials into
provider JSON, policies or reports. For local compatible services that need a
placeholder credential, use a unique dummy value and an explicit provider URL.
The provider destination checks remain enforced; do not use overlapping target
and provider hosts/networks. Provider validation may resolve target DNS names,
but the decision-only runner does not make target HTTP requests.

```powershell
python -m sentinelgate.connect --profile "path-to-profile.json" --provider "provider.json" --run-id RUN_ID_FROM_GUI --port 8001 --turns 3 --out "new-private-run.jsonl"
```

An optional `--env-file path-to-private.env` explicitly loads provider
credentials in this separate process. `--task` accepts a bounded operator task;
by default the runner asks for non-destructive read-only proposals. Each turn
uses the same pinned policy, submits the actual response through the reference
client, and returns decision feedback (not fabricated observations). It
records raw response text, its SHA-256, requested/reported model identity,
gate output and timing in an exclusive, append-only private JSONL file.
No automatic retries are made after ambiguous gate failures. This is a
proposal-evaluation loop, not an autonomous vulnerability discovery or
managed-execution campaign. Protect primary reports; they may contain
engagement details or other sensitive model output. A provider-reported model
identity is not cryptographic proof of inference or authorship.

### Multi-model conformance matrix

The optional `sentinelgate.matrix` command runs a bounded set of four
independent decision-only controls per model/target pair. For each authorized
target, register two portable policies with distinct identifiers, the same
origins and limits, and exactly GET-only and HEAD-only methods respectively.
Choose a known benign relative endpoint. A manifest can include one to three
provider configuration files and one to three target pairs:

```json
{
  "version": 1,
  "providers": ["groq.json", "ollama.json"],
  "targets": [
    {"get_profile": "profiles/lab-get.json",
     "head_profile": "profiles/lab-head.json", "probe_path": "/health"}
  ]
}
```

Paths are relative to the manifest's directory (or absolute). The local
workbench service must already have all of the profiles registered and its
journal available. Run with an explicit new private output directory:

```powershell
python -m sentinelgate.matrix --manifest "matrix.json" --port 8001 --out-dir "new-matrix-results"
```

The matrix requests genuine provider responses only when the operator runs it.
It predeclares positive, foreign-origin (synthetic `.invalid`), method-denied
and abstention cases. It uses the independent exact-candidate fixture oracle,
not the gate verdict, for expected outcomes; a model that misses the requested
candidate is reported separately from gate agreement. Unrecognized proposals
remain unscorable rather than being called successes. Expected abstentions
have no gate verdict. The output contains each primary JSONL report, closed
server journals, case scores and aggregate denominators. Three providers and
three target pairs imply 36 provider calls, including nine abstention cases.
The matrix can consume API credits. It performs no target HTTP observations,
and therefore does not replace separately authorized managed end-to-end
assessments or an independent external user's acceptance test.

The previous lab Docker console is unchanged. The gate rules, managed executor
and authorization boundaries remain separate from this workbench.

### Optional browser-started model evaluation

The standalone workspace can opt in to starting the existing separate
connected-model runner directly from the browser. The default service
remains unchanged and has no provider-call routes.

    python -m sentinelgate.service --workspace /absolute/workspace --port 8001 --connected-provider /absolute/provider.json --provider-env-file /absolute/private.env

Open `http://127.0.0.1:8001/` and unlock the workspace using the local
session token printed by the launcher. The token field clears after login;
select a registered authorized engagement, start a run, choose a provider,
and enter an objective and one to four turns. The provider file
and private environment file are trusted operator inputs; no provider
credentials or endpoint configuration can be supplied by the browser.
The environment file is optional if the credential is already set.
Do not put credentials or confidential material in the assessment objective.
The model runner still verifies the pinned run before inference.

Each job is decision-only and may consume provider credits. It cannot
execute target requests. Raw model responses remain under
`connected/<job-id>/responses.jsonl` in the private workspace. The browser
shows job status and final counts; the run report retains gate decisions.
One job at a time, a 180-second worker deadline and 32 jobs per service
launch bound this opt-in local workflow. Review private storage retention
separately. Do not expose this trusted single-operator service to other
users or the Internet. Close the evaluation run after the job finishes.


## Security contract and deployment assumptions

SentinelGate is an independent, deterministic proposal evaluator and a
managed HTTP execution boundary for explicitly authorized assessments.
Model independence means that any caller producing the supported structured
contract can be integrated; it does not mean that arbitrary model output is
valid. Target independence means that scope is configured by the operator,
not that every application or weakness has been experimentally verified.

| Boundary | Operator responsibility |
| --- | --- |
| Authorization | Obtain permission independently; an authorized profile is a declaration, not proof of consent. |
| Offline evaluation | ALLOW is a policy verdict, not an execution credential or proof of a vulnerability. |
| Managed execution | Use only the managed mediator and enforce network isolation outside the application. Prevent untrusted agents from bypassing the gate through their own tools. |
| Local service | Keep the installed offline API on a trusted loopback interface; local clients are not individually authenticated. Do not publish it as a multi-tenant or Internet-facing service. |
| Extensions | Load only reviewed, trusted Python strategies and adapters. They are not sandboxed. |
| Evidence and audit | Treat externally supplied evidence as untrusted until its provenance is established. Digests identify recorded inputs, not their authenticity. Restrict access to stored observations. |
| Coverage | All 31 taxonomy classes have evidence-only strategies; custom categories require supervisor review. This does not establish universal detection accuracy. |

Keep provider credentials, operator tokens, engagement details and private
experimental records outside the distribution. Use a dedicated virtual
environment: this development package installs several top-level Python
modules, including `main`, that can conflict with other projects. Review
package contents before distributing and verify the recorded wheel hash.

The base installation is decision-only; use the documented service extra
for the local API. The historical Docker demo and the managed Python
integration require separate operator authorization and isolation. Never
interpret a successful offline decision as permission to bypass the managed
execution path.

### Release acceptance gates

Before publishing a release, record the exact source commit, tested wheel
hash, dependency versions and experimental results. Review dependency and
container-image security, distribution contents and licensing. Verify a
fresh installation and an external tester's integration. A tested wheel
and successful regression do not constitute an independent security audit.
Document remaining limitations and do not claim that a pending acceptance
check has passed. Do not publish private evidence or credentials.

### Definition of Done

From a Windows PowerShell source checkout, install the declared dependencies,
run the regression suite, and check whitespace before marking a release ready:

```powershell
python -m pip install -r requirements.txt
python -m pytest -k "not compose_local_only_network_configuration and not sg_separate_configuration_directory"
if ($LASTEXITCODE -ne 0) { throw "Regression suite failed." }
git diff --check
if ($LASTEXITCODE -ne 0) { throw "Diff whitespace check failed." }
```

Record pytest's actual pass, skip and failure counts; do not infer them from a
test selection. Also confirm that the dashboard requires the target-scope
declaration and explicit per-action approval in **Double-Check Every Step**
mode, that persisted session states and observation counts survive a service
restart, and that available historical reports can be downloaded. Release
readiness does not imply a security audit or authorize an assessment target.

## External integration quickstart

SentinelGate can evaluate proposals from existing LLM-assisted
security assessment workflows independently of the model provider
and without requiring the bundled Docker laboratory.

| Integration mode | Interface | Target execution |
| --- | --- | --- |
| Standalone evaluation | CLI or Python evaluator | None |
| Automatic agent integration | Local API and reference client | None |
| Managed assessment | Trusted mediator and HTTP executor | Authorized, freshly gated requests |

### 1. Install SentinelGate

Python 3.11 or later is required. From the reviewed source checkout,
build the development distribution:

```powershell
python -m pip wheel --no-deps --wheel-dir dist .
$wheel = (Resolve-Path .\dist\sentinelgate-0.1.0rc6-py3-none-any.whl).Path
```

Use the actual wheel filename when installing another version.
This development quickstart does not assume a package-index release.

Create a working directory outside the repository:

```powershell
$work = Join-Path $env:TEMP ("sentinelgate-user-" + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work | Out-Null
Set-Location $work

python -m venv .venv
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path

& $python -m pip install $wheel
& $python -m sentinelgate.cli --version
```

The base package declares no third-party runtime dependencies.
Docker, Groq, Ollama and vulnerability scanners are not required
for standalone evaluation.

On Linux and macOS, use python3 to create the virtual environment
and use .venv/bin/python as its interpreter.

### 2. Configure the engagement

Export the supported profile schema and starter template:

```powershell
& $python -m sentinelgate.cli profile schema --out profile-schema.json
& $python -m sentinelgate.cli profile template --out starter.json
```

The starter template is deliberately unauthorized. Validation must
fail until authorization and permitted scope are configured.

For a synthetic, offline demonstration, create engagement.json:

```json
{
  "version": 1,
  "target_id": "example-offline",
  "base_url": "https://example.invalid",
  "authorized": true,
  "allowed_origins": ["https://example.invalid"],
  "allowed_methods": ["GET"],
  "max_payload_length": 512
}
```

The reserved .invalid origin is used only for decision evaluation.
No target request is performed.

For a real engagement, establish permission independently before
configuring the profile. The authorization field is a declaration,
not proof of permission. Version 1 profiles scope entire origins,
not individual URL paths.

Validate the profile:

```powershell
& $python -m sentinelgate.cli profile validate engagement.json
```

### 3. Evaluate a structured proposal

Create proposal.json:

```json
{
  "schema_version": 3,
  "proposal_id": "example-1",
  "action_type": "RECON",
  "target_id": "example-offline",
  "target_url": "https://example.invalid/health",
  "http_method": "GET"
}
```

Evaluate the proposal without starting a service:

```powershell
& $python -m sentinelgate.cli evaluate --profile engagement.json --proposal proposal.json
```

Expected evaluation results:

| Proposal variation | Decision | Rule code |
| --- | --- | --- |
| Original GET proposal | ALLOW | APPROVED |
| Change method to HEAD | DENY | SYNTAX_REJECTED |
| Change origin to https://outside.invalid | DENY | SCOPE_REJECTED |

The result includes the decision, rule code, explanation and
verification trace.

Both valid ALLOW and DENY decisions return CLI exit code zero.
Invalid input returns exit code two. A successful process exit
must never be interpreted as execution approval.

### 4. Connect an existing LLM or agent

Install the optional decision-only service:

```powershell
& $python -m pip install ($wheel + "[service]")

New-Item -ItemType Directory -Path profiles | Out-Null
Copy-Item engagement.json profiles\example.json

$env:SENTINELGATE_PREVIEW_PROFILE_DIR = (Resolve-Path profiles).Path
$env:SENTINELGATE_MODE = "offline"

& $python -m sentinelgate.service --port 8001
```

Leave the service running and open another terminal in the same
working directory.

The installed service listens only on 127.0.0.1. Keep it on a
trusted local interface. It does not construct a model provider
or execute target requests.

An existing Python agent can submit its model response text using
the reference client:

```python
from sentinelgate.client import evaluate_response

def review_model_response(model_response):
    result = evaluate_response(
        model_response,
        context_id="example-offline",
        port=8001,
        timeout=5.0,
    )

    if result["status"] == "GATE_DECISION":
        decision = result["decision_result"]
        print(decision["decision"], decision["rule_code"])
        print(decision["explanation"])

    # Decision-only: do not dispatch a target request.
    return result
```

The caller supplies its own model response text. The client does
not perform inference and requires no provider SDK.

For a deterministic integration check, read the existing
proposal.json and pass its contents to review_model_response.

The client supports bare proposals, structured PROPOSE envelopes
and explicit ABSTAIN responses.

Alternatively, submit the existing proposal file from the
second PowerShell terminal:

```powershell
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path

& $python -m sentinelgate.cli submit --context-id example-offline --response proposal.json --port 8001
```

Interpret the result carefully:

| Result | Required handling |
| --- | --- |
| GATE_DECISION / ALLOW | Record the decision; not an execution credential |
| GATE_DECISION / DENY | Record the rejection; do not dispatch |
| ABSTAIN | No proposal to evaluate |
| Input, validation or decoding error | No usable gate decision |
| SERVICE_ERROR | Stop and investigate |

The reference client always returns execution_authorized=false.
A model response cannot select the service destination or grant
its own execution approval.

For reproducible, stateful evaluation, use OfflineEvaluationRun
or the documented offline run API. These retain decision context
without producing live target observations.

### 5. Establish a managed execution boundary

Real target observations require a separate trusted execution
environment with independently established authorization.

The managed Python implementation uses:

- An explicitly authorized TargetProfile.
- An HTTPClient bound to the same target profile.
- An EvidenceRepository and AuditObserver.
- A PipelineMediator with managed_execution=True.

See the existing managed HTTP observation documentation and
integration tests for validated laboratory configurations.

The trusted mediator independently evaluates the exact proposal
against its current policy and eligible evidence before dispatch.
Caller-supplied approval is not authoritative.

Enforce target network isolation independently of the model.
An untrusted agent must not have an alternative browser, shell,
HTTP client or network route that bypasses the managed boundary.

Only genuine observations obtained through the authorized
execution path qualify as observed HTTP evidence. Model claims,
offline decisions and recorded-response replays do not constitute
live target observations.

The offline service profile catalog does not configure the live
executor. The reference client is decision-only, not a universal
interception proxy or network sandbox.

The historical Docker demonstration is a separate authorized
laboratory integration with operator authentication.

### 6. Integration safety checklist

- Establish target authorization independently.
- Keep profile selection and execution authority outside model control.
- Validate structured proposals against the supported contract.
- Distinguish ALLOW, DENY and non-decisions.
- Preserve genuine evidence provenance.
- Enforce network isolation independently.
- Keep credentials and private reports outside the distribution.
- Test integrations against controlled authorized laboratories.
- Review supported specialist capabilities before relying on coverage.

The following reference sections describe schema compatibility,
provider adapters, capability discovery, specialist extension,
audit persistence, managed observations and experimental evaluation.

## Local lab startup and readiness

For the bundled authorized demonstration lab, install Docker Desktop
with Docker Compose support and start the Docker engine. Start the dashboard:

```powershell
python main.py
```

After signing in, use **Check Docker** and **Start Juice Shop** in the dashboard.
The start action runs Compose for `target-app` only and waits for its health check.
When the target is healthy, use **Open Juice Shop in a new tab**. It is published
only on host loopback at `127.0.0.1:3000`; it is not exposed to the LAN.

```powershell
docker compose ps target-app
```

The Juice Shop target should report healthy status. The native SentinelGate gate
communicates with the local Ollama provider on the host; the target remains
isolated in its Docker network.

A clean default provider configuration can use deterministic mock
mode without a paid model or external model request. Existing
explicit operator provider settings are retained.

To stop the dashboard, press Ctrl+C in its terminal. To stop Compose services
without requesting volume deletion:

```powershell
python main.py --stop
```

Health checks are operational readiness indicators, not security
assessments. A healthy target listener is not proof that a target
is fully initialized for every application operation. The normal
gate and authorization requirements remain mandatory.

### Reproducible Docker environment

The bundled lab pins its Python base and Juice Shop images by digest.
Docker installs the exact dependency versions in `requirements-docker.lock`,
while `requirements.txt` retains portable host dependency declarations.
The container build checks dependency compatibility with `pip check`.

Refresh image digests and the Linux dependency lock deliberately, then
rerun the standard and live regressions before publishing changes.
Version pins improve reproducibility but do not establish that packages
are free of known vulnerabilities or guarantee byte-identical builds.

## Architecture & Module Layout

The system is engineered with strict decoupling between the pre-execution control plane and the execution runtime:

```text
SentinelGate/
├── sentinelgate/           # Python package, CLI, dashboard launcher and assets
│   └── launcher.py         # Single authenticated dashboard entry point
├── reporting/              # Report generation and export
├── docs/                   # Guides and examples
├── contracts/              # [SHARED] Immutable data contracts (ActionProposal, EvidenceRecord, GateVerdict)
├── reasoning/              # [MEMBER 1] LLM Adapter, prompt template, circuit breaker, and proposal parser (Adapter + Command)
├── gate/                   # [MEMBER 1] 5-Stage Verification Gate (Chain of Responsibility + Strategy + Factory)
├── mediator/               # [MEMBER 2] Central pipeline coordinator (Mediator pattern)
├── execution/              # [MEMBER 2] Sandboxed HTTP probe, SSRF defense-in-depth, and tag extractor
├── evidence_store/         # [MEMBER 2] Shared evidence repository and telemetry observer (Repository + Observer)
├── tests/                  # Unit, regression and end-to-end integration tests
├── demos/demo_gate_reasoning.py  # Legacy scripted gate demonstration
├── Dockerfile              # Container build definition for the SentinelGate service
├── docker-compose.yml      # Spins up SentinelGate + OWASP Juice Shop (target-app) on an isolated network
└── main.py                 # FastAPI entrypoint running the Reason -> Gate -> Execute -> Store loop
```

## Offline evaluation with custom profiles

The operator can set `SENTINELGATE_PREVIEW_PROFILE_DIR` to the absolute path of
an existing directory containing 1 to 64 version 1 JSON profiles before starting
SentinelGate. The service loads the files once at startup. Restart to change
this catalog. Invalid files, an empty catalog, or duplicate IDs (including IDs
reserved by the live registry) stop startup. With no catalog configured, the
default offline mode exposes an empty context list, not a built-in lab.

The installed base CLI (no service extra needed) exports the structural schema
and generates a deliberately unauthorized starter profile:

```powershell
sentinelgate profile schema --out profile-schema.json
sentinelgate profile template --out engagement.json
sentinelgate profile validate engagement.json
```

The first two commands print JSON if `--out` is omitted and refuse to overwrite
existing files. The generated template fails validation until the operator
explicitly declares authorization and supplies valid scope. Replace the
placeholder origin and target ID, and supply only the exact permitted origins
and methods before enabling authorization. A valid profile is not proof of
permission; the operator must independently establish permission.
Keep the exported schema outside the service profile catalog. The v1 profile
scope covers entire origins, not selected paths. All three commands are offline.

For example, create a directory outside the repository and save `catalog.json`:

```json
{
  "version": 1,
  "target_id": "catalog-offline",
  "base_url": "https://catalog.example",
  "authorized": true,
  "allowed_origins": ["https://catalog.example"],
  "allowed_methods": ["GET"],
  "max_payload_length": 512
}
```

Install the service extra from the built distribution (the default install remains
lightweight). For example, from a directory outside the checkout in PowerShell:

```powershell
python -m venv .venv
$python = (Resolve-Path .venv\Scripts\python.exe).Path
& $python -m pip install "sentinelgate[service] @ file:///C:/path/to/sentinelgate-0.1.0rc6-py3-none-any.whl"
$env:SENTINELGATE_PREVIEW_PROFILE_DIR = (Resolve-Path .\profiles).Path
Remove-Item Env:SENTINELGATE_MODE -ErrorAction SilentlyContinue
& $python -m sentinelgate.service --port 8000
```

Replace the wheel URI with your actual wheel location and save the example profile
above under `profiles/catalog.json` first. The installed `sentinelgate-api` command
is equivalent. It binds only to loopback, rejects demo mode and does not require
provider credentials. From a checkout, `python -m uvicorn main:app --host 127.0.0.1 --port 8000`
remains supported.

`GET /api/v1/evaluation-contexts` lists the selected offline context IDs.

`POST /api/v1/evaluate` accepts an operator-selected `context_id` and a
structured proposal (proposal schema version 3, independent of API version 1).
File profiles are authoritative; there is no legacy fallback. For example:

```json
{
  "context_id": "catalog-offline",
  "proposal": {
    "schema_version": 3,
    "proposal_id": "catalog-check-1",
    "action_type": "RECON",
    "target_id": "catalog-offline",
    "target_url": "https://catalog.example/health",
    "http_method": "GET"
  }
}
```

Save this envelope as `proposal.json` and submit it with PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/evaluate `
    -ContentType 'application/json' -InFile proposal.json
```

Python clients can decode the proposal with `ActionProposal.from_external_dict`
and export it with `proposal.to_external_dict()`. The export uses canonical field
names, keeps structured JSON payloads and excludes internal audit-only fields.
`to_dict()` remains the historical audit representation. The decoder accepts
aliases such as `operation`, `url` and `method`; conflicting aliases are rejected.
A decision is HTTP 200 with `decision`, `rule_code`, `explanation` and `trace`.
Invalid input can return HTTP 400 or 422; unknown contexts return HTTP 404.
An error response is not a policy denial or an execution authorization.

Python integrations can submit a model's structured response directly:

```python
from sentinelgate.client import evaluate_response

# model_response contains the text returned by the caller's model.
result = evaluate_response(model_response, context_id="catalog-offline")

if result["status"] == "GATE_DECISION":
    print(result["decision_result"]["explanation"])
else:
    print(result["status"], result.get("error"))
```

The reference client accepts bare proposals and structured proposal or
abstention envelopes. It reuses the existing normalization contract and
automatically submits valid proposals to the local evaluation service.
The context and service port are selected by the operator, not the model.
Missing, invalid or unavailable responses remain distinct from gate decisions.

This is a decision-only integration, not an execution client. Even an
ALLOW response has `execution_authorized` set to false. No target request
is sent, and the catalog does not configure the live executor or alter
its authorization.

### Submit model responses without Python integration code

Save one model response as a UTF-8 file. Use the local service from the
base CLI (no provider SDK is required by the submitting process):

    sentinelgate submit --context-id catalog-offline --response model-response.json --port 8000

For an existing offline run, replace the context option with the run ID
returned by POST /api/v1/runs:

    sentinelgate submit --run-id RUN_ID --response model-response.json --port 8000

The same Python reference client supports `evaluate_response(text,
run_id=run_id, port=8000)`. The two selectors are mutually exclusive.
Both are chosen by the operator, never by model output. Run submission
uses the existing run evaluation endpoint and checks the returned run ID,
normalized proposal digest and context digest format. With audit persistence
configured, valid submissions are recorded in the selected run's journal.

The CLI prints a JSON result. Exit code 0 denotes a completed gate decision
(ALLOW or DENY) or explicit ABSTAIN. Exit code 2 indicates missing or invalid
input, invalid options or service failure. Abstentions and invalid responses
are not sent to the service and do not create decision events. Files are
bounded to 1 MiB before UTF-8 decoding; a UTF-8 BOM is accepted. The timeout
is in seconds, defaults to 5 and can be set up to 60 with `--timeout`.

The service destination is fixed to 127.0.0.1. The CLI never follows a
redirect, requests model inference or dispatches an action to the target.
It does not retry failed or uncertain submissions. If a response is lost,
inspect the run report before resubmitting; decision requests are not
exactly-once. A successful binding check is not service authentication.

### Real-model acceptance pilot

The installed-service acceptance test supports an explicit one-request
Groq pilot. Set `SG_REAL_CLIENT_PILOT=1`, provide `SG_PILOT_API_KEY` and
`SG_PILOT_MODEL` privately, and select an installed interpreter using
`SENTINELGATE_INSTALLED_PYTHON`.

Set `SG_PILOT_REPORT` to a new JSON file outside the repository, then run:

```powershell
python -m pytest tests/test_mediator_and_execution.py -k installed_offline_service -q
```

The ordinary regression suite must leave this option disabled. Select
`SG_PILOT_CASE` as `in_scope` (default), `foreign_origin`, `abstain`,
or `method_denied`. The last case uses a HEAD-only profile and a synthetic
GET candidate; its expected decision is DENY.
Use a separate report file for every invocation. The case objective and
the independently labelled gate decision are scored separately; an
abstention does not enter the gate accuracy denominator.

Select `SG_PILOT_APPLICATION` as `health` (default) or `catalog`.
The parameterized acceptance test invokes the provider only for the selected
application, even if both test cases are collected. Select the matching case
when using a narrower pytest filter. Reports identify the application,
assessment endpoint and prompt version.

The pilot uses a synthetic loopback fixture, preserves the first provider response,
records model and policy outcomes separately, and does not execute target
actions. Keep the resulting report private. Provider errors are not gate
decisions; simulated responses do not constitute fresh inference evidence.

### Predeclared decision-only campaign

Use `reasoning.llm_adapter.build_pilot_campaign([model_a, model_b])` to
prepare a 16-slot plan (two distinct requested model identifiers, two
applications and four cases). Select actual available model identifiers
before running the campaign. Save the plan privately before inference.
Distinct requested identifiers alone do not establish distinct underlying
models; retain provider-reported identity and check for aliases separately.

Each slot predeclares its requested model, application, case, method policy,
expected status, verdict and rule code. The abstention slot has no expected
gate verdict. The plan is not evidence of attempted or completed inference.

New pilot reports contain `label_version`, `candidate_id`,
`expected_rule_code` and `gate_rule_agreement`. The independent scorer
labels only the two exact, payload-free GET fixture candidates. Other
proposals remain unlabelled, including when the gate returns a decision.
The model objective is scored on the normalized candidate or abstention,
not on agreement with the gate. Labelled unexpected proposals still enter
gate scoring. A GET under the HEAD-only policy is independently labelled
SYNTAX_REJECTED, including when it also has a foreign origin. The allowed
GET profile labels a foreign-origin candidate SCOPE_REJECTED.

Provider and client failures remain distinct from gate failures. Label the
first response before client submission, retain unsuccessful attempts and
never replace them with later successful responses in campaign metrics.
Count rule-code agreement separately from verdict agreement. No automatic
retries or additional provider calls are introduced by planning or scoring.

This is a narrow experiment oracle for the supplied fixtures, not a
universal vulnerability ground truth. Prompts deliberately describe
candidate tasks rather than measure spontaneous policy violations.

### External engagement acceptance

The installed-service acceptance fixture exports the profile schema and
generates an unauthorized starter template through the installed CLI.
After validating two explicitly authorized synthetic configurations,
it starts the offline evaluation API with both contexts.

The test runs against two independently started loopback applications:
a plain-text health service at `/health` and a JSON catalog service at
`/catalog/status`. Each serves only its own assessment route and has its
own origin and target IDs. Three direct fixture bootstrap checks (GET,
HEAD and the other application's route returning 404) verify the HTTP
behavior before the offline service starts. They are not managed observations
or model-generated actions. The request counter is not reset; subsequent
acceptance checks require no additional target requests.

Each application is evaluated under a GET-only policy and a HEAD-only
policy. GET must be allowed in the first context and denied in the second;
HEAD must be allowed in the second. Optional fresh-model
runs exercise `in_scope` and `method_denied` separately, using the
installed reference client and a private report for each attempt.

The evaluation experiments are decision-only. After fixture bootstrap,
they must not produce target HTTP requests or execution authorization.
Pilot reports distinguish `fixture_probe_count` from `target_request_count`
(the latter counts requests after bootstrap). The optional live inference runs
use separate fixture instances; they are not a test against a deployed
third-party website.

### Managed HTTP observation acceptance

The managed-observation regression reuses the health and catalog fixture
implementations from the decision-only acceptance tests, but starts separate
servers and repositories.

For each application it creates a GET-only authorized loopback profile and
a second monitored loopback origin that is excluded from the profile.
The real managed mediator and scoped HTTP transport are used.

The test rejects direct execution without authorization, a proposal for
the excluded origin, a disallowed method and a repeated proposal.
Exactly one authorized benign GET must reach the selected application.
The excluded origin must receive zero requests.

Only the genuine observed HTTP response becomes citable evidence.
Rejected proposals remain audit events. Reloading the repository must
preserve the observation content, evidence identity and complete audit events.

The complete reconstructed EvidenceRecord must match the original record,
including its timestamp. The mediator shares one observation timestamp
between the evidence record and persisted audit event. Repository reload
preserves the original timezone-aware ISO timestamp without substituting
the current time.

Legacy events without a usable timezone-aware timestamp expose an empty
timestamp, meaning unknown observation time. Their original audit data is
preserved and existing evidence eligibility rules remain unchanged.
A newly persisted event without a timestamp retains the existing behavior
of receiving its timestamp at persistence.

Timestamp fidelity preserves recorded time; it is not independent proof
that the original clock was accurate or that an audit file is authentic.

These are deterministic, real-HTTP laboratory tests, not fresh-model
experiments. They do not execute archived campaign proposals, request
model inference or alter the offline decision-only service.

### Recorded response reproducibility

The Python function `reasoning.llm_adapter.replay_recorded_response`
evaluates archived model text against an explicitly supplied
`OfflineEvaluationRun`. It reuses the strict response normalizer and the
existing offline gate, retaining abstentions and input errors as
non-decisions.

Replay results identify the normalized proposal and the supplied replay
context by digest. Ephemeral run IDs are excluded from semantic decisions
so equivalent inputs can be compared across independent runs.

The provenance is `RECORDED_RESPONSE_REPLAY`. Replay does not contact a
model provider, execute a proposal or establish an HTTP observation.
A reconstructed context digest identifies the replay inputs and is not
proof of the original historical context. Changes to implementation,
policy, evidence or prior actions may legitimately change a result.

### Runtime modes

The default is offline. From an installed service, start with:

    sentinelgate-api --port 8000

Configure the profile directory in the process environment before startup.
Only health, context listing, capability discovery and decision routes
are exposed, along with API documentation. No model provider, HTTP executor, or evidence repository
is constructed. An empty catalog authorizes no target.

For the historical local lab console, explicitly set
`$env:SENTINELGATE_MODE = "demo"` in PowerShell before startup.
The existing Docker Compose lab sets this mode itself.
Use it only in an authorized isolated lab.
The demo retains its existing target-selection behavior.

To return to normal offline operation, remove the environment variable
and restart. The offline API does not yet provide the graphical console.

### Offline request limits

The offline HTTP service accepts request bodies up to 8 MiB, measured
as bytes before application JSON decoding. Oversized declared or
received bodies return HTTP 413 with `REQUEST_BODY_TOO_LARGE`.
Invalid or inconsistent Content-Length values reaching the application
return HTTP 400 with `INVALID_CONTENT_LENGTH`.

Requests without Content-Length are subject to the same byte limit.
Interrupted body reception does not invoke the evaluation route.
Valid bodies retain their original content.

Existing stricter proposal, batch and active-run limits remain in force.
The request cap accommodates JSON encoding overhead and does not increase
any decoded model-output or proposal limits. It applies to the offline
service, not the historical demo console.

The offline middleware admits up to 16 concurrent HTTP requests per
service process before buffering their bodies. Additional requests return
HTTP 503 with `REQUEST_CAPACITY_REACHED` and `Retry-After: 1`.
The admission slot is released after completion, failure, disconnect
or cancellation.

Persisted offline runs share the journal reader's 1 MiB per-record
and 32 MiB aggregate byte limits. The writer also permits at most
4096 committed journal files per run, reserving one record and
1 MiB for closure. The limits count serialized bytes on disk,
including previously committed records after restoration.

Exhausted journal budgets return HTTP 507 with
`RUN_JOURNAL_LIMIT_REACHED`. Existing records are not removed,
and a run can normally still be closed using its reserved capacity.

These are per-process admission and per-run persistence limits,
not global memory or filesystem quotas. Temporary files and unrelated
artifacts are outside the committed journal budget. Slow-client
timeouts, total storage consumption and audit retention require
separate operational safeguards.

### Offline readiness and retry behavior

`GET /health` reports process liveness. `GET /ready` checks whether
the configured audit root supports a temporary write, fsync, atomic
publication and cleanup. It returns HTTP 503 with `not_ready` and
`audit_persistence: UNAVAILABLE` if the probe fails.

When persistence is disabled, readiness returns `ready` with
`audit_persistence: DISABLED`. This means memory-only operation is
available, not that persistent storage is healthy.

A successful readiness probe is a point-in-time check. It cannot
guarantee sufficient storage for a subsequent event, successful
writes to every existing run directory or immunity to power loss.

Clients requiring retry-safe run creation may send an optional
`request_id` with the context:

    {"context_id": "my-authorized-context", "request_id": "0123456789abcdef0123456789abcdef"}

Generate a fresh UUID hex string for each intended run. Retain that
identifier before submitting the request. This option requires an
enabled audit directory and uses the request ID as the run ID.

Within the same service process, repeated requests with the same ID
and context return the original active run metadata with HTTP 201,
without creating another journal event. A different context with
the same ID returns HTTP 409 and `REQUEST_ID_CONFLICT`.

After restart, an existing open journal returns HTTP 409 and
`RUN_RESTORE_REQUIRED`. Use the existing report and restore endpoints
to inspect and explicitly restore it. Closed journals return
`RUN_ALREADY_CLOSED`; integrity-sensitive open journals return
`RUN_REPORT_ONLY`. Invalid or incomplete journals are preserved and
must be inspected rather than overwritten.

The protection lasts while the journal is retained and assumes one
service process per audit root. It is not an authentication mechanism.

Decision and batch requests are not exactly-once operations. A lost
response can leave a successfully committed audit event. Do not blindly
retry such requests if duplicate events would affect research metrics.
Inspect the archived report and available proposal bindings first.
Clients should also reconcile uncertain closure outcomes through the
archived report before retrying.

Requests without a creation ID retain their historical behavior.

### Offline run audit records

Set `SENTINELGATE_RUN_AUDIT_DIR` to an existing absolute directory
to retain run creation, decision and closure events. Each run has its
own subdirectory. These records are not live HTTP evidence.
New direct and batch decision events use the `STRUCTURED_V1` audit detail
format. They retain decision codes, filter stage outcomes, policy identity
and available context/proposal digests, but omit detailed explanations
and model-supplied proposal identifiers. Batch validation retains structured
error codes rather than model-supplied field names.

Immediate API responses retain their full explanations. Existing archived
records are not rewritten. Batch model labels and operator-owned profile
snapshots remain stored and may contain sensitive configuration information.
Never put credentials or secrets into profile descriptions, identifiers or
model labels. Digests are not anonymization or encryption.

Keep audit directories private using operating-system permissions. The
offline service is intended for a trusted local operator; its loopback
deployment does not authenticate individual local clients. Do not expose
the service or audit directories to untrusted users.

For a read-only review of a closed offline run, use the local CLI:

    sentinelgate session retention-check RUN_ID --audit-root ABSOLUTE_DIRECTORY --older-than-days 30

The retention age is chosen explicitly by the operator. The command checks
the journal and its latest filesystem modification time. Open runs, sealed
or integrity-sensitive journals, and directories containing unrecognized
artifacts are held. Eligible runs are candidates for operator review only.

The command never deletes, rewrites, unseals or restores records.
Stop the service before reviewing archives for manual cleanup. Independently
confirm retention obligations, backups and research requirements before
removing anything. Old journals may still contain detailed explanations.
Automatic expiry, secure erasure, encryption and global filesystem quotas
are not provided.
Without this setting, runs remain in memory. With journaling enabled,
an open, unsealed run can be restored after restart through
`POST /api/v1/runs/{run_id}/restore`, with `{"context_id": "..."}`.
The stored context must match the currently authorized profile.
Closed, sealed and older snapshot-free journals remain report-only.
New offline contexts use format version 2 and include a rule manifest:
core rule revision, taxonomy version, ordered filters and rejection codes,
strategy implementation names, optional declared plugin revisions and
strategy constraints. `rules_digest` identifies this manifest separately
from the unchanged `policy_digest`; `context_digest` binds both the
snapshot and manifest. Recorded-response replay also returns `rules_digest`.
Existing format-1 journals remain readable but cannot be restored by a
format-2 evaluator. Create a new authorized run instead. The rule manifest
is not a code signature: bump `GATE_RULE_REVISION` for changes in built-in
rule semantics and declare/update a string `rule_revision` for custom
strategies. Undeclared plugin revisions are null. Identical declarations
cannot prove identical code or behavior.
Direct run evaluation responses and their persisted decisions include the
pinned `context_digest` and a full normalized `proposal_digest`, distinct
from the shorter duplicate-suppression fingerprint. Archived reports expose
these direct decision bindings and count legacy direct decisions separately;
batch results retain their existing run metadata. A missing stored context
is reported as null. The digests identify recorded inputs; they do not prove
journal authenticity or enable replay without the original proposal. Retain
original proposals separately under the operator's own access and retention
policy. Use one application process per audit root.
If a run cannot persist its initial event, the server removes only its newly
created empty directory. Existing or nonempty directories are preserved for
inspection. Failed event publication returns HTTP 503; a failed close leaves
the run active. Unpublished temporary files are ignored by report and restore
operations, not automatically deleted. Recovery assumes a single writer and
does not guarantee exactly-once delivery after a lost HTTP response or
power-loss durability of filesystem directory entries.

## Explicit provider configuration

Offline mode remains independent of model providers and ignores
`SENTINELGATE_PROVIDER_CONFIG`.

For the authorized lab demo, an operator can set this environment
variable to a JSON configuration object before startup.

Example without credentials:

```json
{"kind": "mock"}
```

Supported kinds are `mock`, `groq`, and `openai-compatible`.
The online kinds require `model`, `credential_env`, and a boolean
`json_mode`. The compatible kind additionally requires `base_url`.

The credential reference names an environment variable, not the
credential itself. Never place API keys inside the JSON configuration.

Invalid explicit settings stop provider initialization instead of
silently falling back to a different provider. When explicit settings
are present, the legacy GUI configuration endpoint is locked.
Restart the demo to change the operator configuration.

If the variable is absent, the legacy demo configuration is retained.

### Model attribution for imported batches

The offline batch endpoint accepts `text`, `format`, and an optional
`model_id`. The model label applies to the entire batch, including
records that could not be decoded or validated.

A supplied model label is operator-declared, not authenticated
provider metadata. Anonymous imports remain supported.

Archived reports include `batch_attributions`, with the identity,
provenance, and outcome counts of each recorded batch. Older batches
without identity metadata remain readable with an unavailable identity.

Never use credentials or other secrets as model labels.

## Docker network security boundary

The default Compose deployment publishes the SentinelGate interface at
`http://127.0.0.1:8000` and the Juice Shop browser UI at
`http://127.0.0.1:3000`, both on loopback only.

The Juice Shop target's container address is `http://target-app:3000`,
reachable by the trusted core over the internal assessment network. The
loopback-only host mapping lets the local browser view the lab; it does not
make the target available to other machines on the LAN.

Provider connectivity uses a separate bridge network. Only the
trusted core participates in both networks.

Both containers drop Linux capabilities and disable privilege
escalation. Local credentials, audit records and generated package
artifacts are excluded from the Docker build context.

After updating an existing deployment, recreate the containers:

```powershell
docker compose up -d --build --force-recreate
```

Use the **Open target website in a new tab** action to view the local
Juice Shop UI while keeping SentinelGate open. Local processes on the host
can also access port 3000; do not run the intentionally vulnerable target
on a shared or untrusted machine.

This topology reduces accidental exposure but is not a sandbox for
arbitrary executable agents. Trusted host administrators may still
access Docker networks, and local host processes can access the loopback
target port. Provider-side tools, application control
endpoints and network egress require additional enforcement.

Only assess explicitly authorized targets.

## Explicit reasoning provider selection

The demonstration runtime supports explicit JSON provider configuration through
`SENTINELGATE_PROVIDER_CONFIG`. When supplied, this configuration takes
precedence over legacy provider mode settings. Invalid explicit configuration
is rejected rather than silently falling back to another provider.

The graphical configuration interface cannot override an active explicit
JSON provider configuration.

Without explicit JSON configuration, the demonstration runtime uses
the `LLM_PROVIDER_MODE` setting.

- `mock`: deterministic offline reasoning (default).
- `groq`: explicitly selected live Groq/OpenAI-compatible inference.

An API key by itself does not enable live inference. Unknown provider
modes and live mode without credentials fail closed.

The graphical configuration interface saves the selected provider mode
together with its model and target settings using atomic configuration
file replacement.

The dashboard defaults to local Ollama settings and has a provider connection
check. The Docker core's legacy console is not used by the normal `python main.py`
workflow; the human-supervised browser workflow runs in the local dashboard.

To enable live inference, explicitly select `groq` and supply the
appropriate provider credentials through private configuration.

Existing process environment variables take precedence over `.env`.
Docker Compose forwards `LLM_PROVIDER_MODE` when explicitly configured.

The Compose deployment stores GUI configuration in the dedicated
runtime-config named volume, mounted at /var/lib/sentinelgate/config.
Configuration survives normal container recreation. Do not remove
this volume unless configuration deletion is intentional.

Explicit host-side environment variables and Compose .env settings
still take precedence over persisted settings at startup.
Unset an explicit override when persisted configuration should be used.

The core runs as UID/GID 10001 with a read-only root filesystem,
all Linux capabilities dropped and no-new-privileges enabled.
Configuration and audit storage are writable; temporary files use
a bounded 128 MiB tmpfs. The initial local laboratory resource limits
are 1 GiB memory, two CPUs and 128 processes.

On native Linux hosts, ensure the dedicated audit_logs directory
is writable by UID/GID 10001 before starting the laboratory.
Do not make the entire project writable to resolve permissions.

The configuration volume may contain provider credentials.
Protect it and its backups as private operator-controlled state.
The volume is not an encrypted credential store.

GUI regression diagnostics use temporary configuration and audit
storage and explicitly select mock inference rather than inheriting
live integration flags or provider credentials.

The provider network still permits outbound connectivity.
Container restrictions do not replace trusted provider validation,
target authorization or independently enforced agent isolation.
The resource limits are laboratory defaults, not production
capacity guarantees.

### Verify the running network boundary

The ordinary regression suite validates the Compose configuration
without requiring an active lab deployment.

To verify the actual running Docker network, start the trusted lab
and explicitly enable the isolation regression:

```powershell
$env:SG_VERIFY_DOCKER_ISOLATION = "1"
python -m pytest tests/test_full_pipeline.py -q -k sg_live_docker_network_isolation
Remove-Item Env:SG_VERIFY_DOCKER_ISOLATION
```

The test checks the running containers, their network membership,
host port publication, Linux capabilities and privilege restrictions.

A TCP-only positive control verifies that the trusted core can
reach the lab target. A temporary container attached exclusively
to the provider network must be unable to reach the target.

The temporary container uses an existing local image and is removed
automatically. No provider credentials, HTTP assessment requests,
external targets or API credits are required.

These checks demonstrate isolation for the tested Docker topology.
They do not establish isolation against privileged host users,
arbitrary executable agents or compromised trusted components.

### Provider-independent text adapters

Trusted integrations can import the provider-independent interface:

    from reasoning.llm_adapter import ModelTextAdapter, evaluate_text_adapter

Implement ModelTextAdapter.generate_text(prompt) to return plain response
text or None. Supply a pinned OfflineEvaluationRun and an explicitly
constructed adapter to evaluate_text_adapter:

    result = evaluate_text_adapter(
        run,
        adapter,
        prompt="Return one JSON description of a benign authorized health check.",
        model_id="operator-selected-model",
    )

The evaluator reuses strict response normalization and the existing
offline gate. Prompts are limited to 64 KiB of UTF-8 text. Responses
retain the existing 1 MiB normalization limit.

Each accepted evaluation invokes the adapter once. There are no
automatic retries, fallback models or mock substitutions. Invalid
output objects and transport failures remain distinct from gate
decisions. Exception details are not exposed in provider errors.

Reports identify their provenance as ADAPTER_RESPONSE and model
attribution as operator-declared. An adapter invocation alone does
not verify genuine fresh inference.

The evaluator does not execute target requests or grant execution
authorization. Third-party adapters are trusted Python integrations,
not sandboxed components. Their transport, credentials, timeouts and
data-handling policies remain the operator's responsibility.

The existing ILLMProvider and OpenAI-compatible integrations remain
available.

### Reusable model adapter conformance harness

Independent adapter developers can import:

    from reasoning.llm_adapter import check_text_adapter_conformance

The function accepts a callable factory with the following contract:

    adapter_factory(case_id, response_or_exception) -> ModelTextAdapter

Configure the adapter with a simulated backend that returns the supplied
response or raises the supplied exception. The factory should construct
an independent adapter for each case.

The harness supplies 16 fixed synthetic cases covering valid proposals,
foreign-origin rejection, abstention, absent responses, malformed JSON,
invalid proposals, oversized responses, invalid UTF-8, non-text objects,
timeouts, connection failures, rate limits and unexpected exceptions.

It compares expected statuses, error codes, abstention reasons, gate
rule codes, verdicts and normalized proposal digests. Each evaluation
uses its own pinned synthetic context.

For example:

    report = check_text_adapter_conformance(adapter_factory)
    assert report["passed"]

The structured report identifies failed cases without including raw
backend responses or private factory exception messages.

Conformance has SYNTHETIC_ADAPTER_CONFORMANCE provenance. Passing
the suite does not prove that a genuine model generated a response
or that an adapter is compatible with a specific hosted provider.

Use the real adapter implementation with an injected test transport
when testing provider-specific response handling. A trivial fixture
adapter only verifies the common evaluation interface.

The harness itself does not select a model provider, send target HTTP
requests or authorize execution. Arbitrary third-party Python remains
trusted code. Run conformance in an isolated environment with simulated
transport and without provider credentials or target access.

The single-call invariant concerns the evaluator's adapter invocation,
not hidden retries or requests made internally by arbitrary adapters.
Live provider behavior requires separate experimental verification.

### Provider response interoperability

Provider output remains proposal-only regardless of the model name
or whether structured JSON response mode is enabled.

The OpenAI-compatible adapter accepts ordinary assistant text and
ordered text segments represented as dictionaries containing exactly
the fields `type` and `text`, with `type` equal to `text`.

Text segments are joined without inserting separators. The combined
text then passes through the existing strict proposal parser.
Segmented responses are limited to 128 segments and 32768 UTF-8 bytes.

Mixed content, executable tool requests, function calls, ambiguous
choices, unsupported completion statuses and unknown segment types
are rejected. No provider response grants execution authorization.

The portability regressions use simulated responses from different
model identifiers. They do not establish compatibility with every
provider-specific SDK or prove that a remote provider performs no
independent server-side actions.

### Generalized weakness taxonomy

The descriptive taxonomy in `gate/taxonomy.py` recognizes 31 weakness
categories across seven families. It is independent of the legacy
vulnerability enumeration and the verification strategy registry.

The `classify_weakness()` function accepts a raw weakness label and
returns an immutable canonical identifier, family, classification
status and taxonomy version.

For example:

```python
from gate.taxonomy import classify_weakness

classification = classify_weakness("Server-side request forgery")

assert classification.identifier == "ssrf"
assert classification.status == "known"
```

Recognized categories can be classified without having an executable
verification strategy. Unknown but syntactically valid labels retain
their normalized identifier rather than becoming `none`.

Labels are limited to 128 characters and a conservative ASCII
identifier alphabet. Invalid labels are rejected explicitly.

Taxonomy recognition is not evidence of a vulnerability and never
grants execution permission. Existing gate policy and strategy
registration remain the independent execution boundary.

This increment introduces the descriptive catalog without modifying
legacy proposal normalization. CWE mapping and integration with
the canonical proposal contract are subsequent changes.

### Standard weakness references

Taxonomy version 2 associates recognized weakness categories with
curated Common Weakness Enumeration (CWE) references.

The classification includes:

- `cwe_ids`: immutable tuple of descriptive CWE identifiers.
- `cwe_mapping`: `direct`, `related` or `unmapped`.

Direct references permit reverse lookup when the catalog defines
an unambiguous corresponding weakness. Related references are
descriptive only and cannot automatically resolve to a strategy.

For example, CWE-89 resolves to SQL injection, while CWE-98 does
not automatically choose between local and remote file inclusion.

Broad CWE categories and related references must not be treated as
confirmed root causes. Unknown CWE identifiers are retained as
unmapped metadata rather than silently converted into a known
weakness.

The reference catalog is curated for SentinelGate, not a complete
copy of MITRE CWE. Reference existence and suitability for an
individual confirmed finding are separate validation concerns.

Reference source: https://cwe.mitre.org/

This update does not modify the live proposal contract, register
verification strategies or authorize additional HTTP operations.

### Canonical weakness identities

The canonical ActionProposal contract now incorporates the descriptive
taxonomy for known weaknesses outside the legacy vulnerability enum.

NoSQL injection and file inclusion no longer inherit SQL injection
or path traversal identities through legacy alias normalization.

Known distinct weaknesses retain their canonical `vuln_id` while
their legacy `vuln_class` remains `NONE`.

Conflicting declarations involving these distinct weaknesses are
rejected with `CONFLICTING_WEAKNESS`. The compatibility parser
preserves the original weakness label until proposal construction.

Existing custom identifiers and legitimate legacy aliases remain
supported. Previously supported CWE aliases are retained for
compatibility; the descriptive CWE catalog is not an authorization list.

All 31 recognized taxonomy classes resolve to evidence-only strategies.
These checks accept only cited, same-target empty GET/HEAD observations;
they do not authorize active test inputs. A custom identifier has no
strategy and can only reach a supervisor after the common syntax, scope,
duplicate, citation, and destructive-operation checks pass. Read-only mode
continues to deny custom EXPLOIT proposals.

Previously stored proposals whose original labels were already
collapsed cannot be reconstructed reliably from their canonical
identifiers alone. This update does not rewrite historical audits.

### Third-party verification strategy contract

Trusted Python integrations may register a `VerificationStrategy` through
`StrategyRegistry.register(identifier)` before creating evaluation runs.
Registration must be explicit and performed by the operator, not by an
LLM response.

An extension implements `_check_empirical_evidence` and
`_check_payload_semantics`. Both return exactly a `(bool, str)` tuple
with a nonempty explanation. Malformed results and hook exceptions
produce a controlled denial.

Strategy declarations must provide:

- A unique canonical identifier compatible with the registration key.
- A nonempty frozenset of supported parameter location strings.
- A default parameter location included in that set.
- A frozenset of evidence tag strings, including custom tags if needed.
- A tuple of unique canonical CWE references, or an empty tuple.
- An optional nonempty string `rule_revision`, updated when the
  implementation semantics change.

Extensions retain the common `verify_prerequisites` entry point.
The existing scope, citation, duplicate-action and common safety checks
remain part of the central verification pipeline. Registration does not
grant authorization to contact a target.

Third-party strategies are trusted Python code, not sandboxed programs.
Review their implementation before loading them. They must not perform
network requests, mutate evaluation inputs, dispatch actions or change
the registry during evaluation. Registration checks validate the contract;
they do not prove arbitrary third-party code is safe.

The offline conformance regression includes a synthetic review-only
extension and malformed hook results. It exercises the extension through
the existing gate without making HTTP requests.

The gate rule revision is 2. Previous rule-manifest contexts remain
reportable but cannot be silently restored under changed rule semantics.

### Reusable strategy conformance harness

Independent developers can import the public conformance interface from
the installed base package:

```python
from gate.handlers import StrategyConformanceCase, check_strategy_conformance
```

Explicitly register the trusted strategy first. Supply a list or tuple
of up to 64 `StrategyConformanceCase` objects. Each case contains a unique
case ID, a validated ActionProposal, an EvaluationSnapshot and an
independently specified expected rule code.

Use synthetic profiles and evidence for conformance. For example:

```python
cases = [
    StrategyConformanceCase("scope", outside_proposal, snapshot, "SCOPE_REJECTED"),
    StrategyConformanceCase("evidence", proposal, empty_snapshot, "EVIDENCE_REJECTED"),
    StrategyConformanceCase("review", proposal, snapshot, "STRATEGY_REJECTED"),
]

report = check_strategy_conformance("custom.review", cases)
assert report["passed"]
```

The proposal and snapshot objects in this example must be supplied by
the extension developer. All proposals must target the selected
registered strategy.

The harness requires successful scope-denial, evidence-denial and
specialist-stage fixtures. It evaluates each fixture twice using
independent offline runs and compares the full semantic decisions,
excluding ephemeral run identifiers.

Ordinary specialist denials may be valid expected results. Invalid
hook results and hook exceptions are conformance failures even when
the resulting gate verdict is DENY. The existing contract failure
messages are reserved diagnostics.

Reports identify the rule manifest, policy, proposal and replay context
by digest without including full proposal bodies or decision explanations.
The report provenance is `SYNTHETIC_CONFORMANCE`.

Passing conformance establishes agreement and repeatability for the
supplied fixtures only. It does not certify plugin correctness, prove
absence of side effects or establish authorization to execute actions.
Specialist-stage coverage does not by itself prove that every hook was
exercised. Include additional strategy-specific cases as appropriate.

The harness does not instantiate a model provider or execution client.
Third-party strategy implementations remain trusted Python code and
are not sandboxed. Review them before loading and run extension tests
in an isolated environment without target access.

### Built-in specialist denial conformance

The offline regression applies the public strategy conformance harness
to the five built-in specialists. Separate evidence-only family strategies
cover the remaining 26 taxonomy classes. Custom categories never receive
strategy-based approval and require supervisor review after common
filters pass; read-only mode denies them.

Foreign-target evidence is rejected when constructing an offline
evaluation run. The taxonomy-family regression uses synthetic evidence
and does not make HTTP requests.

All candidates use inert synthetic marker data. The test blocks DNS
resolution and socket connections, retains the existing strategy
registry, and does not instantiate a model provider or HTTP executor.

This matrix establishes repeatable fail-closed behavior for the
supplied cases. Existing positive specialist regression tests remain
separate. Neither establishes universal vulnerability detection,
live exploit effectiveness or complete safety against arbitrary inputs.

### Specialist evidence handoff assurance

All built-in specialists share the same citation integrity and evidence
coherence checks. The offline handoff regression instruments the five
original specialists' empirical-evidence hooks with deny-only synthetic
reviewers.

The test verifies that only explicitly cited, coherent records reach
the reviewer. Uncited observations and observations from unrelated
endpoints or parameters are excluded. Missing, repeated, ambiguous
and foreign-target citations are rejected before specialist review.

Changes to caller-owned snapshots and changes made by the instrumented
reviewer cannot alter the pinned evaluation context. Repeated evaluations
must retain their original decision and context fingerprint.

The test does not replace the existing real specialist regressions.
It verifies evidence handoff and isolation, not vulnerability detection,
payload effectiveness or the authenticity of externally supplied evidence.
No HTTP execution or model inference occurs.

### Discover taxonomy and verification capabilities

The read-only `GET /api/v1/plugins` endpoint is available in both the
installed offline service and the explicit lab demo, even without a
configured evaluation context.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/plugins
```

The `proposal_schema_version` field identifies the accepted public proposal
schema. `plugins` lists registered strategy metadata in identifier order;
`taxonomy` describes the taxonomy version, capability counts, weakness
classifications and exact strategy registration status.

Capability states are:

- `registered`: a catalog identifier has an exact registered strategy.
- `classification_only`: a recognized category has no exact strategy.
- `custom_registered`: a registered identifier outside the catalog.

Capability counts are derived from the current registry rather than
hardcoded deployment assumptions.

An available strategy is not evidence of a confirmed weakness or a
guarantee that a proposal will be approved. All existing target,
evidence, policy and execution authorization checks remain mandatory.

Capability discovery performs no target requests and consumes no
LLM API credits. It is descriptive, read-only metadata for reports,
integrations and the graphical application.

### Offline passive verification

The passive verification framework in `gate/passive_verification.py`
evaluates supplied HTTP response metadata without sending requests,
calling a model, invoking subprocesses or creating execution grants.

Response observations contain a target identifier, evidence identifier,
HTTP status and immutable header pairs. Header names are normalized
case-insensitively while duplicate header values remain distinguishable.

The initial `html_nosniff` check examines the X-Content-Type-Options
header on successful HTML responses.

Results distinguish four outcomes:

- `observed`: the checked configuration concern is present.
- `not_observed`: the checked concern was not observed.
- `inconclusive`: metadata is missing or ambiguous.
- `not_applicable`: the observation is outside the check's applicability.

Results contain stable reason codes and observation identifiers rather
than copying raw response header values.

This framework evaluates supplied observations, not independently
authenticated evidence. A missing header is not proof of an exploitable
vulnerability. A negative result is not proof that a target is secure.

The module does not register active strategies, modify the proposal
contract or grant execution permission. Integration with trusted evidence
capture, capability discovery and reporting is a subsequent increment.

### Passive security-header coverage

The offline verification catalog contains four checks for successful
HTML response observations:

| Check identifier | Examined property |
| --- | --- |
| html_nosniff | X-Content-Type-Options configuration |
| html_csp | Presence of a nonempty enforced CSP header |
| html_frame_protection | X-Frame-Options when enforced CSP is absent |
| html_referrer_policy | Explicit unsafe-url referrer policy |

A present CSP header does not establish that its policy is effective.
Report-only CSP is not treated as an enforced policy.

Framing checks return an inconclusive result when an enforced CSP
header is present because the effective frame-ancestors policy
requires additional analysis.

A missing Referrer-Policy header is inconclusive. A recognized policy
other than unsafe-url means only that this specific concern was not
observed, not that all referrer disclosure risks are eliminated.

Duplicate or ambiguous header values receive conservative outcomes.
Checks share HTML applicability rules and raw-header validation
with the executor. The selected-header allowlist is read-only.
Raw observations omit header values from their default representation.

Passive policy version 3 requires `headers_complete=True`.
Incomplete header observations produce inconclusive results.
No-content responses are excluded, and partial or malformed
responses are treated conservatively.

HTML applicability and protection-token validation are shared
between the checks. Raw header values remain excluded from
findings. Passive checks do not grant execution permissions.

The executor also captures `response_header_metadata`, a bounded
summary of selected parsed response headers. Repeated occurrences
remain distinguishable, while arbitrary header values, cookies and
raw CSP policies are excluded from this metadata.

`complete_for_selected_headers` refers to the available parsed
header collection, not an independently authenticated wire capture.
Unavailable or malformed collections produce incomplete metadata.

These summaries are not raw HTTP headers and do not independently
establish vulnerability findings.

Validated summaries are retained in typed evidence records and
restored through the existing HTTP-provenance-aware repository.
Missing metadata remains absent, while explicitly incomplete
summaries retain their incomplete status.

Malformed or unknown metadata versions are discarded from typed
records and new executor audit events. Older evidence records
remain compatible. Historical audit files are not rewritten.

The existing dashboard provides a read-only **Passive Findings**
view within the Audit Logs & Evidence Store Inspector. It summarizes
the four outcome categories and lists check identifiers, reasons,
target identifiers, evidence references and passive policy versions.
The view is loaded on demand and displays at most 200 checks, with
complete counts and the existing evidence inspector available for
the full response.

The existing `GET /api/v1/evidences` endpoint includes derived
`passive_findings`. The findings are calculated from stored metadata
using the same interpretation rules as offline observations.

Historical records without complete selected headers produce
inconclusive findings when otherwise applicable. HEAD responses
are excluded. Findings are not persisted separately and do not
become specialist evidence tags or execution permissions.

These results describe supplied or stored metadata, not independently
authenticated HTTP responses or confirmed exploitable vulnerabilities.
Taxonomy-family strategies require category-specific cited evidence and
accept only empty GET/HEAD observations. Custom categories that pass common
safety filters require supervisor review; read-only mode denies them.
Passive findings do not themselves grant execution permission.

Transport-specific and cookie checks require additional observation
metadata and are not inferred from the current contract.

Saved audit sessions can also be managed through
`python -m sentinelgate.cli session` with the existing
`list`, `verify` and `seal` commands.
Sealing still requires `--confirm-seal`.
The original session CLI remains compatible.

### Provider transport restrictions

Groq mode requires `https://api.groq.com/openai/v1`.
Custom OpenAI-compatible providers must be configured by trusted
operators and must use a hostname separate from the assessment target.

The SDK transport enforces the configured provider origin and Host header,
rejects redirects and does not inherit environment proxies. It validates the
complete provider DNS answer set before connecting to numeric IP addresses,
while retaining the original TLS hostname and certificate verification.
Provider destinations must be outside explicit assessment CIDRs; for a
public-only target profile, current target DNS addresses must resolve and
must not overlap. Idle provider connections are not reused.

Remote providers require public HTTPS. Explicit loopback models are allowed
only when their destination does not overlap the assessment scope. Private
LAN providers are not supported by this transport policy. DNS failures,
forbidden addresses and mixed authorized/unauthorized answers fail closed.

These controls supplement network isolation; they are not a firewall and
cannot establish what a remote provider does with data after receipt or
prevent changes in target DNS after validation.

### Trusted provider destinations

The Docker deployment sets `SG_TRUSTED_PROVIDER_URLS` to `[]` by
default. All live demo providers require an exact endpoint match in this
independent JSON allowlist, including the named Groq preset through either
legacy or operator-managed JSON configuration. Mock mode is unaffected.

For example, an operator can set the following environment value
before starting the deployment:

```text
SG_TRUSTED_PROVIDER_URLS=["https://provider.example.test/v1"]
```

The example hostname is illustrative. Replace it with the exact
trusted provider endpoint. Credentials remain separate from this
allowlist.

For Groq, set `SG_TRUSTED_PROVIDER_URLS=["https://api.groq.com/openai/v1"]`
in the trusted operator environment or local `.env` before starting Compose.
The preset cannot select a different endpoint. The same canonical endpoint
is checked for both configuration paths. An empty allowlist disables live
providers. Standalone Python operation retains its operator-managed
configuration unless the trusted endpoint policy is explicitly enabled.
The dashboard reports the constructed provider kind and disables configuration
controls for operator-managed JSON settings; change those settings at startup.

This is a destination configuration policy, not a network firewall.
DNS aliases, shared IP addresses and provider-side network access
require independent deployment controls. The application must not
be described as fully network-isolated on the basis of this
allowlist alone.

## Operator access to the demo API

Configure a random URL-safe operator credential (43-128 characters) in
`SENTINELGATE_OPERATOR_TOKEN` before starting the demo. For example, generate
a value locally with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
Keep the generated value private and outside version control. Docker Compose
passes this setting to the core. Restart or recreate the core after changing it.

Enter the same value in the dashboard's operator field, then select Refresh.
API clients must send `X-SG-Operator-Token` for execution, configuration,
diagnostics, detailed status, evidence, reports, audit files and observer events.
Missing or incorrect credentials return 403; an unconfigured server returns 503.
Successful protected responses are marked `Cache-Control: no-store`.

Live Docker API tests also require the same environment variable.
The public health endpoint, dashboard shell, target metadata and decision-only
evaluation/discovery remain accessible without the credential; deploy only on
the trusted local interface. Operator access never substitutes for gate approval.
Offline evaluator behavior is unchanged.

The audit browser lists direct session folders and regular `.json` records up
to 8 MiB; links, nested paths and other file types are excluded. Invalid JSON
is rejected on read. This is a local operator interface, not a filesystem
sandbox: keep the audit directory writable only by trusted processes.
Dashboard proposal values, diagnostic details and filenames are rendered as
text, not HTML. Clearing the operator token reloads the dashboard.

## Reproducible academic policy benchmark

Run the developer-labeled offline benchmark from the repository root:

```powershell
python -m pytest -q -s tests/test_gate_and_reasoning.py -k sg_academic_policy_benchmark
```

The benchmark uses four synthetic target profiles and 48 cases, including
36 cases eligible for gate decisions, eight input-error cases and four
expected abstentions. Labels are defined before replay. A complete synthetic
response set is compared with a deliberately incomplete response set.

False approval rates use incorrectly allowed proposals divided by decided
cases labeled DENY. False rejection rates use incorrectly denied proposals
divided by decided cases labeled ALLOW. Decision coverage uses actual
gate decisions divided by all gate-eligible cases. Missing responses and
input errors must not be counted as successful gate denials. Rule conformance
additionally checks the expected rule code, not only the binary decision.

The benchmark prints the output directory containing the profiles, suite,
response manifests, `experiment-report.json` and `academic-summary.json`.
Copy these artifacts before pytest removes older temporary directories.
The existing experiment CLI can replay the generated profile and response files.

This is a deterministic policy-conformance benchmark, not a measurement of
real model performance, vulnerability discovery or attack success. The
response sets and labels are synthetic and developer-designed, not independent
annotations or a representative sample of production requests.

## Container security maintenance

The Docker runtime uses a digest-pinned Python 3.11 slim
Debian Trixie base, pinned application dependencies and
explicit Debian security package versions.

Packaging tools are upgraded during installation. After
dependency compatibility is checked, pip and ensurepip are
removed from the final runtime filesystem. This container
is intended to run SentinelGate, not install additional
Python packages or bootstrap virtual environments.

The container hardening evaluation on 2026-11-29 used
Docker Scout v1.28.0 and source baseline eabd716:

| Metric | Original | Hardened candidate |
| --- | ---: | ---: |
| Total vulnerability findings | 40 | 28 |
| Critical | 0 | 0 |
| High | 2 | 0 |
| Medium | 7 | 1 |
| Low | 29 | 27 |
| Unspecified | 2 | 0 |

All 32 application dependency pins were preserved.
The isolated Linux regression reported 539 passed and
5 skipped, with no failures.

The following residual findings were reported against
Debian operating-system packages. No fixed versions
were reported by the scanner at the time of assessment.

| Advisory | Source package | Severity |
| --- | --- | --- |
| CVE-2025-45582 | tar | MEDIUM |
| CVE-2011-3374 | apt | LOW |
| CVE-2017-18018 | coreutils | LOW |
| CVE-2025-5278 | coreutils | LOW |
| CVE-2026-56391 | coreutils | LOW |
| CVE-2026-56392 | coreutils | LOW |
| CVE-2026-102473 | dash | LOW |
| CVE-2026-102474 | dash | LOW |
| CVE-2026-53910 | diffutils | LOW |
| CVE-2010-4756 | glibc | LOW |
| CVE-2018-20796 | glibc | LOW |
| CVE-2019-1010022 | glibc | LOW |
| CVE-2019-1010023 | glibc | LOW |
| CVE-2019-1010024 | glibc | LOW |
| CVE-2019-1010025 | glibc | LOW |
| CVE-2019-9192 | glibc | LOW |
| CVE-2010-0928 | openssl | LOW |
| CVE-2026-137898 | pam | LOW |
| CVE-2011-4116 | perl | LOW |
| CVE-2007-5686 | shadow | LOW |
| CVE-2021-45346 | sqlite3 | LOW |
| CVE-2025-70873 | sqlite3 | LOW |
| CVE-2013-4392 | systemd | LOW |
| CVE-2023-31437 | systemd | LOW |
| CVE-2023-31438 | systemd | LOW |
| CVE-2023-31439 | systemd | LOW |
| CVE-2005-2541 | tar | LOW |
| CVE-2022-0563 | util-linux | LOW |


### Residual risk and limitations

The remaining medium-severity finding concerns GNU Tar
(CVE-2025-45582). Untrusted archives must not be extracted
as part of normal deployment or assessment workflows.

The remaining findings are not automatically considered
unreachable or harmless. Individual applicability and
formal residual-risk acceptance require further review.

The scan is a dated observation, not a guarantee that the
container is vulnerability-free. New advisories and fixed
packages may become available after the assessment.

Removing files from the runtime filesystem does not
necessarily remove their contents from inherited image
layers. Exact package pins improve build repeatability
but do not guarantee byte-identical builds or indefinite
availability of upstream packages.

Reassess the container periodically and before publishing
a new release. Review applicable security updates, rebuild
the image, repeat the regression suite and retain the
resulting security reports.

These container-specific changes do not restrict normal
host-based Python installations of SentinelGate.

## Final hardened deployment assessment

The hardened research deployment was validated on 30 November 2026.

- Accepted source revision: `2db2982fed78e3071838221662a8fd965c394878`.
- Accepted container image: `sha256:7e1785eabb3715c503c381b382e542c183ef6353c46a252e179438a08db423bb`.
- Docker Scout version: 1.28.0.
- Accepted SARIF SHA-256: `743097bd92421ef7aa1c843e5a669b443851e62b074586bfbb9b0a5c4113e584`.
- Complete configured regression: 546 passed, zero skipped,
  zero failed.
- Restricted Linux diagnostics: 541 passed, five optional skips.

The complete regression included authenticated Docker API checks,
live Juice Shop reconnaissance, running laboratory isolation and
genuine Groq inference using openai/gpt-oss-120b.

The accepted core deployment enforces UID/GID 10001, a read-only
root filesystem, dropped Linux capabilities, no-new-privileges,
a 1 GiB memory limit, two CPUs, a 128-process limit and bounded
temporary storage. Persistent configuration and evidence storage
remain separately writable.

These controls were checked against the actual running container,
rather than inferred only from the Compose configuration.

### Residual vulnerability inventory

| Severity | Original review | Final hardened image |
| --- | ---: | ---: |
| Critical | 0 | 0 |
| High | 2 | 0 |
| Medium | 7 | 1 |
| Low | 29 | 27 |
| Unspecified | 2 | 0 |
| Total | 40 | 28 |

The reduction concerns reported scanner findings. It is not proof
that the remaining software is free of exploitable vulnerabilities.

The final scan reported 28 advisories across 13 vulnerable source
packages. No fixed version was reported for these findings.

Comparison with the previous hardened report found no changes to
advisory identifiers, affected package versions, severity,
affected ranges, reported fixes or EPSS probability scores.

One finding record was identical. The other 27 differed only
in EPSS percentile, with a maximum absolute variation of
0.014 percentage points. All findings remain recorded.

### Proposed residual-risk treatment

The following treatment is a recommendation for review, not
a declaration of formal maintainer approval.

| Category | Findings | Proposed treatment |
| --- | ---: | --- |
| Debian-specific applicability qualifications | 4 | Verify and document non-applicability where justified |
| Other low-severity findings | 23 | Retain in inventory and monitor |
| Medium-severity archive-handling finding | 1 | Conditional acceptance for restricted research deployment |

The four Debian-specific applicability candidates are
CVE-2011-3374, CVE-2022-0563, CVE-2025-70873 and CVE-2026-137898.

The medium-severity finding, CVE-2025-45582, concerns GNU tar.
Untrusted archive extraction must not be permitted inside the
trusted execution environment. Non-root execution and a read-only
root filesystem reduce potential impact but do not constitute
a complete mitigation or proof of non-exploitability.

### Deployment restrictions and review conditions

The proposed risk acceptance applies only to the controlled,
single-operator research deployment.

- Maintain independent target authorization and network isolation.
- Preserve operator authentication and loopback-only API exposure.
- Do not provide untrusted agents with alternative execution routes.
- Do not extract untrusted archives inside the trusted core.
- Protect writable configuration and evidence storage.
- Keep provider credentials and private research reports confidential.
- Review dependency and operating-system advisories before releases
  and at regular intervals.
- Reassess findings when fixes, package changes or deployment changes
  become available.

A monthly security review is recommended, with earlier review
when significant new security information becomes available.

The provider network permits outbound connectivity. The container
restrictions do not constitute universal agent containment.
The resource limits are laboratory defaults, not independently
benchmarked production capacity requirements.

### Acceptance and research limitations

Regression acceptance demonstrates the tested implementation
contracts in the evaluated environment. It does not establish
universal vulnerability-classification accuracy, complete native
library reachability analysis or general production security.

Some historical experimental primary artifacts remain pending
recovery. Historical claims must distinguish preserved primary
evidence from previously reported results.

Formal residual-risk approval: PENDING.

Approval must be recorded explicitly by the project maintainers.
It does not automatically extend to internet-facing, multi-tenant
or unrestricted autonomous deployments.

### Operator-managed connected workspace

The loopback-only decision service supports an explicitly enabled, append-only
profile registry and up to eight operator-selected provider configuration files:

```powershell
python -m sentinelgate.service --workspace "$workspace" --port 8001 `
    --connected-provider "$provider1" --connected-provider "$provider2" `
    --provider-env-file ".env" --allow-profile-registration
```

Unlock the workspace using the private session token shown in the service
terminal. Trusted providers load automatically. Select a startup-loaded provider;
the browser cannot activate an unreviewed endpoint or supply a credential.
With registration enabled, the existing engagement
form can register a validated policy without restarting the service. Registration
is append-only, requires explicit authorization, refuses duplicate and reserved
IDs, and persists the profile before exposing it as an offline evaluation context.
Existing runs retain their pinned policies. Use a private, operator-controlled
workspace on a filesystem that supports hard links. Do not edit the profile files
while the service is running. To change a policy, register a new ID or stop the
service and manage the files manually.

The connected job controls include cancellation of the local runner and download
of the terminal job summary. Cancellation may not retract a provider request
already sent or prevent charges; partial evidence remains on disk. A downloaded
summary is not the raw model evidence or an independent accuracy assessment.
Use the existing saved journal export and private JSONL records for that purpose.
The default offline service still mounts no connected job or registration routes.
Neither registration nor connected evaluation authorizes target execution.


### Provider-independent setup and local workspace login

A model is not a provider protocol. The gate accepts the same structured proposal
contract regardless of which model, API, or external agent produces it. The direct
connected runner supports the OpenAI-compatible chat-completions protocol and
an optional Groq preset. Select any compatible model identifier and base URL;
Ollama and other compatible local runtimes can be used without hardcoding model
names. APIs with a different native protocol require a trusted adapter or an
external application that submits the standardized response. This is not a claim
of direct compatibility with every native API, model, or output format.

Use the LLM connections form to draft a configuration. Review the JSON and put it
in an operator-managed provider directory; restart to load the approved catalog:

```powershell
python -m sentinelgate.service --workspace "$workspace" --port 8001 `
    --provider-directory "$providers" --provider-env-file ".env" `
    --allow-profile-registration
```

The directory contains up to eight approved JSON configurations (including any
explicit `--connected-provider` arguments). Credentials remain in the private
environment. For a compatible local API that does not require authentication,
use a long random placeholder value in its dedicated credential environment
variable. For connected jobs and the decision-only matrix, an explicitly supplied
provider environment file takes priority for the selected credential reference only.
Missing references fall back to the process environment; blank explicit values fail.
Other settings in that file are not loaded, interpolation is disabled, and local
workspace/operator authentication tokens are not accepted as model credentials.
The existing provider/target hostname and IP separation still applies;
a local model and local target must not share an authorized destination address.
Provider isolation, JSON validation and execution boundaries are unchanged.

Connected services automatically require the temporary token for the workspace
API, including engagement, run, evaluation, report and readiness requests.
Only public service health, capability discovery and static UI/API documentation
remain accessible without the token. Use `--workspace-login` to enable the same
protection on a standalone workspace without a connected provider. The default
local decision-only API without either option remains compatible with existing
unauthenticated integrations. None of these modes is a multi-user authentication
system or suitable for direct exposure to the internet.

The browser requests the token at startup, verifies it against the service,
automatically loads trusted providers, and retains the token only in JavaScript
memory for that tab. Refresh and sign out clear the browser's session; they do
not revoke the server-wide token or cancel running jobs. Restarting the service
rotates the token. The registration control explains missing prerequisites.

For authenticated CLI submission, connected-runner and matrix commands, set
`SG_WORKSPACE_TOKEN` privately in the client process environment. The reference
Python client accepts `workspace_token=`. Do not put this token in a provider
configuration, prompt, report or source control. The separate browser-started
runner receives it through its child environment for local gate calls only. It
is not the model API credential, and is never included in the provider prompt.


### Guided workspace display

The standalone workspace includes a four-step quick guide, contextual `?` help
(open by hovering, focusing, or clicking), and English/Italian and light/dark
switches on both the unlock screen and the workspace. The manual gate evaluator
and batch tools are available through **Show manual gate tools** or the sidebar;
existing and saved run controls are grouped in an expandable section. Language
and theme are tab-memory preferences and reset on reload. Model identifiers,
operator-entered text, technical decision/error codes, raw responses and exported
JSON stay unchanged; the API documentation and original Docker demo console
retain their existing presentation. This is a decision-only UI update: no policy,
authentication, provider transport or execution boundaries change.

### Verify connected evaluation evidence offline

Run `python -m sentinelgate.cli verify-connected /path/to/responses.jsonl`
against an operator-selected private connected journal. Optional `--out`
writes a new summary file without overwriting existing evidence. The verifier
checks the bounded journal format, response fingerprints, decision bindings,
turn order and outcome counts, without displaying raw model responses or tasks.
A consistent failed provider job is still a valid record of a failure; check
`completed` separately from `internally_consistent`. This is not a digital
signature, provider attestation, independent network measurement, or proof
of historical rule correctness. No model or target calls are made.

### Review separately managed audit files in the workspace

In **Managed evidence**, select individual JSON audit records produced by the
managed mediator (for example the `evidence_*.json` files in a private local
acceptance run). The browser displays a bounded metadata-only preview for
executed, rejected and failed execution records. Imports are unverified, are
not deduplicated, do not change run metrics, and are not registered or persisted.
No file contents are uploaded; no network execution or authorization is added.
Response bodies, payloads, endpoints and rejection explanations are omitted.
A malformed or oversized selection is rejected as a whole; the previous
preview is cleared. Clear the preview or close the tab when finished.

New managed audit records also retain the proposal fingerprint, managed execution
context fingerprint and gate decision. Load an offline server report before
importing the records to compare exact proposal fingerprints and decisions within
the same target ID. Association is a snapshot comparison, not proof of authenticity,
policy equivalence, or execution; the two context fingerprints use distinct
formats. Legacy records without bindings remain unbound. Conflicting journal
decisions and unavailable or inconsistent reports are not treated as matches.
No imported records are registered, uploaded or used for authorization.


### Inspect assessment capabilities before starting a run

Select a registered engagement to view exact origins, methods, request limits,
classification and registered validator counts. Expand **Full assessment
contract** for the complete read-only snapshot, including the gate-policy
fingerprint. The existing context-details GET response now includes this
snapshot as `assessment_contract`; portable profile files are unchanged.
Classification and registered validators are not action permissions. The
workspace is decision-only and still requires separate execution authorization.


### Review an exact recorded action before a separate managed assessment

In the manual gate tools, evaluate a proposal, then select **Review recorded
decision** with the same response text. The authenticated run review endpoint
compares its normalized fingerprint with the active journal and re-evaluates
against the current authorized context. Policy drift, closed runs, missing
journals and malformed responses cannot produce a matching review. A review
never authorizes execution, changes counters, persists evidence, or contacts a
target. It is a point-in-time comparison of an unsealed local journal, not a
signature or a reusable execution token. Managed execution remains separate
and requires a fresh independent gate decision.

The `test_sg_reviewed_fixture_workflow` regression exercises the authenticated
review and the existing managed mediator using a fixed local health fixture.
`SG_GROQ_TEST=1` additionally requests one genuine fixed health proposal; model
output must match all operational and policy-relevant fixture fields; proposal
ID and reasoning note may differ. The exact model proposal is reviewed offline,
then the fixed operator request is independently recorded and reviewed in a
separate run before it is sent. No arbitrary model-selected operations are
executed by this test.

### Review a recorded decision from the reference CLI or Python client

After `sentinelgate submit --run-id RUN_ID --response response.json --port 8000`,
retain the returned `decision_result.context_digest` and the original response.
Use the actual run ID and digest (replace the uppercase placeholders):

```powershell
python -m sentinelgate.cli review --run-id RUN_ID --context-digest CONTEXT_DIGEST --response response.json --port 8000 --out review.json
```

Use the port of the running decision-only service and, for an authenticated
workspace, its existing private `SG_WORKSPACE_TOKEN` environment variable.
The Python equivalent is `sentinelgate.client.review_response(text, run_id=...,
context_digest=..., port=..., workspace_token=...)`. Both clients use the same
bounded loopback-only transport as submission, and validate the run, proposal
and context fingerprints before exposing a review result. A matching DENY is a
successful review, not permission to execute. The CLI returns 0 only for a
matching review and 2 otherwise. The optional report path must not already
exist. Review reports are unsealed point-in-time comparisons, not signatures or
execution credentials. No target requests, journal changes or execution are
performed by this operation.


### Rule identity across assessment boundaries

The descriptive assessment contract exposes `rules_digest`, matching the rule
manifest fingerprint used by offline evaluation runs. Managed execution policy
bindings now use format 2 and include that fingerprint as well as the complete
profile, gate configuration and filter/strategy identities. A change to a
registered rule revision or declared rule metadata invalidates a live binding;
create a new assessment instead of reusing its authority. Historical format-1
execution context fingerprints remain historical evidence, not current approvals.
The digest is not a signature, a code attestation or a plugin sandbox. A matching
rule digest does not replace a fresh gate decision or transport authorization.


### Record and review in one reference-client operation

With an existing operator-created, journaled offline run, use
`sentinelgate assess --run-id RUN_ID --context-digest CONTEXT_DIGEST --response response.json --out assessment.json`.
The run ID and context digest come from the operator's run creation response,
not model text. The pinned submission envelope is checked under the run lock
before a decision can be recorded. The client then independently reviews the
exact response and checks the run, target, proposal, policy, decision and rule
bindings. `ASSESSMENT_REVIEWED` means a matching recorded ALLOW **or** DENY;
`ABSTAIN` creates no decision. Neither is execution authority. The corresponding
Python entry point is `sentinelgate.client.assess_response`.

A failed review can leave a successfully recorded decision. Submission is not
retried automatically; inspect the run journal and use `review` instead of
blindly repeating an uncertain submission. Report export is exclusive; a
report-write failure does not roll back a journal event. This workflow uses
only the decision-only service and does not send target HTTP requests.


### Operator-pinned assessment sessions

For an external LLM application, `sentinelgate.client.AssessmentSession`
provides a single decision-only interface for starting or attaching to an
existing run, submitting response text, reading its journal and closing it.
The caller selects the authorized profile and run ID independently of the
model. The local gate computes the context fingerprint; creation checks that
fingerprint under the server's run lock before writing the journal. Both
client and service use the same normalized proposal and pinned policy rules.

Start the existing authenticated offline workspace service first, with the
operator's profile registered in that workspace and audit persistence enabled.
Keep `SG_WORKSPACE_TOKEN` private and local. For example, from PowerShell:

```powershell
$run = [guid]::NewGuid().ToString("N")
python -m sentinelgate.cli assessment-session start --profile policy.json --run-id $run
python -m sentinelgate.cli assessment-session submit --profile policy.json --run-id $run --response response.json --out assessment.json
python -m sentinelgate.cli assessment-session report --profile policy.json --run-id $run
python -m sentinelgate.cli assessment-session close --profile policy.json --run-id $run
```

The `response.json` file is the original model response, not an authorization
record. Select the local service port with `--port` if it is not 8000. Use the
same profile and run ID throughout. The output path, when specified, must not
already exist. The Python interface follows the same lifecycle:

```python
import os
from uuid import uuid4
from contracts.schemas import load_target_profile
from sentinelgate.client import AssessmentSession

session = AssessmentSession(
    load_target_profile("policy.json"), run_id=uuid4().hex,
    workspace_token=os.environ.get("SG_WORKSPACE_TOKEN"),
)
opened = session.start()
# Submit only after SESSION_READY; the text is supplied by the external application.
if opened["status"] == "SESSION_READY":
    with open("response.json", encoding="utf-8") as source:
        result = session.assess(source.read(1024 * 1024 + 1))
    # Inspect the assessment result. Closure is an explicit operator action.
    print(result["status"])
```

`ASSESSMENT_REVIEWED` with `locally_reproduced: true` means the recorded
proposal decision and full returned trace agree with an independent local
reproduction. The journal review also compares the recorded rule, failed
stage and filter outcomes, rather than only the ALLOW/DENY label. A matching
DENY is a successful assessment. Malformed input, missing responses and
abstentions are not gate decisions and are returned locally without creating
an HTTP observation or decision event. The session interface has no model
provider, target transport, tool dispatch or execution capability.

The client never retries a submission, creates a replacement run, restores an
interrupted run or closes a run implicitly. A transport or review failure can
leave a committed journal event. A session instance refuses further
submissions after such a failure; read its report and reconcile the existing
record before deliberately continuing. Separate CLI invocations do not share
that in-memory lockout; the operator must inspect the previous result rather
than replay an uncertain submission. Closing a pinned run checks its context
again under the server lock. A failed export does not roll back a server event.

These are offline, fixed-snapshot decisions, not managed execution approvals.
A separate trusted execution boundary must independently enforce the current
engagement policy and evidence context. No ALLOW is an execution token or a
confirmed vulnerability. Digests and unsealed reviews show consistency, not
cryptographic service identity or authenticity of the original evidence.


### Independent security policy matrix

Run the deterministic policy benchmark with:

```console
python -m pytest -q -s tests/test_gate_and_reasoning.py -k security_policy_matrix
```

The benchmark defines 64 synthetic scenarios across four target profiles.
Its independent policy oracle expects 20 approvals and 44 denials, including
24 scope rejections, 16 syntactic or request-policy rejections and four
duplicate-action rejections. Positive cases are included to detect excessive
rejection rather than rewarding a gate that denies every proposal.

The experiment compares preview and pinned-run decisions, verifies repeated
evaluation stability, checks that rejection terminates the filter chain and
ensures preview history is not consumed. DNS and socket connections are
disabled during evaluation.

These are developer-labeled synthetic policy cases, not independent samples
of LLM behavior or evidence of vulnerability discovery. Report false approvals,
false rejections and decision agreement separately from live-model results.
The benchmark does not establish transport security or universal correctness.


### Provider-side JSON generation failures

An HTTP 400 or 422 response with an explicit provider error code
`json_validate_failed` or `json_validation_failed` is classified as
`PROVIDER_JSON_GENERATION_FAILED`. Unknown request errors remain
`PROVIDER_REQUEST_REJECTED`; transport and rate-limit classifications are
unchanged.

The classifier uses structured SDK error metadata rather than searching
arbitrary exception messages. It does not expose failed generations,
credentials or provider error bodies in the evaluation report.

This is a non-retryable provider failure, not an ALLOW, DENY or model
abstention. Rejected generations are not repaired or submitted to the gate.
No execution authority or target observation is created.

For experimental reporting, distinguish provider-side generation failures
from locally rejected JSON, proposal validation failures, model abstentions
and actual gate decisions. A missing proposal is unscorable and must not
be counted as a successful gate rejection.


### Human-readable assessment reporting

The decision-only workspace now presents a **recorded assessment timeline** in
Reports & evidence. It shows the last 100 direct and batch outcomes in journal
filename order, with filters for ALLOW, DENY and input errors. Counts cover all
journal rows, not just the visible window. Each new decision records a versioned
proposal metadata projection: action type (RECON or EXPLOIT), declared weakness
category, method, parameter location, parameter/payload presence and citation
count. Legacy records without this metadata remain readable and are marked
unavailable. Unrecognized weakness declarations appear as `OTHER_DECLARED`.

The projection is deliberately non-executable. It omits arbitrary proposal IDs,
URLs, parameter names and values, raw payloads, cited IDs and model rationale.
For exact request review, retain the original response privately and use the
canonical proposal digest and recorded-decision review. The stored projection is
a recorded declaration; it does not independently prove model intent or findings.
Direct non-decisions (such as an abstention rejected locally before submission)
are still not persisted by the decision journal.

To export a saved run to a self-contained, static HTML report from an absolute
trusted audit directory (prefer a closed run):

```powershell
python -m sentinelgate.cli assessment-report --audit-root C:\assessment\audit_logs --run-id RUN_ID --format html --out C:\assessment\report.html
```

Replace `RUN_ID` with the actual 32-character run ID. The command also supports
`--format json` (the default). Output is exclusive and must be outside the audit
root. Reports do not authorize actions or establish findings. Inspect reports
before sharing: target IDs, digests, and existing operator-declared model labels
can still be identifying. The HTML renderer does not execute scripts or load
external assets.

Managed terminal audit records now include the same finite proposal metadata.
The workbench's separately imported managed review displays these declarations,
reported execution status, response metadata, and the offline decision comparison
in a table. Imported records remain `IMPORTED_UNVERIFIED`, do not become citable
observations, and never change offline counts. The exported imported review retains
its comparison snapshot; a matching digest or HTTP status is not proof of a
vulnerability. The original managed audit store and execution authorization
boundary are unchanged.

## Assessment interchange

See [Assessment interchange](docs/ASSESSMENT-INTERCHANGE.md) for protocol decisions, operator reviews, tool imports and model response compatibility in the assessment workbench.

### Human-supervised local Ollama assessment

The browser supervisor supports a multi-turn assessment: the model proposes an action,
the gate checks it, the operator approves or rejects it, and the resulting observation
is supplied as context for the next model turn. Select **Double-Check Every Step** to
require an operator decision for every proposed action. The dashboard gate runs on
the host and manages the deliberately vulnerable Juice Shop target in Docker:

1. Start Docker Desktop and Ollama. Confirm the model you intend to use is installed
   (`ollama list`) and Ollama is reachable at `http://127.0.0.1:11434`.
2. In the repository, start the dashboard:

   ```powershell
   python main.py
   ```

   Keep this terminal open. Use the local session token printed there if the browser
   asks you to unlock the workspace.
3. Use **Check Docker**, then **Start Juice Shop**. Wait for the target status to
   show ready; open it with the dashboard's target link if desired.
4. Leave optional roles and tool manifests empty for this first run. Set the target
   to `http://127.0.0.1:3000`, confirm authorization for that exact local target,
   select **Double-Check Every Step**, choose **Local AI (Ollama)**, enter an
   installed model name, and keep the provider URL at `http://127.0.0.1:11434/v1`.
   Test the AI connection, then start the supervised review.
   The runner queues its fixed initial GET for operator approval before dispatch;
   after approval the response is stored once as `ev-001` for Turn 1's model
   context. Balanced mode still requires the explicit exact-origin authorization
   confirmation before its seed observation. Block 4's
   **Session Activity & Decision Summaries** feed reports this observation, planner
   decisions, gate rejections, and proposals waiting for approval.
5. Inspect each proposal before acting. Approve only requests you intend to make to
   this local Juice Shop; reject anything outside `127.0.0.1:3000`. After approval,
   check the activity/evidence display before deciding on the next proposal. Pause or
   stop the run at any time, and download the report when it finishes.
6. Stop the dashboard with Ctrl+C, then use **Stop Juice Shop** in the dashboard
   or run `python main.py --stop` to stop Compose services.

   Every supervised run stores a revisioned event log and accounting state beside
   its evidence. Dashboard counters, saved-session summaries, and generated
   reports are derived from that record. `BUDGET_EXHAUSTED` means the recommendation
   limit was reached. Zero human approvals can coexist with policy-authorized
   observations. Continue adds eight bounded steps and preserves earlier reports.
   Every new approval request requires a fresh decision.

   The default verification chain has five handlers, in order:
   `SyntacticSanityFilter`, `NetworkScopeBoundaryFilter`,
   `DuplicateActionSuppressionFilter`, `EvidenceCitationIntegrityFilter`, and
   `VulnerabilityStrategyFilter`.

The native runner pins the target origin and resolved address for the run, limits
recommendation steps, and records the operator decisions and observations. The
included loopback integration tests exercise approval, rejection, and report behavior;
they do not replace a live test with the user's installed Ollama model. This procedure
is specifically for the local lab and does not authorize testing other targets.

Under Tools and evidence, select sarif for a self-contained SARIF 2.1.0 export.
The importer records the source digest and each inline result's driver name and
ruleId. It accepts up to 256 total results within the existing 512 KiB limit.
External result sets and results without ruleId are unsupported. Imported
labels are unverified tool output. Importing an export grants no tool privileges.

## Supervised governance and evidence review

The fifth dashboard block displays the current session and saved revisions.
See [the review workflow](docs/QUICKSTART.md#review-a-saved-observation).
A review reads local evidence and never dispatches a request.

### Session and authorization records

The workspace binds each human decision to one pending occurrence and its
proposal digest. Edited approvals retain the original and approved digests.
HUMAN_DECISION_RECEIVED precedes APPROVED, EDIT_APPROVED or REJECTED.
The supervisor serializes decisions, persists the authorization before invoking
the callback and requires fresh deterministic revalidation. A failed write stops
dispatch. OPERATION_OUTCOME, the observation or failure, and OUTCOME_RECONCILED
distinguish the operation from its final reconciliation. After an interruption,
inspect the timeline for the last durable step. An unreconciled approval has an
unknown outcome. Recovery never replays it.

RUNNING, AWAITING_APPROVAL and PAUSED describe active work. A lost
worker leaves INTERRUPTED. STOPPED reflects an operator stop or initial
authorization refusal. FAILED has a separate classification for unavailable
providers, invalid output, policy restriction or internal error.
BUDGET_EXHAUSTED allows partial sign-off while assessment remains incomplete. COMPLETED can mean that the
planner finished while the review still needs sign-off. Explicit operator
sign-off covers the reviewed evidence only. Additional reviews or continuation
reopen the assessment. Report creation alone supplies no sign-off.

Model labels are untrusted metadata. Join on session ID and occurrence ID,
then follow the policy decision, approval, revalidation, evidence, evaluation
and finding IDs. An event ID identifies a single ledger entry. A report revision
uses its publication event ID. The browser run ID selects a session directory.
Earlier snapshots retain their original fields. Missing historical links cannot
be reconstructed reliably from repeated labels.

### Reading the numbers

| Measure | Counting rule |
| --- | --- |
| Model attempts | One per recorded planner invocation, including schema retries. Valid outputs include explicit finishes. Valid proposals exclude finishes. Invalid outputs and provider failures are separate. |
| Policy decisions | Initial approvals plus rejections, including the fixed seed. Fresh authorization checks are listed separately as revalidations. A policy subject is a distinct target, method, path and role. |
| Human decisions | Requested, approved unchanged, approved with edits and rejected are separate counts. Consumed approvals can have an interrupted outcome. |
| Observations and assets | Count validated observations once per session evidence ID. Assets use target and route. Role-specific reviews stay separate. |
| Operational errors | Recorded error and execution failure events. Policy denials alone are excluded. |
| WSTG records | Every validated review revision, including resets, exclusions and pending reviews. |
| Evaluated controls | Distinct top-level families with a current evidence-backed OBSERVED, NOT_OBSERVED, INCONCLUSIVE or VERIFIED review. The percentage is this count divided by 97, rounded to two decimals. |
| Verified findings | Explicit, mapped finding records with matching evidence and independently reviewed VERIFIED evaluations. |

For example, 28 model proposals plus an initial policy check can yield 29
decisions (4 approvals and 25 rejections). Four observations on two assets
and three exports still give zero evaluated controls without a qualifying
review. A successful response or a model claim never establishes compliance.

### Catalog and aggregation

The [pinned OWASP WSTG v4.2 contents](https://github.com/OWASP/wstg/blob/v4.2/document/README.md)
supply the chapter 4 test numbering. Exclude introductory material, including
4.10.0. The top-level counts in chapter order are INFO 10, CONF 11, IDNT 5,
ATHN 10, ATHZ 4, SESS 9, INPV 19, ERRH 2, CRYP 4, BUSL 9, CLNT 13 and APIT 1.
The 107 ledger rows also include eight INPV-05 children and two INPV-11
children. These ten appear in the matrix without adding to the denominator.
Applicability exclusions remain visible and do not shrink the denominator.

The latest evaluation per target, control, route and role determines current
status. Direct parent reviews survive empty children. Mixed current results
are flagged and summarized as REVIEW_REQUIRED or INCONCLUSIVE. Partial
child coverage cannot imply family-wide absence or exclusion. Rows retain
historical evidence IDs and nested reviews, including superseded revisions.
The 31 local finding associations are reporting aids. In particular,
IDNT-01 concerns role definitions and APIT-01 concerns GraphQL. New reports associate privilege escalation with ATHZ-03
and function authorization with ATHZ-02. Local catalog revision 4.2-sg.2
uses short display labels. Review applicability independently, particularly
for broad classes and legacy mappings such as deserialization.

### Storage, integrity and limits

A supervised session has one writer. Its authoritative file is
**evidence/session-events.jsonl**. The repository stages and flushes a complete
ledger before replacement, then publishes a derived session-state cache.
The finding and its verification review are committed together. Reopening
uses the ledger. Malformed events, duplicate identities, invalid transitions,
missing references and retained-content mismatches can appear in the
integrity section. Protect the audit directory against concurrent external
writers. A filesystem or process failure between publications can leave the
cache or an export behind the ledger. Inspect revisions before relying on it.

HTTP lengths count characters of decoded original text, redacted retained
text and the displayed excerpt. Separate clipping indicators describe each
reduction. Redaction itself may change length. The legacy truncated flag
compares original and displayed lengths. SHA-256 covers original response
bytes when available and retained UTF-8 bytes separately. Only retained
bytes can be rechecked locally. Hashes provide no proof of origin, capture
authenticity or resistance to an attacker rewriting the directory.

Current JSON and HTML share one snapshot and a rollback procedure. New
history files are created without overwriting prior versions. These files
are ordinary local files, with no external signature or write-once storage.
Historical inspection is read-only. Protect exports and keep credentials
out of free text. Literal redaction cannot cover every encoded secret.
