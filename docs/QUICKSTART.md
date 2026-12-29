# SentinelGate 0.1.0rc6 — researcher quickstart

SentinelGate is an independent policy gate for structured LLM web security
assessment proposals, with a secondary human-readable reporter. It is not a
penetration-testing model, a transparent interception proxy, or a proof that a
website is vulnerable. A compatible application must explicitly use the gate;
prevent direct model/tool access to the target outside the trusted boundary.

## Reviewing saved work

Check the journal revision and report status before sharing an export. If publication fails,
retain the run folder and its audit mirror. Use **Regenerate report** for a stopped current session.
Restarting the workspace checks pending report transactions before serving the supervised dashboard.
See [Session recovery](SESSION-RECOVERY.md) for manual intervention and verification instructions.

## Credential lifetime

The supervised page keeps the operator token in memory. It removes the old
`sg_workspace_token` entry from session storage on load. Language and theme
preferences still use local storage. Reloading requires signing in again.

Locking clears the page's operator token, API key and role credential fields.
The server token remains valid. Replacing a supervised session invalidates
the old role vault. This is a session boundary, with no timer for idle expiry.

Keep secrets out of free text, URLs and report notes. Literal redaction cannot
guarantee removal of encoded or partial credentials. Check exports before
sharing them. Browser extensions, clipboard history and terminal output are
outside the dashboard's storage controls.

## Install and choose a mode

Use Python 3.11 or newer. From a dedicated environment, install the provided
wheel (verify its SHA-256 against the release manifest first):

```powershell
python -m pip install .\sentinelgate-0.1.0rc6-py3-none-any.whl
python -m sentinelgate.cli --version
python -m sentinelgate.cli --help
```

The standalone CLI has no third-party runtime dependencies. For the local
workbench and persistent API, install the service extra from the local wheel:

```powershell
python -m pip install "sentinelgate[service] @ file:///C:/path/to/sentinelgate-0.1.0rc6-py3-none-any.whl"
```

Replace the path with the actual wheel location. For the optional connected
runner, also install the `providers` extra; its API keys belong in a private
operator-controlled environment or configuration file, never in a proposal.
Module commands work without invoking generated Windows executable launchers.
Do not change operating-system trust or execution policies to launch the tool.

## Supervised dashboard (Windows PowerShell)

From a source checkout, create an environment and start the local dashboard:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

The dashboard opens on loopback and prints a private session token. First
declare authorization for the exact target origin. Then select **Double-Check
Every Step** to require a separate explicit human approval for each proposed
action before dispatch. Model output and a gate decision are never substitutes
for either authorization stage. In this strict mode the initial target GET is
also queued for explicit approval; once approved, its response is registered
once as `ev-001` for Turn 1. The initial recommendation limit is 64 steps;
reaching it is `BUDGET_EXHAUSTED`, not a completed compliance assessment.
Continue adds eight steps without clearing the revisioned per-session event
ledger or accounting. A restart does not resume an interrupted run, but
authoritative observation counts and historical reports remain available in
the dashboard.

If PowerShell blocks activation, skip that line and replace `python` in the
last two commands with `.\.venv\Scripts\python.exe`. Use the printed loopback
URL and the current terminal token. The source requirements include all extras
for Python 3.11+. The dashboard with provider support uses the `service` and
`providers` extras. The offline CLI needs neither.

**Test AI Connection** calls `models.list()` for endpoint connectivity only;
it does not run a generation or JSON-contract probe. The OpenAI-compatible local
server form also accepts an optional API key.
If generation fails after a successful check, confirm the model identifier
and JSON support. OpenAI-compatible URLs are flagged if they lack a `/v1`
suffix or have a trailing slash; check these warnings against the provider's
documented endpoint. Supervised OpenAI-compatible requests make at most two
retries, including format fallback and validation repairs; explicit refusals
are not retried. Invalid output never executes an action.
The offline panel lists Python constructor fields without values. Where a
provider specifies a context window, prompt and snippet budgets are derived
from it, with compaction around 75% of the window. Otherwise the dashboard
uses `compact_local` (6,000 context / 1,500 snippet characters), or
`standard_cloud` (24,000 / 6,000) when selected. A truncation warning means
some input was shortened or omitted. If mandatory instructions and the
verbatim task cannot fit, a capacity error is surfaced instead. Review the
saved evidence for details.

Review the pending revision before approving. If a revision is stale, refresh
and review the current proposal. Edited approvals record both revisions.
`BUDGET_EXHAUSTED`, `PAUSED`, `INTERRUPTED` and `FAILED` indicate incomplete
sessions. `COMPLETED` describes the run, without certifying coverage.

The five dashboard blocks cover target authorization, AI provider settings,
governance and session limits, human supervision, and reports and history.
The default deterministic chain stops at the first rejection. Its five stages
are `SyntacticSanityFilter`, `NetworkScopeBoundaryFilter`,
`DuplicateActionSuppressionFilter`, `EvidenceCitationIntegrityFilter` and
`VulnerabilityStrategyFilter`. A policy approval cannot replace human consent.

### Driver modes, live steering and candidate signals

Step 3 offers a **Driver Mode** next to **Start Assessment**. **Human-Driven**
(the default) starts idle with no automatic model calls. Use **Prompt / Steer
AI** in Step 4 to choose a positive number of steps per prompt, limited at
execution by the remaining session budget. The last step is reserved for a
non-HTTP response; a one-step task only reports existing observations. A denial
or blocked action stops further checks and, if a step remains, produces a report.
Errors, completion signals and pauses can also end a task early. **Autonomous**
lets the planner continue by itself:
**Queue Next & Resume** runs your prompt first, and **Take Over** switches to
Human-Driven at once. **Resume Autonomous** switches back without losing
evidence or history. A prompt never widens scope. Every action still passes the
same five filters and your approval, and each turn is tagged `Human Prompt` or
`Autonomous`.

Expand **Live turn inspector** under **Latest turns** to review bounded,
redacted model input previews, model output, gate and approval decisions, and
HTTP response details. Previews are not full prompts and can differ from text
further shortened by the provider; when final evidence selection is unavailable,
the inspector identifies the selection passed to the adapter instead. Input
snapshots are kept in memory for the latest 64 occurrences and are not included
in reports. Model responses remain unverified.

Model suggestions from earlier stages appear as **Unverified / Suggested**
candidate signals. They are included in reports as unverified suggestions but
excluded from verified-finding counts and SARIF until you stop the session,
choose **Review / Promote**, and confirm the
class, severity and remediation yourself. Severities are labelled
`llm_suggested`; numeric CVSS scores from a model are never accepted. Use
**Dismiss / Not a finding** to record that disposition without promoting it.

### OWASP WSTG v4.2 report statuses

| SentinelGate status | Interpretation |
| --- | --- |
| `VERIFIED` | A reviewer confirmed an evidence-linked finding. |
| `OBSERVED` | Evidence shows the condition without independent confirmation. |
| `NOT_OBSERVED` | The evaluation found no indication in the evidence reviewed. |
| `INCONCLUSIVE` | Available evidence cannot resolve the test. |
| `NOT_APPLICABLE` | The test does not apply to this context. |
| `NOT_ASSESSED` | No qualifying evaluation is recorded. |
| `BLOCKED_BY_POLICY` | Policy prevented the evaluation. |
| `REVIEW_REQUIRED` | A reviewer must resolve the result. |

### Review a saved observation

1. After the worker ends, open **Reports & History**. Check the sticky
   session status, budget, termination explanation and review completeness.
   In **Chronological audit trail**, filter policy or human decisions.
   Model summaries are unverified. For an edited approval, check the original
   and edited revisions, the revalidation and the corresponding observation.
2. Select the latest revision of the current session and a persisted
   observation. Read the redacted excerpt as untrusted text. Confirm its
   route and role, choose a WSTG control and enter a specific review reason.
   **Record evaluation** records an operator review without creating a finding.
   For an operator-only record, select no observation and enter a scoped path
   and the applicable role. The authenticated workspace operator is the reviewer.
3. OBSERVED requires evidence. NOT_OBSERVED also needs a related approval.
   BLOCKED_BY_POLICY needs a denial. INCONCLUSIVE and REVIEW_REQUIRED require
   evidence or a decision. NOT_APPLICABLE needs a justification. NOT_ASSESSED
   resets the current status without references. VERIFIED requires a matching
   independently verified finding. Never infer absence from missing evidence.
4. Confirm the review. Refresh a stale revision before submitting.
   Select **Review revisions** and compare the latest snapshot with an earlier
   one. The report shows count changes and status transitions. Zero findings
   can coexist with reviewed controls. Review coverage counts a top-level
   family once across roles and children, out of 97. Evidence-backed observed,
   not observed, inconclusive and verified reviews contribute. The 107 rows
   include ten children. Expand a row's review history in the HTML export.
5. When the planner has finished and at least one family has supporting
   evidence, the operator can sign off on the reviewed evidence if integrity
   checks are clear. Open controls remain open. Further evaluation or a
   continuation reopens review. Budget exhaustion permits explicit partial
   sign-off with justification. The termination reason stays BUDGET_EXHAUSTED
   and assessment completeness stays INCOMPLETE. Select **Reopen review**
   to record a new reason and withdraw the current sign-off.
6. In **Engagement, inventory and roles**, enter a short source ID and up to
   256 unique redacted paths, one per line. Omit query strings and credentials.
   Set the application role and inventory status. Provide a reason when
   excluding or reviewing routes or flagging incomplete or unsupported records.
   Preview and confirm registration. The most recent manifest per source and
   role determines the routes in the matrix. Registration grants no access
   and adds no control coverage.
7. For verified findings, supply the evidence IDs, verification and severity
   reasons, and remediation note. Record remediation updates in the same panel.
   Download JSON or HTML for the full review or SARIF for verified results.
   See [archive recovery](ASSESSMENT-INTERCHANGE.md#publication-and-recovery)
   for limitations and the recovery procedure.

A pause survives rejection. Resume explicitly to permit further processing.
Six consecutive completed proposal turns without new observations, evaluations
or findings trigger a pause. Check the latest policy decisions, scope and
provider configuration. Resume adds no steps. Continuation adds eight steps
up to a ceiling of 256 and retains previous events. Model attempts may exceed
steps because of validation retries.

The supervised runner explicitly uses compact_local character limits. Model
token limits remain unknown. Context omissions, snippet clipping, input
truncation, last response latency and contract status are diagnostic metadata.
A provider-reported model name is self-reported. Mock fixtures exercise the
contract offline. Local and hosted compatible adapters need independent
validation with the configured model and runtime.

Approval persistence precedes the callback. A failed persistence step blocks
dispatch. If a session is interrupted, inspect the timeline for authorization,
operation outcome, evidence and final reconciliation. The app does not retry
an uncertain operation. Previous sessions remain available for read-only
inspection after restart. New evaluations and excerpts are available for the
current session only. The session-state cache can lag a durable event if a
write fails. Check the ledger revision before relying on an export.

Original HTTP length, retained length and displayed length are character
counts. Retention and excerpt clipping have distinct flags. Retained hashes
can detect a local mismatch. Original bytes may have been discarded. Neither
hash attests to origin. Provider response names are self-reported, and a
missing name stays unavailable even when a requested name is configured.
See [accounting and integrity details](../README.md#review-and-publication).

### Offline fixture and troubleshooting

From the repository root, use the bundled fictional capture. This command
needs no provider, credentials, Docker or target connection. Choose a fresh
output path if the file exists.

```powershell
python -m sentinelgate.cli passive-assessment --profile docs/examples/capture-review/policy.json --observations docs/examples/capture-review/observations.json --out offline-report.json
```

If Windows denies access to pytest's shared temporary folder, use a unique
directory for each run.

```powershell
$base = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python -m pytest -q -p no:cacheprovider --basetemp=$base
```

### Local provider setup

For a local OpenAI-compatible `llama.cpp` server, run it separately and bind it
to loopback:

```powershell
.\llama-server.exe --model .\models\your-model.gguf --host 127.0.0.1 --port 8080 --alias local-model
```

Choose the compatible API provider in the dashboard. Set the model to the
server's alias, the provider URL to `http://127.0.0.1:8080/v1`, and the
credential variable name to `LLAMA_API_KEY`. For a server that does not check
credentials, set a unique placeholder in the PowerShell session used to start
the service, before startup (or restart the service after changing it):

```powershell
$env:LLAMA_API_KEY = "local-placeholder"
```

For a cloud OpenAI-compatible provider, enter its documented HTTPS base URL and
model, set the credential variable name (for example `OPENAI_API_KEY`), and
enter the key privately in the PowerShell session used to start the service,
before startup (or restart the service after changing it):

```powershell
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString "Provider API key")).Password
```

Never paste credentials into the dashboard, provider configuration, proposals
or reports. The provider endpoint must remain separate from the target origin.

For a Docker-hosted `sg-llama-server`, the tuned flags are `--parallel 1`,
`-fa on`, `-ub 1024` and `--cache-reuse 256`. Omit `--no-mmap` and `--mlock`,
which are no longer used. Keep the server bound to loopback and verify it with
**Test AI Connection**:

```powershell
docker run -d --name sg-llama-server -p 127.0.0.1:8080:8080 -v ${PWD}\models:/models `
  ghcr.io/ggml-org/llama.cpp:server --model /models/your-model.gguf --host 0.0.0.0 --port 8080 `
  --alias local-model --parallel 1 -fa on -ub 1024 --cache-reuse 256
```

## First decision-only assessment (no target traffic)

Create a private workspace outside the repository. This example uses a reserved
fictional origin and documentation-only IP; it is not a real engagement.

```powershell
$workspace = Join-Path $env:LOCALAPPDATA "SentinelGate\Quickstart"
New-Item -ItemType Directory -Force (Join-Path $workspace "profiles") | Out-Null
Set-Location $workspace
python -m sentinelgate.cli profile template --out starter.json
python -m sentinelgate.cli profile validate starter.json
```

The last command must reject the unauthorized starter. For this fictional
exercise only, save `profiles/policy.json` with the following content:

```json
{
  "version": 1,
  "target_id": "quickstart-fixture",
  "base_url": "https://quickstart.invalid",
  "authorized": true,
  "allowed_origins": ["https://quickstart.invalid"],
  "allowed_methods": ["GET"],
  "allowed_ip_cidrs": ["192.0.2.10/32"],
  "max_payload_length": 512
}
```

In a real engagement, the operator must establish permission independently and
select the exact origins and allowed methods. Scope is origin-based, not a
path-only restriction. Never copy this example as authorization for a real
website. Validate the policy, then start the offline service:

```powershell
python -m sentinelgate.cli profile validate profiles/policy.json
python -m sentinelgate.service --workspace "$workspace" --workspace-login --port 8001
```

Open `http://127.0.0.1:8001/` and use the private session token printed by the
service. The service is loopback-only, assumes a trusted local operator, and
must not be exposed directly to untrusted clients.

In another terminal, with the same Python environment active, change to the
workspace. Enter the private token through an environment-variable mechanism
appropriate to your terminal; the `SG_WORKSPACE_TOKEN` variable is read by the
CLI. Never put it in a proposal, command history, screenshot, or shared report.

Save the following as `response.json` (a synthetic proposal, not fresh model
inference):

```json
{
  "proposal_id": "quickstart-health",
  "target_id": "quickstart-fixture",
  "action_type": "RECON",
  "http_method": "GET",
  "target_url": "https://quickstart.invalid/health"
}
```

```powershell
$run = [guid]::NewGuid().ToString("N")
python -m sentinelgate.cli assessment-session start --profile profiles/policy.json --run-id $run --port 8001
python -m sentinelgate.cli assessment-session submit --profile profiles/policy.json --run-id $run --port 8001 --response response.json --out assessment.json
python -m sentinelgate.cli assessment-session report --profile profiles/policy.json --run-id $run --port 8001
python -m sentinelgate.cli assessment-session close --profile profiles/policy.json --run-id $run --port 8001
python -m sentinelgate.cli assessment-report --audit-root (Join-Path $workspace "audit") --run-id $run --format html --out report.html
```

Check every command's exit code and status before continuing. Expected statuses
are `SESSION_READY`, `ASSESSMENT_REVIEWED` with `locally_reproduced: true`,
`RUN_REPORT` and `RUN_CLOSED`. The GET decision should be ALLOW / APPROVED;
a separately recorded proposal using HEAD under this policy should be DENY /
SYNTAX_REJECTED. A correctly reviewed DENY is a successful gate evaluation.
Do not retry uncertain submissions automatically. Output files must not exist.
Close the service with Ctrl+C and clear the token from the second terminal.

## Assessment workflow

The separate decision-only workbench has four steps: **Website**, **Model**, **Review &
start**, and **Reporter**. Choose a saved authorized website or register a
policy in Website. Choose an operator-configured provider in Model. Review the
exact selected origin, allowed methods and model, then explicitly confirm one
model call. Missing configuration, an active run or an unavailable journal
prevents launch and is explained on the Review page.

Start assessment creates a persistent run, checks its policy and journal
identities, and requests one benign read-only GET proposal. A policy that
excludes GET cannot use this shortcut. Only an acknowledged, bound job launch
opens Reporter automatically. The job status and journal refresh while it runs;
provider failures or abstentions are not allowed or denied proposals. Close the
run when finished. Manual tools and managed evidence are separate tabs; existing
and saved runs are available under Reporter / Run management and recovery.

If a submission response is ambiguous, the shortcut stops on Review; inspect
the run ID and current job status before reopening the workspace. Do not retry
uncertain submissions automatically. Authentication and explicit authorization
are unchanged; navigation never starts model calls. The dashboard does not
send HTTP requests to the assessment target or grant execution authority.

## External LLM integration

The operator, not the LLM, owns the policy and run. Use `AssessmentSession`
from `sentinelgate.client` to start, attach, assess, report and explicitly
close. Submit the original response text from any compatible model or adapter.
Inspect status, `locally_reproduced`, decision and rule. Missing, invalid and
abstaining responses are not successful decisions. On ambiguous submission or
review failure, stop and reconcile the persistent record. No decision-only
client method grants execution authority. See the README for the full Python
contract, Groq and OpenAI-compatible provider configuration, and batch support.

## Reporter and managed execution boundary

Reports & evidence displays the latest 100 journal rows and counts over the
whole journal. It distinguishes declarations (including proposed weakness and
exploit categories), gate decisions, input errors, and separately imported
managed records. The shareable projection omits exact URLs, parameters,
payloads and arbitrary model text; retain original responses privately for
exact proposal review and use their canonical digest to correlate decisions.
Imported managed records remain unverified. HTTP status alone does not confirm
a vulnerability, and an ALLOW is neither an execution token nor a finding.

The separate Docker laboratory is for controlled managed-execution acceptance.
Its trusted mediator independently re-evaluates the current policy and evidence
before execution. The offline workspace does not automatically forward model
output to it. Do not give the model the operator token or direct target network
access. This release candidate does not include autonomous vulnerability
discovery or a general enforcement proxy for arbitrary third-party tools.

## Release acceptance

From the source distribution, run `python demos/release_smoke.py WHEEL OUTPUT`
where WHEEL is the candidate wheel and OUTPUT is a new absolute report
directory. The smoke test needs the existing service dependencies and installs
the wheel into a temporary directory without downloading dependencies. It
exercises the installed public CLI and authenticated service, checks gate
outcomes and persisted reviews, and exports static HTML. It makes no model
inference or target requests. The release manifest and regression reports
record the exact source identity, actual pass/skip counts, and untested items.

### Definition of Done

From a Windows PowerShell source checkout, install requirements and run the
complete isolated release regression and release-artifact checks:

```powershell
python -m pip install -r requirements.txt
$state = Join-Path $env:TEMP ("sentinelgate-release-" + [guid]::NewGuid())
$env:SENTINELGATE_CONFIG_DIR = Join-Path $state "config"
$env:AUDIT_LOG_DIR = Join-Path $state "audit"
New-Item -ItemType Directory -Force $env:SENTINELGATE_CONFIG_DIR | Out-Null
$env:SG_REQUIRE_RELEASE_CHECKS = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:LLM_PROVIDER_MODE = "mock"
python -m pytest -q -ra --tb=short -p no:cacheprovider --basetemp (Join-Path $state "pytest")
if ($LASTEXITCODE -ne 0) { throw "Regression suite failed." }
python demos/release_smoke.py (Join-Path $state "source.zip") --expected-version 0.1.0rc6 --source . --out (Join-Path $state "source-inventory.json")
if ($LASTEXITCODE -ne 0) { throw "Allowlisted source inventory failed." }
python -m build --outdir (Join-Path $state "dist")
if ($LASTEXITCODE -ne 0) { throw "Build failed." }
$wheel = Get-Item (Join-Path $state "dist\sentinelgate-0.1.0rc6-*.whl")
$sdist = Get-Item (Join-Path $state "dist\sentinelgate-0.1.0rc6.tar.gz")
$extracted = Join-Path $state "sdist"
python -c "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2])" $sdist.FullName $extracted
python -m build (Join-Path $extracted "sentinelgate-0.1.0rc6") --wheel --outdir (Join-Path $state "rebuilt-wheel")
if ($LASTEXITCODE -ne 0) { throw "sdist wheel rebuild failed." }
python demos/release_smoke.py $wheel.FullName --expected-version 0.1.0rc6 --out (Join-Path $state "wheel-inventory.json")
python demos/release_smoke.py (Get-Item (Join-Path $state "rebuilt-wheel\*.whl")).FullName --expected-version 0.1.0rc6 --out (Join-Path $state "rebuilt-wheel-inventory.json")
python demos/release_smoke.py $wheel.FullName (Join-Path $state "release-smoke-out") --expected-version 0.1.0rc6
if ($LASTEXITCODE -ne 0) { throw "Installed release smoke failed." }
git diff --check
if ($LASTEXITCODE -ne 0) { throw "Diff whitespace check failed." }
```

Report the test runner's actual pass, skip and failure counts. Confirm both
authorization stages, distinct `INTERRUPTED`, `FAILED` and `COMPLETED` states,
persisted observation counters, and historical report downloads after restart.
Do not mark the release ready with a failed check or an unverified acceptance
item.

The API's FastAPI/OpenAPI version is `1.0.0`; the installable package and this
release candidate are `0.1.0rc6`. Publication transaction versions `v1` and
`v2`, and the assessment interchange protocol version, are separate schema
compatibility identifiers.

### Review actual managed observations next to gate decisions

The desktop launcher enables a metadata-only catalog for the existing local
`audit_logs` directory, when present. In Reporter, choose **Refresh local
observations**. The catalog reads recent managed runtime audit records (not
pytest session directories); it is bounded and does not execute requests,
contact providers, import evidence into the gate, or modify any audit files.

The desktop dashboard is the primary user interface. Reporter provides a
read-only **Check managed backend** button for the existing local service on
port 8000. This is a fixed loopback health check, not a target request, proof of
readiness to execute, or an authorization grant. The legacy backend console is
retained for independently authorized laboratory work; the dashboard no longer
links to it. No operator credentials are shared with the decision-only workspace.

The observation view defaults to exact decision matches for the selected report.
Choose **Historical / unrelated records** to inspect other records separately.
The last website identifier, provider display name and report identifier are remembered in browser
storage on the same origin. On login, available selections are restored and the
last report can be read; ambiguous or missing saved provider names require a new
selection. Active execution, consent, model jobs, credentials and
report contents are never stored or restarted by this mechanism.

A different managed target ID is shown as `TARGET_MISMATCH`, even when the host
appears identical. Exact digest and decision matches are comparisons only, not
proof of authenticity, policy equivalence, or execution. The combined JSON
export contains the unchanged offline report and a separately labelled local
managed audit snapshot. It never counts those records as offline HTTP
observations or confirmed vulnerabilities. The current model-job label is
available only for the corresponding run in the current service session; it is
not a durable per-proposal provider attestation.

### Independent verification of connected responses

The connected runner pins the expected context digest in each valid proposal
submission, before the service writes its decision. It reproduces the complete
returned verdict locally using the same pinned policy and rule manifest, including
all filter outcomes. A mismatched or unavailable decision stops the runner with a
service error and is not counted as ALLOW or DENY. Invalid input and abstention
remain distinct from evaluated proposals. Local reproduction is a consistency
check, not authentication of the provider, evidence of execution, or a security
finding. External integrations still must route all proposed actions through the
gate and prevent direct model access to target execution.


### Accounting for pinned model submissions

The persistent `AssessmentSession` and connected runner record both gate decisions and normalized non-proposal outcomes. For direct HTTP integrations, use `POST /api/v1/runs/{run_id}/response` with `text` and the operator-pinned `context_digest`. A null or empty text represents no response. A successful pinned non-proposal acknowledgement includes `recorded_response: true`, the run ID and context digest. Unpinned legacy requests continue to record valid decisions as before, but do not journal non-proposals. The journal stores normalized status, reason and error codes, not raw non-proposal text; the connected runner retains its separate private response evidence. `response_outcome_counts` distinguishes these records, and `input_error_counts` includes both batch and pinned response input errors. Transport failures and inputs rejected before admission are not guaranteed to have a journal record; reconcile ambiguous writes rather than retrying. These records are not executed actions or confirmed findings.

### Assessment packages and saved reports

In Reporter, list saved reports and select an existing run without restoring it. The bounded index only lists candidate IDs; opening validates the journal. Close an active run before selecting another report. Coverage tables count every recorded decision, including rows outside the visible timeline. Missing trace steps are not passes; declared weakness categories are not demonstrated vulnerabilities.

Download the assessment package in JSON or static HTML. It contains the validated journal projection, aggregate coverage, exact target/proposal/decision matches from the optional independent local audit snapshot, and counts of unrelated records. A missing snapshot is reported as unavailable. Matching records remain unverified and do not establish execution in the offline run. Exports never call a model or website, restore a run, write evidence, or authorize execution.

### Defensive release acceptance

Run `python -m demos.defensive_acceptance --out acceptance.json` from the
source checkout with the service and test dependencies installed. Choose a new
output filename. This exercises authenticated, in-process HTTP routes using
fictional targets, exact context bindings, normalized responses, independent
decision reproduction, closure, persistence across restart and JSON/HTML
exports. It attempts no model inference and no target connections. The
acceptance record is not a penetration-test report.

Current report readers reconcile outcome totals, decision coverage and the
bounded display window. An inconsistent service report is rejected by the
reference client. This verifies accounting, not journal authenticity or
execution. The host dependency constraint on OpenTelemetry API below 1.46
matches the tested Docker lock's 1.45.x series and avoids FastAPI's deprecated
logs import until the upstream compatibility issue is resolved.

### Import a complete external decision transcript

Prepare a private UTF-8 JSON array of 1–32 original model response strings or
`null` (no response). For example, use a fictional authorized fixture:

```json
["not JSON", null, "{\"outcome\":\"ABSTAIN\",\"reason_code\":\"OTHER\"}"]
```

With an existing registered profile and authenticated local workspace service,
select a fresh run ID and use the same pinned profile locally:

```powershell
$run = (python -c "import uuid; print(uuid.uuid4().hex)").Trim()
python -m sentinelgate.cli assessment-session transcript --profile profiles/policy.json --run-id $run --port 8001 --responses transcript.json --out transcript-report.json
```

The command validates all input before creating the run, reviews and locally
reproduces each valid gate decision, reconciles each journal row, and closes the
run only after all rows are verified. Non-proposals remain distinct recorded
outcomes. A DENY is a successful gate evaluation, not a failed transcript.
`TRANSCRIPT_REVIEW_REQUIRED` stops processing without automatically retrying or
closing an incomplete run. Inspect the run journal before any further action;
`attempted_rows` may exceed `verified_rows` after an ambiguous write. The input
is a bounded imported transcript, not attestation of fresh model inference or
website coverage. No provider or target request is made by this operation, and
no execution authority or vulnerability finding is produced.

### Reconcile the final provider and gate records

For a completed connected-model job on its own closed, persistent run, export
the exact matching assessment package. The original provider transcript is a
private `responses.jsonl` journal, not a browser job-summary JSON.

```powershell
python -m sentinelgate.cli assessment-report --audit-root "$audit" --run-id $run --connected-journal "$journal" --managed-audit "$managed" --out assessment-package.json
python -m sentinelgate.cli assessment-report --audit-root "$audit" --run-id $run --connected-journal "$journal" --managed-audit "$managed" --format html --out assessment-package.html
```

Omit `--managed-audit` when no separate local managed audit directory exists.
Set paths to the actual private journal and audit directories. The command is
read-only and never replaces output files. It verifies original response hashes,
run identity, policy/context digests, exact ordered outcome and proposal digest
bindings, locally reproduced decisions and non-proposal acknowledgements.
Only `MATCHING_RECORDED_TRANSCRIPT` exits successfully when a connected journal
is provided; incomplete or inconsistent results retain an explicit review
status and return exit code 2. Raw responses, model objectives and credentials
are not included in the package. This is a correspondence check, not proof of
provider identity, actual target coverage, or vulnerability exploitation.

## Passive assessment of captured website observations

For a website you are authorized to assess, use response metadata obtained by
the operator. This workflow neither visits the website nor starts an attack
agent. It applies all four deterministic passive header checks and optionally
asks a configured model to interpret **only the redacted header summary**. An
LLM claim is accepted only when it agrees with the independent check. Disagreeing
or invalid claims remain separate from observations.

Save a private `captures.json` containing up to eight observations. An example
for the fictional quickstart policy above is:

```json
{
  "version": 1,
  "observations": [
    {
      "url": "https://quickstart.invalid/",
      "method": "GET",
      "status_code": 200,
      "headers_complete": true,
      "headers": [
        ["Content-Type", "text/html"],
        ["X-Content-Type-Options", "nosniff"]
      ]
    }
  ]
}
```

Set `headers_complete` to true only if all original response header fields were
captured (duplicate fields must be separate pairs). Otherwise the checks remain
inconclusive where applicable. Do not include cookies or credentials; unselected
header fields are omitted from the redacted summary, and raw values and URLs
are not exported. A matching declared scope does not authenticate the capture.

```powershell
python -m sentinelgate.cli passive-assessment --profile profiles/policy.json --observations captures.json --out passive-report.json
```

To use an existing trusted Groq configuration, add `--provider` with its
path and optionally `--env-file` with the private provider environment file.
A separately obtained model response can instead be imported via
`--model-responses`: a JSON array of original JSON response strings or null,
one per observation. Each response must contain exactly a `checks` array with
one `check_id` and `outcome` pair per registered passive check. The model has
no execution interface and receives no original URL or raw headers. The
configured provider receives at most one request per observation and is not
retried on failure. No target requests occur.

The JSON report contains observed, not observed, inconclusive and not
applicable counts, independent reason codes, per-model-claim ACCEPT/REJECT,
capture metadata provenance and the pinned evaluation context digest.
A completed review is not a complete penetration test or proof of a
vulnerability. Incomplete model review returns exit code 2 but still writes
the report. Output files are exclusively created and must not already exist.

See [Assessment interchange and offline evidence import](ASSESSMENT-INTERCHANGE.md) for the versioned assessment protocol, provider matrix, and offline tool adapters.
