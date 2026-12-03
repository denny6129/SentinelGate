# SentinelGate 0.1.0rc1 — researcher quickstart

SentinelGate is an independent policy gate for structured LLM web security
assessment proposals, with a secondary human-readable reporter. It is not a
penetration-testing model, a transparent interception proxy, or a proof that a
website is vulnerable. A compatible application must explicitly use the gate;
prevent direct model/tool access to the target outside the trusted boundary.

## Install and choose a mode

Use Python 3.11 or newer. From a dedicated environment, install the provided
wheel (verify its SHA-256 against the release manifest first):

```powershell
python -m pip install .\sentinelgate-0.1.0rc1-py3-none-any.whl
python -m sentinelgate.cli --version
python -m sentinelgate.cli --help
```

The standalone CLI has no third-party runtime dependencies. For the local
workbench and persistent API, install the service extra from the local wheel:

```powershell
python -m pip install "sentinelgate[service] @ file:///C:/path/to/sentinelgate-0.1.0rc1-py3-none-any.whl"
```

Replace the path with the actual wheel location. For the optional connected
runner, also install the `providers` extra; its API keys belong in a private
operator-controlled environment or configuration file, never in a proposal.
Module commands work without invoking generated Windows executable launchers.
Do not change operating-system trust or execution policies to launch the tool.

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
