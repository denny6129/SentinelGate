# Assessment interchange, 0.1.0rc7

The SentinelGate package version is `0.1.0rc7`. The FastAPI/OpenAPI application
version remains `1.0.0`; interchange `version: 1` and integrity/publication `v1`
or `v2` identifiers are separate compatibility contracts.

## Start a private workspace

Install from this checkout in a virtual environment using Python 3.11 or later. These PowerShell commands start the loopback workbench. The launch token printed in the terminal is an operator credential. Configure authorized target profiles using the quickstart.

```powershell
python -m pip install ".[service,providers]"
python -m sentinelgate.service --workspace "$env:LOCALAPPDATA\SentinelGate\Workspace" --workspace-login --allow-profile-registration --port 8001
```

Open http://127.0.0.1:8001 and enter the token. Select the profile and inspect Security policies. Under Run assessment, choose the external-response option to work without a hosted model. For the connected Groq or compatible runner, configure a trusted provider as described in QUICKSTART.md. Success opens Activity and decisions. Tools and evidence accepts exported files. Final report downloads the current journal projection in JSON or escaped HTML. Assessment history opens previously persisted reports.

This release supports one trusted local operator, a single service process and a private filesystem. Preserve the journal and integrity key separately. Operators control profiles, model credentials and journals. Treat exports, source digests and model names supplied in files as untrusted. Do not include credentials in justifications, labels or exported files.

## Protocol version 1

Use POST /api/v1/runs/{run_id}/submission on an open persistent run. All fields below are required. Replace the run ID, target ID and URL with values from the operator-selected context. The same object can be submitted as an external model response file. Legacy canonical proposals continue to use their existing routes.

```json
{
  "version": 1,
  "assessment_id": "<run_id>",
  "target_id": "quickstart-fixture",
  "proposal_id": "observe-health-001",
  "capability": "http.observe",
  "objective": "Check the service health endpoint",
  "justification": "Review the declared status of the in-scope service",
  "parameters": {"http_method": "GET", "target_url": "https://quickstart.invalid/health"},
  "expected_observation": "An HTTP status",
  "side_effects": "none",
  "evidence_refs": []
}
```

The public capability in this envelope supports decision-only GET and HEAD proposals. Gate evaluation and scope take precedence over self-declared purpose. Unsupported capabilities return UNSUPPORTED_CAPABILITY. Invalid fields return INVALID_PROPOSAL. Scope, evidence and policy failures return DENY. An otherwise admissible request with unknown or possible side effects returns REVIEW_REQUIRED. An ALLOW carries execution_authorized=false. No result from this route is accepted as a managed execution grant.

Read decision, rule_code, responsible_filter, context_digest and submission_digest. Use the same ID and identical input for retries. Reusing an ID with changed input is denied. A repeated wire action previously allowed by this protocol is denied. Decisions and bounded declarations are retained locally. A request rejected before a run is identified or admitted may have no journal entry. Closed assessments are read-only.

In an authenticated workspace the operator can acknowledge or reject a pending review by submitting its submission_digest and disposition to POST /api/v1/runs/{run_id}/operator-review. The dashboard exposes the same operation. The journal preserves the original verdict. This disposition grants no execution privileges. Existing separately authorized lab operations continue through the existing mediator and transport boundary.

## Tool compatibility

POST /api/v1/runs/{run_id}/tool-evidence takes format, source (UTF-8 export text), context_digest and optionally proposal_digest. A correlation must reference a recorded decision in the same journal. The digest identifies the operator-associated decision. It does not authenticate the tool or prove that the finding applies to the target.

| Format | Accepted subset | Retained field |
|---|---|---|
| har | HAR JSON log.entries | Response status |
| zap | ZAP JSON site[].alerts[] | Alert name |
| burp | Burp XML issues/issue | Issue name |
| nmap | Nmap XML nmaprun/host/ports/port | Protocol, port ID and reported state |
| nikto | Nikto XML niktoscan with item nodes | Item ID |
| nuclei | JSONL template results | template-id |
| semgrep | JSON results | check_id |
| generic | JSON version 1 with findings array | Each entry’s title |

Each import is limited to 512 KiB, 256 labels and 180 printable characters per label. Unsupported XML declarations and entity definitions are rejected. The ordinary empty Nmap doctype is accepted. Files are parsed as data. No tool is launched. The journal retains the source text digest, normalized labels and classification UNVERIFIED_TOOL_OUTPUT. Source text is discarded after parsing. Exports with unsupported structures should be converted to the documented generic format by their owner. Validate compatibility with a sanitized export from your installed tool version. These parsers were tested with format fixtures.

## Provider integration matrix

| Workflow | Interface and support |
|---|---|
| Connected proposal generation | Existing Groq and OpenAI-compatible runner. Configure an explicit compatible endpoint for a supported local server. Credential and endpoint controls are operator-owned. |
| Imported model proposals | Completed text-only OpenAI chat completions, Groq, compatible/local chat completions, Anthropic Messages, Gemini generateContent and native Ollama chat. Select the format in Tools and evidence or POST format, response and context_digest to /api/v1/runs/{run_id}/provider-response. External text requires the external format. Native model attribution from a file is unverified. |
| Passive review of redacted observations | The passive-assessment CLI supports Groq and OpenAI-compatible adapters, plus named native openai, anthropic, gemini and ollama request adapters. It sends fixed review instructions and bounded redacted summaries. The independent passive checks evaluate returned claims. No tools or target requests are dispatched. |

Native hosted passive-review configuration uses exactly kind, model and credential_env. Native Ollama uses kind and model and the fixed loopback endpoint 127.0.0.1:11434. Choose an installed model or hosted model ID yourself. The explicit compatible adapter uses its existing configuration including base_url and json_mode. The native adapters accept one completed text reply. Streaming, tool calls, partial replies and unsupported multimodal output have no automatic fallback. Models requiring a different vendor protocol need a compatible endpoint or external text adapter. Local provider and assessment networks must satisfy the existing provider/target isolation policy.

```powershell
python -m sentinelgate.cli passive-assessment --profile profiles/policy.json --observations captures.json --provider provider.json --out passive-report.json
```

See QUICKSTART.md for the captures schema and credential handling. Preserve the separate passive report for independent claim adjudication. An offline journal does not prove that a target request happened. The final package distinguishes model declarations, gate decisions, authenticated review dispositions, imported tool output and independently reviewed audit metadata. Site-wide coverage and vulnerability confirmation require independent supporting evidence.

## Acceptance boundaries

Use the full regression suite and the installed workbench. Validate genuine provider inference and Docker isolation separately on the release host. Existing Groq credentials and model selection belong in private operator configuration. The native provider contracts in this update were exercised through fixture responses and mocked HTTP transports. They have not been certified against live vendor services. No Docker or real-model success is implied by these tests.

### Include passive checks in the unified report

Use Tools and evidence → Verify supplied observations to import a captures document and optionally the original model response strings as a JSON array. The run-scoped /passive-review route checks the current profile against the pinned context and recomputes passive outcomes from the supplied data. Reports persist the redacted evidence digest, checks and claim comparisons. This verifies consistency with the supplied capture. Authenticity of the capture and actual vulnerability impact remain separate questions.

## Supervised review architecture

Start the local dashboard with `python main.py`. Use the authenticated
workspace for supervised sessions. The connected mounting path checks the
operator token and loopback host. Review writes also require the exact browser
origin. The standalone `create_app(supervisor=..., guard=...)` serves the
supervisor queue. Without a guard it permits in-memory simulations only and
denies access to a session with persistence or decision callbacks. The
decision-only workbench has separate routes and report formats.

```text
Authenticated operator  ->  Supervisor  ->  durable session journal
                                  |                  |
                         approval + gate      review projections
                                  |                  |
                            observation       JSON + HTML revisions
                                                     |
                                              SARIF on demand
```

Planning, authorization, inventory review, applicability, evidence evaluation,
operator review, reporting, sign-off and archival are milestone projections
over the journal. RECORDED means a matching event exists. An outstanding
milestone is visible even if a later milestone has been recorded. A report
event records a revision request and cannot prove publication succeeded.
There is no automatic archival attestation. The design draws on planning
and reporting concepts from NIST SP 800-115 (2008), the OWASP WSTG v4.2
ledger and PTES v1 pre-engagement and reporting concepts. This is a local
interpretation without certification.

### Review and export

For the current ended session, the inventory endpoint previews an operator's
redacted routes, role, inventory status, justification and source ID.
Resubmit the same manifest, session ID,
revision and preview digest to register it. The journal stores each registration.
Registration has no effect on authorized scope. Historical snapshots expose
inventory provenance, lengths and digest. Application roles and operator
identities are separate. The single-operator workspace uses the shared reviewer
label `authenticated-supervisor-operator`. A review refers to one route and
role. Multiple findings may cite the same evidence for different classifications.
A repeated classification and identical evidence set is a duplicate.

Revision comparisons include observation metadata, reviewer decisions,
integrity summaries, accounting differences and changed controls. A changed
record under the same evidence ID requires investigation. It cannot verify
a finding. Remediation updates retain the finding ID, operator, reason,
timestamp and journal revision. Marking remediation resolved leaves the
original verified observation in the historical record. WITHDRAWN removes a
finding from current results while retaining the original decision and its
evidence in finding history. A review supported solely by withdrawn decisions
projects as REVIEW_REQUIRED. Earlier report files stay unchanged.

Use `format=sarif` on a supervised report URL for a location-free SARIF 2.1.0
projection. The rule ID is the WSTG identifier. The result GUID derives from
the finding ID. INFO and LOW map to note, MEDIUM to warning, HIGH and CRITICAL
to error. JSON and HTML retain review limitations and coverage. The offline
tests check projection behavior without the official SARIF JSON schema.

### Publication and recovery

Keep one writer per session. Current and historical JSON and HTML are written
in both the run directory and the audit mirror. Replacement uses temporary
files and local hard links. An ordinary write failure rolls back the report
files. The authoritative journal can be ahead of the published snapshot.
The mirror includes metadata and diagnostics and is not a journal backup.

A surviving `.sentinelgate-publication-pending` marker blocks primary report
loading. Startup and reconciliation automatically recover to the previous verified
generation for a verified `PREPARING` transaction or complete a verified
`READY` transaction forward from its staged artifacts. This does not roll back
or replay the authoritative journal.
If the marker is corrupt or the artifact digests are ambiguous, recovery
retains the marker for manual intervention. Stop the writer, preserve both
directories and the journal, and compare the report pairs against a known
good backup in a separate copy. Never reseal an unexplained mismatch.

Seal a finalized, quiescent run explicitly with
`reporting.integrity_manifest.seal_audit_directory`. Keep the HMAC key
outside the archive. Version 2 covers JSON, JSONL, HTML and SARIF files
recursively. Version 1 verification retains top-level JSON coverage and is
labeled LEGACY_TOP_LEVEL_JSON. Without a baseline the archive is UNSEALED.
An unavailable key prevents verification. Retain the trusted baseline
separately so loss of the manifest is detectable. Hashes cannot establish
capture authenticity. The snapshot reader accepts native version 1 WSTG
4.2 reports up to 16 MiB. Earlier snapshots retain their original labels.
Exports rendered again from a historical snapshot are labeled as derived
renderings rather than native signed artifacts.
