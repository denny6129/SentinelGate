# Session recovery and archive integrity

## Operating model

Use one service process, one trusted local operator and private local storage. The reviewer label
identifies the authenticated workspace operator. It cannot distinguish people sharing a token.
Keep model credentials, the workspace token and the integrity key out of review notes and exports.
Only configured secret values can be reliably redacted. Inspect older files before sharing them.
Credential retention is session-only by default: browser-submitted provider keys remain only in the
service process. A key is written to the configured provider environment file (the desktop launcher
prints this path; commonly the checkout's `.env`) only when the operator explicitly selects
**Persist provider and role credentials**. This mode assumes one trusted local operator with exclusive
access to the workspace. Remove a saved provider key with
`DELETE /api/v1/supervisor/provider-credentials` and a JSON body containing `credential_env`, or edit
the printed environment file directly, then restart SentinelGate. Role credentials are always
session-only and are discarded when the service stops.

Authenticated browser sessions use an `HttpOnly; SameSite=Strict` cookie. The default lifetime is
1800 seconds (30 minutes), slides on authenticated activity, and is shared by browser tabs. Closing a
tab alone does not stop the service or end the session. Set `SENTINELGATE_SESSION_TTL_SECONDS` to a
positive integer (maximum 86400) to change the lifetime. `SENTINELGATE_EXIT_ON_CLOSE=1` enables the
logout-close exit path and is set only by the interactive local dashboard launcher. The API, headless
CLI, and tests remain disabled unless they explicitly opt in. With it enabled, explicit logout arms a
short grace period; logout then page close may stop the service, while a quick re-login or authenticated
heartbeat cancels shutdown. A tab close without logout never arms shutdown.

## State transitions

| From | Event | Result |
| --- | --- | --- |
| RUNNING | Checkpoint | AWAITING_APPROVAL |
| RUNNING or AWAITING_APPROVAL | Operator pause | PAUSED |
| PAUSED | Reject pending request | PAUSED |
| PAUSED | Explicit resume | AWAITING_APPROVAL if pending, otherwise RUNNING |
| AWAITING_APPROVAL | Current authorized decision | Reserved during callback, then resolved once |
| Active | End of budget | BUDGET_EXHAUSTED before optional progress suspension |
| Active | Stop, failure or completion | STOPPED, FAILED or COMPLETED |
| Unfinished durable session | Restart | INTERRUPTED, pending approval discarded |
| COMPLETED or BUDGET_EXHAUSTED | Authorized continuation | RUNNING with a new revision |

Human authorization and policy checks remain separate. The supervisor reserves a decision while
the callback runs outside its immediate lock. Other decisions fail while reserved. The callback
thread can read the approval binding once. Inspect uncertain outcomes manually before further work.
Recovery never repeats an operation. The enforced lock order is workspace, runner continuation,
supervisor, repository ledger, then archive publication. A thread may re-enter an owned lock.
Acquiring a new lower-ranked lock fails immediately. Release locks in reverse order.
Archive writers also acquire operating-system locks in sorted directory order.

Decision callbacks and generation run outside these locks. The HTTP client checks the boundary
before dispatch. Reviews reuse worker attribution. Runtime health checks copy process state
before network I/O. The legacy connected workflow reserves a mutation under the broker mutex
and returns a busy response for overlapping requests. The underlying callback runs after the
mutex is released. Archive listings snapshot workspace state before reading files.
This model supports one journal writer per session.

Authenticated browser mutations require a matching local origin. Native clients without browser
fetch metadata may omit the origin only on routes that previously allowed it. Duplicate origins
and cross-site requests are rejected. Login and shutdown beacons retain their own credential
requirements. The export path filters known secrets and common credential fields in memory
without rewriting stored history. Unknown credentials embedded in historical free text cannot
be identified reliably. Inspect legacy material before sharing it.

## Records and review

The authoritative ledger is session-events.jsonl. New events append with a file flush and fsync.
The session-state.json projection carries the last journal revision. Opening a writable repository
rebuilds missing or stale projections. Archive listings suppress this repair. Replay retains malformed
bytes on disk and reports detected integrity issues. Events remain resident in memory. Accounting
still scans events, so size and replay time grow with the session.

A review binds the ordered content to a SHA-256 digest including recorded policy, evidence,
evaluations, outcomes, withdrawals, remediation and the local catalog revision. Publication bookkeeping
does not invalidate the digest. A new reviewable event invalidates sign-off even if reopening was
interrupted. Old unsigned review markers cannot establish a current digest. Historical snapshots
retain the recorded state. Partial coverage remains incomplete after sign-off.

## Closing a signed review

The workspace projects the current stage and stage history from the journal. Existing sessions
use their authorization, continuation and terminal outcome records. A terminal outcome opens
review and reporting. It never signs the review. Supervised sessions enforce stage-gated
action execution across DISCOVERY_BASELINE (RECON), SURFACE_INVENTORY (RECON and
ENUMERATION), and CONTROL_VERIFICATION (all declared types remain subject to policy and approval).
The full forward chain and controlled returns from verification to baseline or inventory
are journal transitions exposed only after the worker has stopped. The direct
baseline-to-verification shortcut is retained for historical journal compatibility only
and is not offered by the public stage endpoint. POST /api/v1/supervisor/stage requires an authenticated
operator, an authorized session, a stopped worker and the current session ID and journal
revision. It cannot advance a live worker. After a normal terminal outcome the only next
stage is archival, subject to the checks below.

After sign-off, check the published revision and any incomplete coverage. Select **Archive signed
review** only when further review, continuation and deletion are no longer needed. Cancel is the
default. The authenticated workspace checks the request origin, session ID, current revision and
explicit confirmation. It requires a published report matching the signed review digest.

The final `STAGE_TRANSITIONED` entry records the operator, report identity and signed source
revision. The journal advances by one entry while the published report keeps its original revision.
The workspace blocks further journal changes and deletion. This application-level lock does not
protect against direct filesystem changes. Use the separate integrity procedure below when a
cryptographic seal is required.

## Publication

REPORT_GENERATION_REQUESTED and REPORT_GENERATED record the request and snapshot boundary in the
session ledger. The latter is a legacy revision identifier. Completion, failure and recovery receipts
use publication-events.jsonl in the run folder so they do not advance the source revision.
On startup the archive service checks journal sequence, session identity, report event ID and
source revision. A missing success receipt is reconstructed only after both JSON and HTML match
their mirror. A newer request without a committed snapshot receives an interrupted failure
receipt. The archived status distinguishes the published revision from the current journal head.
A newer decision leaves the older snapshot stale. Repeated recovery appends no duplicate
receipt. Ambiguous records require manual reconciliation. Sealed and pre-receipt archives
are excluded from automatic receipt repair.

Each version 1 or 2 publication transaction identifies the session, prior JSON digest, new
generation, paths and digests. PREPARING leaves the current files intact. READY follows
validation of the staged files. Current files are replaced individually and history is
installed without overwrite. Readers must respect the pending marker until validation
completes. The supervised workspace scans sg- folders on mount. Interrupted PREPARING
recovery returns to the previously verified generation after checking its artifacts; a
verified READY transaction completes forward from its staged artifacts. This is recovery
to a known boundary, not journal rollback or event replay. Native historical v1 reports
remain readable and v1/v2 publication transactions remain supported. This applies only
to local reports. No provider or target is contacted.

If the dashboard reports stale content, check storage availability and access permissions. Use
Regenerate report on the current stopped session. For an ambiguous marker, missing generation,
changed mirror path or sealed archive, stop writers and preserve both complete trees, including
hidden files. Restore the original mirror configuration and consult the operator responsible for
the archive. Compare against a separately trusted copy before restoring to an isolated directory.
Never delete a marker to force publication or replace a baseline. Legacy unversioned markers need
manual review. Windows file data is flushed but directory fsync is POSIX-only. The process-crash
tests do not establish power-loss safety, network filesystem support or cross-volume atomicity.

## Integrity and interchange

Seal only a quiescent session. Sealing shares the publication writer lock and installs the manifest
without replacement. v1 covers top-level JSON only. v2 recursively covers JSON, JSONL, HTML and
SARIF. Check covered_files and state together. UNSEALED and KEY_UNAVAILABLE provide no verification.
INCOMPLETE indicates pending publication. A mismatch or invalid signature requires investigation.
The historical API exposes X-Archive-Coverage, X-Source-Verified and X-Artifact-Mode. Rendered HTML
and SARIF derive from selected JSON. These response bytes have no independent signature.

The local catalog uses [OWASP WSTG v4.2 index titles](https://github.com/OWASP/wstg/blob/v4.2/document/README.md)
from the OWASP WSTG contributors under the [project license](https://github.com/OWASP/wstg/blob/v4.2/LICENSE).
The 97 top-level controls include the API section. The introductory business logic section
is excluded. The eight INPV-05 children and two INPV-11 children roll into their respective
parents. Each family contributes at most one entry to the denominator.

The 31 local classification associations are suggested mappings. Controls without an association
remain UNMAPPED. A mapping supplies no evidence of applicability, evaluation or remediation.
[CWE-16](https://cwe.mitre.org/data/definitions/16.html) and
[CWE-840](https://cwe.mitre.org/data/definitions/840.html) are prohibited grouping identifiers.
Preserved legacy groupings must not be used for new vulnerability mappings.
[CWE-1188](https://cwe.mitre.org/data/definitions/1188.html) applies only to insecure initial
defaults. [CWE-841](https://cwe.mitre.org/data/definitions/841.html) requires evidence of
incorrect workflow enforcement. Confirm the specific cause before using either candidate.
Neither is a universal replacement for a broad classification.

Native SARIF 2.1.0 uses location-independent results. No source region is inferred.
Repository-specific ingestion is unsupported. Install jsonschema and sarif-tools for the optional
bundled-schema and loader tests.

## Provider diagnostics

Model attempts are journal events. The HTTPX request hook counts HTTP dispatch attempts separately,
including SDK retries and format fallbacks. A dispatch attempt need not reach a server.
The timeout counter covers final timeout failures surfaced by the SDK. It cannot observe
individual timeouts hidden by successful SDK retries. Attempt latency includes adapter time.

Set SG_PROVIDER_CONTEXT_TOKENS to a positive integer matching the deployment. The default 32768
is a local token ceiling, not a model capability claim. The adapter reserves the requested maximum
output and counts serialized messages including fixed instructions. It uses an attached
tokenizer when provided and otherwise estimates with UTF-8 bytes. Provider-specific chat
templates may add overhead. The user-context character limit still bounds optional history
and snippets. If retained structured context or the complete request exceeds the configured
budget, generation fails before HTTP dispatch. Runtime and report diagnostics expose the configured
ceiling, estimation method, SDK dispatch attempts, confirmed responses and exact stop reason. Stop
reasons distinguish invalid configuration, provider timeout, no progress and budget exhaustion.
Diagnostics retain counts, not prompt content.

## Windows verification

From the checkout, create an environment and install prerequisites while connected.
For a disconnected installation supply a local wheelhouse containing all dependencies.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt "setuptools>=70.1" jsonschema sarif-tools
python -m pip install --no-index --no-deps --no-build-isolation .
python -m pip check
python -m compileall -q sentinelgate reporting contracts evidence_store
$env:AUDIT_LOG_DIR = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
python -m pytest -q -ra --tb=short
git diff --check
git status --short
```
