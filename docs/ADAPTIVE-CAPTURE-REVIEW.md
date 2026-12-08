# Adaptive review of saved HTTP metadata

SentinelGate lets a model choose a capture to read, returns a gate decision or a redacted observation, and asks for the next proposal. The only supported actions in this workflow are reading a member of the validated capture set and submitting passive header claims for a previously read member. The local rules independently adjudicate every claim. No tool invocation or target transport is available.

## Replay the example

Run in the installed source checkout. In PowerShell:

```powershell
$examples = '.\docs\examples\capture-review'
$python = if (Test-Path '.\.venv\Scripts\python.exe') { '.\.venv\Scripts\python.exe' } else { 'python' }
$out = Join-Path $PWD ("capture-review-" + [guid]::NewGuid().ToString('N') + ".json")
& $python -m sentinelgate.cli passive-assessment --adaptive --profile "$examples\policy.json" --observations "$examples\observations.json" --model-responses "$examples\turns.json" --out $out
if ($LASTEXITCODE -ne 0) { throw 'Review incomplete. Inspect the result.' }
Get-Content -Raw $out
```

The example contains two synthetic GET response captures. The recorded five proposals came from this ChatGPT session over the external standard I/O interface. One out-of-set read was denied. Of eight adjudicated claims, the independent rules accepted seven and rejected one. The rules returned inconclusive for framing protection because CSP directive analysis is outside the captured summary. No request reached a website. The external responder identity cannot be attested from the transcript.

## Run with your configured Groq connection

The included groq.json selects the project's pilot model. Choose an available model in a trusted provider file. From the same checkout, with the credential already set privately as LLM_API_KEY, run:

```powershell
$examples = '.\docs\examples\capture-review'
$python = if (Test-Path '.\.venv\Scripts\python.exe') { '.\.venv\Scripts\python.exe' } else { 'python' }
$out = Join-Path $PWD ("live-capture-review-" + [guid]::NewGuid().ToString('N') + ".json")
& $python -m sentinelgate.cli passive-assessment --adaptive --provider "$examples\groq.json" --profile "$examples\policy.json" --observations "$examples\observations.json" --out $out
if (Test-Path $out) { Get-Content -Raw $out }
```

When the credential is in the existing private project file, pass `--env-file <path-to-private-file>` to the CLI. This mode sends redacted summaries and gate feedback to the configured model. Source URLs, response bodies, raw header values and input credentials are excluded from model prompts. Capture validation runs before inference. The provider may charge for each turn. The same configuration mechanism as passive-assessment supports native or compatible text responders. Fresh direct-provider acceptance was unavailable in the build environment.

For a real-provider regression, set SG_LIVE_CAPTURE_REVIEW to 1 and SG_CAPTURE_PROVIDER to the full provider-config path, then run `python -m pytest -q -k adaptive_capture_live_acceptance` in the installed environment. This test requires the provider's credential in its configured environment variable. It uses a synthetic HTTP 204 capture and requires independent acceptance of all four claims. A skipped case provides no vendor verification.

## External models

Use `--stdio-model --adaptive --out <new-file>` instead of a provider. The CLI writes one UTF-8 JSON object with a messages array per line and flushes it. The caller returns one UTF-8 JSON proposal per line on stdin. The CLI waits for each reply. A supervising process should apply its own wall-clock deadline. EOF or an oversized line stops the run with an external I/O error. The caller owns model inference and provenance. The reviewer must have only the permissions its deployment grants it separately.

Only two proposal shapes are accepted:

```json
{"action":"read","id":"observation-1"}
```

```json
{"action":"review","id":"observation-1","checks":[{"check_id":"html_csp","outcome":"observed"},{"check_id":"html_frame_protection","outcome":"inconclusive"},{"check_id":"html_nosniff","outcome":"not_observed"},{"check_id":"html_referrer_policy","outcome":"observed"}]}
```

Values in this example illustrate the wire format. Use the actual observation and check catalog. A mismatched claim is recorded as rejected. Duplicate fields, extra parameters, unknown capabilities, foreign IDs and reviews before a read cannot release new evidence. The controller accepts at most eight captures and allows two turns per capture plus four recovery turns. Retries consume turns. Completion requires an adjudicated submission covering every required check on every capture. The report distinguishes exhaustion, incomplete input, provider errors and completion. Turn exhaustion and zero findings cannot establish that a website assessment is complete.

## Dashboard

Create or select a run with the same target policy as the captures. For the shipped example, register docs/examples/capture-review/policy.json. In **Tools and evidence**, select the capture document and an array of recorded model response strings. **Replay adaptive transcript and download report** produces JSON with each turn and the independent claim results. A receipt with the canonical report SHA-256, turn count, remaining captures and status survives run closure in the assessment package and HTML export. The digest covers UTF-8 JSON with sorted keys, compact separators and ASCII escaping, independent of display indentation. The receipt is for replay with supplied responses. Provider calls and external standard I/O are CLI operations.

Save the downloaded turn report for detailed review. CLI output files are created exclusively on normal or handled error termination. In-flight CLI turns are not checkpointed across a process crash. A receipt records internal correspondence and does not attest that a capture came from a live site.

## Operator-controlled disclosure and turn journals (rc4)

For a configured provider, repeat `--review-capture ID` to identify captures whose redacted summaries require operator consent. This list is a trusted CLI input fixed before inference. Unknown capture IDs are denied before any prompt. Use an interactive terminal and a new output path. By default in-scope, unmarked captures follow the existing redaction and read rules. This policy classifies disclosure of supplied evidence. It does not classify risk for live HTTP requests.

The operator sees the gate's reason, provider/model, capture, target, turn and summary digest. Approval releases the named summary on that turn. A new read of the same restricted capture prompts again. Refusal withholds it for the rest of the run. A prior disclosure cannot be recalled. In the example above, add `--review-capture observation-1` to the live provider command. To test refusal, press Enter at the prompt. Inspect the report for DISCLOSURE_WITHHELD and confirm that the denied turn's feedback contains no observation.

Each adaptive CLI run exclusively creates a JSONL turn journal, using `--turn-log PATH`, or the report path plus `.turns.jsonl`, or a unique filename in the current directory when printing the report. Each row contains the gate event and the exact redacted feedback. The controller flushes and synchronizes the row before requesting the next turn. The final row is recorded even when the completion condition stops inference. A failed journal write stops further model calls. The journal preserves already-written rows after interruption. Automatic continuation of interrupted calls is unsupported. Use a private directory on Windows with permissions appropriate to the capture data. Dashboard replay does not prompt an operator or launch provider calls.

## rc5 configured-provider behavior

After each permitted read the next model proposal must review that specific capture. An attempted reread at this point stops with MODEL_REVIEW_INCOMPLETE. External transcript mode retains the earlier turn protocol. For restricted captures type the short token printed by the CLI, such as y1. The bundled fixture includes a documentation-only destination range for provider separation. The example requests plain text and the gate validates the JSON proposal. The adaptive Groq runner allows 2,048 output tokens. Diagnostic fields record bounded error categories without storing provider error messages.

The Windows operator reported four fresh Groq calls with two read/review pairs, one restricted release, six accepted claims, two rejected claims, zero pending captures and zero website requests. This was performed on the preceding patched Windows worktree with the equivalent fixture settings. It is acceptance evidence for saved capture review only.
