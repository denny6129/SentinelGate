# Human-operated live header checks

Start in the candidate checkout. For a local acceptance run use these two PowerShell terminals in the same folder.

**1. Start a local test HTTP server you own or are authorized to test.**

Point `docs/examples/supervised/profile.json` and `catalog.json` at that server.

**2. Start the local approval dashboard.** The example uses the existing Groq provider configuration. Supply your credential privately as LLM_API_KEY or add --env-file followed by the path to your existing private provider environment file. A provider call can consume credits.

```powershell
$out = Join-Path $env:LOCALAPPDATA ('SentinelGate-run-' + [guid]::NewGuid().ToString('N'))
& .\.venv\Scripts\python.exe -m sentinelgate.cli supervised-headers --profile .\docs\examples\supervised\profile.json --catalog .\docs\examples\supervised\catalog.json --provider .\docs\examples\capture-review\groq.json --out $out
```

Open the private localhost link printed in terminal 2. Click **Request recommendation**. The first terminal should remain quiet. Inspect the proposal and exact URL. Use **Preview edit** to substitute another pending catalog entry and confirm that editing sends nothing. Click **Send through gate** once. The first terminal should show exactly one HEAD request. The controller records the result and asks the configured model for its next recommendation. Decline the second one. The final report should show one observation, one refusal and CATALOG_INCOMPLETE. Repeat with a new output directory and approve both to get CATALOG_COMPLETE. Stop the dashboard and the fixture with Ctrl+C.

## Scope and evidence

The catalog maps up to 16 unique operator-defined IDs to exact canonical HTTP(S) URLs. The profile must authorize HEAD and the destination origin. Use permission from the site owner and choose endpoints approved for header inspection. Queries, bodies, custom headers, authentication, cookies and redirect traversal are unsupported. Each catalog entry permits at most one dispatch. The HTTP transport applies the profile's destination IP restrictions and verifies TLS. Register a separate model provider destination. Catalog IDs and redacted observations are sent to the configured model. Use nonsensitive IDs. Model prose never selects a URL.

The local dashboard requires its private session token and current one-use revision for each decision. Keep the link private. The assessment folder must be new and have an existing private parent. journal.jsonl records proposals, edits, decisions, authorized requests and redacted response metadata. Completed runs also have report.json. The closing note is labeled unverified. A transport failure can mean a request was sent without a usable response. No retry is performed. A crash after authorization can leave the outcome unknown. Inspect that journal; the application does not resume or redispatch an interrupted action. Protect this directory using the operating system's access controls.

Completion means that all registered HEAD observations were collected. No site-wide vulnerability coverage or exploitability is inferred. This workflow has a dedicated local approval dashboard and is launched separately from the evidence-import workbench. It is intended for a trusted single-operator machine. Other processes with independent credentials or network access are outside its enforcement boundary.
