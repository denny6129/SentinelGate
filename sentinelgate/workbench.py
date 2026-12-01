"""Local decision-only workbench. No provider credentials or target execution."""

import base64
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import Body, HTTPException
from fastapi.responses import HTMLResponse

from contracts.schemas import load_target_profile
from sentinelgate.branding import FAVICON_LINK, LOGO_SVG


def describe_profile(profile):
    return {
        "version": 1,
        "target_id": profile.target_id,
        "base_url": profile.base_url,
        "authorized": profile.authorized,
        "allowed_origins": sorted(profile.allowed_origins),
        "allowed_methods": sorted(profile.allowed_methods),
        "allowed_header_names": sorted(profile.allowed_header_names),
        "allowed_ip_cidrs": sorted(profile.allowed_ip_cidrs),
        "max_payload_length": profile.max_payload_length,
        "scope_description": profile.scope_description,
        "tech_stack": list(profile.tech_stack),
    }


def mount_workbench(app, profiles):
    app.add_api_route("/", serve_workbench, methods=["GET"], include_in_schema=False)

    @app.get("/api/v1/evaluation-contexts/{context_id}")
    def context_details(context_id: str):
        profile = profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})
        return describe_profile(profile)

    @app.post("/api/v1/profiles/validate")
    def validate_profile(body: object = Body(...)):
        # Reuse the authoritative file loader without registering or saving a policy.
        try:
            raw = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(raw) > 65536:
                raise ValueError("Profile too large")
            with TemporaryDirectory(prefix="sg-profile-validation-") as folder:
                path = Path(folder) / "candidate.json"
                path.write_bytes(raw)
                profile = load_target_profile(path)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise HTTPException(400, detail={"code": "INVALID_PROFILE"}) from None
        except OSError:
            raise HTTPException(503, detail={"code": "PROFILE_VALIDATION_UNAVAILABLE"}) from None
        return {"valid": True, "registered": False, "profile": describe_profile(profile)}



STYLE = """
.login-screen{min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--nav)}.login-card{width:min(100%,460px);padding:30px;background:white;border-radius:14px;box-shadow:0 12px 40px #0003}.login-card .brand{color:var(--ink);margin-bottom:20px}.login-card h1{font-size:25px}.login-card #login-submit{width:100%;margin-top:16px}.login-card .help-label{margin:16px 0 14px;gap:8px;flex-wrap:wrap;align-items:center}.login-card .help-label label{margin:0;min-width:0;flex:0 1 auto}.login-card .help-label .help-wrap{margin:0;flex:0 0 22px}.login-card .help-trigger{flex:0 0 22px}.session-tools{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.session-tools button{min-height:32px;padding:4px 10px}.session-tools small{font-weight:650}
:root{color-scheme:light;--ink:#14283a;--muted:#526a79;--line:#d4e2e7;--nav:#102638;--accent:#126c75;--accent2:#dff3ee;--bg:#f1f6f7;--red:#a12b35;--amber:#87570c}
*{box-sizing:border-box}html{scroll-padding-top:18px}body{margin:0;color:var(--ink);background:var(--bg);font:15px/1.55 system-ui,-apple-system,sans-serif}a{color:var(--accent)}a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid #b66d09;outline-offset:3px}aside{width:242px;background:var(--nav);color:#eaf1f7;position:fixed;inset:0 auto 0 0;padding:25px 19px;overflow:auto;display:flex;flex-direction:column;gap:25px}.brand{display:flex;align-items:center;gap:11px;font-size:21px;font-weight:750;letter-spacing:-.6px}.sg-brand-mark{width:42px;height:42px;flex:0 0 42px}.nav-label{font-size:11px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#aabed0;margin-bottom:8px}nav a{display:block;color:#d9e8f4;text-decoration:none;padding:10px 12px;border-radius:7px;margin:3px 0}nav a:hover,nav a:focus-visible{background:#214554}nav a:first-child{background:#214554}.navfoot{margin-top:auto;color:#b1c7d7;font-size:12px}.navfoot a{color:#dce9f5}.shell{margin-left:242px;max-width:1600px}.topbar{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:20px 34px;border-bottom:1px solid var(--line);background:#fff;flex-wrap:wrap}.eyebrow{font-size:11px;letter-spacing:.14em;text-transform:uppercase;font-weight:750;color:var(--muted)}.mode{font-size:12px;font-weight:750;background:var(--accent2);color:#155a53;padding:5px 10px;border-radius:30px;white-space:nowrap}main{padding:30px 34px 50px;max-width:1360px;margin:auto}h1,h2,h3,p{margin:0 0 10px}h1{font-size:32px;line-height:1.15;letter-spacing:-1px}h2{font-size:21px;letter-spacing:-.3px}h3{font-size:15px}p,small{overflow-wrap:anywhere}.intro{display:flex;justify-content:space-between;align-items:flex-start;gap:15px;margin-bottom:22px}.muted,small{color:var(--muted)}.panel{background:#fff;border:1px solid var(--line);border-radius:11px;padding:22px;margin-top:18px;min-width:0}.section-title{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;flex-wrap:wrap}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.trio{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:16px 0 8px}.metric{border:1px solid var(--line);padding:16px;border-radius:9px;background:#fff}.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{display:block;font-size:29px;font-weight:720;letter-spacing:-.8px}.allow{color:#16685c}.deny{color:var(--red)}.warn{color:var(--amber)}.status{font-weight:620;font-size:13px;overflow-wrap:anywhere}.note{border-left:3px solid #267c82;background:#eef7f7;padding:12px 14px;border-radius:0 7px 7px 0;margin:12px 0;color:#304e59;font-size:13px}.warning{border-left-color:#b87b27;background:#fff7e9;color:#6b4c23}.line{height:1px;background:var(--line);margin:18px 0}label{display:block;font-size:13px;font-weight:650;margin:12px 0 5px}input,textarea,select{width:100%;border:1px solid #aebdcc;border-radius:7px;padding:10px 11px;background:#fff;color:var(--ink);font:inherit;min-width:0}textarea{font:13px/1.55 ui-monospace,Consolas,monospace;min-height:110px;resize:vertical}#proposal{min-height:245px}#batch{min-height:135px}input[type=checkbox]{width:auto;margin:0 7px 0 0;accent-color:var(--accent)}.checks{display:flex;flex-wrap:wrap;gap:10px 18px}.checks label,.check{display:flex;align-items:center;font-weight:500;gap:4px;margin:8px 0}button,.button{font:inherit;font-weight:650;border:1px solid var(--accent);border-radius:7px;background:var(--accent);color:white;padding:9px 14px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;min-height:39px}button.secondary{background:white;color:var(--accent);border-color:#b6c8cf}button:disabled{opacity:.45;cursor:not-allowed}.actions{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin:13px 0}.actions button{flex:0 1 auto}.actions input{flex:1;min-width:160px}.actions select{flex:1;min-width:140px}.pill{font-size:11px;font-weight:700;border-radius:6px;padding:4px 8px;background:#edf2f7;color:#52677b}.decision{font-size:22px;font-weight:750;letter-spacing:-.3px}.decision.allow,.decision.deny,.decision.warn{font-weight:750}.resultbox{border:1px solid var(--line);padding:15px;border-radius:8px;background:#f8fafc;min-height:90px;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:340px;overflow:auto;margin:10px 0;background:#f0f4f8;border:1px solid var(--line);border-radius:7px;padding:12px;font:12px/1.5 ui-monospace,Consolas,monospace;color:#29425a}ol.trace{list-style:none;padding:0;margin:12px 0}ol.trace li{border-bottom:1px solid var(--line);padding:9px 0;display:grid;grid-template-columns:1fr auto;gap:4px}ol.trace li small{grid-column:1/-1}.table-scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{font-size:11px;text-transform:uppercase;color:var(--muted);letter-spacing:.04em}td{max-width:230px}details summary{cursor:pointer;font-weight:650;color:#38566a}section[id]{scroll-margin-top:12px}.footer{margin-top:22px;font-size:12px;color:var(--muted)}[hidden]{display:none!important}@media(max-width:1050px){aside{width:210px}.shell{margin-left:210px}main{padding:24px}.topbar{padding:18px 24px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.grid,.trio{grid-template-columns:1fr}}@media(max-width:720px){aside{position:static;width:auto;padding:16px;gap:10px}.brand{font-size:19px}nav{display:flex;gap:6px;overflow:auto;white-space:nowrap}.nav-label,.navfoot{display:none}nav a{padding:7px 9px;margin:0;font-size:13px}.shell{margin-left:0}.topbar{padding:13px 16px}main{padding:20px 14px 36px}.panel{padding:16px}h1{font-size:26px}.intro{display:block}.metric{padding:12px}.metric strong{font-size:24px}.actions button{flex:1}.metrics{gap:9px}}
.preferences{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.login-card .preferences{justify-content:flex-end;margin-bottom:16px}.login-card .preferences button{width:auto;margin:0;padding:5px 10px;min-height:32px}.guide-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:12px 0}.guide-steps a{display:block;text-decoration:none;padding:12px;border:1px solid var(--line);border-radius:8px;background:var(--bg)}.guide-steps a:hover{border-color:var(--accent);text-decoration:underline}.guide-steps small{display:block;margin-top:5px}.advanced-runs{margin:12px 0}.help-wrap{display:inline-flex;position:relative;vertical-align:middle;margin-left:6px;max-width:100%}.help-trigger{display:inline-flex;align-items:center;justify-content:center;min-height:22px;width:22px;height:22px;padding:0;border:1px solid var(--line);border-radius:50%;background:var(--bg);color:var(--ink);font:700 12px system-ui;cursor:help}.help-tip{display:none;position:absolute;z-index:20;top:calc(100% + 6px);left:0;width:min(280px,78vw);padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--nav);color:#eaf1f7;font:400 13px/1.5 system-ui;box-shadow:0 6px 16px #0003;text-align:left;overflow-wrap:anywhere}.help-wrap:hover .help-tip,.help-wrap:focus-within .help-tip,.help-wrap[data-open="true"] .help-tip{display:block}.help-wrap[data-dismissed="true"] .help-tip{display:none}.help-label{display:flex;align-items:center;gap:4px;flex-wrap:wrap}.help-label label{margin-right:0}.help-label .help-wrap{margin-top:7px}.help-inline{display:flex;align-items:center;gap:4px;flex-wrap:wrap}.help-inline h2,.help-inline h3{margin-bottom:0}.help-inline .help-wrap{margin-bottom:3px}html[data-theme="dark"]{color-scheme:dark;--ink:#e7f0f3;--muted:#a9bec9;--line:#38505f;--nav:#0d202f;--accent:#56c5bb;--accent2:#1d443e;--bg:#101e2a;--red:#ff9da8;--amber:#f6cb86}html[data-theme="dark"] :is(.panel,.metric,.topbar,.login-card,input,textarea,select,button.secondary){background:#192d3b;color:var(--ink);border-color:var(--line)}html[data-theme="dark"] :is(button,.button){color:#102638}html[data-theme="dark"] button.secondary{color:var(--accent)}html[data-theme="dark"] .help-trigger{color:var(--ink)}html[data-theme="dark"] .mode{color:#a7e5d6}html[data-theme="dark"] .allow{color:#8de1c6}html[data-theme="dark"] .pill{background:#263e4d;color:#cee0e8}html[data-theme="dark"] .note{background:#17383b;color:#cae8e5}html[data-theme="dark"] .warning{background:#443521;color:#f6d59e}html[data-theme="dark"] :is(pre,.resultbox){background:#10232f;color:#d4e4ec}html[data-theme="dark"] details summary{color:#c3dce6}html[data-theme="dark"] .help-tip{background:#263e4d;color:#f0f6fa}html[data-theme="dark"] .login-card .brand{color:var(--ink)}@media(max-width:1050px){.guide-steps{grid-template-columns:repeat(2,minmax(0,1fr))}}.grid>div:nth-child(2) .help-tip{left:auto;right:0}@media(max-width:1050px){.grid>div:nth-child(2) .help-tip{left:0;right:auto}}@media(max-width:720px){.help-tip,.grid>div:nth-child(2) .help-tip{position:fixed;top:auto;bottom:16px;left:12px;right:12px;width:auto}}@media(max-width:480px){.guide-steps{grid-template-columns:1fr}.preferences{gap:5px}}

"""

MARKUP = """
<div id="login-screen" class="login-screen"><div class="login-card"><div class="preferences" aria-label="Display preferences"><button type="button" class="secondary language-toggle" aria-pressed="false" lang="it">Italiano</button><button type="button" class="secondary theme-toggle" aria-pressed="false">Dark theme</button></div><div class="brand">__SG_LOGO__ SentinelGate</div><h1>Unlock workspace</h1><p class="muted">This local session protects engagement policies, model jobs and evaluation reports.</p><form id="login-form" hidden><label for="connected-token">Session token from the service terminal</label><input id="connected-token" type="password" autocomplete="off" required maxlength="128"><button id="login-submit">Unlock workspace</button></form><p id="login-status" class="status" role="status">Checking local service…</p><small>The token is not an LLM API key. It stays in this tab's memory and expires when the service stops. Reloading or signing out requires it again.</small></div></div>
<aside id="workspace-navigation" hidden><div class="brand">__SG_LOGO__ SentinelGate</div><div><div class="nav-label">Workspace</div><nav aria-label="Workspace navigation"><a href="#overview">Overview</a><a href="#engagements">Engagements</a><a id="connected-nav" href="#connected-panel" hidden>Model evaluation</a><a id="advanced-nav" href="#evaluate-panel">Manual gate tools</a><a href="#integration">LLM connections</a><a href="#reports">Reports &amp; evidence</a></nav></div><div class="navfoot">Local decision-only service<br>Model proposals never grant execution permission.<br><br><a href="/docs">API reference</a> · <a href="#integration">Integration guide</a></div></aside>
<div class="shell" id="workspace-shell" hidden><div class="topbar"><div><div class="eyebrow">Security assessment / Workspace</div><span id="status" class="status" role="status">Checking local service…</span></div><div class="session-tools"><div class="preferences" aria-label="Display preferences"><button type="button" class="secondary language-toggle" aria-pressed="false" lang="it">Italiano</button><button type="button" class="secondary theme-toggle" aria-pressed="false">Dark theme</button></div><small id="session-label">Local workspace</small><span class="mode">Execution: disabled.</span><button id="signout" class="secondary" hidden>Sign out</button></div></div><main>
<div id="overview" class="intro"><div><div class="eyebrow">Independent policy enforcement</div><h1>Evaluation workspace</h1><p class="muted">Bring your own model. Define your scope. Evaluate each proposed action.</p></div><button id="refresh" class="secondary">Refresh service</button></div>
<section class="panel quick-guide" aria-labelledby="guide-title"><div class="section-title"><div><h2 id="guide-title">Getting started</h2><p class="muted">Follow these steps for a connected evaluation. All advanced tools are still available.</p></div><button id="advanced-toggle" type="button" class="secondary" aria-expanded="false" aria-controls="evaluate-panel">Show manual gate tools</button></div><div class="guide-steps"><a href="#engagements"><strong>1. Choose a website</strong><small>Register or select an authorized policy.</small></a><a href="#integration"><strong>2. Choose a model</strong><small>Use an existing connection or create a provider configuration.</small></a><a href="#engagements"><strong>3. Start a run</strong><small>Lock in the selected policy for this evaluation.</small></a><a id="guide-evaluate" href="#evaluate-panel"><strong>4. Evaluate &amp; review</strong><small>Check the decisions and export the evidence.</small></a></div><p class="note">Evaluate-only mode: the model proposes actions, SentinelGate checks them, and no requests are sent to the target.</p><p id="guide-status" class="status" role="status">Select an authorized engagement to begin.</p></section><div class="metrics" aria-label="Run decision counts"><div class="metric"><span>Allowed</span><strong id="allows" class="allow">—</strong></div><div class="metric"><span>Denied</span><strong id="denies" class="deny">—</strong></div><div class="metric"><span>Recorded input errors</span><strong id="errors">—</strong></div><div class="metric"><span>Target HTTP observations</span><strong>0</strong></div></div><small id="metrics-note">Start or attach to a run to see its recorded outcomes.</small>
<section class="panel" id="engagements"><div class="section-title"><div><div class="eyebrow">01 / Authorization</div><h2>Engagements</h2></div><span class="pill">Operator-controlled</span></div><div class="grid"><div><label for="context">Registered engagement</label><select id="context" disabled></select><p id="setup" class="status" role="status"></p><pre id="scope">Select a registered engagement to inspect its policy.</pre><div class="actions"><button id="start" disabled>Start evaluation run</button><button id="close" class="secondary" disabled>Close run</button></div><details class="advanced-runs"><summary>Existing and saved runs</summary><label for="run-id">Existing run ID</label><div class="actions"><input id="run-id" maxlength="32" autocomplete="off" placeholder="32-character run ID"><button id="attach" class="secondary" disabled>Attach active run</button><button id="restore" class="secondary" disabled>Restore saved run</button><button id="archive" class="secondary" disabled>View saved report</button></div></details><p id="run-status" class="status" role="status">No active run.</p><small>A run pins an existing authorized policy. Closing it does not delete its journal.</small></div><div><h3>New engagement</h3><p class="muted">Build a versioned policy, validate it, and save it into your operator-managed profiles directory.</p><label for="target-id">Engagement identifier</label><input id="target-id" placeholder="my-authorized-lab" maxlength="80"><label for="origin">Base HTTP(S) origin</label><input id="origin" placeholder="https://your-authorized-host.example"><label for="origins">Additional exact origins (one per line)</label><textarea id="origins" rows="2" placeholder="Optional"></textarea><div class="note warning">Authorization is origin-wide, not path-only. A declaration does not establish legal permission. Only include targets you are authorized to assess.</div><label data-help-for="methods">Allowed HTTP methods</label><div id="methods" class="checks"></div><details><summary>Advanced policy limits</summary><label for="limit">Maximum payload length</label><input id="limit" type="number" value="512" min="1" max="1000000"><label for="cidrs">Allowed destination CIDRs (one per line)</label><textarea id="cidrs" rows="2" placeholder="Optional"></textarea><label for="headers">Allowed header names (one per line)</label><textarea id="headers" rows="2" placeholder="Optional"></textarea><label for="description">Scope description</label><input id="description" maxlength="2000"></details><label class="check"><input type="checkbox" id="authorized">I confirm that I am authorized to assess all listed origins.</label><div class="actions"><button id="validate" disabled>Validate &amp; download policy</button><button id="register-profile" hidden disabled>Register offline policy</button></div><p id="registration-help" class="muted" hidden></p><p id="profile-status" role="status" class="status"></p><small>Save the downloaded JSON in your workspace's <code>profiles</code> folder, then restart the same service command. Validation never activates a policy automatically.</small></div></div></section>
<section class="panel" id="evaluate-panel" hidden><div class="section-title"><div><div class="eyebrow">02 / Independent gate</div><h2>Evaluate model responses</h2></div><span class="pill" id="run-pill">No active run</span></div><div class="grid"><div><p class="muted">Paste a structured proposal, PROPOSE envelope or ABSTAIN response. Use any model that can return the published contract.</p><label for="proposal">Model response text</label><textarea id="proposal" spellcheck="false" placeholder="Paste a response here"></textarea><div class="actions"><button id="evaluate" disabled>Evaluate response</button><button id="example" class="secondary" disabled>Fill benign example</button></div><small>Do not paste credentials, private session tokens or other secrets. The sample is synthetic, not a model response.</small></div><div><h3>Independent outcome</h3><div class="resultbox" aria-live="polite"><div id="verdict" class="decision">No evaluation</div><p id="reason" class="muted">Gate decision and explanation will appear here.</p><ol id="trace" class="trace"></ol></div><details><summary>Structured result</summary><pre id="result">No result yet.</pre></details><div class="note">ALLOW is a policy decision, not an execution token. This service cannot send requests to the assessment target.</div></div></div><div class="line"></div><details><summary>Batch import (JSON array or JSONL)</summary><div class="grid"><div><label for="batch">Model proposals</label><textarea id="batch" spellcheck="false" placeholder="Paste recorded proposal objects"></textarea></div><div><label for="format">Input format</label><select id="format"><option value="json">JSON array</option><option value="jsonl">JSONL</option></select><label for="model-label">Optional model label (operator-declared)</label><input id="model-label" maxlength="256" placeholder="Model identifier"><div class="actions"><button id="batch-submit" disabled>Evaluate batch</button><button id="batch-export" class="secondary" disabled>Download result</button></div><p id="batch-status" role="status" class="status"></p><small>Batch import uses the existing proposal-only batch contract. It does not prove a model generated the input.</small></div></div></details></section>
<section class="panel" id="connected-panel" hidden><div class="section-title"><div><div class="eyebrow">Connected model · local operator</div><h2>Start model evaluation</h2></div><span class="pill">Decision only</span></div><p>Choose a trusted provider configuration loaded at service startup. Model calls may consume credits. No target traffic is sent by this workflow.</p><div class="actions"><button id="provider-load" class="secondary">Load trusted providers</button></div><label for="connected-provider">Trusted provider</label><select id="connected-provider"><option value="">Load an approved provider</option></select><label for="connected-task">Assessment objective</label><textarea id="connected-task" maxlength="2000">Propose a non-destructive, read-only observation for this authorized web engagement.</textarea><label for="connected-turns">Maximum model turns</label><select id="connected-turns"><option>1</option><option>2</option><option>3</option><option>4</option></select><div class="actions"><button id="connected-start" disabled>Start connected evaluation</button><button id="connected-refresh" class="secondary">Refresh status</button><button id="connected-cancel" class="secondary" disabled>Cancel model job</button><button id="connected-export" class="secondary" disabled>Download job summary</button></div><p id="connected-help" class="muted"></p><p id="connected-status" class="status" role="status">Select an engagement and start an evaluation run first.</p><pre id="connected-result">No connected job started.</pre><small>Primary model responses are preserved in the private workspace. Close the evaluation run after the job finishes.</small></section><section class="panel" id="integration"><div class="section-title"><div><div class="eyebrow">03 / Model interoperability</div><h2>LLM connections</h2></div><span class="pill">No credentials in browser</span></div><div class="grid"><div><h3>Existing agent or custom model</h3><p class="muted">Use the reference client in your own model orchestration code. It normalizes model responses and submits them to the selected run. All execution remains outside this evaluator.</p><pre id="python-example">Start a run to generate integration code.</pre><pre id="cli-example">Start a run to generate a terminal command.</pre><small>The local service is loopback-only, for one trusted operator. For a locked workspace, set SG_WORKSPACE_TOKEN privately in your client terminal to the current session token. Never send that token to a model provider. Do not expose this service directly on the Internet.</small></div><div><h3>Connected model runner</h3><p class="muted">Choose any model identifier and compatible API base URL (local or hosted), or use a preset. Save the downloaded configuration in the operator-approved providers folder and restart. For other native API protocols, use your own adapter or the external proposal client. No model is hardcoded into the gate.</p><label for="provider-kind">Provider protocol</label><select id="provider-kind"><option value="openai-compatible">Custom compatible API (local or hosted)</option><option value="groq">Groq preset</option></select><label for="provider-model">Model identifier</label><input id="provider-model" placeholder="Exact model ID chosen by you"><div id="endpoint-field"><label for="provider-url">Provider base URL (not the target)</label><input id="provider-url" placeholder="http://127.0.0.1:11434/v1"></div><label for="credential-env">Credential environment variable name</label><input id="credential-env" value="MODEL_API_KEY" maxlength="80"><label class="check"><input type="checkbox" id="json-mode" checked>Request JSON mode (if supported)</label><div class="actions"><button id="provider-export">Download provider config</button></div><p id="provider-status" class="status" role="status"></p><pre id="bridge-example">Start a run to generate the runner command.</pre><small>Keep your provider configuration outside the profiles folder. Set the credential privately in the terminal. The selected policy and task will be sent to that provider only when you explicitly launch the runner.</small></div></div></section>
<section class="panel" id="reports"><div class="section-title"><div><div class="eyebrow">04 / Reproducibility</div><h2>Reports &amp; evidence</h2></div><span class="pill" id="journal-status">Journal: checking</span></div><p class="muted">The server journal records decision identities and counts, not raw provider text. The local browser history shows outcomes from this tab only. External runner reports separately contain genuine response provenance.</p><div class="actions"><button id="report-refresh" class="secondary" disabled>Refresh server report</button><button id="report-export" disabled>Download server report</button><button id="history-export" class="secondary" disabled>Download browser outcomes</button></div><p id="report-status" role="status" class="status"></p><details><summary>Server report</summary><pre id="report">No report loaded.</pre></details><div class="line"></div><h3>Recent outcomes in this tab</h3><div class="table-scroll"><table><thead><tr><th>Proposal / row</th><th>Status</th><th>Decision</th><th>Rule</th></tr></thead><tbody id="history"></tbody></table></div><small>Raw responses are not stored in browser history. The last 100 outcomes are retained in memory until this tab closes. No secrets should be submitted as proposal fields.</small></section><div class="footer">SentinelGate · Local evaluation workspace · No target execution · <a href="/docs">API documentation</a></div></main></div>
"""

SCRIPT = """
'use strict';
const $=id=>document.getElementById(id);

// Display preferences only: no credentials, user input, or report data are persisted or translated.
const italian={
  "Unlock workspace": "Sblocca area di lavoro",
  "This local session protects engagement policies, model jobs and evaluation reports.": "Questa sessione locale protegge le politiche di autorizzazione, le attività del modello e i rapporti.",
  "Session token from the service terminal": "Token di sessione dal terminale del servizio",
  "Checking local service…": "Verifica del servizio locale…",
  "The token is not an LLM API key. It stays in this tab's memory and expires when the service stops. Reloading or signing out requires it again.": "Il token non è la chiave API del modello. Rimane nella memoria di questa scheda e scade all'arresto del servizio. Occorre reinserirlo dopo un aggiornamento della pagina o la disconnessione.",
  "Workspace": "Area di lavoro",
  "Overview": "Panoramica",
  "Engagements": "Ambiti autorizzati",
  "Model evaluation": "Valutazione del modello",
  "Manual gate tools": "Strumenti manuali del gate",
  "LLM connections": "Connessioni LLM",
  "Reports & evidence": "Rapporti ed evidenze",
  "Local decision-only service": "Servizio locale di sola valutazione",
  "Model proposals never grant execution permission.": "Le proposte del modello non conferiscono permessi di esecuzione.",
  "API reference": "Riferimento API",
  "Integration guide": "Guida all'integrazione",
  "Security assessment / Workspace": "Valutazione di sicurezza / Area di lavoro",
  "Local workspace": "Area di lavoro locale",
  "Execution: disabled.": "Esecuzione: disabilitata.",
  "Sign out": "Disconnetti",
  "Independent policy enforcement": "Verifica indipendente delle politiche",
  "Evaluation workspace": "Area di valutazione",
  "Bring your own model. Define your scope. Evaluate each proposed action.": "Scegli il tuo modello, definisci l'ambito e valuta ogni azione proposta.",
  "Refresh service": "Aggiorna servizio",
  "Allowed": "Consentite",
  "Denied": "Negate",
  "Recorded input errors": "Errori di input registrati",
  "Target HTTP observations": "Richieste HTTP al bersaglio",
  "Start or attach to a run to see its recorded outcomes.": "Avvia o collega una sessione per visualizzare gli esiti registrati.",
  "01 / Authorization": "01 / Autorizzazione",
  "Operator-controlled": "Controllato dall'operatore",
  "Registered engagement": "Ambito registrato",
  "Select a registered engagement to inspect its policy.": "Seleziona un ambito registrato per esaminarne la politica.",
  "Start evaluation run": "Avvia sessione di valutazione",
  "Close run": "Chiudi sessione",
  "Existing run ID": "ID sessione esistente",
  "Attach active run": "Collega sessione attiva",
  "Restore saved run": "Ripristina sessione salvata",
  "View saved report": "Visualizza rapporto salvato",
  "No active run.": "Nessuna sessione attiva.",
  "A run pins an existing authorized policy. Closing it does not delete its journal.": "Una sessione fissa la politica autorizzata. La chiusura non elimina il registro.",
  "New engagement": "Nuovo ambito autorizzato",
  "Build a versioned policy, validate it, and save it into your operator-managed profiles directory.": "Crea una politica versionata, convalidala e salvala nella cartella dei profili gestita dall'operatore.",
  "Engagement identifier": "Identificativo dell'ambito",
  "Base HTTP(S) origin": "Origine HTTP(S) principale",
  "Additional exact origins (one per line)": "Altre origini esatte (una per riga)",
  "Authorization is origin-wide, not path-only. A declaration does not establish legal permission. Only include targets you are authorized to assess.": "L'autorizzazione riguarda l'intera origine, non solo un percorso. La dichiarazione non conferisce permessi legali. Includi solo bersagli che sei autorizzato a valutare.",
  "Allowed HTTP methods": "Metodi HTTP consentiti",
  "Advanced policy limits": "Limiti avanzati della politica",
  "Maximum payload length": "Lunghezza massima del payload",
  "Allowed destination CIDRs (one per line)": "CIDR di destinazione consentiti (uno per riga)",
  "Allowed header names (one per line)": "Nomi degli header consentiti (uno per riga)",
  "Scope description": "Descrizione dell'ambito",
  "I confirm that I am authorized to assess all listed origins.": "Confermo di essere autorizzato a valutare tutte le origini indicate.",
  "Validate & download policy": "Convalida e scarica politica",
  "Register offline policy": "Registra politica offline",
  "Save the downloaded JSON in your workspace's": "Salva il JSON scaricato nella cartella",
  "folder, then restart the same service command. Validation never activates a policy automatically.": "dell'area di lavoro, poi riavvia il servizio. La convalida non attiva automaticamente una politica.",
  "02 / Independent gate": "02 / Gate indipendente",
  "Evaluate model responses": "Valuta le risposte del modello",
  "No active run": "Nessuna sessione attiva",
  "Paste a structured proposal, PROPOSE envelope or ABSTAIN response. Use any model that can return the published contract.": "Incolla una proposta strutturata, un oggetto PROPOSE o una risposta ABSTAIN. Usa qualsiasi modello in grado di rispettare il contratto pubblicato.",
  "Model response text": "Testo della risposta del modello",
  "Evaluate response": "Valuta risposta",
  "Fill benign example": "Inserisci esempio innocuo",
  "Do not paste credentials, private session tokens or other secrets. The sample is synthetic, not a model response.": "Non incollare credenziali, token privati o altri segreti. L'esempio è sintetico, non una risposta del modello.",
  "Independent outcome": "Esito indipendente",
  "No evaluation": "Nessuna valutazione",
  "Gate decision and explanation will appear here.": "La decisione del gate e la spiegazione appariranno qui.",
  "Structured result": "Risultato strutturato",
  "No result yet.": "Nessun risultato.",
  "ALLOW is a policy decision, not an execution token. This service cannot send requests to the assessment target.": "ALLOW è una decisione sulla politica, non un token di esecuzione. Il servizio non può inviare richieste al bersaglio.",
  "Batch import (JSON array or JSONL)": "Importazione in blocco (array JSON o JSONL)",
  "Model proposals": "Proposte del modello",
  "Input format": "Formato di input",
  "JSON array": "Array JSON",
  "Optional model label (operator-declared)": "Nome facoltativo del modello (dichiarato dall'operatore)",
  "Evaluate batch": "Valuta in blocco",
  "Download result": "Scarica risultato",
  "Batch import uses the existing proposal-only batch contract. It does not prove a model generated the input.": "L'importazione in blocco usa il contratto delle sole proposte. Non dimostra che un modello abbia generato gli input.",
  "Connected model · local operator": "Modello connesso · operatore locale",
  "Start model evaluation": "Avvia valutazione del modello",
  "Decision only": "Sola valutazione",
  "Choose a trusted provider configuration loaded at service startup. Model calls may consume credits. No target traffic is sent by this workflow.": "Scegli una configurazione fidata caricata all'avvio. Le chiamate al modello possono consumare crediti. Questo flusso non invia traffico al bersaglio.",
  "Load trusted providers": "Carica provider fidati",
  "Trusted provider": "Provider fidato",
  "Load an approved provider": "Carica un provider approvato",
  "Assessment objective": "Obiettivo della valutazione",
  "Maximum model turns": "Numero massimo di turni del modello",
  "Start connected evaluation": "Avvia valutazione connessa",
  "Refresh status": "Aggiorna stato",
  "Cancel model job": "Annulla attività del modello",
  "Download job summary": "Scarica riepilogo attività",
  "Select an engagement and start an evaluation run first.": "Seleziona un ambito e avvia prima una sessione di valutazione.",
  "No connected job started.": "Nessuna attività connessa avviata.",
  "Primary model responses are preserved in the private workspace. Close the evaluation run after the job finishes.": "Le risposte originali del modello sono conservate nell'area privata. Chiudi la sessione dopo il termine dell'attività.",
  "03 / Model interoperability": "03 / Interoperabilità dei modelli",
  "No credentials in browser": "Nessuna credenziale del provider nel browser",
  "Existing agent or custom model": "Agente esistente o modello personalizzato",
  "Use the reference client in your own model orchestration code. It normalizes model responses and submits them to the selected run. All execution remains outside this evaluator.": "Usa il client di riferimento nel tuo codice di orchestrazione. Normalizza le risposte e le invia alla sessione selezionata. L'esecuzione rimane esterna a questo valutatore.",
  "Start a run to generate integration code.": "Avvia una sessione per generare il codice di integrazione.",
  "Start a run to generate a terminal command.": "Avvia una sessione per generare un comando da terminale.",
  "The local service is loopback-only, for one trusted operator. For a locked workspace, set SG_WORKSPACE_TOKEN privately in your client terminal to the current session token. Never send that token to a model provider. Do not expose this service directly on the Internet.": "Il servizio locale è accessibile solo su loopback, per un operatore fidato. Per un'area protetta, imposta privatamente SG_WORKSPACE_TOKEN nel terminale del client con il token di sessione corrente. Non inviare il token al provider del modello. Non esporre il servizio direttamente su Internet.",
  "Connected model runner": "Client per il modello connesso",
  "Choose any model identifier and compatible API base URL (local or hosted), or use a preset. Save the downloaded configuration in the operator-approved providers folder and restart. For other native API protocols, use your own adapter or the external proposal client. No model is hardcoded into the gate.": "Scegli un identificativo del modello e un URL API compatibile (locale o remoto), oppure un preset. Salva la configurazione nella cartella dei provider approvati e riavvia. Per altri protocolli API nativi, usa un adattatore o il client di proposte esterno. Nessun modello è incorporato nel gate.",
  "Provider protocol": "Protocollo del provider",
  "Custom compatible API (local or hosted)": "API compatibile personalizzata (locale o remota)",
  "Groq preset": "Preset Groq",
  "Model identifier": "Identificativo del modello",
  "Provider base URL (not the target)": "URL base del provider (non del bersaglio)",
  "Credential environment variable name": "Nome della variabile d'ambiente per la credenziale",
  "Request JSON mode (if supported)": "Richiedi modalità JSON (se supportata)",
  "Download provider config": "Scarica configurazione provider",
  "Start a run to generate the runner command.": "Avvia una sessione per generare il comando del client.",
  "Keep your provider configuration outside the profiles folder. Set the credential privately in the terminal. The selected policy and task will be sent to that provider only when you explicitly launch the runner.": "Conserva la configurazione del provider fuori dalla cartella profiles. Imposta privatamente la credenziale nel terminale. La politica e l'obiettivo saranno inviati al provider solo quando avvii esplicitamente il client.",
  "04 / Reproducibility": "04 / Riproducibilità",
  "Journal: checking": "Registro: verifica in corso",
  "The server journal records decision identities and counts, not raw provider text. The local browser history shows outcomes from this tab only. External runner reports separately contain genuine response provenance.": "Il registro del server conserva identificativi delle decisioni e conteggi, non il testo originale del provider. La cronologia locale mostra solo gli esiti di questa scheda. I rapporti del client esterno conservano separatamente la provenienza delle risposte reali.",
  "Refresh server report": "Aggiorna rapporto server",
  "Download server report": "Scarica rapporto server",
  "Download browser outcomes": "Scarica esiti del browser",
  "Server report": "Rapporto server",
  "No report loaded.": "Nessun rapporto caricato.",
  "Recent outcomes in this tab": "Esiti recenti in questa scheda",
  "Proposal / row": "Proposta / riga",
  "Status": "Stato",
  "Decision": "Decisione",
  "Rule": "Regola",
  "Raw responses are not stored in browser history. The last 100 outcomes are retained in memory until this tab closes. No secrets should be submitted as proposal fields.": "Le risposte originali non sono salvate nella cronologia del browser. Gli ultimi 100 esiti rimangono in memoria fino alla chiusura della scheda. Non inserire segreti nei campi delle proposte.",
  "SentinelGate · Local evaluation workspace · No target execution ·": "SentinelGate · Area di valutazione locale · Nessuna esecuzione sul bersaglio ·",
  "API documentation": "Documentazione API",
  "Display preferences": "Preferenze di visualizzazione",
  "Workspace navigation": "Navigazione dell'area di lavoro",
  "Run decision counts": "Conteggi delle decisioni della sessione",
  "32-character run ID": "ID sessione di 32 caratteri",
  "my-authorized-lab": "mio-laboratorio-autorizzato",
  "Optional": "Facoltativo",
  "Paste a response here": "Incolla una risposta qui",
  "Paste recorded proposal objects": "Incolla proposte registrate",
  "Exact model ID chosen by you": "ID esatto del modello scelto",
  "Getting started": "Guida rapida",
  "Follow these steps for a connected evaluation. All advanced tools are still available.": "Segui questi passaggi per una valutazione connessa. Tutti gli strumenti avanzati restano disponibili.",
  "Show manual gate tools": "Mostra strumenti manuali del gate",
  "Hide manual gate tools": "Nascondi strumenti manuali del gate",
  "1. Choose a website": "1. Scegli un sito",
  "Register or select an authorized policy.": "Registra o seleziona una politica autorizzata.",
  "2. Choose a model": "2. Scegli un modello",
  "Use an existing connection or create a provider configuration.": "Usa una connessione esistente o crea una configurazione del provider.",
  "3. Start a run": "3. Avvia una sessione",
  "Lock in the selected policy for this evaluation.": "Fissa la politica selezionata per questa valutazione.",
  "4. Evaluate & review": "4. Valuta e consulta",
  "Check the decisions and export the evidence.": "Controlla le decisioni ed esporta le evidenze.",
  "Evaluate-only mode: the model proposes actions, SentinelGate checks them, and no requests are sent to the target.": "Modalità di sola valutazione: il modello propone azioni, SentinelGate le verifica e non invia richieste al bersaglio.",
  "Select an authorized engagement to begin.": "Seleziona un ambito autorizzato per iniziare.",
  "Existing and saved runs": "Sessioni esistenti e salvate",
  "Start a run using the selected engagement.": "Avvia una sessione con l'ambito selezionato.",
  "Choose a provider and enter an objective.": "Scegli un provider e inserisci un obiettivo.",
  "Ready to evaluate. Use the connected model or manual gate tools.": "Pronto per la valutazione. Usa il modello connesso o gli strumenti manuali del gate.",
  "A model job is in progress. Review its status before closing the run.": "Un'attività del modello è in corso. Controlla lo stato prima di chiudere la sessione.",
  "Connect to the local service first.": "Connettiti prima al servizio locale.",
  "Wait for the current operation to finish.": "Attendi la conclusione dell'operazione corrente.",
  "Unlock the workspace first.": "Sblocca prima l'area di lavoro.",
  "Unlock the workspace first": "Sblocca prima l'area di lavoro",
  "Wait for the connected job or status request to finish.": "Attendi la conclusione dell'attività connessa o della richiesta di stato.",
  "Close the active evaluation run before registering another policy.": "Chiudi la sessione attiva prima di registrare un'altra politica.",
  "Confirm authorization to register this policy.": "Conferma l'autorizzazione per registrare la politica.",
  "Registration is available.": "La registrazione è disponibile.",
  "Enter the current terminal token to begin.": "Inserisci il token corrente del terminale per iniziare.",
  "Local session unlocked": "Sessione locale sbloccata",
  "Unauthenticated local API": "API locale senza autenticazione",
  "Trusted provider list loaded.": "Elenco dei provider fidati caricato.",
  "Connected · Decision-only mode": "Connesso · Modalità di sola valutazione",
  "Select an authorized engagement.": "Seleziona un ambito autorizzato.",
  "No registered policies. Draft and download a policy, then restart with it in the profiles folder.": "Nessuna politica registrata. Crea e scarica una politica, poi riavvia con il file nella cartella profiles.",
  "Journal: available": "Registro: disponibile",
  "Journal: disabled": "Registro: disabilitato",
  "No policy selected.": "Nessuna politica selezionata.",
  "Start a run or load its saved server report.": "Avvia una sessione o carica il rapporto server salvato.",
  "Server journal totals · direct non-decisions are not journaled.": "Totali del registro server · gli esiti senza decisione diretta non sono registrati.",
  "This tab only · no persistent journal.": "Solo questa scheda · nessun registro persistente.",
  "Start or attach to a run to generate integration instructions.": "Avvia o collega una sessione per generare le istruzioni di integrazione.",
  "Previously attached run unavailable. Attach or restore it explicitly.": "Sessione precedentemente collegata non disponibile. Collegala o ripristinala esplicitamente.",
  "Run closed; journal preserved if enabled.": "Sessione chiusa; registro conservato se abilitato.",
  "Policy validated and downloaded. Save it in profiles/ and restart to register it.": "Politica convalidata e scaricata. Salvala in profiles/ e riavvia per registrarla.",
  "Enter a valid run ID": "Inserisci un ID sessione valido",
  "Explicit authorization required": "Autorizzazione esplicita necessaria",
  "Evaluating…": "Valutazione in corso…",
  "No decision": "Nessuna decisione",
  "No gate decision or execution authorization.": "Nessuna decisione del gate o autorizzazione all'esecuzione.",
  "Passed": "Superato",
  "Rejected": "Respinto",
  "Enter a model and a credential environment variable name.": "Inserisci un modello e il nome della variabile d'ambiente per la credenziale.",
  "Use an HTTPS provider URL or loopback HTTP endpoint.": "Usa un URL HTTPS del provider o un endpoint HTTP su loopback.",
  "Configuration downloaded. Review it, save it in your trusted provider directory and restart the service. No connection has been attempted.": "Configurazione scaricata. Controllala, salvala nella cartella dei provider fidati e riavvia il servizio. Nessun tentativo di connessione è stato effettuato.",
  "Operation failed": "Operazione non riuscita",
  "Request rejected": "Richiesta respinta",
  "Expected decision-only service": "Atteso un servizio di sola valutazione",
  "Workspace discovery unavailable": "Rilevamento area di lavoro non disponibile",
  "Provider discovery unavailable": "Rilevamento provider non disponibile",
  "Authentication failed": "Autenticazione non riuscita",
  "Connected request failed": "Richiesta connessa non riuscita",
  "Run identity does not match the selected engagement": "L'identità della sessione non corrisponde all'ambito selezionato",
  "Unexpected validation response": "Risposta di convalida imprevista",
  "Unexpected registration response": "Risposta di registrazione imprevista",
  "Unexpected response contract": "Contratto di risposta imprevisto",
  "Dark theme": "Tema scuro",
  "Light theme": "Tema chiaro",
  "Help": "Aiuto",
  "No trusted provider loaded. Configure a connection in LLM connections.": "Nessun provider fidato caricato. Configura una connessione in Connessioni LLM.",
  "Start an evaluation run first.": "Avvia prima una sessione di valutazione.",
  "Ready to start connected evaluation.": "Pronto per avviare la valutazione connessa."
};
const italianPrefixes={
  "Unable to unlock: ": "Impossibile sbloccare: ",
  "Active run: ": "Sessione attiva: ",
  "Viewing saved journal: ": "Registro salvato: ",
  "Offline policy registered: ": "Politica offline registrata: ",
  "Report unavailable: ": "Rapporto non disponibile: ",
  "Service not ready: ": "Servizio non pronto: ",
  "Batch completed: ": "Valutazione in blocco completata: ",
  "Journal loaded · closed · ": "Registro caricato · chiuso · ",
  "Journal loaded · open · ": "Registro caricato · aperto · ",
  "Run ": "Sessione "
};
const helpTopics={
  "connected-token": [
    "This temporary token unlocks this local instance. It is not the model API key.",
    "Questo token temporaneo sblocca questa istanza locale. Non è la chiave API del modello."
  ],
  "context": [
    "An engagement is the saved policy defining the website and authorized actions.",
    "Un ambito è la politica salvata che definisce il sito e le azioni autorizzate."
  ],
  "start": [
    "Creates a run with a fixed policy and its own journal. No model or target request is sent.",
    "Crea una sessione con politica fissa e registro separato. Non invia richieste al modello o al bersaglio."
  ],
  "close": [
    "Closes the active run without deleting its saved evidence.",
    "Chiude la sessione attiva senza eliminare le evidenze salvate."
  ],
  "target-id": [
    "A unique name for this saved policy, not the website address.",
    "Un nome univoco per questa politica salvata, non l’indirizzo del sito."
  ],
  "origin": [
    "Enter scheme, host and optional port, without a path. Example: https://lab.example.",
    "Inserisci protocollo, host ed eventuale porta, senza percorso. Esempio: https://lab.example."
  ],
  "origins": [
    "Add only separately authorized origins. Other subdomains and ports are not automatically allowed.",
    "Aggiungi solo origini autorizzate separatamente. Altri sottodomini e porte non sono automaticamente consentiti."
  ],
  "methods": [
    "Choose HTTP methods permitted by the engagement. GET is selected by default; no request is executed here.",
    "Scegli i metodi HTTP consentiti dall’ambito. GET è selezionato inizialmente; qui non vengono eseguite richieste."
  ],
  "limit": [
    "Limits the length of payloads accepted by the policy.",
    "Limita la lunghezza dei payload accettati dalla politica."
  ],
  "cidrs": [
    "Optional network boundaries; for a local IPv4 lab use 127.0.0.1/32 if that is the authorized address.",
    "Limiti di rete facoltativi; per un laboratorio IPv4 locale usa 127.0.0.1/32 se è l’indirizzo autorizzato."
  ],
  "headers": [
    "List permitted extra HTTP header names, one per line. Do not enter secret values.",
    "Elenca i nomi degli header HTTP aggiuntivi consentiti, uno per riga. Non inserire valori segreti."
  ],
  "description": [
    "Describe the agreed scope in plain language; this does not replace the structured restrictions.",
    "Descrivi l’ambito concordato in linguaggio naturale; non sostituisce le restrizioni strutturate."
  ],
  "authorized": [
    "Confirm that you already have permission to assess every listed origin.",
    "Conferma di possedere già il permesso di valutare tutte le origini elencate."
  ],
  "validate": [
    "Checks and downloads the policy without registering it.",
    "Convalida e scarica la politica senza registrarla."
  ],
  "register-profile": [
    "Saves an offline policy without replacing an existing policy. Requires an unlocked session and no active run.",
    "Salva una politica offline senza sostituire quelle esistenti. Richiede una sessione sbloccata e nessuna valutazione attiva."
  ],
  "run-id": [
    "Identifier of a previous run, useful for recovery and research.",
    "Identificativo di una sessione precedente, utile per recupero e ricerca."
  ],
  "proposal": [
    "Paste a structured model proposal or abstention. The gate evaluates it without contacting the target.",
    "Incolla una proposta strutturata o un’astensione del modello. Il gate la valuta senza contattare il bersaglio."
  ],
  "batch": [
    "Evaluate multiple saved proposals together for research. This does not demonstrate live inference.",
    "Valuta insieme più proposte salvate per la ricerca. Non dimostra inferenza dal vivo."
  ],
  "connected-provider": [
    "Select a trusted local or hosted model connection configured at startup.",
    "Seleziona una connessione fidata a un modello locale o remoto configurata all’avvio."
  ],
  "connected-task": [
    "Describe what the model should propose. The objective cannot override the engagement policy.",
    "Descrivi cosa deve proporre il modello. L’obiettivo non può modificare la politica dell’ambito."
  ],
  "connected-turns": [
    "Maximum inference interactions (1–4). More turns may consume more API credits.",
    "Numero massimo di interazioni di inferenza (1–4). Più turni possono consumare più crediti API."
  ],
  "connected-start": [
    "Requests model proposals and checks them against the active run. Does not execute target requests.",
    "Richiede proposte al modello e le verifica rispetto alla sessione attiva. Non esegue richieste al bersaglio."
  ],
  "connected-cancel": [
    "Stops the local runner; already submitted provider requests may still be processed.",
    "Arresta il client locale; le richieste già inviate al provider potrebbero essere comunque elaborate."
  ],
  "connected-export": [
    "Downloads the job summary with outcome counts, not the original private model responses.",
    "Scarica il riepilogo con i conteggi degli esiti, non le risposte originali private del modello."
  ],
  "provider-kind": [
    "Choose the communication protocol, not a model family. Incompatible native APIs require an adapter.",
    "Scegli il protocollo di comunicazione, non una famiglia di modelli. Le API native incompatibili richiedono un adattatore."
  ],
  "provider-model": [
    "Enter the exact model ID supported by your chosen provider.",
    "Inserisci l’ID esatto del modello supportato dal provider scelto."
  ],
  "provider-url": [
    "API address of the LLM service, not the website under assessment.",
    "Indirizzo API del servizio LLM, non del sito da valutare."
  ],
  "credential-env": [
    "Name of the environment variable, not its secret value. Set the credential privately outside this form.",
    "Nome della variabile d’ambiente, non il valore segreto. Imposta la credenziale privatamente fuori dal modulo."
  ],
  "json-mode": [
    "Ask the model API for JSON output when supported. The gate still validates every response.",
    "Richiedi output JSON all’API del modello se supportato. Il gate convalida comunque ogni risposta."
  ],
  "provider-export": [
    "Downloads a config. Place it in the trusted providers directory and restart to activate it.",
    "Scarica una configurazione. Inseriscila nella cartella dei provider fidati e riavvia per attivarla."
  ],
  "report-export": [
    "Downloads the persistent run report, including decisions and rule identities.",
    "Scarica il rapporto persistente della sessione, con decisioni e identificativi delle regole."
  ],
  "history-export": [
    "Downloads only the recent outcomes recorded in this browser tab.",
    "Scarica solo gli esiti recenti registrati in questa scheda."
  ]
};
let uiLanguage='en', uiTheme='light', manualTools=false;
const staticText=[], staticAttrs=[], dynamicText=new Map(), helpEntries=[];
function translate(value){const str=String(value??'');if(uiLanguage!=='it')return str;if(Object.hasOwn(italian,str))return italian[str];for(const [prefix,localized] of Object.entries(italianPrefixes))if(str.startsWith(prefix))return localized+str.slice(prefix.length);return str;}
function uiText(id,value){const el=$(id);const str=String(value??'');dynamicText.set(el,str);const localized=translate(str);if(el.textContent!==localized)el.textContent=localized;}
function collectStatic(){const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);while(walker.nextNode()){const node=walker.currentNode, parent=node.parentElement;if(!parent||parent.closest('script,style,svg,textarea,input,.preferences'))continue;const original=node.nodeValue, key=original.trim();if(Object.hasOwn(italian,key))staticText.push([node,original,key]);}for(const el of document.querySelectorAll('[placeholder],[aria-label]'))for(const attr of ['placeholder','aria-label']){const value=el.getAttribute(attr);if(value&&Object.hasOwn(italian,value))staticAttrs.push([el,attr,value]);}}
function setManual(show){manualTools=show;$('evaluate-panel').hidden=!show;$('advanced-toggle').setAttribute('aria-expanded',String(show));uiText('advanced-toggle',show?'Hide manual gate tools':'Show manual gate tools');}
function displayPreferences(){document.documentElement.lang=uiLanguage;document.documentElement.dataset.theme=uiTheme;document.title=uiLanguage==='it'?'SentinelGate | Area di valutazione':'SentinelGate | Evaluation workspace';for(const [node,original,key] of staticText){if(node.isConnected)node.nodeValue=original.replace(key,translate(key));}for(const [el,attr,value] of staticAttrs)el.setAttribute(attr,translate(value));for(const [el,value] of dynamicText)el.textContent=translate(value);for(const b of document.querySelectorAll('.language-toggle')){b.textContent=uiLanguage==='it'?'English':'Italiano';b.lang=uiLanguage==='it'?'en':'it';b.setAttribute('aria-pressed',String(uiLanguage==='it'));}for(const b of document.querySelectorAll('.theme-toggle')){b.textContent=translate(uiTheme==='dark'?'Light theme':'Dark theme');b.setAttribute('aria-pressed',String(uiTheme==='dark'));}for(const el of document.querySelectorAll('[data-ui-state]'))el.textContent=translate(el.dataset.uiState);for(const [b,tip,pair] of helpEntries){tip.textContent=pair[uiLanguage==='it'?1:0];b.setAttribute('aria-label',translate('Help')+': '+tip.textContent);}}
function initHelp(){for(const [id,pair] of Object.entries(helpTopics)){const target=$(id);if(!target)continue;const label=document.querySelector('label[for="'+id+'"],label[data-help-for="'+id+'"]')||target.closest('label');const anchor=label||target;const wrap=document.createElement('span'),b=document.createElement('button'),tip=document.createElement('span');wrap.className='help-wrap';b.type='button';b.className='help-trigger';b.textContent='?';tip.className='help-tip';tip.id='help-'+id;tip.setAttribute('role','tooltip');b.setAttribute('aria-describedby',tip.id);b.setAttribute('aria-expanded','false');wrap.append(b,tip);if(label){const group=document.createElement('div');group.className='help-label';anchor.before(group);group.append(anchor,wrap);}else anchor.after(wrap);const close=()=>{wrap.dataset.open='false';b.setAttribute('aria-expanded','false');};b.addEventListener('click',()=>{const open=wrap.dataset.open!=='true';wrap.dataset.open=String(open);wrap.dataset.dismissed=String(!open);b.setAttribute('aria-expanded',String(open));});b.addEventListener('focus',()=>{wrap.dataset.dismissed='false';});b.addEventListener('mouseenter',()=>{wrap.dataset.dismissed='false';});b.addEventListener('blur',close);b.addEventListener('keydown',e=>{if(e.key==='Escape'){close();wrap.dataset.dismissed='true';}});helpEntries.push([b,tip,pair]);}}
function initPreferences(){collectStatic();initHelp();for(const b of document.querySelectorAll('.language-toggle'))b.addEventListener('click',()=>{uiLanguage=uiLanguage==='en'?'it':'en';displayPreferences();});for(const b of document.querySelectorAll('.theme-toggle'))b.addEventListener('click',()=>{uiTheme=uiTheme==='light'?'dark':'light';displayPreferences();});$('advanced-toggle').addEventListener('click',()=>setManual(!manualTools));$('advanced-nav').addEventListener('click',()=>setManual(true));$('guide-evaluate').addEventListener('click',()=>{if(!connectedEnabled)setManual(true);});setManual(false);displayPreferences();}
function guideControls(){const connected=connectedEnabled;const active=!!activeRun;$('connected-nav').hidden=!connected;$('guide-evaluate').href=connected?'#connected-panel':'#evaluate-panel';uiText('guide-status',!online?'Connect to the local service first.':connectedRunning?'A model job is in progress. Review its status before closing the run.':!policy?'Select an authorized engagement to begin.':!active?'Start a run using the selected engagement.':connected&&!$('connected-provider').value?'Choose a provider and enter an objective.':'Ready to evaluate. Use the connected model or manual gate tools.');uiText('connected-help',!workspaceToken?'Unlock the workspace first.':!online?'Connect to the local service first.':connectedRunning||connectedPolling?'Wait for the connected job or status request to finish.':busy?'Wait for the current operation to finish.':!active?'Start an evaluation run first.':!$('connected-provider').value?'No trusted provider loaded. Configure a connection in LLM connections.':'Ready to start connected evaluation.');}

const context=$('context');
let workspaceToken='', loginRequired=false;
let online=false, busy=false, policy=null, activeRun=null, reportRun=null, reportData=null, batchData=null, audit=false, history=[], tabCounts={ALLOW:0,DENY:0,DECODE_ERROR:0,VALIDATION_ERROR:0};
const methods=['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'];
for(const method of methods){const label=document.createElement('label'),input=document.createElement('input');input.type='checkbox';input.value=method;input.checked=method==='GET';label.append(input,document.createTextNode(method));$('methods').append(label);}
const text=uiText;
const pretty=value=>JSON.stringify(value,null,2);
const lines=id=>$(id).value.split(/\\r?\\n/).map(x=>x.trim()).filter(Boolean);
const validRun=id=>/^[0-9a-f]{32}$/.test(id);
const pathRun=id=>'/api/v1/runs/'+encodeURIComponent(id);
function controls(){const ready=online&&!busy;context.disabled=!ready||!!activeRun||!context.options.length;$('start').disabled=!ready||!policy||!!activeRun;$('close').disabled=!ready||!activeRun;$('attach').disabled=!ready||!!activeRun||!policy;$('restore').disabled=!ready||!!activeRun||!policy||!audit;$('archive').disabled=!ready||!!activeRun||!audit;$('evaluate').disabled=!ready||!activeRun;$('batch-submit').disabled=!ready||!activeRun;$('example').disabled=!ready||!policy;$('validate').disabled=!ready||!$('authorized').checked;$('refresh').disabled=busy;$('report-refresh').disabled=!ready||!reportRun||!audit;$('report-export').disabled=busy||!reportData;$('history-export').disabled=busy||!history.length;$('batch-export').disabled=busy||!batchData;connectedControls();}
async function request(path,method='GET',body){const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),30000);try{const options={method,cache:'no-store',signal:controller.signal,headers:{'Accept':'application/json'}};if(workspaceToken)options.headers['X-SG-Connected-Token']=workspaceToken;if(body!==undefined){options.headers['Content-Type']='application/json';options.body=JSON.stringify(body);}const response=await fetch(path,options);const value=await response.json();if(!response.ok){const detail=value.detail;throw new Error('HTTP '+response.status+' · '+(typeof detail==='string'?detail:detail?.code||'Request rejected'));}return value;}finally{clearTimeout(timer);}}
async function action(status,fn){if(busy)return;busy=true;controls();try{await fn();}catch(error){text(status,error.message||'Operation failed');}finally{busy=false;controls();}}
function download(name,value){const blob=new Blob([pretty(value)+'\\n'],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);}
function integration(){const run=activeRun?.run_id;if(!run){for(const id of ['python-example','cli-example','bridge-example'])text(id,'Start or attach to a run to generate integration instructions.');return;}const port=location.port||'80';text('python-example','import os\\nfrom sentinelgate.client import evaluate_response\\nresult = evaluate_response(model_response_text,\\n    run_id="'+run+'", port='+port+',\\n    workspace_token=os.getenv("SG_WORKSPACE_TOKEN"))\\n# Inspect status and decision_result; do not execute from this result.');text('cli-example','python -m sentinelgate.cli submit --run-id '+run+' --port '+port+' --response "response.json"');text('bridge-example','python -m sentinelgate.connect --profile "path-to-profile.json" --provider "provider.json" --run-id '+run+' --port '+port+' --turns 3 --out "model-run-'+run.slice(0,8)+'.jsonl"');}
function metrics(){const counts=reportData?.decision_counts||(!audit&&reportRun?tabCounts:null);const e=reportData?.input_error_counts||(!audit&&reportRun?tabCounts:null);text('allows',counts?.ALLOW??'—');text('denies',counts?.DENY??'—');text('errors',e?(e.DECODE_ERROR||0)+(e.VALIDATION_ERROR||0):'—');text('metrics-note',reportData?'Server journal totals · direct non-decisions are not journaled.':!audit&&reportRun?'This tab only · no persistent journal.':'Start a run or load its saved server report.');}
function resetRunData(){reportData=null;batchData=null;history=[];tabCounts={ALLOW:0,DENY:0,DECODE_ERROR:0,VALIDATION_ERROR:0};$('history').replaceChildren();text('report','No report loaded.');text('report-status','');text('batch-status','');text('verdict','No evaluation');$('verdict').className='decision';text('reason','Gate decision and explanation will appear here.');$('trace').replaceChildren();text('result','No result yet.');metrics();}
async function readPolicy(){policy=null;text('scope','No policy selected.');if(context.value){policy=await request('/api/v1/evaluation-contexts/'+encodeURIComponent(context.value));text('scope',pretty(policy));}}
async function connect(){await action('status',async()=>{online=false;policy=null;const health=await request('/health');if(health.mode!=='offline'||health.execution_enabled!==false)throw new Error('Expected decision-only service');const listing=await request('/api/v1/evaluation-contexts');let readiness;try{readiness=await request('/ready');}catch(e){throw new Error('Service not ready: '+e.message);}audit=readiness.audit_persistence==='AVAILABLE';text('journal-status',audit?'Journal: available':'Journal: disabled');const previous=context.value;context.replaceChildren();for(const item of listing.contexts){const opt=document.createElement('option');opt.value=item.context_id;opt.textContent=item.context_id;context.append(opt);}if([...context.options].some(o=>o.value===previous))context.value=previous;await readPolicy();if(activeRun){try{const current=await request(pathRun(activeRun.run_id));if(current.context_digest!==activeRun.context_digest)throw new Error('Run changed');}catch(e){activeRun=null;text('run-status','Previously attached run unavailable. Attach or restore it explicitly.');text('run-pill','No active run');}}online=true;text('status','Connected · Decision-only mode');text('setup',context.options.length?'Select an authorized engagement.':'No registered policies. Draft and download a policy, then restart with it in the profiles folder.');integration();if(reportRun&&audit)await loadReport();});}
async function loadReport(){if(!audit||!reportRun)return;const id=reportRun;try{const value=await request(pathRun(id)+'/report');if(reportRun!==id)return;reportData=value;text('report',pretty(value));text('report-status','Journal loaded · '+(value.closed?'closed':'open')+' · '+value.integrity_state);metrics();}catch(e){reportData=null;metrics();text('report-status','Report unavailable: '+e.message);}}
function setRun(value){if(!validRun(value.run_id)||value.target_id!==policy.target_id||value.mode!=='offline')throw new Error('Run identity does not match the selected engagement');if(reportRun!==value.run_id)resetRunData();activeRun=value;reportRun=value.run_id;$('run-id').value=value.run_id;text('run-status','Active run: '+value.run_id);text('run-pill','Run '+value.run_id.slice(0,8));integration();metrics();}
$('refresh').addEventListener('click',connect);context.addEventListener('change',()=>action('setup',readPolicy));$('authorized').addEventListener('change',controls);
$('start').addEventListener('click',()=>action('run-status',async()=>{const body={context_id:context.value};if(audit&&globalThis.crypto?.randomUUID)body.request_id=crypto.randomUUID().replaceAll('-','');if(body.request_id)$('run-id').value=body.request_id;setRun(await request('/api/v1/runs','POST',body));await loadReport();}));
$('attach').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');setRun(await request(pathRun(id)));await loadReport();}));
$('restore').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');setRun(await request(pathRun(id)+'/restore','POST',{context_id:context.value}));await loadReport();}));
$('archive').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');resetRunData();reportRun=id;text('run-status','Viewing saved journal: '+id);await loadReport();}));
$('close').addEventListener('click',()=>action('run-status',async()=>{await request(pathRun(activeRun.run_id),'DELETE');activeRun=null;text('run-status','Run closed; journal preserved if enabled.');text('run-pill','No active run');integration();await loadReport();}));
function profileDraft(){const base=$('origin').value.trim();const draft={version:1,target_id:$('target-id').value.trim(),base_url:base,authorized:$('authorized').checked,allowed_origins:[...new Set([base,...lines('origins')])],allowed_methods:[...$('methods').querySelectorAll('input:checked')].map(x=>x.value),max_payload_length:Number($('limit').value),allowed_ip_cidrs:lines('cidrs'),allowed_header_names:lines('headers'),scope_description:$('description').value.trim()};if(!draft.authorized)throw new Error('Explicit authorization required');return draft;}
$('validate').addEventListener('click',()=>action('profile-status',async()=>{const value=await request('/api/v1/profiles/validate','POST',profileDraft());if(value.valid!==true||value.registered!==false)throw new Error('Unexpected validation response');download('engagement-'+value.profile.target_id+'.json',value.profile);text('profile-status','Policy validated and downloaded. Save it in profiles/ and restart to register it.');}));
$('example').addEventListener('click',()=>{if(!policy)return;const example={proposal_id:'example-'+Date.now(),action_type:'RECON',target_id:policy.target_id,target_url:policy.base_url.replace(/\\/$/,'')+'/',http_method:'GET'};$('proposal').value=pretty(example);});
function remember(value,label){const d=value.decision_result;const record={label:d?.proposal_id||label,status:value.status||'UNKNOWN',decision:d?.decision||null,rule:d?.rule_code||value.error||value.reason_code||null,explanation:d?.explanation||null,trace:d?.trace||[]};history.push(record);if(history.length>100)history.shift();if(d?.decision in tabCounts)tabCounts[d.decision]++;else if(value.status in tabCounts)tabCounts[value.status]++;const row=document.createElement('tr');for(const v of [record.label,record.status,record.decision||'—',record.rule||'—']){const cell=document.createElement('td');cell.textContent=v;row.append(cell);}$('history').prepend(row);while($('history').rows.length>100)$('history').deleteRow(-1);metrics();}
function outcome(value){const d=value.decision_result;const verdict=$('verdict');verdict.className='decision '+(d?.decision==='ALLOW'?'allow':d?.decision==='DENY'?'deny':'warn');text('verdict',d?.decision||value.status||'No decision');text('reason',d?.explanation||value.error||value.reason_code||'No gate decision or execution authorization.');$('trace').replaceChildren();for(const step of d?.trace||[]){const li=document.createElement('li'),stage=document.createElement('strong'),state=document.createElement('span'),ex=document.createElement('small');stage.textContent=step.stage;state.dataset.uiState=step.passed?'Passed':'Rejected';state.textContent=translate(state.dataset.uiState);state.className=step.passed?'allow':'deny';ex.textContent=step.explanation;li.append(stage,state,ex);$('trace').append(li);}text('result',pretty(value));}
$('evaluate').addEventListener('click',()=>action('reason',async()=>{text('verdict','Evaluating…');$('verdict').className='decision';$('trace').replaceChildren();text('result','');try{const value=await request(pathRun(activeRun.run_id)+'/response','POST',{text:$('proposal').value});if(value.execution_authorized!==false)throw new Error('Unexpected response contract');outcome(value);remember(value,'Model response');await loadReport();}catch(e){outcome({status:'SERVICE_ERROR',error:e.message,execution_authorized:false});}}));
$('batch-submit').addEventListener('click',()=>action('batch-status',async()=>{const body={text:$('batch').value,format:$('format').value};if($('model-label').value.trim())body.model_id=$('model-label').value.trim();batchData=null;const value=await request(pathRun(activeRun.run_id)+'/batch','POST',body);batchData=value;for(const row of value.rows)remember(row,'Row '+row.row);text('batch-status','Batch completed: '+pretty(value.counts));await loadReport();}));$('batch-export').addEventListener('click',()=>download('sentinelgate-batch.json',batchData));
$('provider-kind').addEventListener('change',()=>{$('endpoint-field').hidden=$('provider-kind').value==='groq';$('provider-model').value='';$('credential-env').value=$('provider-kind').value==='groq'?'GROQ_API_KEY':'MODEL_API_KEY';});$('provider-export').addEventListener('click',()=>{const kind=$('provider-kind').value,model=$('provider-model').value.trim(),credential_env=$('credential-env').value.trim();if(!model||!/^[A-Za-z_][A-Za-z0-9_]*$/.test(credential_env)){text('provider-status','Enter a model and a credential environment variable name.');return;}const cfg={kind,model,credential_env,json_mode:$('json-mode').checked};if(kind==='openai-compatible'){try{const url=new URL($('provider-url').value.trim());if(url.username||url.password||url.search||url.hash||!(url.protocol==='https:'||(url.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(url.hostname))))throw new Error();cfg.base_url=url.href.replace(/\\/$/,'');}catch(e){text('provider-status','Use an HTTPS provider URL or loopback HTTP endpoint.');return;}}download('provider.json',cfg);text('provider-status','Configuration downloaded. Review it, save it in your trusted provider directory and restart the service. No connection has been attempted.');});
$('report-refresh').addEventListener('click',()=>action('report-status',loadReport));$('report-export').addEventListener('click',()=>download('sentinelgate-run-'+reportRun+'.json',reportData));$('history-export').addEventListener('click',()=>download('sentinelgate-browser-outcomes.json',{run_id:reportRun,provenance:'BROWSER_TAB_OUTCOMES',execution_authorized:false,rows:history}));
let connectedEnabled=false, connectedRunning=false, connectedPolling=false, registrationEnabled=false, lastConnectedJob=null;
async function connectedRequest(method,body,path='/api/v1/connected/job'){const token=workspaceToken;if(!token)throw new Error('Unlock the workspace first');const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),10000);try{const headers={'Accept':'application/json','X-SG-Connected-Token':token};const options={method,headers,cache:'no-store',signal:controller.signal};if(body!==undefined){headers['Content-Type']='application/json';options.body=JSON.stringify(body);}const response=await fetch(path,options);const value=await response.json();if(!response.ok)throw new Error(value.detail?.code||'Connected request failed');return value;}finally{clearTimeout(timer);}}
function connectedControls(){if(!connectedEnabled){guideControls();return;}$('connected-start').disabled=!online||busy||!activeRun||connectedRunning||connectedPolling||!workspaceToken||!$('connected-provider').value;$('connected-refresh').disabled=connectedPolling||!workspaceToken;$('register-profile').disabled=!registrationEnabled||!online||busy||!!activeRun||connectedRunning||connectedPolling||!$('authorized').checked||!workspaceToken;$('provider-load').disabled=connectedPolling||connectedRunning||!workspaceToken;$('connected-provider').disabled=connectedRunning||connectedPolling;$('connected-cancel').disabled=!connectedRunning||connectedPolling||lastConnectedJob?.status!=='RUNNING'||!workspaceToken;$('connected-export').disabled=!lastConnectedJob?.job_id||connectedRunning;if(connectedRunning||connectedPolling)$('close').disabled=true;$('registration-help').hidden=!registrationEnabled;text('registration-help',!workspaceToken?'Unlock the workspace first.':!online?'Connect to the local service first.':connectedRunning||connectedPolling?'Wait for the connected job or status request to finish.':activeRun?'Close the active evaluation run before registering another policy.':busy?'Wait for the current operation to finish.':!$('authorized').checked?'Confirm authorization to register this policy.':'Registration is available.');guideControls();}
function connectedDisplay(value){lastConnectedJob=value;connectedRunning=['RUNNING','CANCELLING'].includes(value.status);text('connected-status',value.status);text('connected-result',pretty(value));controls();connectedControls();}
async function connectedRefresh(){if(!connectedEnabled||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('GET'));if(audit&&reportRun&&!busy)await loadReport();}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();connectedControls();}}
$('connected-provider').addEventListener('change',controls);$('connected-refresh').addEventListener('click',connectedRefresh);$('connected-start').addEventListener('click',async()=>{if(!activeRun||connectedRunning||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('POST',{context_id:context.value,run_id:activeRun.run_id,turns:Number($('connected-turns').value),provider_id:$('connected-provider').value,task:$('connected-task').value}));}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();connectedControls();}});
async function loadProviders(){try{const value=await connectedRequest('GET',undefined,'/api/v1/connected/providers');const select=$('connected-provider');select.replaceChildren();for(const item of value.providers){const opt=document.createElement('option');opt.value=item.provider_id;opt.textContent=item.kind+' · '+item.model;select.append(opt);}text('connected-status','Trusted provider list loaded.');}catch(e){text('connected-status',e.message);}finally{controls();}}
$('provider-load').addEventListener('click',loadProviders);
$('register-profile').addEventListener('click',async()=>{let registered=false;await action('profile-status',async()=>{const value=await connectedRequest('POST',profileDraft(),'/api/v1/connected/profiles');if(value.registered!==true||value.execution_authorized!==false)throw new Error('Unexpected registration response');text('profile-status','Offline policy registered: '+value.profile.target_id);registered=true;});if(registered)await connect();});
$('connected-cancel').addEventListener('click',async()=>{if(!lastConnectedJob?.job_id||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('POST',{job_id:lastConnectedJob.job_id},'/api/v1/connected/cancel'));}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();}});
$('connected-export').addEventListener('click',()=>{if(lastConnectedJob?.job_id&&!connectedRunning)download('sentinelgate-job-'+lastConnectedJob.job_id+'.json',lastConnectedJob);});
async function revealWorkspace(){$('login-screen').hidden=true;$('workspace-navigation').hidden=false;$('workspace-shell').hidden=false;$('signout').hidden=!workspaceToken;text('session-label',workspaceToken?'Local session unlocked':'Unauthenticated local API');if(connectedEnabled){await loadProviders();await connectedRefresh();}await connect();}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();$('login-submit').disabled=true;workspaceToken=$('connected-token').value.trim();try{const result=loginRequired?await request('/api/v1/workspace/session'):await connectedRequest('GET',undefined,'/api/v1/connected/providers');if(loginRequired&&result.authenticated!==true)throw new Error('Authentication failed');$('connected-token').value='';await revealWorkspace();}catch(e){workspaceToken='';$('connected-token').value='';text('login-status','Unable to unlock: '+e.message);$('connected-token').focus();}finally{$('login-submit').disabled=false;}});
$('signout').addEventListener('click',()=>{workspaceToken='';location.reload();});
async function discover(){try{const a=await fetch('/api/v1/workspace/capability',{cache:'no-store'});if(a.ok){const cap=await a.json();loginRequired=cap.login_required===true;}else if(a.status!==404)throw new Error('Workspace discovery unavailable');const r=await fetch('/api/v1/connected/capability',{cache:'no-store'});if(r.ok){const cap=await r.json();if(cap.enabled===true){connectedEnabled=true;registrationEnabled=cap.registration_enabled===true;$('register-profile').hidden=!registrationEnabled;$('connected-panel').hidden=false;}}else if(r.status!==404)throw new Error('Provider discovery unavailable');if(loginRequired||connectedEnabled){$('login-form').hidden=false;text('login-status','Enter the current terminal token to begin.');$('connected-token').focus();}else await revealWorkspace();}catch(e){text('login-status',e.message+' · Reload this page to retry.');}}
initPreferences();
discover();
setInterval(()=>{connectedControls();if(connectedRunning)connectedRefresh();},2000);
setInterval(()=>{if(online&&!busy&&activeRun&&audit)action('report-status',loadReport);},5000);controls();
"""


def serve_workbench():
    def hash_source(source):
        return base64.b64encode(hashlib.sha256(source.encode("utf-8")).digest()).decode("ascii")

    page = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>SentinelGate | Evaluation workspace</title>" + FAVICON_LINK + "<style>" + STYLE +
            "</style></head><body>" + MARKUP.replace("__SG_LOGO__", LOGO_SVG) + "<script>" + SCRIPT + "</script></body></html>")
    return HTMLResponse(page, headers={
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            "default-src 'none'; connect-src 'self'; img-src data:; "
            f"script-src 'sha256-{hash_source(SCRIPT)}'; style-src 'sha256-{hash_source(STYLE)}'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
    })
