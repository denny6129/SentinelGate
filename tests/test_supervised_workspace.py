import asyncio
import json
import os
import sys
import threading
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from contracts.schemas import load_target_profile
from sentinelgate.connected_ui import ConnectedJobs, mount_connected_jobs
from sentinelgate.workspace_auth import mount_workspace_login
from sentinelgate import supervised_workspace as workspace


def _supervisor_prerequisites(
    client, target_url, provider, *, provider_mode="ollama", launcher=None
):
    checked = client.post("/api/v1/supervisor/check-target", json={
        "target_url": target_url,
        "authorized_scope": True,
    })
    tested = client.post("/api/v1/supervisor/test-provider", json={
        **provider,
        "target_url": target_url,
        "provider_mode": provider_mode,
        "launcher": launcher,
    })
    assert checked.status_code == 200 and checked.json()["ok"] is True, checked.text
    assert tested.status_code == 200 and tested.json()["ok"] is True, tested.text
    return {
        "target_verification": checked.json()["verification_id"],
        "provider_verification": tested.json()["verification_id"],
        "provider_mode": provider_mode,
        "launcher": launcher,
    }


def test_workbench_supervised_authorization(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    config = tmp_path / "p.json"
    config.write_text(json.dumps(dict(kind="groq", model="fixture",
                                      credential_env="SG_TEST_KEY", json_mode=False)))
    broker = ConnectedJobs(workspace=tmp_path, provider_path=config, env_file=None,
                           port=8000, profiles=lambda: {"fixture": profile})
    app = FastAPI()
    mount_connected_jobs(app, broker, supervised_headers=True)
    mount_workspace_login(app, port=8000, token=broker.token)
    monkeypatch.setenv("SG_TEST_KEY", "fixture")
    provider = Mock()
    monkeypatch.setattr(workspace, "build_configured_provider", lambda *a, **k: provider)
    monkeypatch.setattr(workspace, "_model_text", lambda *a: ('{"check_id":"check-1","rationale":"Inspect headers."}', None))
    observe = Mock(return_value={"status": 200, "headers": {}})
    monkeypatch.setattr("sentinelgate.supervised.observe", observe)
    origin = "http://127.0.0.1:8000"
    path = "/api/v1/connected/headers"
    body = dict(command="start", context_id="fixture", provider_id="provider-1",
                urls=[profile.base_url + "/"])
    with TestClient(app, base_url=origin) as client:
        assert client.post(path, json=body).status_code == 403
        client.headers.update({"x-sg-connected-token": broker.token})
        assert client.post(path, json=body).status_code == 403
        client.headers.update({"origin": origin})
        assert client.post(path, json=dict(body, urls=["https://outside.invalid/"])).status_code == 400
        run = client.post(path, json=body).json()["run"]
        assert client.get(path).json()["run"] == run
        def act(command, state):
            return client.post(path, json=dict(command=command, revision=state["revision"], key=state["selection"]))
        proposed = act("recommend", run).json()["run"]
        observe.assert_not_called()
        assert act("send", run).status_code == 409
        result = act("send", proposed).json()
        assert result["run"]["closed"]
        assert act("send", proposed).status_code == 409
        observe.assert_called_once()
        assert json.loads((Path(result["folder"]) / "report.json").read_text())["status"] == "CATALOG_COMPLETE"


def test_delete_workspace_website(tmp_path):
    from sentinelgate.connected_ui import ProfileRegistration
    directory = tmp_path / "profiles"
    directory.mkdir()
    policy = json.loads((Path(__file__).resolve().parents[1] /
                         "docs/examples/supervised/profile.json").read_text())
    loaded = {}
    def publish(mapping):
        nonlocal loaded
        loaded = dict(mapping)
    registry = ProfileRegistration(directory, lambda: loaded, publish, ())
    registry(policy)
    broker = ConnectedJobs(workspace=tmp_path, provider_path=None, port=8000,
                           profiles=lambda: loaded, env_file=None, register_profile=registry)
    app = FastAPI()
    mount_connected_jobs(app, broker)
    origin = "http://127.0.0.1:8000"
    target = policy["target_id"]
    path = "/api/v1/connected/profiles/" + target
    with TestClient(app, base_url=origin) as client:
        assert client.delete(path).status_code == 403
        client.headers.update({"x-sg-connected-token": broker.token})
        assert client.delete(path).status_code == 403
        client.headers.update({"origin": origin})
        broker.supervised_target = target
        assert client.delete(path).status_code == 409
        assert target in loaded and len(list(directory.glob("*.json"))) == 1
        broker.supervised_target = None
        assert client.delete(path).json() == {"removed": target}
        assert not loaded and not list(directory.glob("*.json"))
        assert client.delete(path).status_code == 404


def test_explain_gate_preview_and_rejection(tmp_path):
    from sentinelgate.supervised import Assessment
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    replies = iter(["{}", '{"check_id":"other","rationale":"allowed"}',
                    '{"check_id":"first","rationale":"inspect headers"}'])
    run = Assessment(profile, {"first":profile.base_url+"/","next":profile.base_url+"/next"},
                     tmp_path/"run", lambda _:next(replies))
    for reason in ("INVALID_PROPOSAL_FORMAT","CHECK_NOT_PENDING_IN_CATALOG"):
        run.act("recommend",run.revision)
        assert run.selection is None
        assert run.history[-1]["gate"]["reason"] == reason
    run.act("recommend",run.revision)
    assert run.history[-1]["gate"]["decision"] == "REVIEW_REQUIRED"
    run.act("edit",run.revision,"next")
    assert run.history[-1]["gate"]["url"] == profile.base_url+"/next"
    run.act("close",run.revision)
    report = json.loads((run.folder/"report.json").read_text())
    assert report["events"] == run.history
    assert "AUTHORIZED" not in [event["event"] for event in run.history]


def test_supervised_session_objective_and_feedback(tmp_path, monkeypatch):
    from sentinelgate.supervised import Assessment
    profile = load_target_profile(Path(__file__).resolve().parents[1] /
                                  "docs/examples/supervised/profile.json")
    pages = {k: profile.base_url + "/" + k for k in ("one", "two", "three")}
    contexts = []
    def model(messages):
        context = json.loads(messages[-1]["content"])
        contexts.append(context)
        return json.dumps({"check_id":context["pending"][0], "rationale":"Read headers."})
    run = Assessment(profile, pages, tmp_path / "run", model, objective="Compare headers")
    observe = Mock(return_value={"status":200, "headers":{}})
    monkeypatch.setattr("sentinelgate.supervised.observe", observe)
    run.act("recommend", run.revision)
    assert contexts[-1]["outcomes"] == []
    run.act("send", run.revision, "one")
    assert run.selection == "two"
    run.act("decline", run.revision, "two")
    assert run.selection == "three"
    assert contexts[-1]["pages"] == pages and contexts[-1]["objective"] == "Compare headers"
    assert [r["decision"] for r in contexts[-1]["outcomes"]] == ["OBSERVED","DECLINED"]
    observe.assert_called_once()
    fresh = Assessment(profile, pages, tmp_path / "fresh", model, objective="New session")
    fresh.act("recommend", fresh.revision)
    assert contexts[-1]["outcomes"] == [] and contexts[-1]["feedback"] is None


def test_supervisor_restart_marks_pending_interrupted_and_excludes_rejections(tmp_path):
    from evidence_store.repository import EvidenceRepository
    from sentinelgate.supervisor import SupervisorSession

    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    session = SupervisorSession(evidence_repository=repository)
    session.checkpoint(
        "action-rejected",
        {"target_url": "http://127.0.0.1:3000/profile", "http_method": "POST"},
        "Human approval required",
    )
    revision = session.snapshot()["revision"]
    session.decide(
        "action-rejected",
        "REJECT",
        revision,
        reason="operator rejected",
    )

    restarted = SupervisorSession(evidence_repository=repository)
    snapshot = restarted.snapshot()
    assert snapshot["state"] == "INTERRUPTED"
    assert snapshot["pending"] == []
    assert any(
        event.get("event") == "REJECTED"
        for event in snapshot["history"]
    )

    context = repository.build_context_window(
        "fixture",
        supervisor_snapshot=snapshot,
    )
    assert not any(
        item.get("action_id") == "action-rejected"
        and "decision" not in item
        for item in context["pending_supervisor_feedback"]
    )


def test_supervisor_dashboard_retains_pending_edits_and_releases_states():
    source = (
        Path(__file__).resolve().parents[1]
        / "sentinelgate"
        / "assets"
        / "supervised.html"
    ).read_text(encoding="utf-8")
    assert "if(pendingEditorActionId!==(item.occurrence_id||item.action_id))" in source
    assert "Mandatory human review:" in source
    assert 'max="64"' in source
    assert "stateInterrupted:'INTERRUPTED'" in source
    assert "stateFailed:'FAILED'" in source
    assert "stateCompleted:'COMPLETED'" in source
    assert "exact origin · HEAD only" not in source
    assert "Custom request headers are not supported." not in source
    header = source.split("</header>", 1)[0]
    assert 'id="docker-start"' not in header
    assert 'id="test-provider"' not in header
    assert all(
        f'id="{block_id}" class="workflow-block"' in source
        for block_id in ("setup", "ai-setup", "governance", "live", "reports")
    )
    assert 'id="run-failure-reason"' in source
    assert 'id="new-assessment"' in source
    assert 'id="new-assessment-reports"' in source
    assert 'id="session-activity-heading"' in source
    assert 'id="session-activity-feed"' in source
    assert 'id="operator-focus-setup"' in source
    assert 'id="operator-focus-live"' in source
    assert 'id="continue-assessment"' in source
    assert "#session-activity-feed,#history{max-height:280px;overflow-y:auto" in source
    assert source.index('id="session-activity-feed"') < source.index(
        'id="pending-card"'
    )
    assert "event.event!=='SESSION_ACTIVITY'" in source
    assert "Object.prototype.hasOwnProperty.call(lifecycleTitles,eventName)" in source


def test_supervisor_dashboard_has_localized_deterministic_error_explainers():
    import ast

    from sentinelgate.workbench import (
        API_ERROR_CODES, serializable_error_explainers,
    )

    sources = (
        "sentinelgate/supervised_workspace.py",
        "sentinelgate/connected_ui.py",
        "sentinelgate/workbench.py",
    )
    codes = set()
    for source in sources:
        tree = ast.parse(
            (Path(__file__).resolve().parents[1] / source).read_text(
                encoding="utf-8"
            )
        )
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "HTTPException"
            ):
                continue
            for keyword in node.keywords:
                if (
                    keyword.arg == "detail"
                    and isinstance(keyword.value, ast.Dict)
                ):
                    values = dict(
                        zip(keyword.value.keys, keyword.value.values)
                    )
                    code = next(
                        (
                            value.value
                            for key, value in values.items()
                            if isinstance(key, ast.Constant)
                            and key.value == "code"
                            and isinstance(value, ast.Constant)
                            and isinstance(value.value, str)
                        ),
                        None,
                    )
                    if code:
                        codes.add(code)

    explainers = serializable_error_explainers()
    assert codes <= API_ERROR_CODES == explainers.keys()
    required = {
        "ARCHIVE_RECOVERY_REQUIRED",
        "BUDGET_EXHAUSTED",
        "SNAPSHOT_UNAVAILABLE",
        "REPORT_HISTORY_UNAVAILABLE",
        "REPORT_DELETE_INCOMPLETE",
        "REPORT_DELETE_FAILED",
        "REPORT_NOT_FOUND",
        "SESSION_ACTIVE",
        "SESSION_ARCHIVED",
        "SESSION_CHANGED",
    }
    assert required <= explainers.keys()
    for code, copy in explainers.items():
        assert set(copy) == {"en", "it"}
        for language in ("en", "it"):
            assert copy[language]["headline"].strip()
            assert copy[language]["action"].strip()
    assert "SESSION-RECOVERY.md" in (
        explainers["ARCHIVE_RECOVERY_REQUIRED"]["en"]["action"]
    )
    assert "file nascosti" in (
        explainers["ARCHIVE_RECOVERY_REQUIRED"]["it"]["action"]
    )


def test_saved_run_recovery_card_and_shared_brand_contract():
    import main
    from sentinelgate.common import FAVICON_LINK, FAVICON_SVG, LOGO_SVG
    from sentinelgate.supervised_workspace import _supervisor_ui_response
    from sentinelgate.workbench import serve_workbench

    source = (
        Path(__file__).resolve().parents[1]
        / "sentinelgate"
        / "assets"
        / "supervised.html"
    ).read_text(encoding="utf-8")
    assert "archiveRecoveryRequired" in source
    assert "delete-blocked" in source
    assert "remove.disabled=(recoveryRequired&&!cleanup)" in source
    assert "report.cleanup_eligible===true" in source
    assert "renderErrorExplainer(explainer,error,report.run_id)" in source
    assert "unavailableReport:'Publication unavailable'" in source
    assert "unavailableReport:'Pubblicazione non disponibile'" in source
    assert "badge(t(key)" in source
    assert "text:UNAVAILABLE" not in source

    pages = (
        _supervisor_ui_response().body.decode("utf-8"),
        serve_workbench().body.decode("utf-8"),
        main.serve_gui_dashboard().body.decode("utf-8"),
    )
    for page in pages:
        assert LOGO_SVG in page
        assert FAVICON_LINK in page
        assert "__SG_LOGO__" not in page
        assert "__SG_FAVICON__" not in page
        assert "__SG_ERROR_EXPLAINERS__" not in page
    assert 'viewBox="0 0 64 64"' in FAVICON_SVG


def test_dashboard_connection_forms_are_independent():
    from html.parser import HTMLParser

    class Forms(HTMLParser):
        def __init__(self):
            super().__init__()
            self.current = None
            self.elements = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "form":
                assert self.current is None, "Forms must not be nested"
                self.current = attrs.get("id")
            if "id" in attrs:
                self.elements[attrs["id"]] = (tag, attrs, self.current)

        def handle_endtag(self, tag):
            if tag == "form":
                self.current = None

    from sentinelgate.supervised_workspace import _supervisor_ui_response

    page = _supervisor_ui_response().body.decode("utf-8")
    parser = Forms()
    parser.feed(page)
    assert parser.elements["llm-port"][2] == "local-model-form"
    test_button = parser.elements["test-provider"]
    assert test_button[2] == "provider-form"
    assert test_button[1]["type"] == "button" and "formnovalidate" in test_button[1]
    assert parser.elements["start"][1]["form"] == "start-form"
    assert parser.elements["target-url"][1]["form"] == "start-form"


def test_dashboard_browser_form_counts_and_report_smoke(tmp_path):
    import html
    import re
    import shutil
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from reporting.assessment_report import build_verified_findings_report, render_assessment_html
    from sentinelgate.supervised_workspace import _supervisor_ui_response

    edge = shutil.which("msedge")
    if not edge:
        candidate = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        edge = str(candidate) if candidate.is_file() else None
    if not edge:
        pytest.skip("Microsoft Edge is not available")
    page = _supervisor_ui_response().body.decode("utf-8").replace(
        "<script>", '<script>window.fetch=async()=>new Response("{}",{status:401,'
        'headers:{"Content-Type":"application/json"}});', 1,
    )
    probe = """
    (async()=>{
      const checks={};
      try{
        authenticated=true;selectProvider('local-compatible');
        $('target-url').value='http://127.0.0.1:8000';
        $('provider-url').value='http://127.0.0.1:1235/v1';$('model').value='test-model';
        $('llm-port').value='';
        let calls=0;
        api=async(path)=>{
          if(path==='/api/v1/supervisor/test-provider'){
            calls++;return {ok:true,verification_id:'ok',warnings:[]};
          }
          throw Error('Unexpected request: '+path);
        };
        $('test-provider').disabled=false;$('test-provider').click();
        await new Promise(resolve=>setTimeout(resolve,30));
        checks.forms=calls===1&&$('llm-port').validity.valueMissing&&
          $('llm-port').form.id==='local-model-form'&&$('test-provider').form.id==='provider-form';
        checks.labels=$('provider-kind-label').textContent==='Provider type'&&
          $('api-key-label').textContent==='API key (optional for local)';
        checks.brain=$('brain-status').textContent.includes('generation unverified');
        checks.counts=[formatRunCounts({turn_count:0,observation_count:1}),
          formatRunCounts({turn_count:1,observation_count:2})];
        queueState={candidate_signals:[{signal_id:'signal-0123456789abcdef',
          status:'UNVERIFIED',evidence_ids:['ev-1'],http_status:500,
          response_excerpt:'<img src=x>'}]};
        renderCandidates(true);
        checks.candidate=$('candidate-list').textContent.includes('HTTP 500')&&
          $('candidate-list').textContent.includes('<img src=x>')&&
          !$('candidate-list').querySelector('img')&&
          !!$('candidate-list').querySelector('[data-dismiss-signal-id]');
        checks.docked=getComputedStyle($('steer-pinned')).position!=='sticky';
        evidenceDetails.set('s/ev-1',{data:{asset:'http://127.0.0.1:8000/test?q=private',
          status_code:200,original_length:42,response_preview:'<safe>'}});
        runState={session_id:'s',turns:[
          {turn:1,occurrence_id:'occ-1',action:'GET http://127.0.0.1:8000/test',
           outcome:{result:'success',evidence_id:'ev-1',status_code:200}},
          {turn:2,occurrence_id:'occ-2',action:'GET http://127.0.0.1:8000/blocked',
           outcome:{result:'rejected'}},
          {turn:3,occurrence_id:'occ-3',action:'GET http://127.0.0.1:8000/rejected',
           supervisor:{feedback:{decision:'REJECTED'}},outcome:{result:'awaiting_approval'}}
        ]};
        queueState.state='RUNNING';queueState.driver_mode='human_driven';
        queueState.history=[{event:'MODEL_OUTPUT_VALID',occurrence_id:'occ-1',initiator:'human_prompt'},
          {event:'MODEL_OUTPUT_VALID',occurrence_id:'occ-2',initiator:'autonomous_planner'}];
        renderSteering(false);
        const turns=$('steer-turns').textContent;
        checks.turns=turns.includes('GET')&&turns.includes('/test')&&turns.includes('HTTP 200')&&
          turns.includes('Policy blocked')&&turns.includes('Human rejected')&&
          initiatorForOccurrence('occ-2')==='autonomous_planner';
        queueState.activity=[{turn:4,occurrence_id:'occ-x',action_type:'RESPOND',
          summary:'<img src=x onerror=alert(1)>',decision:'RESPOND',evidence_refs:['ev-1'],
          response_preview:'<img src=x onerror=alert(1)>',invalid_output:true,
          llm_input:{included_evidence_ids:['ev-1'],omitted_evidence_count:2,selection_confirmed:true,
            evidence_previews:[{snippet_preview:'<img src=x onerror=alert(1)>'}],
            operator_guidance:['<img src=x>'],rejection_history:[],
            diagnostics:{evidence_omitted:true,context_unit:'characters',
              original_input_units:100,sent_input_units:80}}}];
        $('workspace').hidden=false;$('live').hidden=false;
        renderSteering(false);
        const inspector=$('steer-turns').querySelector('details');
        inspector.open=true;
        await new Promise(resolve=>setTimeout(resolve,0));
        inspector.querySelector('summary').focus();
        renderSteering(false);
        checks.inspector=$('steer-turns').querySelector('details')===inspector&&inspector.open&&
          inspector.textContent.includes('AI response (unverified)')&&
          inspector.textContent.includes('evidence_omitted=true')&&
          inspector.textContent.includes('100 → 80 characters')&&
          inspector.textContent.includes('<img src=x')&&!inspector.querySelector('img');
        inspector.querySelector('summary').blur();
        renderSteering(false);
        checks.inspector=checks.inspector&&$('steer-turns').querySelector('details').open;
        const evidence=renderExecutionEvidence('ev-1');
        checks.evidence=evidence.textContent.includes('/test')&&!evidence.textContent.includes('q=private')&&
          evidence.textContent.includes('42 bytes')&&evidence.textContent.includes('<safe>')&&
          !evidence.querySelector('safe');
        let endpoint='';
        api=async(path)=>{endpoint=path;return {};};
        refresh=async()=>{};renderQueue=()=>{};
        $('candidate-list').querySelector('[data-dismiss-signal-id]').click();
        await new Promise(resolve=>setTimeout(resolve,30));
        checks.dismiss=endpoint==='/api/v1/supervisor/signals/signal-0123456789abcdef/dismiss';
        queueState=null;runState={};confirmReview=async()=>true;
        await deleteHistoricalReport({run_id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          is_orphan:true,cleanup_eligible:true,archive_recovery_required:true});
        checks.cleanup=endpoint==='/api/v1/supervisor/reports/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cleanup';
      }catch(error){checks.error=String(error.stack||error);}
      const output=document.createElement('div');output.id='smoke-result';
      output.textContent=JSON.stringify(checks);document.body.append(output);
    })();
    """
    page = page.replace("</script>\n</body>", probe + "</script>\n</body>")
    report = build_verified_findings_report([], [], target_id="smoke")
    report["evidence_inventory"] = {"observations": [{
        "evidence_id": "ev-smoke", "status_code": 200,
        "content_type": "text/plain", "response_preview": "Safe smoke preview",
    }]}
    report_html = render_assessment_html(report)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            data = (report_html if self.path == "/report" else page).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    args = [edge, "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions",
            f"--user-data-dir={tmp_path / 'edge-profile'}", "--virtual-time-budget=1500", "--dump-dom"]
    try:
        dashboard = subprocess.run(args + [base + "/dashboard"], capture_output=True,
                                   encoding="utf-8", errors="replace", timeout=40, check=True)
        match = re.search(r'<div id="smoke-result">(.*?)</div>', dashboard.stdout, re.S)
        assert match, dashboard.stderr
        checks = json.loads(html.unescape(match.group(1)))
        assert "error" not in checks, checks
        assert all(checks[key] for key in ("forms", "labels", "brain", "candidate", "docked",
                                            "turns", "inspector", "evidence", "dismiss", "cleanup")), checks
        assert checks["counts"] == ["0 model steps \u00b7 1 HTTP observation (initial)",
                                    "1 model step \u00b7 2 HTTP observations"]
        rendered = subprocess.run(args + [base + "/report"], capture_output=True,
                                  encoding="utf-8", errors="replace", timeout=40, check=True)
        assert all(value in rendered.stdout for value in (
            "WSTG Coverage Matrix", "97 top-level controls", "107 rows",
            "Safe smoke preview", "text/plain", "HTTP status",
        ))
        assert "None recordedNone recorded" not in rendered.stdout
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_supervised_runner_records_live_activity_and_gate_rejections(
    tmp_path, monkeypatch
):
    from contracts.schemas import ActionProposal

    profile, session, repository, supervisor, _, runner = _make_supervised_runner(
        tmp_path,
        monkeypatch,
        [
            ActionProposal(
                proposal_id="outside-target",
                target_id="local-header-fixture",
                target_url="https://outside.invalid/",
                http_method="GET",
                reasoning_note="Check the registered target response.",
            )
        ],
    )

    result = runner.run()

    assert result["status"] == "max_turns"
    assert result["initial_observation"] == {
        "result": "success",
        "observed_http_response": True,
        "evidence_id": "ev-001",
    }
    assert session.calls == [("GET", profile.base_url)]
    evidence = repository.get_evidence_records(target_id=profile.target_id)
    assert len(evidence) == 1
    assert evidence[0].evidence_id == "ev-001"
    assert "Observed target" in evidence[0].response_snippet
    activity = [
        event
        for event in supervisor.snapshot()["history"]
        if event.get("event") == "SESSION_ACTIVITY"
    ]
    messages = [event["message"] for event in activity]
    assert "Fetching initial target observation..." in messages
    assert "Waiting for AI proposal (Turn 1)..." in messages
    assert any("AI rationale / decision: RECON GET proposal" in item for item in messages)
    rejection = next(
        event for event in activity if event.get("phase") == "gate_rejection"
    )
    assert rejection["filter_name"]
    assert rejection["reason"]
    assert rejection["message"] == (
        "Deterministic gate blocked proposal "
        f"({rejection['filter_name']}: {rejection['reason']})"
    )
    completion = next(
        event for event in activity if event.get("phase") == "assessment_completed"
    )
    assert "0 approved steps" in completion["message"]
    assert "Last gate rejection:" in completion["message"]


def test_strict_runner_waits_for_seed_authorization_and_persists_accounting(
    tmp_path, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor
    from evidence_store.repository import EvidenceRepository
    import time

    profile, session, repository, supervisor, provider, runner = (
        _make_supervised_runner(
            tmp_path,
            monkeypatch,
            [None, None],
            policy_mode="double_check_all",
            finish_reasons=[
                "Only the authorized origin has been observed.",
                "No further useful passive endpoint is available.",
            ],
        )
    )
    runner.report_out = tmp_path / "strict-report.json"

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(runner.run)
        pending = None
        for _ in range(200):
            snapshot = supervisor.snapshot()
            if snapshot["pending"]:
                pending = snapshot["pending"][0]
                break
            time.sleep(0.01)
        assert pending is not None
        assert pending["proposal"]["proposal_id"] == "initial-target-observation"
        assert session.calls == []
        assert provider.calls == []
        supervisor.decide(
            pending["action_id"],
            "approve",
            supervisor.snapshot()["revision"],
            reason="Authorize the fixed initial observation.",
        )
        result = future.result(timeout=3)

    assert result["status"] == "provider_complete"
    assert result["initial_observation"]["evidence_id"] == "ev-001"
    assert session.calls == [("GET", profile.base_url)]
    accounting = repository.get_session_accounting()
    assert accounting["model_attempts"] == 2
    assert accounting["human_approval_requests"] == 1
    assert accounting["human_approvals"] == 1
    assert accounting["persisted_observations"] == 1
    assert accounting["distinct_assets"] == 1
    assert result["report"]["session_accounting"] == accounting

    state_path = Path(repository.storage_dir) / "session-state.json"
    event_path = Path(repository.storage_dir) / "session-events.jsonl"
    assert state_path.is_file() and event_path.is_file()
    restarted = EvidenceRepository(storage_dir=str(Path(repository.storage_dir)))
    assert restarted.get_session_accounting() == accounting


def test_supervised_runner_retries_turn_one_finish_with_seed_context(
    tmp_path, monkeypatch
):
    from contracts.schemas import ActionProposal

    profile, session, repository, _, provider, runner = _make_supervised_runner(
        tmp_path,
        monkeypatch,
        [
            None,
            ActionProposal(
                proposal_id="retry-outside-target",
                target_id="local-header-fixture",
                target_url="https://outside.invalid/",
                http_method="GET",
                reasoning_note="Use the observed endpoint for passive recon.",
            ),
        ],
        finish_reasons=["Only the registered root has been observed so far."],
    )

    result = runner.run()

    assert result["status"] == "max_turns"
    assert len(provider.calls) == 2
    assert provider.calls[0]["context_evidence"][0].evidence_id == "ev-001"
    assert provider.calls[1]["context_evidence"][0].evidence_id == "ev-001"
    assert any(
        "concrete passive RECON GET" in guidance
        for guidance in provider.calls[1]["operator_guidance"]
    )
    assert any(
        event.get("decision") == "FINISH"
        and "Only the registered root has been observed so far."
        in event.get("message", "")
        for event in runner.supervisor.snapshot()["history"]
    )
    assert session.calls == [("GET", profile.base_url)]
    assert repository.get_evidence_records(target_id=profile.target_id)[0].evidence_id == (
        "ev-001"
    )
    assert any(
        event.get("phase") == "turn_one_finish_retry"
        for event in runner.supervisor.snapshot()["history"]
    )


@pytest.mark.parametrize("invalid", ["json", "wrapper", "proposal"])
def test_supervised_runner_repairs_invalid_output_once(tmp_path, monkeypatch, invalid):
    from contracts.schemas import ActionProposal
    from reasoning.llm_adapter import ProviderOutputError

    profile, session, _, supervisor, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, []
    )
    malformed = ActionProposal(target_id=profile.target_id, target_url=profile.base_url)
    object.__setattr__(malformed, "auth_role", "invalid role")
    valid = ActionProposal(
        proposal_id="outside",
        target_id=profile.target_id,
        target_url="https://outside.invalid/",
    )
    responses = {
        "json": ProviderOutputError("INVALID_JSON"),
        "wrapper": {"proposal": valid},
        "proposal": (malformed, None),
    }
    calls = []

    def generate(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            response = responses[invalid]
            if isinstance(response, Exception):
                raise response
            return response
        return valid, None

    monkeypatch.setattr(provider, "generate_supervised_decision", generate)
    result = runner.run()

    assert result["status"] == "max_turns"
    assert len(calls) == 2
    assert "schema validation" in calls[1]["operator_guidance"][-1]
    assert session.calls == [("GET", profile.base_url)]
    assert len([e for e in supervisor.history if e["event"] == "MODEL_OUTPUT_INVALID"]) == 1
    assert result["turns"][0]["outcome"]["result"] == "rejected"


def test_supervised_runner_does_not_repeat_schema_repair_after_finish_retry(
    tmp_path, monkeypatch
):
    from reasoning.llm_adapter import ProviderOutputError

    profile, session, _, supervisor, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, []
    )
    responses = iter([
        ProviderOutputError("INVALID_JSON"),
        (None, "Finished."),
        ProviderOutputError("INVALID_MODEL_OUTPUT"),
    ])
    calls = []

    def generate(**kwargs):
        calls.append(kwargs)
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(provider, "generate_supervised_decision", generate)
    with pytest.raises(ProviderOutputError, match="INVALID_MODEL_OUTPUT"):
        runner.run()

    assert len(calls) == 3
    assert session.calls == [("GET", profile.base_url)]
    assert len([e for e in supervisor.history if e["event"] == "MODEL_OUTPUT_INVALID"]) == 2
    assert not runner.turns


def test_local_provider_preserves_finish_reason(monkeypatch):
    from dataclasses import replace
    import httpx

    from reasoning import llm_adapter
    from reasoning.llm_adapter import OllamaLLMAdapter

    profile = replace(
        load_target_profile(
            Path(__file__).resolve().parents[1]
            / "docs/examples/supervised/profile.json"
        ),
        base_url="http://fixture.test:8765",
        allowed_hosts=frozenset({"fixture.test"}),
        allowed_origins=frozenset({"http://fixture.test:8765"}),
        allowed_ip_cidrs=frozenset({"192.0.2.0/24"}),
    )

    def handle(_request):
        return httpx.Response(200, json={
            "model": "qwen3:4b",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": (
                        '{"outcome":"COMPLETE","reason":'
                        '"No further useful passive endpoint is available."}'
                    ),
                },
                "finish_reason": "stop",
            }],
        })

    monkeypatch.setattr(
        llm_adapter,
        "_build_provider_http_client",
        lambda *_args: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    adapter = OllamaLLMAdapter(profile=profile)

    proposal, reason = adapter.generate_supervised_decision([])

    from reporting.assessment_report import provider_details
    identity = provider_details(adapter, llm_adapter.ContextBudget.for_profile("compact_local"))
    assert identity["transport_attempts"] == 1
    assert identity["context_reservation"]["reserved_output"] == adapter.max_output_tokens
    assert identity["reported_model"] == "qwen3:4b"
    assert identity["reported_model_source"] == "PROVIDER_RESPONSE"
    assert identity["independently_verified"] is False
    assert proposal is None
    assert reason == "No further useful passive endpoint is available."


def test_supervised_runner_records_queued_proposal_activity(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import time

    from contracts.schemas import ActionProposal

    profile, _, _, supervisor, _, runner = _make_supervised_runner(
        tmp_path,
        monkeypatch,
        [
            ActionProposal(
                proposal_id="pending-proposal",
                target_id="local-header-fixture",
                target_url="http://127.0.0.1:8765/robots.txt",
                http_method="GET",
                reasoning_note="Read one registered-origin path.",
            )
        ],
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(runner.run)
        pending = None
        for _ in range(200):
            snapshot = supervisor.snapshot()
            if snapshot["pending"]:
                pending = snapshot
                break
            time.sleep(0.01)
        if pending is None:
            future.result(timeout=3)
            pytest.fail("The in-scope proposal did not reach human approval.")
        activity = []
        for _ in range(200):
            snapshot = supervisor.snapshot()
            activity = [
                event for event in snapshot["history"]
                if event.get("event") == "SESSION_ACTIVITY"
            ]
            if any(
                event.get("phase") == "proposal_queued"
                for event in activity
            ):
                pending = snapshot
                break
            time.sleep(0.01)
        assert any(
            event.get("phase") == "proposal_queued"
            and event.get("message") == "Queued proposal for human approval."
            for event in activity
        )
        supervisor.decide(
            pending["pending"][0]["action_id"],
            "REJECT",
            pending["revision"],
            reason="Decline in test.",
        )
        future.result(timeout=3)


def test_provider_transport_target_is_normalized_before_approval(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import time

    from contracts.schemas import ActionProposal

    profile_url = "http://127.0.0.1:8765/robots.txt"
    profile, _, _, supervisor, _, runner = _make_supervised_runner(
        tmp_path,
        monkeypatch,
        [
            ActionProposal(
                proposal_id="transport-target",
                target_id="provider-transport",
                target_url=profile_url,
                http_method="GET",
                reasoning_note="Read a registered-origin path.",
            )
        ],
    )

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(runner.run)
        pending = None
        for _ in range(200):
            snapshot = supervisor.snapshot()
            if snapshot["pending"]:
                pending = snapshot["pending"][0]
                break
            if future.done():
                future.result()
                break
            time.sleep(0.01)
        assert pending is not None, "The valid proposal did not reach approval."
        assert pending["proposal"]["target_id"] == profile.target_id
        assert pending["proposal"]["target_url"] == profile_url
        supervisor.decide(
            pending["action_id"],
            "REJECT",
            supervisor.snapshot()["revision"],
            reason="End the fixture run.",
        )
        future.result(timeout=3)


def test_operator_focus_reaches_planner_without_relaxing_scope(
    tmp_path, monkeypatch
):
    from contracts.schemas import ActionProposal
    from reasoning.llm_adapter import OpenAICompatibleAdapter
    from sentinelgate.supervised_workspace import _browser_provider_scope

    profile, _, _, supervisor, provider, runner = _make_supervised_runner(
        tmp_path,
        monkeypatch,
        [
            ActionProposal(
                proposal_id="outside-focus",
                target_id="provider-transport",
                target_url="https://outside.invalid/",
                http_method="GET",
                reasoning_note="Follow the requested focus.",
            )
        ],
    )
    focus = "Prioritize /robots.txt and continue reconnaissance."
    runner.set_operator_focus(focus)

    result = runner.run()

    planner_context = provider.calls[0]["context_memory"]
    assert planner_context["_sentinelgate_active_target_profile"] == profile
    assert planner_context["_sentinelgate_operator_focus"]

    transport_profile = _browser_provider_scope(
        profile, {"base_url": "https://provider.example"}
    )

    class PromptCaptureAdapter(OpenAICompatibleAdapter):
        def __init__(self):
            self.profile = transport_profile
            self.messages = None

        def _request_proposal(self, messages, **kwargs):
            self.messages = messages
            return None, None, "complete"

    adapter = PromptCaptureAdapter()
    proposal, _ = adapter.generate_supervised_decision(
        provider.calls[0]["context_evidence"],
        context_memory=planner_context,
    )
    system_prompt, user_prompt = [
        message["content"] for message in adapter.messages
    ]
    assert proposal is None
    assert f"Active target ID: {profile.target_id}" in system_prompt
    assert f"Active base URL: {profile.base_url}" in system_prompt
    assert "UNIVERSAL RULES:" in system_prompt
    assert "exact authorized origins" in system_prompt
    assert f"Target ID: {profile.target_id}" in user_prompt
    assert "Prioritize /robots.txt" in user_prompt
    assert "deterministic five-stage gate" in user_prompt
    assert result["status"] == "max_turns"
    assert supervisor.snapshot()["pending"] == []
    assert any(
        event.get("phase") == "gate_rejection"
        and event.get("filter_name") == "NetworkScopeBoundaryFilter"
        for event in supervisor.snapshot()["history"]
    )


def test_unproductive_runner_waits_for_explicit_resume(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from contracts.schemas import ActionProposal

    proposals = [ActionProposal(
        proposal_id=f"review-{i}", target_id="local-header-fixture",
        target_url="http://127.0.0.1:8765/", http_method="GET",
        reasoning_note="Review the supplied document.",
    ) for i in range(6)]
    _, _, repo, session, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, proposals + [None], max_turns=7)
    paused = threading.Event()

    def reject(*args, **kwargs):
        session.record_event("POLICY_REJECTED")
        return {"result": "rejected"}

    original_wait = session.wait_for_change

    def wait(revision):
        paused.set()
        return original_wait(revision, timeout=5)

    monkeypatch.setattr(runner.mediator, "process_proposal", reject)
    monkeypatch.setattr(session, "wait_for_change", wait)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(runner.run)
        try:
            assert paused.wait(5)
            assert session.state == "PAUSED"
            assert len(provider.calls) == 6 and not future.done()
            assert repo.get_session_accounting()["policy_rejections"] == 6
        finally:
            if session.state == "PAUSED":
                session.resume(session.revision)
        assert future.result(timeout=5)["status"] == "provider_complete"
    events = [row["event"] for row in repo.load_session_events()]
    assert events.index("PROGRESS_SUSPENDED") < events.index("PAUSE") < events.index("RESUME")


def test_max_turns_session_continues_with_existing_observations(
    tmp_path, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor
    import time

    from contracts.schemas import ActionProposal

    first = ActionProposal(
        proposal_id="first-approved",
        target_id="local-header-fixture",
        target_url="http://127.0.0.1:8765/robots.txt",
        http_method="GET",
        reasoning_note="Read robots.txt.",
    )
    profile, _, repository, supervisor, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, [first], max_turns=1
    )
    runner.report_out = tmp_path / "wstg-report.json"

    def approve_next(pool, *, edit=False):
        future = pool.submit(runner.run)
        pending = None
        for _ in range(200):
            snapshot = supervisor.snapshot()
            if snapshot["pending"]:
                pending = snapshot["pending"][0]
                break
            if future.done():
                future.result()
                break
            time.sleep(0.01)
        assert pending is not None, "The next proposal did not reach approval."
        decision = "EDIT_APPROVE" if edit else "APPROVE"
        edited_proposal = None
        if edit:
            edited_proposal = dict(pending["proposal"])
            edited_proposal["target_url"] = (
                "http://127.0.0.1:8765/robots-edited.txt"
            )
        supervisor.decide(
            pending["action_id"],
            decision,
            supervisor.snapshot()["revision"],
            edited_proposal=edited_proposal,
        )
        return future.result(timeout=3)

    with ThreadPoolExecutor(max_workers=1) as pool:
        first_result = approve_next(pool, edit=True)
        assert first_result["status"] == "max_turns"
        report = first_result["report"]
        assert report["lifecycle"] == report["termination_reason"] == "BUDGET_EXHAUSTED"
        assert report["assessment_completeness"] == "INCOMPLETE"
        assert report["budget"] == {"steps_completed": 1, "max_steps": 1}
        identity = report["provider_model_metadata"]
        assert identity["reported_model"] is None
        assert identity["identity_verification_status"] == "UNAVAILABLE"
        edited = next(event for event in report["event_timeline"] if event["event"] == "EDIT_APPROVED")
        assert edited["proposal_revision"] != edited["approved_proposal_revision"]
        ordered = [event for event in report["event_timeline"] if event.get("approval_id") == edited["approval_id"]]
        assert [event["event"] for event in ordered] == [
            "HUMAN_DECISION_RECEIVED", "EDIT_APPROVED", "POLICY_REVALIDATED",
            "OPERATION_OUTCOME", "EXECUTED", "EXECUTION_OUTCOME", "OUTCOME_RECONCILED",
        ]
        timestamps = [event["timestamp"] for event in ordered]
        assert timestamps == sorted(timestamps)
        assert not report["evidence_integrity"]["integrity_issues"]
        assert first_result["turns"][0]["outcome"]["result"] == "success"
        assert repository.get_session_accounting()["edited_approvals"] == 1
        assert repository.get_session_accounting()["persisted_observations"] == 2
        first_record = repository.get_evidence_records(
            target_id=profile.target_id
        )[0]
        repository.record_control_evaluation(
            target_id=profile.target_id,
            asset_identity={
                "route": first_record.route_template or first_record.endpoint,
                "auth_role": first_record.auth_role,
            },
            control_id="WSTG-INPV-05.1",
            status="OBSERVED",
            evidence_ids=[first_record.evidence_id],
            reason="A response was explicitly evaluated.",
        )
        first_ledger = runner._export_report()["coverage_ledger"]
        evaluated_control = next(
            row for row in first_ledger
            if row["control_id"] == "WSTG-INPV-05.1"
        )
        assert evaluated_control["status"] == "OBSERVED"
        first_ids = {
            record.evidence_id
            for record in repository.get_evidence_records(
                target_id=profile.target_id
            )
        }
        assert "ev-001" in first_ids
        assert runner.max_turns == 1

        provider.responses.extend([
            ActionProposal(
                proposal_id="continued-approved",
                target_id="local-header-fixture",
                target_url="http://127.0.0.1:8765/sitemap.xml",
                http_method="GET",
                reasoning_note="Continue with another registered path.",
            ),
            None,
        ])
        runner.extend_step_budget()
        continued_result = approve_next(pool)

    assert runner.max_turns == 9
    assert continued_result["status"] == "provider_complete"
    assert runner.steps_completed == 3
    assert len(continued_result["turns"]) == 2
    assert [turn["turn"] for turn in continued_result["turns"]] == [1, 2]
    continued_ids = {
        record.evidence_id
        for record in repository.get_evidence_records(target_id=profile.target_id)
    }
    assert first_ids < continued_ids
    assert {"ev-001", "ev-002", "ev-003"} <= continued_ids
    assert {
        record.evidence_id
        for record in provider.calls[-1]["context_evidence"]
    } >= {"ev-001", "ev-002"}
    assert continued_result["report"]["coverage_ledger"] == first_ledger
    from reporting.assessment_report import load_verified_findings_history

    revisions = load_verified_findings_history(runner.report_out)
    assert revisions[0] == report
    assert len({item["report_revision_id"] for item in revisions}) == 3
    assert revisions[-1]["termination_reason"] == "INCOMPLETE_REVIEW"


def test_corrupt_supervisor_archive_metadata_is_skipped_once(
    tmp_path, caplog
):
    import logging

    from sentinelgate.supervised_workspace import mount_supervised_workspace

    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    run_ids = ("a" * 32, "b" * 32)
    for run_id, contents in zip(run_ids, ("", "{invalid json")):
        run_dir = broker.root / ("sg-" + run_id)
        run_dir.mkdir()
        (run_dir / "supervisor-session.json").write_text(
            contents, encoding="utf-8"
        )

    app = FastAPI()
    mount_supervised_workspace(app, broker, lambda request: None)
    caplog.set_level(logging.WARNING, logger="sentinelgate.supervised_workspace")
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        for _ in range(2):
            response = client.get("/api/v1/supervisor/reports")
            assert response.status_code == 200
            assert response.json()["reports"] == []
            assert response.json()["unreadable_count"] == 2
            assert "safely omitted" in response.json()["recovery_notice"]

    warnings = [
        record for record in caplog.records
        if "Skipping unreadable supervisor archive metadata" in record.message
    ]
    assert len(warnings) == 2
    assert all(record.exc_info is None for record in warnings)
    assert {record.args[0] for record in warnings} == set(run_ids)


def test_supervisor_report_catalog_survives_workspace_remount(tmp_path):
    from reporting.assessment_report import build_verified_findings_report
    from sentinelgate.supervised_workspace import mount_supervised_workspace

    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    run_states = {
        "1" * 32: ("running", 2, 1, False, "INTERRUPTED"),
        "2" * 32: ("failed", 3, 1, True, "FAILED"),
        "3" * 32: ("max_turns", 4, 2, True, "BUDGET_EXHAUSTED"),
    }
    for run_id, (status, turns, observations, report_available, _) in run_states.items():
        run_dir = broker.root / ("sg-" + run_id)
        run_dir.mkdir()
        (run_dir / "supervisor-session.json").write_text(
            json.dumps({
                "version": 1,
                "run_id": run_id,
                "target_id": "fixture",
                "status": status,
                "turn_count": turns,
                "observation_count": observations,
                "created_at": "2026-01-01T00:00:00+00:00",
            }),
            encoding="utf-8",
        )
        if report_available:
            (run_dir / "sentinelgate-wstg-report.json").write_text(
                json.dumps(build_verified_findings_report(
                    [], [], target_id="fixture"
                )),
                encoding="utf-8",
            )

    app = FastAPI()
    mount_supervised_workspace(app, broker, lambda request: None)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        catalog = client.get("/api/v1/supervisor/reports")
        assert catalog.status_code == 200
        reports = {item["run_id"]: item for item in catalog.json()["reports"]}
        assert {
            run_id: reports[run_id]["status"] for run_id in run_states
        } == {run_id: state[-1] for run_id, state in run_states.items()}
        assert reports["1" * 32]["observation_count"] == 1
        assert reports["3" * 32]["observation_count"] == 2
        json_report = client.get(
            "/api/v1/supervisor/reports/" + "3" * 32
        )
        assert json_report.status_code == 200
        assert json_report.json()["target_id"] == "fixture"
        html_report = client.get(
            "/api/v1/supervisor/reports/" + "3" * 32 + "?format=html"
        )
        assert html_report.status_code == 200
        assert "SentinelGate" in html_report.text
        assert client.get(
            "/api/v1/supervisor/reports/" + "4" * 32
        ).status_code == 404


def _runtime_test_app(tmp_path):
    from sentinelgate.workspace_auth import mount_workspace_login

    broker = ConnectedJobs(
        workspace=tmp_path,
        provider_path=None,
        env_file=None,
        port=8000,
        profiles=lambda: {},
    )
    broker.workspace_login = True
    app = FastAPI()
    mount_connected_jobs(app, broker, supervised_headers=True)
    mount_workspace_login(app, port=8000, token=broker.token)
    return app, broker


def test_audit_report_default_mirror_is_project_relative(tmp_path, monkeypatch):
    from reporting import assessment_report

    monkeypatch.delenv("AUDIT_LOG_DIR", raising=False)
    monkeypatch.setattr(assessment_report, "__file__", str(tmp_path / "reporting" / "assessment_report.py"))
    work = tmp_path / "workspace"
    work.mkdir()
    monkeypatch.chdir(work)
    report = assessment_report.build_verified_findings_report([], [], target_id="fixture")
    history = assessment_report.persist_verified_findings_report(report, Path("run") / "custom.json")
    assert history == Path("run") / "custom_history"
    archive = tmp_path / "audit_logs" / "reports" / "run"
    assert (archive / "sentinelgate-wstg-report.json").read_bytes() == Path("run/custom.json").read_bytes()
    assert not (archive / "supervisor-session.json").exists()


def test_audit_report_mirror_revisions_and_diagnostics(tmp_path, monkeypatch):
    from reporting.assessment_report import (
        build_verified_findings_report, persist_verified_findings_report,
    )

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    run = tmp_path / "source" / ("sg-" + "a" * 32)
    run.mkdir(parents=True)
    metadata = run / "supervisor-session.json"
    metadata.write_bytes(b'{"version":1}\r\n')
    path = run / "sentinelgate-wstg-report.json"
    report = build_verified_findings_report([], [], target_id="fixture")
    events = [
        {"event": event, "revision": n, "reason": "same rule"}
        for n, event in enumerate((
            "OPERATIONAL_ERROR", "POLICY_REJECTED", "MODEL_OUTPUT_INVALID",
            "HUMAN_REJECTED", "PROVIDER_ERROR", "POLICY_REJECTED",
            "SESSION_FAILED", "APPROVAL_REJECTED", "POLICY_APPROVED",
        ))
    ]
    report["event_timeline"] = events
    history = persist_verified_findings_report(report, path)
    mirror = tmp_path / "audit" / "reports" / run.name
    snapshots = mirror / history.name
    first = {file.name: file.read_bytes() for file in snapshots.iterdir()}
    assert len(first) == 2
    for file in (path, path.with_suffix(".html"), metadata):
        assert (mirror / file.name).read_bytes() == file.read_bytes()
    diagnostics = mirror / "errors-and-blocks.json"
    assert json.loads(diagnostics.read_text(encoding="utf-8")) == {
        "operational_and_model_errors": events[:7:2],
        "policy_gate_blocks": [events[1], events[5]],
        "human_rejections": [events[3], events[7]],
        "counts": {"operational_and_model_errors": 4, "policy_gate_blocks": 2, "human_rejections": 2},
    }

    report["event_timeline"] = []
    persist_verified_findings_report(report, path)
    assert (mirror / path.name).read_bytes() == path.read_bytes()
    assert len(list(snapshots.iterdir())) == 4
    for file in history.iterdir():
        assert file.read_bytes() == (snapshots / file.name).read_bytes()
    for name, contents in first.items():
        assert (snapshots / name).read_bytes() == contents
    assert not any(json.loads(diagnostics.read_text(encoding="utf-8"))["counts"].values())


def test_supervisor_delete_requires_operator_and_exact_origin(tmp_path, monkeypatch):
    from reporting.assessment_report import (
        build_verified_findings_report, persist_verified_findings_report,
    )

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    app, broker = _runtime_test_app(tmp_path)
    run_id = "a" * 32
    run = broker.root / ("sg-" + run_id)
    mirror = tmp_path / "audit" / "reports" / run.name
    persist_verified_findings_report(
        build_verified_findings_report([], [], target_id="fixture"),
        run / "sentinelgate-wstg-report.json",
    )
    other = broker.root / ("sg-" + "b" * 32)
    other.mkdir()
    url = "/api/v1/supervisor/reports/" + run_id
    origin = "http://127.0.0.1:8000"
    auth = {"X-SG-Operator-Token": broker.token}
    headers = {**auth, "Origin": origin}
    with TestClient(app, base_url=origin) as client:
        assert client.delete(url, headers={"Origin": origin}).status_code == 403
        assert client.delete(url, headers=auth).status_code == 403
        assert client.delete(url, headers={**auth, "Origin": "https://other.invalid"}).status_code == 403
        assert client.delete(url, headers=[*headers.items(), ("Origin", origin)]).status_code == 403
        assert client.delete(url + "0", headers=headers).status_code == 404
        assert run.is_dir() and mirror.is_dir()
        catalog = client.get("/api/v1/supervisor/reports", headers=headers).json()
        assert catalog["reports"][0]["audit_report_dir"] == str(mirror)
        assert client.delete(url, headers=headers).status_code == 200
        assert not run.exists() and not mirror.exists() and other.is_dir()
        assert client.delete(url, headers=headers).status_code == 404
        assert client.get(url, headers=headers).status_code == 404


def test_supervisor_mirror_and_delete_reject_linked_archive(tmp_path, monkeypatch):
    from reporting.assessment_report import (
        build_verified_findings_report, persist_verified_findings_report,
    )

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    run_id = "c" * 32
    run = broker.root / ("sg-" + run_id)
    external = tmp_path / "outside"
    external.mkdir()
    link = tmp_path / "audit" / "reports"
    link.parent.mkdir()
    try:
        link.symlink_to(external, target_is_directory=True)
    except OSError:
        # Windows can restrict symlink creation to developer mode.
        import reporting.assessment_report as reporting
        original = reporting.is_report_link
        monkeypatch.setattr(reporting, "is_report_link", lambda path: path == link or original(path))
    with pytest.raises(ValueError, match="Unsafe"):
        persist_verified_findings_report(
            build_verified_findings_report([], [], target_id="fixture"),
            run / "sentinelgate-wstg-report.json",
        )
    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}
    with TestClient(app, base_url=origin) as client:
        response = client.delete("/api/v1/supervisor/reports/" + run_id, headers=headers)
        assert response.status_code == 404
    assert run.is_dir() and not list(external.iterdir())


def test_supervisor_active_delete_and_completed_archive_reset(tmp_path, monkeypatch):
    import time
    from reporting.assessment_report import (
        build_verified_findings_report, persist_verified_findings_report,
    )

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    app, broker = _runtime_test_app(tmp_path)
    profile = load_target_profile(
        Path(__file__).resolve().parents[1] / "docs/examples/supervised/profile.json"
    )
    monkeypatch.setattr(workspace, "_browser_supervisor_profile",
                        lambda _: (profile, profile.base_url + "/"))
    provider = SimpleNamespace(
        max_output_tokens=0,
        client=SimpleNamespace(close=Mock(), models=SimpleNamespace(list=Mock())),
        model_identity=lambda: "fixture",
    )
    monkeypatch.setattr(workspace, "build_configured_provider", lambda *a, **k: provider)
    finish = threading.Event()

    class LocalRunner:
        def __init__(self, *args, report_out, **kwargs):
            self.report_out = report_out
            self.status = "running"
            self.turns = []

        def run(self):
            assert finish.wait(10)
            self.status = "provider_complete"
            persist_verified_findings_report(
                build_verified_findings_report([], [], target_id=profile.target_id), self.report_out
            )
            return {"status": self.status, "turns": []}

    monkeypatch.setattr("sentinelgate.autonomous_runner.SupervisedAssessmentRunner", LocalRunner)
    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}
    target_url = profile.base_url + "/"
    provider_config = {
        "kind": "ollama",
        "model": "fixture",
        "base_url": "http://127.0.0.1:11434/v1",
    }
    monkeypatch.setattr(
        "execution.http_client.HTTPClient.send_request",
        lambda self, target_url, *, method: {"status_code": 204},
    )
    with TestClient(app, base_url=origin, headers=headers) as client:
        prerequisites = _supervisor_prerequisites(
            client, target_url, provider_config
        )
        try:
            started = client.post("/api/v1/supervisor/start", json={
                "target_url": target_url, "authorized_scope": True,
                "driver_mode": "autonomous", "policy_mode": "double_check_all", "provider": provider_config,
                "prerequisites": prerequisites, "max_steps": 1,
            })
            assert started.status_code == 200
            run_id = started.json()["runner"]["run_id"]
            url = "/api/v1/supervisor/reports/" + run_id
            denied = client.delete(url)
            assert denied.status_code == 409 and denied.json()["detail"]["code"] == "SESSION_ACTIVE"
        finally:
            finish.set()
        for _ in range(100):
            runtime = client.get("/api/v1/supervisor").json()["runner"]
            if runtime["report_available"]:
                break
            time.sleep(0.01)
        run = broker.root / ("sg-" + run_id)
        mirror = tmp_path / "audit" / "reports" / run.name
        assert runtime["report_available"] and runtime["audit_report_dir"] == str(mirror)
        assert (mirror / "supervisor-session.json").read_bytes() == (run / "supervisor-session.json").read_bytes()
        assert client.delete(url).status_code == 200
        state = client.get("/api/v1/supervisor").json()["runner"]
        assert not state["started"] and not state["report_available"]
        assert not run.exists() and not mirror.exists()


def _make_supervised_runner(
    tmp_path, monkeypatch, proposals, *, max_turns=1, finish_reasons=None,
    policy_mode="balanced",
):
    from dataclasses import replace
    from types import SimpleNamespace

    from evidence_store.repository import AuditObserver
    from evidence_store.repository import EvidenceRepository
    from execution.http_client import HTTPClient
    from gate.handlers import GatePolicyConfig, VerificationGatePipeline
    from mediator.pipeline_mediator import PipelineMediator
    from reasoning.llm_adapter import DeterministicMockLLMProvider
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner
    from sentinelgate.supervisor import SupervisorSession

    profile = replace(
        load_target_profile(
            Path(__file__).resolve().parents[1]
            / "docs/examples/supervised/profile.json"
        ),
        allowed_methods=frozenset({"GET", "HEAD"}),
    )

    class RecordingSession:
        def __init__(self):
            self.headers = {}
            self.calls = []

        def get(self, url, **kwargs):
            self.calls.append(("GET", url))
            body = "<html><title>Observed target</title></html>"
            return SimpleNamespace(
                status_code=200,
                headers={"Content-Type": "text/html"},
                text=body,
                content=body.encode("utf-8"),
                cookies={},
                url=url,
            )

    session = RecordingSession()
    monkeypatch.setattr(
        "execution.http_client._capture_passive_headers",
        lambda response: {
            "version": 1,
            "complete_for_selected_headers": False,
            "fields": {},
        },
    )
    repository = EvidenceRepository(storage_dir=str(tmp_path / "evidence"))
    supervisor = SupervisorSession()
    supervisor.attach_evidence_repository(repository)

    class ScriptedProvider(DeterministicMockLLMProvider):
        def __init__(self):
            super().__init__(profile=profile)
            self.responses = list(proposals)
            self.calls = []
            self.finish_reasons = list(finish_reasons or [])

        def generate_supervised_proposal(
            self,
            context_evidence,
            rejection_history=None,
            *,
            tool_catalog="",
            operator_guidance=None,
            context_memory=None,
            available_roles=None,
        ):
            self.calls.append({
                "context_evidence": list(context_evidence),
                "operator_guidance": list(operator_guidance or []),
                "context_memory": dict(context_memory or {}),
            })
            return self.responses.pop(0)

        def generate_supervised_decision(
            self,
            context_evidence,
            rejection_history=None,
            **kwargs,
        ):
            proposal = self.generate_supervised_proposal(
                context_evidence, rejection_history, **kwargs
            )
            reason = (
                self.finish_reasons.pop(0)
                if proposal is None and self.finish_reasons
                else None
            )
            return proposal, reason

    provider = ScriptedProvider()
    client = HTTPClient(profile=profile, session=session)
    mediator = PipelineMediator(
        client,
        repository,
        AuditObserver(),
        gate_pipeline=VerificationGatePipeline(
            GatePolicyConfig.from_profile(profile, policy_mode=policy_mode)
        ),
        llm_provider=provider,
        profile=profile,
        managed_execution=True,
        supervisor=supervisor,
    )
    supervisor.record_event(
        "AUTHORIZATION_CONFIRMED",
        target_id=profile.target_id,
        authorization_method="test_operator_confirmation",
    )
    runner = SupervisedAssessmentRunner(
        provider,
        mediator,
        supervisor,
        repository,
        max_turns=max_turns,
    )
    return profile, session, repository, supervisor, provider, runner


def test_runtime_endpoints_require_operator_session(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setattr(workspace, "_docker_lab_status", lambda: {
        "engine_ok": False,
        "engine_version": None,
        "target_state": "unknown",
        "target_health": "unknown",
        "code": "DOCKER_ENGINE_UNAVAILABLE",
        "message": "Docker Desktop is unavailable.",
    })
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: ([], []))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        assert client.get("/api/v1/runtime/status").status_code == 403
        assert client.post(
            "/api/v1/runtime/docker", json={"action": "start"}
        ).status_code == 403
        assert client.post(
            "/api/v1/runtime/llm/start", json={}
        ).status_code == 403
        assert client.post("/api/v1/runtime/llm/stop").status_code == 403
        client.headers.update({
            "X-SG-Operator-Token": broker.token,
            "Origin": "http://127.0.0.1:8000",
        })
        assert client.get("/api/v1/runtime/status").status_code == 200
        assert client.post(
            "/api/v1/runtime/llm/stop"
        ).json()["llm_server"]["status"] == "stopped"
    direct_app = FastAPI()
    workspace.mount_supervised_workspace(direct_app, broker, lambda request: None)
    with TestClient(direct_app, base_url="http://127.0.0.1:8000") as client:
        assert client.get("/api/v1/runtime/status").status_code == 403


def test_workspace_cookie_persists_unlock_and_is_revoked(tmp_path, monkeypatch):
    app, broker = _runtime_test_app(tmp_path)
    origin = "http://127.0.0.1:8000"
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: ([], []))

    with TestClient(app, base_url=origin) as client:
        assert client.get("/api/v1/workspace/session").status_code == 403
        logged_in = client.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        assert logged_in.status_code == 200
        cookie_header = logged_in.headers["set-cookie"]
        assert "HttpOnly" in cookie_header
        assert "SameSite=strict" in cookie_header
        session_cookie = client.cookies.get("sg_workspace_session")
        assert session_cookie and session_cookie != broker.token
        assert client.get("/api/v1/workspace/session").status_code == 200
        assert client.get("/api/v1/runtime/status").status_code == 200
        assert client.post(
            "/api/v1/runtime/llm/stop", headers={"Origin": origin}
        ).status_code == 200
        assert client.post("/api/v1/runtime/llm/stop").status_code == 403
        assert client.post(
            "/api/v1/runtime/llm/stop",
            headers={"Origin": "https://outside.invalid"},
        ).status_code == 403
        logged_out = client.post(
            "/api/v1/supervisor/auth/logout", headers={"Origin": origin}
        )
        assert logged_out.status_code == 200
        assert "Max-Age=0" in logged_out.headers["set-cookie"]
        assert client.get("/api/v1/workspace/session").status_code == 403

    restarted_app, _ = _runtime_test_app(tmp_path)
    with TestClient(restarted_app, base_url=origin) as restarted:
        restarted.cookies.set("sg_workspace_session", session_cookie)
        assert restarted.get("/api/v1/workspace/session").status_code == 401


def test_timed_cross_tab_session_slides_and_expires(tmp_path, monkeypatch):
    from sentinelgate import workspace_auth

    now = [1000.0]
    monkeypatch.setattr(workspace_auth.time, "time", lambda: now[0])
    monkeypatch.setenv("SENTINELGATE_SESSION_TTL_SECONDS", "10")
    app, broker = _runtime_test_app(tmp_path)
    origin = "http://127.0.0.1:8000"
    with TestClient(app, base_url=origin) as first:
        response = first.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        assert "Max-Age=10" in response.headers["set-cookie"]
        session_cookie = first.cookies.get("sg_workspace_session")

    with TestClient(app, base_url=origin) as second:
        second.cookies.set("sg_workspace_session", session_cookie)
        assert second.get("/api/v1/workspace/session").status_code == 200
        now[0] += 9
        heartbeat = second.post(
            "/api/v1/supervisor/client-heartbeat",
            headers={"Origin": origin},
            json={"client_id": "second-tab", "logged_out": False},
        )
        assert heartbeat.status_code == 200
        assert heartbeat.json()["session_ttl_seconds"] == 10
        now[0] += 9
        assert second.get("/api/v1/workspace/session").status_code == 200
        now[0] += 11
        expired = second.get("/api/v1/workspace/session")
        assert expired.status_code == 401
        assert expired.json()["detail"]["code"] == "WORKSPACE_SESSION_EXPIRED"


def test_logout_close_shutdown_is_opt_in_and_relogin_disarms(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SENTINELGATE_EXIT_ON_CLOSE", "0")
    disabled, broker = _runtime_test_app(tmp_path)
    origin = "http://127.0.0.1:8000"
    called = threading.Event()
    disabled.state.workspace_shutdown_callback = called.set
    with TestClient(disabled, base_url=origin) as client:
        client.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        heartbeat = client.post(
            "/api/v1/supervisor/client-heartbeat",
            headers={"Origin": origin},
            json={"client_id": "disabled", "logged_out": False},
        )
        assert heartbeat.json()["enabled"] is False
        logout = client.post(
            "/api/v1/supervisor/auth/logout", headers={"Origin": origin}
        )
        assert "exit_token" not in logout.json()
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={"client_id": "disabled", "logged_out": True, "exit_token": "x"},
        ).status_code == 403
    assert not called.is_set()

    monkeypatch.setenv("SENTINELGATE_EXIT_ON_CLOSE", "1")
    enabled_workspace = tmp_path / "enabled"
    enabled_workspace.mkdir()
    enabled, enabled_broker = _runtime_test_app(enabled_workspace)
    with TestClient(enabled, base_url=origin) as client:
        client.post(
            "/api/v1/supervisor/auth/login", json={"token": enabled_broker.token}
        )
        logout = client.post(
            "/api/v1/supervisor/auth/logout", headers={"Origin": origin}
        ).json()
        coordinator = enabled.state.workspace_logout_shutdown
        assert coordinator.shutdown_armed is True
        client.post(
            "/api/v1/supervisor/auth/login",
            json={"token": enabled_broker.token},
        )
        assert coordinator.shutdown_armed is False
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={
                "client_id": "enabled", "logged_out": True,
                "exit_token": logout["exit_token"],
            },
        ).status_code == 403


def test_logout_close_disconnect_grace_and_validation(
    tmp_path, monkeypatch
):
    import time

    monkeypatch.setenv("SENTINELGATE_EXIT_ON_CLOSE", "1")
    app, broker = _runtime_test_app(tmp_path)
    coordinator = app.state.workspace_logout_shutdown
    coordinator.grace_seconds = 0.05
    callback = Mock()
    app.state.workspace_shutdown_callback = callback
    origin = "http://127.0.0.1:8000"
    with TestClient(app, base_url=origin) as client:
        client.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        token = client.post(
            "/api/v1/supervisor/auth/logout", headers={"Origin": origin}
        ).json()["exit_token"]
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={"client_id": "invalid", "logged_out": True},
        ).status_code == 403
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={
                "client_id": "invalid", "logged_out": True,
                "exit_token": "not-the-token",
            },
        ).status_code == 403
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={
                "client_id": "valid", "logged_out": True,
                "exit_token": token,
            },
        ).status_code == 200
        client.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        time.sleep(0.1)
        assert not callback.called

        token = client.post(
            "/api/v1/supervisor/auth/logout", headers={"Origin": origin}
        ).json()["exit_token"]
        assert client.post(
            "/api/v1/supervisor/client-disconnect",
            headers={"Origin": origin},
            json={
                "client_id": "final", "logged_out": True,
                "exit_token": token,
            },
        ).status_code == 200
        for _ in range(100):
            if callback.called:
                break
            time.sleep(0.01)
        assert callback.call_count == 1


def test_dashboard_setup_fields_are_blank_on_initial_load_and_refresh(
    tmp_path, monkeypatch
):
    from html.parser import HTMLParser

    class Fields(HTMLParser):
        def __init__(self):
            super().__init__()
            self.values = {}

        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            field_id = attributes.get("id")
            if field_id:
                self.values[field_id] = attributes

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setattr(
        workspace,
        "discover_local_llm_paths",
        lambda: {
            "binaries": ["/discovered/llama-server"],
            "models": ["/discovered/model.gguf"],
            "default_binary": "",
            "default_model": "",
        },
    )
    field_ids = {
        "target-url", "llm-executable", "llm-model", "llm-port",
        "llm-context-size", "model", "provider-url", "api-key",
        "operator-focus-setup",
    }
    origin = "http://127.0.0.1:8000"
    with TestClient(app, base_url=origin) as client:
        pages = [client.get("/supervised"), client.get("/supervised")]
        for page in pages:
            parser = Fields()
            parser.feed(page.text)
            for field_id in field_ids:
                assert parser.values[field_id].get("value", "") == ""
            assert "checked" not in parser.values["authorized-scope"]
            assert "history.replaceState" in page.text
            assert "localStorage.setItem('sg_workspace_token'" not in page.text
            assert "sessionStorage.setItem('sg_workspace_token'" not in page.text
        logged_in = client.post(
            "/api/v1/supervisor/auth/login", json={"token": broker.token}
        )
        assert logged_in.status_code == 200
        runtime = client.get("/api/v1/runtime/status")
        assert runtime.status_code == 200
        assert runtime.json()["default_binary"] == ""
        assert runtime.json()["default_model"] == ""


@pytest.mark.parametrize(
    ("base_url", "expected"),
    [
        ("http://127.0.0.1:8080/v1", []),
        ("http://127.0.0.1:8080/v1/", ["TRAILING_SLASH"]),
        ("http://127.0.0.1:8080/", ["MISSING_V1", "TRAILING_SLASH"]),
        ("http://127.0.0.1:8080/api", ["MISSING_V1"]),
    ],
)
@pytest.mark.parametrize("reachable", [True, False])
def test_provider_connectivity_warns_about_compatible_url(
    tmp_path, monkeypatch, base_url, expected, reachable
):
    app, broker = _runtime_test_app(tmp_path)
    profile = load_target_profile(
        Path(__file__).resolve().parents[1]
        / "docs/examples/supervised/profile.json"
    )
    monkeypatch.setattr(
        workspace, "_browser_target_profile", lambda _: (profile, profile.base_url)
    )
    monkeypatch.setattr(workspace, "_browser_provider_scope", lambda profile, _: profile)
    models_list = Mock(side_effect=None if reachable else ConnectionError())
    provider = SimpleNamespace(client=SimpleNamespace(
        close=Mock(), models=SimpleNamespace(list=models_list)
    ))
    monkeypatch.setattr(workspace, "build_configured_provider", lambda *args, **kwargs: provider)
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    with TestClient(app, base_url="http://127.0.0.1:8000", headers=headers) as client:
        response = client.post("/api/v1/supervisor/test-provider", json={
            "kind": "openai_compatible",
            "model": "local-chat",
            "base_url": base_url,
            "target_url": profile.base_url,
            "provider_mode": "local-compatible",
        })

    assert response.status_code == 200
    result = response.json()
    assert result["ok"] is reachable
    assert result["warnings"] == expected
    assert result["generation_readiness"] == "UNVERIFIED"
    assert result["compatibility"] == "UNVERIFIED"
    models_list.assert_called_once_with()
    provider.client.close.assert_called_once_with()


def test_supervisor_start_accepts_keyless_local_model_alias(tmp_path, monkeypatch):
    from reporting.assessment_report import (
        build_verified_findings_report, persist_verified_findings_report,
    )

    app, broker = _runtime_test_app(tmp_path)
    profile = load_target_profile(
        Path(__file__).resolve().parents[1]
        / "docs/examples/supervised/profile.json"
    )
    monkeypatch.setattr(
        workspace,
        "_browser_supervisor_profile",
        lambda _: (profile, profile.base_url + "/"),
    )
    monkeypatch.setattr(
        "execution.http_client.HTTPClient.send_request",
        lambda self, target_url, *, method: {"status_code": 204},
    )
    credentials = []
    provider = SimpleNamespace(
        max_output_tokens=0,
        client=SimpleNamespace(
            close=Mock(), models=SimpleNamespace(list=Mock())
        ),
        model_identity=lambda: "local-chat",
    )

    def build_provider(config, *, profile, credential=None):
        credentials.append(credential)
        return provider

    monkeypatch.setattr(workspace, "build_configured_provider", build_provider)
    finish = threading.Event()

    class LocalRunner:
        def __init__(self, *args, report_out, **kwargs):
            self.report_out = report_out
            self.status = "running"
            self.turns = []

        def run(self):
            assert finish.wait(10)
            self.status = "provider_complete"
            persist_verified_findings_report(
                build_verified_findings_report(
                    [], [], target_id=profile.target_id
                ),
                self.report_out,
            )
            return {"status": self.status, "turns": []}

    monkeypatch.setattr(
        "sentinelgate.autonomous_runner.SupervisedAssessmentRunner", LocalRunner
    )
    target_url = profile.base_url + "/"
    provider_config = {
        "kind": "openai_compatible",
        "model": "local-chat",
        "base_url": "http://127.0.0.1:8080/v1",
    }
    with pytest.raises(ValueError, match="Invalid provider credential"):
        workspace._browser_provider_credential(
            provider_config, "local", broker, ("local-chat",)
        )
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    with TestClient(
        app, base_url="http://127.0.0.1:8000", headers=headers
    ) as client:
        prerequisites = _supervisor_prerequisites(
            client,
            target_url,
            provider_config,
            provider_mode="local-compatible",
        )
        try:
            started = client.post(
                "/api/v1/supervisor/start",
                json={
                    "target_url": target_url,
                    "authorized_scope": True,
                    "policy_mode": "double_check_all",
                    "driver_mode": "autonomous",
                    "provider": provider_config,
                    "prerequisites": prerequisites,
                    "max_steps": 1,
                },
            )
            assert started.status_code == 200, started.text
            assert credentials == ["local", "local"]
        finally:
            finish.set()


def test_supervisor_start_failure_log_is_classified_and_redacted(
    tmp_path, monkeypatch, caplog
):
    import logging

    app, broker = _runtime_test_app(tmp_path)
    profile = load_target_profile(
        Path(__file__).resolve().parents[1]
        / "docs/examples/supervised/profile.json"
    )
    monkeypatch.setattr(
        workspace,
        "_browser_supervisor_profile",
        lambda _: (profile, profile.base_url + "/"),
    )
    monkeypatch.setattr(
        "execution.http_client.HTTPClient.send_request",
        lambda self, target_url, *, method: {"status_code": 204},
    )
    calls = 0
    secret = "provider-secret-must-not-be-logged"
    provider = SimpleNamespace(
        max_output_tokens=0,
        client=SimpleNamespace(
            close=Mock(), models=SimpleNamespace(list=Mock())
        ),
        model_identity=lambda: "local-chat",
    )

    def build_provider(config, *, profile, credential=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("credential=" + secret)
        return provider

    monkeypatch.setattr(workspace, "build_configured_provider", build_provider)
    target_url = profile.base_url + "/"
    provider_config = {
        "kind": "openai_compatible",
        "model": "local-chat",
        "base_url": "http://127.0.0.1:8080/v1",
    }
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    caplog.set_level(logging.ERROR, logger="sentinelgate.supervised_workspace")
    with TestClient(
        app, base_url="http://127.0.0.1:8000", headers=headers
    ) as client:
        prerequisites = _supervisor_prerequisites(
            client,
            target_url,
            provider_config,
            provider_mode="local-compatible",
        )
        failed = client.post(
            "/api/v1/supervisor/start",
            json={
                "target_url": target_url,
                "authorized_scope": True,
                "policy_mode": "double_check_all",
                "driver_mode": "autonomous",
                "provider": provider_config,
                "prerequisites": prerequisites,
                "max_steps": 1,
            },
        )
    assert failed.status_code == 400
    assert failed.json()["detail"] == {
        "code": "SUPERVISOR_START_FAILED",
        "failure_reason": "Assessment stopped because of RuntimeError.",
    }
    assert secret not in failed.text
    messages = "\n".join(record.getMessage() for record in caplog.records)
    assert "RuntimeError" in messages
    assert "Assessment stopped because of RuntimeError." in messages
    assert secret not in messages


def test_runtime_docker_runs_only_local_target_commands(tmp_path, monkeypatch):
    import subprocess

    from sentinelgate import supervised_workspace as workspace

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setattr(workspace, "_runtime_docker_status", lambda: {
        "available": True,
        "target_app": "healthy",
        "target_url": "http://127.0.0.1:3000",
        "engine_version": "fixture",
        "code": "TARGET_READY",
        "message": "Docker and the target are ready.",
    })
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: ([], []))
    listing_count = 0

    def run(command, **kwargs):
        nonlocal listing_count
        if command[1:3] == ["ps", "-a"]:
            listing_count += 1
            output = "" if listing_count == 1 else "sentinelgate-host-target running\n"
        elif command[1:2] == ["run"]:
            output = "a" * 64
        else:
            output = ""
        return Mock(returncode=0, stdout=output, stderr="")

    run = Mock(side_effect=run)
    monkeypatch.setattr(workspace.subprocess, "run", run)
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        started = client.post(
            "/api/v1/runtime/docker", json={"action": "start"}, headers=headers
        )
        stopped = client.post(
            "/api/v1/runtime/docker", json={"action": "stop"}, headers=headers
        )
    assert started.status_code == stopped.status_code == 200
    assert started.json()["docker"]["target_app"] == "healthy"
    assert started.json()["docker"]["target_url"] == "http://127.0.0.1:3000"
    assert [entry.args[0] for entry in run.call_args_list] == [
        ["docker", "compose", "stop", "target-app"],
        [
            "docker", "ps", "-a", "--filter", "name=sentinelgate-host-target",
            "--format", "{{.Names}} {{.State}}",
        ],
        [
            "docker", "run", "-d", "--name", "sentinelgate-host-target",
            "-p", "127.0.0.1:3000:3000", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "bkimminich/juice-shop@sha256:877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809",
        ],
        [
            "docker", "ps", "-a", "--filter", "name=sentinelgate-host-target",
            "--format", "{{.Names}} {{.State}}",
        ],
        ["docker", "rm", "-f", "sentinelgate-host-target"],
        ["docker", "compose", "stop", "target-app"],
    ]
    for entry in run.call_args_list:
        assert entry.kwargs["stdin"] is subprocess.DEVNULL
        assert entry.kwargs["capture_output"] is True
        assert entry.kwargs["text"] is True
        assert entry.kwargs["shell"] is False
        assert entry.kwargs["timeout"] == (
            300 if entry.args[0][1:2] == ["run"] else 60
        )


def _managed_runtime_fixtures(tmp_path, monkeypatch, broker):
    from sentinelgate import supervised_workspace as workspace

    executable = tmp_path / "llama-server-cuda.exe"
    model = tmp_path / "sample-model.gguf"
    executable.write_bytes(b"fixture")
    model.write_bytes(b"fixture")
    monkeypatch.setattr(workspace, "PREFS_PATH", tmp_path / "prefs.json")
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: (
        [str(executable.resolve())], [str(model.resolve())]
    ))
    monkeypatch.setattr(workspace, "_runtime_docker_status", lambda: {
        "available": True,
        "target_app": "healthy",
        "target_url": "http://127.0.0.1:3000",
        "engine_version": "fixture",
        "code": "TARGET_READY",
        "message": "Docker and the target are ready.",
    })
    container_id = "b" * 64

    def run(command, **kwargs):
        output = container_id if command[1:2] == ["run"] else ""
        return Mock(returncode=0, stdout=output, stderr="")

    docker_run = Mock(side_effect=run)
    monkeypatch.setattr(workspace.subprocess, "run", docker_run)
    process = Mock()
    process.pid = 654
    process.poll.return_value = None
    process.wait.return_value = 0
    monkeypatch.setattr(workspace.subprocess, "Popen", Mock(return_value=process))
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": f"http://127.0.0.1:{broker.port}",
    }
    llm_body = {
        "executable_path": str(executable),
        "model_path": str(model),
        "port": 1235,
        "context_size": 20480,
        "gpu_layers": 99,
    }
    return container_id, docker_run, process, headers, llm_body


def _start_managed_runtime(client, headers, llm_body):
    assert client.post(
        "/api/v1/runtime/docker", json={"action": "start"}, headers=headers
    ).status_code == 200
    assert client.post(
        "/api/v1/runtime/llm/start", json=llm_body, headers=headers
    ).status_code == 200


def test_authenticated_runtime_cleanup_stops_managed_resources(tmp_path, monkeypatch):
    app, broker = _runtime_test_app(tmp_path)
    container_id, docker_run, process, headers, llm_body = _managed_runtime_fixtures(
        tmp_path, monkeypatch, broker
    )
    origin = f"http://127.0.0.1:{broker.port}"
    with TestClient(app, base_url=origin) as client:
        rejected = client.post(
            "/api/v1/runtime/cleanup",
            json={"token": "invalid"},
            headers={"Origin": origin},
        )
        assert rejected.status_code == 403
        _start_managed_runtime(client, headers, llm_body)
        cleaned = client.post(
            "/api/v1/runtime/cleanup",
            json={"token": broker.token},
            headers={"Origin": origin},
        )
    assert cleaned.status_code == 200, cleaned.text
    assert cleaned.json() == {"ok": True}
    process.terminate.assert_called_once()
    assert [
        call.args[0] for call in docker_run.call_args_list
        if call.args[0][1:3] == ["rm", "-f"]
    ] == [["docker", "rm", "-f", container_id]]


def test_runtime_cleanup_shutdown_flag_is_strict_and_safe_in_process(tmp_path):
    app, broker = _runtime_test_app(tmp_path)
    origin = f"http://127.0.0.1:{broker.port}"
    path = "/api/v1/runtime/cleanup"
    with TestClient(app, base_url=origin) as client:
        for headers in ({"Origin": origin}, {"Origin": origin, "X-SG-Operator-Token": broker.token}):
            for extra in ({"shutdown_server": 1}, {"shutdown_server": "true"},
                          {"shutdown_server": None}, {"shutdown_server": True, "extra": 1}):
                response = client.post(path, json={"token": broker.token, **extra}, headers=headers)
                assert response.status_code == 403
            for flag in (True, False):
                response = client.post(
                    path, json={"token": broker.token, "shutdown_server": flag}, headers=headers
                )
                assert response.status_code == 200
                assert response.json() == {"ok": True}


def test_workspace_shutdown_stops_managed_llm_and_docker_target(
    tmp_path, monkeypatch
):
    app, broker = _runtime_test_app(tmp_path)
    container_id, docker_run, process, headers, llm_body = _managed_runtime_fixtures(
        tmp_path, monkeypatch, broker
    )
    origin = f"http://127.0.0.1:{broker.port}"
    with TestClient(app, base_url=origin) as client:
        _start_managed_runtime(client, headers, llm_body)
    process.terminate.assert_called_once()
    assert [
        call.args[0] for call in docker_run.call_args_list
        if call.args[0][1:3] == ["rm", "-f"]
    ] == [["docker", "rm", "-f", container_id]]


@pytest.mark.parametrize(
    ("healthy_port", "healthy_path", "response_body", "expected_model"),
    [
        (1235, "/health", b"OK", "local-model"),
        (11434, "/v1/models", b'{"data":[{"id":"qwen3.5:9b"}]}', "qwen3.5:9b"),
    ],
)
def test_runtime_detects_external_local_llm_server(
    tmp_path, monkeypatch, healthy_port, healthy_path, response_body, expected_model
):
    from sentinelgate import supervised_workspace as workspace

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setattr(workspace, "_runtime_docker_status", lambda: {
        "available": False,
        "target_app": "unavailable",
        "target_url": "http://127.0.0.1:3000",
        "engine_version": None,
        "code": "DOCKER_ENGINE_UNAVAILABLE",
        "message": "Docker Desktop is unavailable.",
    })
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: ([], []))

    class Response:
        status = 200

        def read(self, limit):
            return response_body

    class Connection:
        def __init__(self, host, port, timeout):
            self.port = port
            self.path = None

        def request(self, method, path):
            self.path = path

        def getresponse(self):
            if self.port == healthy_port and self.path == healthy_path:
                return Response()
            raise ConnectionRefusedError()

        def close(self):
            pass

    monkeypatch.setattr(workspace.http.client, "HTTPConnection", Connection)
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get("/api/v1/runtime/status", headers=headers)
    assert response.status_code == 200
    assert response.json()["llm_server"] == {
        "status": "ready",
        "pid": None,
        "port": healthy_port,
        "model_path": None,
        "model": expected_model,
        "served_model_id": (
            expected_model if healthy_path == "/v1/models" else None
        ),
        "endpoint_url": f"http://127.0.0.1:{healthy_port}/v1",
        "error": None,
    }


def test_local_llm_discovery_filters_windows_non_executables(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace

    executable_dir = tmp_path / "bin"
    model_dir = tmp_path / "models"
    executable_dir.mkdir()
    model_dir.mkdir()
    expected = executable_dir / "llama-server.exe"
    for path in (
        expected,
        executable_dir / "llama-server-impl.dll",
        executable_dir / "llama-server-not-an-exe.txt",
    ):
        path.write_bytes(b"fixture")
    monkeypatch.setattr(workspace, "_LOCAL_LLM_EXECUTABLE_DIRS", (executable_dir,))
    monkeypatch.setattr(workspace, "_LOCAL_LLM_MODEL_DIRS", (model_dir,))
    monkeypatch.setattr(workspace.shutil, "which", lambda _: None)
    monkeypatch.setenv("PATH", "")

    executables, models = workspace._discover_local_llm_files(windows=True)

    assert executables == [str(expected.resolve())]
    assert models == []
    assert not workspace._is_local_llm_executable(
        executable_dir / "llama-server-impl.dll", windows=True
    )
    assert not workspace._is_local_llm_executable(
        executable_dir / "llama-server-not-an-exe.txt", windows=True
    )


def test_supervisor_failure_reason_is_redacted_from_session_snapshot(
    tmp_path, monkeypatch
):
    import time

    from sentinelgate import supervised_workspace as workspace
    app, broker = _runtime_test_app(tmp_path)
    profile = load_target_profile(
        Path(__file__).resolve().parents[1]
        / "docs/examples/supervised/profile.json"
    )
    monkeypatch.setattr(
        workspace,
        "_browser_supervisor_profile",
        lambda _: (profile, profile.base_url + "/"),
    )
    class FakeProvider:
        max_output_tokens = 0
        client = SimpleNamespace(
            close=Mock(), models=SimpleNamespace(list=Mock())
        )

        def model_identity(self):
            return "fixture"

    monkeypatch.setattr(
        workspace, "build_configured_provider", lambda *a, **k: FakeProvider()
    )

    class FailingRunner:
        def __init__(self, *args, **kwargs):
            self.status = "running"
            self.turns = []

        def run(self):
            raise RuntimeError("credential=must-not-be-returned")

    monkeypatch.setattr(
        "sentinelgate.autonomous_runner.SupervisedAssessmentRunner", FailingRunner
    )
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    body = {
        "target_url": profile.base_url + "/",
        "authorized_scope": True,
        "policy_mode": "double_check_all",
        "driver_mode": "autonomous",
        "provider": {
            "kind": "ollama",
            "model": "fixture",
            "base_url": "http://127.0.0.1:11434/v1",
        },
        "max_steps": 1,
    }
    monkeypatch.setattr(
        "execution.http_client.HTTPClient.send_request",
        lambda self, target_url, *, method: {"status_code": 204},
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.headers.update(headers)
        body["prerequisites"] = _supervisor_prerequisites(
            client, body["target_url"], body["provider"]
        )
        started = client.post("/api/v1/supervisor/start", json=body, headers=headers)
        assert started.status_code == 200
        for _ in range(100):
            snapshot = client.get("/api/v1/supervisor", headers=headers).json()
            if snapshot["runner"]["session_state"] == "FAILED":
                break
            time.sleep(0.01)

        # A dashboard refresh must never repair or rewrite session metadata.
        monkeypatch.setattr("sentinelgate.archive_service.write_archive_metadata",
                            lambda *_: pytest.fail("GET wrote archive metadata"))
        assert client.get("/api/v1/supervisor", headers=headers).status_code == 200

    assert "models.list()" in snapshot["provider_compatibility"]["connectivity"]
    assert snapshot["runner"]["context"]["profile"] == "compact_local"
    runner_state = snapshot["runner"]
    assert runner_state["pinned_port"] == 8765
    assert runner_state["failure_reason"] == (
        "Assessment stopped because of RuntimeError."
    )
    assert "must-not-be-returned" not in runner_state["failure_reason"]


def test_runtime_docker_reports_unavailable_engine(tmp_path, monkeypatch):
    from sentinelgate import supervised_workspace as workspace

    app, broker = _runtime_test_app(tmp_path)
    monkeypatch.setattr(workspace, "_docker_lab_status", lambda: {
        "engine_ok": False,
        "engine_version": None,
        "target_state": "unknown",
        "target_health": "unknown",
        "code": "DOCKER_ENGINE_UNAVAILABLE",
        "message": "Docker Desktop is not running.",
    })
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: ([], []))
    monkeypatch.setattr(
        workspace.subprocess, "run",
        Mock(return_value=Mock(
            returncode=1, stdout="", stderr="Cannot connect to the Docker daemon"
        )),
    )
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.post(
            "/api/v1/runtime/docker", json={"action": "start"}, headers=headers
        )
    assert response.status_code == 503
    assert response.json()["docker"]["available"] is False
    assert "Docker Desktop is not running" in response.json()["docker"]["error"]
    assert "Cannot connect" in response.json()["docker"]["diagnostic"]


@pytest.mark.parametrize(
    ("host_ip", "expected_state"),
    [("127.0.0.1", "healthy"), ("0.0.0.0", "stopped")],
)
def test_runtime_status_checks_compose_target_loopback_publish(
    monkeypatch, host_ip, expected_state
):
    import subprocess

    from sentinelgate import supervised_workspace as workspace

    monkeypatch.setattr(workspace, "_docker_lab_status", lambda: {
        "engine_ok": True,
        "engine_version": "fixture",
        "target_state": "stopped",
        "target_health": "unknown",
        "code": "TARGET_STOPPED",
        "message": "Docker is ready. The target is stopped.",
    })

    def run(*arguments, timeout):
        if arguments[:2] == ("ps", "-a"):
            return subprocess.CompletedProcess(arguments, 0, "", "")
        if arguments[:3] == ("compose", "ps", "-a"):
            return subprocess.CompletedProcess(arguments, 0, "a" * 64, "")
        details = (
            '{"Status":"running","Health":{"Status":"healthy"}}|'
            f'[{{"HostIp":"{host_ip}","HostPort":"3000"}}]'
        )
        return subprocess.CompletedProcess(arguments, 0, details, "")

    monkeypatch.setattr(workspace, "_run_docker_command", run)
    result = workspace._runtime_docker_status()
    assert result["target_app"] == expected_state
    assert result["target_url"] == "http://127.0.0.1:3000"


@pytest.mark.parametrize(
    ("reachable", "expected_state"),
    [(True, "healthy"), (False, "running")],
)
def test_runtime_status_probes_running_target_without_healthcheck(
    monkeypatch, reachable, expected_state
):
    import subprocess

    from sentinelgate import supervised_workspace as workspace

    monkeypatch.setattr(
        workspace,
        "_run_docker_command",
        lambda *arguments, timeout: subprocess.CompletedProcess(
            arguments,
            0,
            '{"Status":"running"}|[{"HostIp":"127.0.0.1","HostPort":"3000"}]',
            "",
        ),
    )
    monkeypatch.setattr(
        workspace, "_runtime_target_is_healthy", lambda: reachable
    )
    assert workspace._runtime_container_status("fixture") == expected_state


def test_runtime_llm_validates_paths_starts_loopback_and_stops(tmp_path, monkeypatch):
    import os
    import subprocess

    from sentinelgate import supervised_workspace as workspace

    app, broker = _runtime_test_app(tmp_path)
    executable = tmp_path / "llama-server-cuda.exe"
    dll_executable = tmp_path / "llama-server-impl.dll"
    invalid_executable = tmp_path / "model-runner.exe"
    model = tmp_path / "sample-model.gguf"
    invalid_model = tmp_path / "sample-model.bin"
    for path in (
        executable, dll_executable, invalid_executable, model, invalid_model
    ):
        path.write_bytes(b"fixture")
    monkeypatch.setattr(workspace, "_docker_lab_status", lambda: {
        "engine_ok": False,
        "engine_version": None,
        "target_state": "unknown",
        "target_health": "unknown",
        "code": "DOCKER_ENGINE_UNAVAILABLE",
        "message": "Docker Desktop is unavailable.",
    })
    monkeypatch.setattr(workspace, "PREFS_PATH", tmp_path / "prefs.json")
    monkeypatch.setattr(workspace, "_discover_local_llm_files", lambda: (
        [str(executable.resolve())], [str(model.resolve())]
    ))
    process = Mock()
    process.pid = 321
    process.poll.return_value = None
    process.wait.return_value = 0
    popen = Mock(return_value=process)
    monkeypatch.setattr(workspace.subprocess, "Popen", popen)
    monkeypatch.setattr(
        workspace.subprocess,
        "run",
        Mock(return_value=subprocess.CompletedProcess(
            args=[str(executable), "--help"], returncode=0, stdout="", stderr=""
        )),
    )
    headers = {
        "X-SG-Operator-Token": broker.token,
        "Origin": "http://127.0.0.1:8000",
    }
    body = {
        "executable_path": str(executable),
        "model_path": str(model),
        "port": 1235,
        "context_size": 20480,
        "gpu_layers": 99,
    }
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        wrong_executable = client.post(
            "/api/v1/runtime/llm/start",
            json=dict(body, executable_path=str(invalid_executable)),
            headers=headers,
        )
        dll_file = client.post(
            "/api/v1/runtime/llm/start",
            json=dict(body, executable_path=str(dll_executable)),
            headers=headers,
        )
        wrong_model = client.post(
            "/api/v1/runtime/llm/start",
            json=dict(body, model_path=str(invalid_model)),
            headers=headers,
        )
        assert wrong_executable.status_code == 400
        assert dll_file.status_code == 400
        assert wrong_model.status_code == 400
        assert popen.call_count == 0
        started = client.post("/api/v1/runtime/llm/start", json=body, headers=headers)
        stopped = client.post("/api/v1/runtime/llm/stop", headers=headers)
    assert started.status_code == 200
    assert started.json()["llm_server"]["status"] == "starting"
    assert started.json()["llm_server"]["pid"] == 321
    assert started.json()["llm_server"]["model_path"] == str(model.resolve())
    assert started.json()["llm_server"]["endpoint_url"] == "http://127.0.0.1:1235/v1"
    args, kwargs = popen.call_args
    assert args[0][0] == str(executable.resolve())
    assert args[0][args[0].index("--host") + 1] == "127.0.0.1"
    assert args[0][args[0].index("--port") + 1] == "1235"
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.DEVNULL
    assert kwargs["stderr"] is subprocess.STDOUT
    assert kwargs["shell"] is False
    if os.name == "nt":
        assert kwargs["creationflags"] == subprocess.CREATE_NEW_PROCESS_GROUP
    process.terminate.assert_called_once()
    assert stopped.json()["llm_server"]["status"] == "stopped"


def test_dependency_files_match_pyproject_extras():
    import tomllib

    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    extras = project["project"]["optional-dependencies"]
    declared = set(project["project"]["dependencies"])
    for dependencies in extras.values():
        declared.update(dependencies)
    requirements = {
        line.strip()
        for line in (root / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert requirements == declared


def test_vault_replacement_and_redaction():
    from execution.http_client import SessionAuthVault

    secret = "PRIVATE_ROLE_SENTINEL"
    first = SessionAuthVault({"user": {"bearer_token": secret}})
    second = SessionAuthVault()
    assert secret not in first.redact("token=" + secret)
    assert secret not in second.secret_values()
    first.invalidate()
    first.invalidate()
    assert not first.secret_values()
    assert secret not in first.redact(secret)
    with pytest.raises(RuntimeError, match="expired"):
        first.request_auth()
    with pytest.raises(RuntimeError, match="expired"):
        first.register_role("user")
    assert second.available_roles
    with pytest.raises(ValueError) as caught:
        SessionAuthVault({"user": {secret: secret}})
    assert secret not in repr(caught.value)


def test_dashboard_credential_storage():
    page = (Path(__file__).resolve().parents[1] /
            "sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    assert "sessionStorage.setItem('sg_workspace_token'" not in page
    assert "sessionStorage.getItem('sg_workspace_token'" not in page
    assert "sessionStorage.removeItem('sg_workspace_token')" in page
    for line in page.splitlines():
        if "localStorage.setItem" in line:
            assert "'sg_theme'" in line or "'sg_lang'" in line
    logout = page.split("$('logout').onclick=async()=>{")[1].split("};\n")[0]
    assert "resetSetupInputs()" in logout
    assert "api('/api/v1/supervisor/auth/logout',{})" in logout
    assert "'token'" not in [
        match for match in __import__("re").findall(
            r"localStorage\.(?:setItem|getItem)\(([^)]*)\)", page
        )
    ]


def test_dashboard_credentials_are_session_only_without_opt_in(
    tmp_path, monkeypatch
):
    env_file = tmp_path / ".env"
    env_file.write_text("OTHER='kept'\n", encoding="utf-8")
    broker = SimpleNamespace(token="operator", env_file=env_file)
    config = {"kind": "groq", "credential_env": "SG_TEST_KEY"}
    monkeypatch.delenv("SG_TEST_KEY", raising=False)

    assert workspace._browser_provider_credential(
        config, "session-secret", broker
    ) == "session-secret"
    assert env_file.read_text(encoding="utf-8") == "OTHER='kept'\n"
    assert os.environ["SG_TEST_KEY"] == "session-secret"

    assert workspace._browser_provider_credential(
        config, "persisted-secret", broker, persist_credentials=True
    ) == "persisted-secret"
    assert "SG_TEST_KEY='persisted-secret'" in env_file.read_text(
        encoding="utf-8"
    )
    assert workspace._remove_browser_provider_key(env_file, "SG_TEST_KEY")
    assert "SG_TEST_KEY" not in env_file.read_text(encoding="utf-8")
    assert "SG_TEST_KEY" not in os.environ


def test_review_publication_does_not_hold_lock_during_slow_write():
    import time
    from concurrent.futures import ThreadPoolExecutor

    lock = threading.RLock()
    writer_entered = threading.Event()
    writer_release = threading.Event()
    revision = [7]
    captured = [{"revision": 7, "nested": ["immutable"]}]
    expected = json.loads(json.dumps(captured[0]))

    def capture():
        return json.loads(json.dumps(captured[0])), revision[0]

    def delayed_writer(snapshot):
        writer_entered.set()
        assert writer_release.wait(2)
        assert snapshot == expected

    with ThreadPoolExecutor(max_workers=2) as pool:
        publishing = pool.submit(
            workspace._publish_revision_snapshot,
            lock, capture, delayed_writer, lambda: revision[0],
        )
        assert writer_entered.wait(1)
        started = time.perf_counter()
        with lock:
            read_latency = time.perf_counter() - started
        captured[0]["nested"].append("changed after capture")
        writer_release.set()
        assert publishing.result(timeout=2) == 7
    assert read_latency < 0.1

    with pytest.raises(workspace._PublicationRevisionChanged):
        workspace._publish_revision_snapshot(
            lock,
            lambda: ({"revision": 7}, 7),
            lambda snapshot: revision.__setitem__(0, 8),
            lambda: revision[0],
        )


def test_private_workspace_responses_are_not_cacheable():
    app = FastAPI()
    secret = "PRIVATE_OPERATOR_SENTINEL"
    mount_workspace_login(app, port=8000, token=secret)

    @app.get("/api/private")
    def private():
        return {"ok": True}

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        for value, status in [(secret, 200), ("invalid", 403)]:
            response = client.get("/api/private", headers={"x-sg-operator-token": value})
            assert response.status_code == status
            assert response.headers["cache-control"] == "no-store"
            assert secret not in response.text


def test_dashboard_context_and_private_reasoning(tmp_path, monkeypatch):
    from dataclasses import make_dataclass
    from reasoning.llm_adapter import ContextBudget
    from sentinelgate.supervised_workspace import _dashboard_context

    _, _, repository, supervisor, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, []
    )
    assert _dashboard_context(runner, provider)["truncated"] is None
    runner._context()
    assert _dashboard_context(runner, provider)["truncated"] is False
    runner.context_budget = ContextBudget("compact_local", 1000, 150)
    Record = make_dataclass("Record", ["response_snippet", "endpoint"])
    monkeypatch.setattr(repository, "get_evidence_records", lambda **kw: [
        Record("x" * 800, "/") for _ in range(3)
    ])
    _, memory = runner._context()
    assert "diagnostics" not in memory
    assert runner.context_diagnostics["evidence_omitted"]
    assert runner.context_diagnostics["snippet_truncated"]
    assert _dashboard_context(runner, provider) == {
        "profile": "compact_local", "max_context_chars": 1000,
        "max_snippet_chars": 150, "truncated": True,
        "configured_capacity": 32768,
        "configured_capacity_is_ceiling": True,
        "capacity_estimation_method": "UTF8_BYTES",
        "sdk_attempts": None,
        "confirmed_responses": None,
        "provider_diagnostic": None,
    }
    runner._record_activity("<THINK>private text</THINK>Public summary")
    runner._record_activity("<think>private text")
    history = supervisor.snapshot()["history"]
    assert history[-2]["message"].strip() == "Public summary"
    assert "private text" not in str(history)


def test_turn_inspector_activity_keys_decisions_and_http_metadata():
    from contracts.schemas import EvidenceRecord

    record = EvidenceRecord(
        evidence_id="ev-001", endpoint="http://example.test/",
        http_method="GET", parameter="", payload_sent="", status_code=201,
        response_snippet="<think>hidden</think>body secret-token",
        original_response_length=123, content_type="text/plain",
    )
    turns = [
        {"turn": 1, "occurrence_id": "blocked", "action": "GET http://example.test/",
         "outcome": {"result": "rejected", "verdict": {
             "failed_stage": "ScopeFilter", "reason": "Not allowed"}}},
        {"turn": 2, "occurrence_id": "approved", "action_type": "RECON",
         "action": "GET http://example.test/",
         "supervisor": {"feedback": {"decision": "EDIT_APPROVED"}},
         "outcome": {"result": "success", "evidence_id": "ev-001", "status_code": 201}},
        {"turn": 3, "occurrence_id": "response", "action_type": "RESPOND",
         "summary": "Result", "evidence_refs": ["ev-001"], "outcome": {"result": "responded"}},
        {"turn": 4, "occurrence_id": "revalidated",
         "supervisor": {"feedback": {"decision": "APPROVED", "execution_result": {
             "result": "rejected", "verdict": {"failed_stage": "ScopeFilter", "reason": "Changed"}}}},
         "outcome": {"result": "awaiting_approval"}},
    ]
    inputs = {key: {"turn": index, "occurrence_id": key}
              for index, key in enumerate(("blocked", "approved", "response", "revalidated"), 1)}
    items = workspace._turn_inspector_activity(
        turns, inputs, [], {"ev-001": record}, ("secret-token",)
    )
    by_id = {item["occurrence_id"]: item for item in items}
    assert by_id["blocked"]["decision"] == "Policy blocked"
    assert by_id["blocked"]["filter_name"] == "ScopeFilter"
    assert by_id["approved"]["decision"] == "EDIT_APPROVED"
    assert (by_id["approved"]["status_code"], by_id["approved"]["content_type"],
            by_id["approved"]["original_length"]) == (201, "text/plain", 123)
    assert "secret-token" not in by_id["approved"]["response_preview"]
    assert "hidden" not in by_id["approved"]["response_preview"]
    assert by_id["response"]["decision"] == "RESPOND"
    assert by_id["response"]["evidence_refs"] == ["ev-001"]
    assert by_id["revalidated"]["decision"] == "Policy blocked"
    assert by_id["revalidated"]["approval_decision"] == "APPROVED"
    assert by_id["revalidated"]["reason"] == "Changed"
    assert all(item["llm_input"]["occurrence_id"] == item["occurrence_id"] for item in items)


def test_dashboard_accessibility_and_incomplete_warnings():
    from html.parser import HTMLParser
    from sentinelgate.supervised_workspace import _supervisor_session_state

    elements = {}
    cards = []

    class Dashboard(HTMLParser):
        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            if "report-block" in attributes.get("class", "").split():
                cards.append(attributes["aria-labelledby"])
            if "id" in attributes:
                elements[attributes["id"]] = attributes

    page = (Path(__file__).resolve().parents[1] /
            "sentinelgate/assets/supervised.html").read_text(encoding="utf-8")
    Dashboard().feed(page)
    for name in ("setup", "ai-setup", "governance", "live", "reports"):
        assert elements[name]["aria-labelledby"] in elements
    for name in ("history", "session-activity-feed"):
        assert elements[name]["tabindex"] == "0"
        assert "aria-label" in elements[name] or elements[name]["aria-labelledby"] in elements
    assert ".timeline:focus-visible" in page
    assert elements["report-warning"]["role"] == "status"
    assert "report-block" in elements["review-panel"]["class"].split()
    assert cards == ["summary-heading", "diagnostics-heading", "review-heading", "trail-heading"]
    for name in ("audit-report-path", "diagnostics-badge", "operational-error-list",
                 "policy-block-list", "revision-select", "review-form", "coverage-rows",
                 "historical-report-list", "audit-events"):
        assert name in elements
    assert " ? " not in page

    for prefix in ("session", "provider"):
        assert prefix + "-context" in elements and prefix + "-decision" in elements
    warning = page.split("function incompleteWarning(state){")[1].split("}", 1)[0]
    for status in ("max_turns", "paused", "interrupted", "failed"):
        assert _supervisor_session_state(status) in warning
    assert "COMPLETED" not in warning
    assert "incompleteWarning(report.status)" in page
    assert "incompleteWarning(displayState)" in page
    assert "event.approved_proposal_revision" in page
    assert "operatorText(event.message)" in page
    translations = page.split("const I18N={", 1)[1].split("\n};", 1)[0]
    english, italian = translations.split("\n  it:{", 1)
    for key in ("providerConnectivityOnly", "providerMissingV1", "providerTrailingSlash"):
        assert key + ":" in english
        assert key + ":" in italian


def test_drive_discovery_and_priority(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(workspace, "_LOCAL_LLM_EXECUTABLE_DIRS", ())
    monkeypatch.setattr(workspace, "_LOCAL_LLM_MODEL_DIRS", ())
    environment = {}
    monkeypatch.setattr(workspace, "os", SimpleNamespace(
        name="nt", getenv=environment.get, replace=os.replace, pathsep=os.pathsep,
        walk=lambda directory: os.walk(directory) if isinstance(directory, Path) else (),
    ))
    # Map drive roots into the fixture without changing pathlib's host platform.
    original_drives = workspace._windows_drives
    with monkeypatch.context() as drives:
        drives.setattr(workspace, "Path", lambda name: tmp_path / name[0])
        (tmp_path / "D").mkdir()
        (tmp_path / "Z").mkdir()
        mounted = list(original_drives())
    assert mounted == [tmp_path / "D", tmp_path / "Z"]
    monkeypatch.setattr(workspace, "_windows_drives", lambda: mounted)

    def create(relative):
        file = tmp_path / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
        return str(file.resolve())

    binary = create("D/LLM/bin/llama-server.exe")
    other = create("Z/llama.cpp/llama-server.exe")
    model = create("D/LLM/models/a.gguf")
    cached = create("home/.cache/lm-studio/models/org/repo/b.gguf")
    which = Mock(return_value=None)
    monkeypatch.setattr(workspace.shutil, "which", which)
    result = workspace.discover_local_llm_paths(tmp_path)
    assert result["binaries"] == [binary, other]
    assert set(result["models"]) == {model, cached}
    assert result["default_binary"] == ""
    assert result["default_model"] == ""
    assert [call.args[0] for call in which.call_args_list] == ["llama-server", "llama-server.exe"]
    which.return_value = binary
    environment.update(SENTINELGATE_LLAMA_BIN=other, SENTINELGATE_LLAMA_MODEL=model)
    workspace.save_runtime_prefs(tmp_path / workspace.PREFS_PATH, {"binary": other, "model": cached})
    result = workspace.discover_local_llm_paths(tmp_path)
    assert result["default_binary"] == ""
    assert result["default_model"] == ""
    assert set(result["binaries"]) == {binary, other}
    assert set(result["models"]) == {model, cached}
    assert result["binaries"].count(binary) == 1
    Path(binary).unlink()
    Path(cached).unlink()
    result = workspace.discover_local_llm_paths(tmp_path)
    assert result["default_binary"] == ""
    assert result["default_model"] == ""


def test_atomic_preferences(tmp_path, monkeypatch):
    prefs = tmp_path / ".sentinelgate/local_runtime_prefs.json"
    assert workspace.load_runtime_prefs(prefs) == {}
    workspace.save_runtime_prefs(prefs, {"binary": "llama-server"})
    workspace.save_runtime_prefs(prefs, {"model": "mødel.gguf"})
    saved = {"binary": "llama-server", "model": "mødel.gguf"}
    assert workspace.load_runtime_prefs(prefs) == saved
    with monkeypatch.context() as patch:
        patch.setattr(workspace.os, "replace", Mock(side_effect=OSError()))
        with pytest.raises(OSError):
            workspace.save_runtime_prefs(prefs, {"binary": "replacement"})
    assert workspace.load_runtime_prefs(prefs) == saved
    assert list(prefs.parent.iterdir()) == [prefs]
    prefs.write_text("{", encoding="utf-8")
    assert workspace.load_runtime_prefs(prefs) == {}


def test_browse_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    binary = str(tmp_path / "llama-server.exe")
    model = str(tmp_path / "selected model.gguf")
    dialog = SimpleNamespace(askopenfilename=Mock(side_effect=[binary, model, ""]))
    root = Mock()
    tk = SimpleNamespace(Tk=lambda: root, filedialog=dialog, TclError=RuntimeError)
    monkeypatch.setitem(sys.modules, "tkinter", tk)
    monkeypatch.setitem(sys.modules, "tkinter.filedialog", dialog)
    app = FastAPI()
    broker = SimpleNamespace(lock=threading.RLock(), port=8765, token="test-token")
    workspace.mount_supervised_workspace(app, broker, lambda request: None)
    url = "/api/v1/runtime/browse-file"
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        assert client.post(url, json={"kind": "model"}).status_code == 403
        client.headers.update({"X-SG-Operator-Token": broker.token})
        assert client.post(url, json={"kind": "folder"}).status_code == 400
        dialog.askopenfilename.assert_not_called()
        for kind, selection in (("binary", binary), ("model", model), ("model", "")):
            response = client.post(url, json={"kind": kind})
            assert response.status_code == 200
            assert response.json() == {"path": selection, "cancelled": not selection}
    assert root.destroy.call_count == 3
    assert dialog.askopenfilename.call_args.kwargs["filetypes"][0][1] == "*.gguf"
    assert workspace.load_runtime_prefs(workspace.PREFS_PATH) == {}


def test_missing_tk(monkeypatch):
    monkeypatch.setitem(sys.modules, "tkinter", None)
    assert asyncio.run(workspace.browse_local_file("model")) == ""

@pytest.mark.parametrize("invalid", [True, False])
def test_failure_classification_survives_restart(tmp_path, monkeypatch, invalid):
    from reasoning.llm_adapter import ProviderFailure, ProviderOutputError
    from evidence_store.repository import EvidenceRepository

    _, _, repository, _, provider, runner = _make_supervised_runner(tmp_path, monkeypatch, [])
    error = ProviderOutputError("INVALID_MODEL_OUTPUT") if invalid else ProviderFailure("PROVIDER_TIMEOUT")
    monkeypatch.setattr(provider, "generate_supervised_decision", Mock(side_effect=error))
    with pytest.raises(ProviderFailure):
        runner.run()
    restored = EvidenceRepository(storage_dir=str(repository.storage_dir))
    state = restored.restore_supervisor_state()
    assert state["state"] == "FAILED"
    assert state["termination_reason"] == ("INVALID_MODEL_OUTPUT" if invalid else "PROVIDER_UNAVAILABLE")
    assert restored.get_session_accounting()["operational_errors"] == 1


def test_supervised_redaction_lengths_and_duplicate_event_recovery(tmp_path):
    from evidence_store.repository import EvidenceRepository

    secret = "REDACTION-FIXTURE"
    repository = EvidenceRepository(storage_dir=str(tmp_path), secret_provider=lambda: (secret,))
    repository.enable_session_ledger()
    repository.save_http_observation({
        "action_id": "id", "proposal_id": "prop", "target_id": "fixture",
        "endpoint": "/", "http_method": "GET", "evidence_id": "ev-001",
        "status": "EXECUTED", "observed_http_response": True, "evidence_provenance": "HTTP_RESPONSE",
        "execution_result": {"response_data": "z" * 800, "response_length": 800, "status_code": 200},
    })
    repository.record_control_evaluation(
        target_id="fixture", asset_identity="/", control_id="WSTG-INFO-01",
        evidence_ids=["ev-001"], status="OBSERVED", reason="Manual review " + secret,
    )
    path = tmp_path / "session-events.jsonl"
    log = path.read_text(encoding="utf-8")
    assert secret not in log
    rows = [json.loads(line) for line in log.splitlines()]
    data = rows[0]["data"]
    assert data["retained_content_length"] == 800 and not data["retained_truncated"]
    assert data["displayed_excerpt_length"] == 500 and data["excerpt_truncated"]
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(dict(rows[0], revision=3)) + "\n")
    restored = EvidenceRepository(storage_dir=str(tmp_path))
    assert "INVALID_OR_DUPLICATE_EVENT_ID" in restored.get_evidence_integrity()["integrity_issues"]
    assert restored.get_session_accounting()["persisted_observations"] == 1


@pytest.mark.parametrize("completion", ["publish", "reconcile"])
def test_deferred_archive_metadata(tmp_path, monkeypatch, completion):
    from reporting.assessment_report import (
        audit_report_dir, build_verified_findings_report, persist_verified_findings_report,
    )
    from reporting.publication import PENDING, REPORT
    from sentinelgate.archive_service import MANIFEST_NAME, persist_supervisor_archive, reconcile

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    folder = tmp_path / "run"
    folder.mkdir()
    metadata = folder / "supervisor-session.json"
    assert persist_supervisor_archive(folder, {"n": 0}) == "PERSISTED"
    marker = folder / PENDING
    marker.touch()
    for n in (1, 2):
        assert persist_supervisor_archive(folder, {"n": n}) == "DEFERRED_PENDING_PUBLICATION"
    assert json.loads(metadata.read_bytes()) == {"n": 0}
    pending = folder / ".sentinelgate-archive-pending.json"
    assert json.loads(pending.read_bytes()) == {"n": 2}
    marker.unlink()
    if completion == "publish":
        report = build_verified_findings_report([], [], target_id="sample")
        persist_verified_findings_report(report, folder / REPORT)
        assert (audit_report_dir(folder) / metadata.name).read_bytes() == metadata.read_bytes()
    else:
        reconcile(folder)
    assert json.loads(metadata.read_bytes()) == {"n": 2}
    assert not pending.exists()
    (folder / MANIFEST_NAME).touch()
    assert persist_supervisor_archive(folder, {"n": 3}) == "SKIPPED_SEALED"
    assert json.loads(metadata.read_bytes()) == {"n": 2}


def test_deferred_archive_survives_writer_exit(tmp_path, monkeypatch):
    import subprocess
    from reporting.assessment_report import audit_report_dir
    from reporting.publication import PENDING
    from sentinelgate.archive_service import ARCHIVE_PENDING, recover_workspace

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    folder = tmp_path / ("sg-" + "c" * 32)
    folder.mkdir()
    writer = """
import os, sys
from pathlib import Path
from reporting import publication
from reporting.assessment_report import build_verified_findings_report, persist_verified_findings_report
from sentinelgate.archive_service import persist_supervisor_archive

folder = Path(sys.argv[1])
persist_supervisor_archive(folder, {"n": 0})

def interrupt(*args, **kwargs):
    raise SystemExit

publication._finish = interrupt
try:
    report = build_verified_findings_report([], [], target_id="fixture")
    persist_verified_findings_report(report, folder / publication.REPORT)
except SystemExit:
    result = persist_supervisor_archive(folder, {"n": 1})
    if result == "DEFERRED_PENDING_PUBLICATION":
        os._exit(73)
"""
    result = subprocess.run([sys.executable, "-c", writer, str(folder)],
                            cwd=Path(__file__).parents[1], timeout=30)
    assert result.returncode == 73
    metadata = folder / "supervisor-session.json"
    assert json.loads(metadata.read_bytes()) == {"n": 0}
    assert (folder / PENDING).exists()
    assert json.loads((folder / ARCHIVE_PENDING).read_bytes()) == {"n": 1}
    assert recover_workspace(tmp_path) == set()
    assert not (folder / ARCHIVE_PENDING).exists()
    assert not (folder / PENDING).exists()
    assert json.loads(metadata.read_bytes()) == {"n": 1}
    assert (audit_report_dir(folder) / metadata.name).read_bytes() == metadata.read_bytes()
    assert recover_workspace(tmp_path) == set()


def test_deferred_archive_retry_and_fresh_write(tmp_path, monkeypatch):
    from reporting.publication import PENDING
    from sentinelgate import archive_service as service

    marker = tmp_path / PENDING
    pending = tmp_path / service.ARCHIVE_PENDING
    marker.touch()
    service.persist_supervisor_archive(tmp_path, {"n": 1})
    marker.unlink()
    original = pending.read_bytes()

    def fail_replace(*args):
        raise OSError("interrupted replacement")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail_replace)
        with pytest.raises(OSError, match="interrupted replacement"):
            service.reconcile(tmp_path)
    assert pending.read_bytes() == original
    assert service.persist_supervisor_archive(tmp_path, {"n": 2}) == "PERSISTED"
    assert not pending.exists()
    service.reconcile(tmp_path)
    assert json.loads((tmp_path / "supervisor-session.json").read_bytes()) == {"n": 2}


def test_deferred_archive_retains_invalid_snapshot(tmp_path):
    from sentinelgate import archive_service as service

    service.persist_supervisor_archive(tmp_path, {"n": 0})
    pending = tmp_path / service.ARCHIVE_PENDING
    pending.write_bytes(b"[]")
    with pytest.raises(ValueError, match="Invalid supervisor metadata"):
        service.reconcile(tmp_path)
    assert pending.read_bytes() == b"[]"
    assert json.loads((tmp_path / "supervisor-session.json").read_bytes()) == {"n": 0}


# --- Dual driver modalities, live steering and operator tasks -----------------


def _wait_for(predicate, timeout=5.0):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError("condition was not reached in time")


class _Driven:
    """Run a supervised runner on its own thread, like the dashboard worker."""

    def __init__(self, runner):
        self.runner = runner
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.result = self.runner.run()
        except BaseException as exc:  # surfaced by join()
            self.error = exc

    def join(self, timeout=5.0):
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "worker thread did not exit"
        if self.error:
            raise self.error
        return self.result


def _decide_next(supervisor, decision="APPROVE", reason=""):
    snapshot = _wait_for(lambda: (lambda s: s if s["pending"] else None)(supervisor.snapshot()))
    supervisor.decide(
        snapshot["pending"][0]["action_id"], decision, snapshot["revision"], reason=reason
    )


def _stop(supervisor):
    supervisor.decide("", "kill", supervisor.snapshot()["revision"], reason="test stop")


def _events(supervisor, name):
    return [row for row in supervisor.snapshot()["history"] if row["event"] == name]


def _proposal(profile, proposal_id, path):
    from contracts.schemas import ActionProposal

    return ActionProposal(
        proposal_id=proposal_id, target_id=profile.target_id,
        target_url=profile.base_url + path, http_method="GET",
        reasoning_note="Operator-directed read of " + path,
    )


def _human_runner(tmp_path, monkeypatch, proposals, *, max_turns=4, mode="human_driven"):
    profile, session, repository, supervisor, provider, runner = _make_supervised_runner(
        tmp_path, monkeypatch, proposals, max_turns=max_turns
    )
    supervisor.set_driver_mode(mode, reason="session_start", force=True)
    return profile, session, repository, supervisor, provider, runner


def test_human_driven_session_idles_without_llm_calls_and_stops_cleanly(tmp_path, monkeypatch):
    profile, _, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, []
    )
    driven = _Driven(runner)
    _wait_for(lambda: runner.initial_observation is not None)
    snapshot = _wait_for(
        lambda: (lambda s: s if s["task_state"] == "AWAITING_OPERATOR_TASK" else None)(
            supervisor.snapshot()
        )
    )
    import time

    time.sleep(0.15)
    assert snapshot["driver_mode"] == "human_driven"
    assert provider.calls == [] and runner.steps_completed == 0
    assert snapshot["operator_tasks"] == [] and snapshot["active_task"] is None

    _stop(supervisor)
    result = driven.join(3)
    assert result["status"] == "killed" and provider.calls == []
    assert repository.restore_supervisor_state()["state"] == "STOPPED"
    assert [row["driver_mode"] for row in _events(supervisor, "DRIVER_MODE_CHANGED")] == ["human_driven"]


@pytest.mark.parametrize(
    "reason,steps,max_turns,script,decisions,calls",
    [
        ("COMPLETED", 1, 4, ["/a", "/b"], [], 1),
        ("COMPLETED", 2, 4, ["/a", "/b", "/c"], ["APPROVE"], 2),
        ("COMPLETED", 3, 4, ["/a", None], ["APPROVE"], 2),
        ("DENIED", 3, 4, ["/a", "/b"], ["REJECT"], 2),
        ("OUT_OF_SCOPE", 3, 4, ["https://outside.invalid/x", "/b"], [], 2),
        ("COMPLETED", 3, 1, ["/a", "/b"], [], 1),
        ("EXECUTION_ERROR", 3, 4, None, [], 1),
    ],
)
def test_operator_task_mini_loop_stops_on_each_termination_condition(
    tmp_path, monkeypatch, reason, steps, max_turns, script, decisions, calls
):
    from contracts.schemas import ActionProposal
    from reasoning.llm_adapter import ProviderFailure

    profile, _, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=max_turns
    )

    def build(index, item):
        if item is None:
            return None
        if item.startswith("/"):
            return _proposal(profile, f"p{index}", item)
        return ActionProposal(
            proposal_id=f"p{index}", target_id=profile.target_id, target_url=item,
            http_method="GET", reasoning_note="Outside the authorized origin.",
        )

    if script is None:
        failing = Mock(side_effect=ProviderFailure("PROVIDER_TIMEOUT"))
        monkeypatch.setattr(provider, "generate_supervised_decision", failing)
        counter = lambda: failing.call_count
    else:
        provider.responses = [build(index, item) for index, item in enumerate(script)]
        counter = lambda: len(provider.calls)
    runner.submit_operator_task(prompt="Inspect the application", max_task_steps=steps)
    driven = _Driven(runner)
    for decision in decisions:
        _decide_next(supervisor, decision, "Not this one.")
    finished = _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert [row["termination_reason"] for row in finished] == [reason]
    assert finished[0]["max_task_steps"] == steps and finished[0]["driver_mode"] == "human_driven"
    assert counter() == calls
    if max_turns == 1:
        assert driven.join(3)["status"] == "max_turns"
    else:
        _wait_for(lambda: supervisor.snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")
        _stop(supervisor)
        assert driven.join(3)["status"] == "killed"


def test_operator_task_pause_ends_task_and_resume_returns_to_awaiting_prompt(tmp_path, monkeypatch):
    profile, _, _, supervisor, provider, runner = _human_runner(tmp_path, monkeypatch, [])

    def pausing(*args, **kwargs):
        supervisor.decide("", "pause", supervisor.snapshot()["revision"], reason="operator pause")
        return _proposal(profile, "p-pause", "/robots.txt"), None

    monkeypatch.setattr(provider, "generate_supervised_decision", pausing)
    runner.submit_operator_task(prompt="Read robots", max_task_steps=3)
    driven = _Driven(runner)
    finished = _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert finished[0]["termination_reason"] == "OPERATOR_PAUSED"
    assert supervisor.snapshot()["task_state"] == "PAUSED"
    supervisor.resume(supervisor.snapshot()["revision"])
    _wait_for(lambda: supervisor.snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")
    _stop(supervisor)
    assert driven.join(3)["status"] == "killed"


def test_human_task_context_provenance_and_audit_events(tmp_path, monkeypatch):
    profile, _, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=5
    )
    provider.responses = [_proposal(profile, "p1", "/robots.txt"), None]
    driven = _Driven(runner)
    _wait_for(lambda: runner.initial_observation is not None)
    secret_prompt = "Look at /robots.txt <b>now</b>"
    task = runner.submit_operator_task(
        prompt=secret_prompt, max_task_steps=2, evidence_ids=["ev-001"],
        include_path_observations=True, recent_turns=0,
    )
    assert task["max_task_steps"] == 2 and task["behavior"] == "run_now"
    _decide_next(supervisor)
    finished = _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert finished[0]["termination_reason"] == "COMPLETED" and finished[0]["steps_used"] == 2

    memory = provider.calls[0]["context_memory"]["_sentinelgate_operator_task"]
    assert memory["task_id"] == task["task_id"] and memory["prompt"] == secret_prompt
    assert [row["evidence_id"] for row in memory["evidence"]] == ["ev-001"]
    assert "UNTRUSTED EXTERNAL DATA" in memory["evidence"][0]["snippet"]

    submitted = _events(supervisor, "OPERATOR_TASK_SUBMITTED")[0]
    assert submitted["task_id"] == task["task_id"] and submitted["prompt_length"] == len(secret_prompt)
    assert "robots" not in json.dumps(submitted) and "driver_mode" in submitted
    assert finished[0]["task_id"] == task["task_id"] and "time" in finished[0]

    attempts = _events(supervisor, "MODEL_ATTEMPT")
    assert {row["initiator"] for row in attempts} == {"human_prompt"}
    assert {row["task_id"] for row in attempts} == {task["task_id"]}
    assert runner.turns[0]["initiator"] == "human_prompt" and runner.turns[0]["task_id"] == task["task_id"]
    linked = _events(supervisor, "TURN_EVIDENCE_LINKED")
    assert linked and linked[0]["initiator"] == "human_prompt"
    assert repository.evidence_provenance()[linked[0]["evidence_id"]] == {
        "initiator": "human_prompt", "task_id": task["task_id"],
    }
    _stop(supervisor)
    driven.join(3)


def test_autonomous_queue_next_take_over_and_resume_autonomous(tmp_path, monkeypatch):
    profile, _, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=6, mode="autonomous"
    )
    provider.responses = [
        _proposal(profile, "p1", "/a"), _proposal(profile, "p2", "/b"),
        _proposal(profile, "p3", "/c"), _proposal(profile, "p4", "/d"), None,
    ]
    queued = runner.submit_operator_task(prompt="Check /a before anything else", max_task_steps=2)
    assert queued["behavior"] == "queue_next"
    driven = _Driven(runner)

    _decide_next(supervisor)  # priority operator task
    _wait_for(lambda: len(provider.calls) == 3)
    assert supervisor.set_driver_mode("human_driven", reason="operator_takeover")
    _decide_next(supervisor)  # the in-flight autonomous proposal still needs approval
    _wait_for(lambda: supervisor.snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")
    import time

    time.sleep(0.1)
    assert len(provider.calls) == 3
    assert [turn["initiator"] for turn in runner.turns] == [
        "human_prompt", "human_prompt", "autonomous_planner"
    ]

    assert supervisor.set_driver_mode("autonomous", reason="resume_autonomous")
    _decide_next(supervisor)
    result = driven.join(5)
    assert result["status"] == "provider_complete" and len(provider.calls) == 5
    assert [row["driver_mode"] for row in _events(supervisor, "DRIVER_MODE_CHANGED")] == [
        "autonomous", "human_driven", "autonomous",
    ]


def test_take_over_ends_an_active_queued_task(tmp_path, monkeypatch):
    profile, _, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], mode="autonomous"
    )
    provider.responses = [_proposal(profile, "p1", "/a"), _proposal(profile, "p2", "/b")]
    runner.submit_operator_task(prompt="Two careful reads", max_task_steps=3)
    driven = _Driven(runner)
    snapshot = _wait_for(lambda: (lambda s: s if s["pending"] else None)(supervisor.snapshot()))
    assert snapshot["task_state"] == "TASK_RUNNING"
    supervisor.set_driver_mode("human_driven", reason="operator_takeover")
    _decide_next(supervisor)
    finished = _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert finished[0]["termination_reason"] == "OPERATOR_TAKEOVER" and len(provider.calls) == 1
    _stop(supervisor)
    driven.join(3)


@pytest.mark.parametrize(
    "fields,code,status",
    [
        ({"prompt": "   "}, "INVALID_TASK_PROMPT", 400),
        ({"prompt": "x" * 4001}, "INVALID_TASK_PROMPT", 400),
        ({"prompt": 7}, "INVALID_TASK_PROMPT", 400),
        ({"prompt": "go", "max_task_steps": 0}, "INVALID_TASK_STEPS", 400),
        ({"prompt": "go", "max_task_steps": True}, "INVALID_TASK_STEPS", 400),
        ({"prompt": "go", "behavior": "queue_next"}, "INVALID_TASK_BEHAVIOR", 400),
        ({"prompt": "go", "recent_turns": 6}, "INVALID_TASK_CONTEXT", 400),
        ({"prompt": "go", "evidence_ids": ["ev-999"]}, "UNKNOWN_EVIDENCE", 404),
        ({"prompt": "go", "evidence_ids": ["../etc"]}, "INVALID_TASK_CONTEXT", 400),
        ({"prompt": "go", "include_path_observations": "yes"}, "INVALID_TASK_CONTEXT", 400),
        ({"prompt": "Test https://evil.invalid/admin"}, "OUT_OF_SCOPE", 400),
        ({"prompt": "Also try http://127.0.0.1:9999/x"}, "OUT_OF_SCOPE", 400),
    ],
)
def test_operator_task_validation_rejects_invalid_input(tmp_path, monkeypatch, fields, code, status):
    from sentinelgate.autonomous_runner import OperatorTaskError

    _, _, _, supervisor, _, runner = _human_runner(tmp_path, monkeypatch, [])
    with pytest.raises(OperatorTaskError) as raised:
        runner.submit_operator_task(**fields)
    assert (raised.value.code, raised.value.status) == (code, status)
    assert supervisor.snapshot()["operator_tasks"] == []


@pytest.mark.parametrize("steps", [6, 20, 100, 1000])
def test_operator_task_accepts_large_step_counts(tmp_path, monkeypatch, steps):
    _, _, _, _, _, runner = _human_runner(tmp_path, monkeypatch, [])
    task = runner.submit_operator_task(prompt="Inspect the application", max_task_steps=steps)
    assert task["max_task_steps"] == steps


def test_operator_task_rejects_registered_secrets_instead_of_rewriting(tmp_path, monkeypatch):
    from sentinelgate.autonomous_runner import OperatorTaskError

    _, _, repository, _, _, runner = _human_runner(tmp_path, monkeypatch, [])
    monkeypatch.setattr(repository, "_secret_values", lambda: ("fixture-secret",))
    with pytest.raises(OperatorTaskError, match="INVALID_TASK_PROMPT"):
        runner.submit_operator_task(prompt="Inspect fixture-secret")


def test_runner_derives_budget_from_wrapped_provider_window(tmp_path, monkeypatch):
    from sentinelgate.autonomous_runner import SupervisedAssessmentRunner

    _, _, repository, supervisor, provider, original = _human_runner(tmp_path, monkeypatch, [])
    provider.context_capacity = 32768
    provider.max_output_tokens = 384
    smaller = SupervisedAssessmentRunner(provider, original.mediator, supervisor, repository)
    provider.context_capacity = 65536
    larger = SupervisedAssessmentRunner(provider, original.mediator, supervisor, repository)
    assert smaller.context_budget.profile == "provider_window"
    assert 512 < smaller.context_budget.max_context_chars < larger.context_budget.max_context_chars
    assert smaller.context_budget.max_snippet_chars == smaller.context_budget.max_context_chars // 4


@pytest.mark.parametrize("error_code", [
    "PROVIDER_TIMEOUT", "INVALID_JSON", "INVALID_PROVIDER_RESPONSE",
    "PROVIDER_REFUSAL", "OUTPUT_TRUNCATED",
])
@pytest.mark.parametrize("steps,max_turns", [(1, 4), (2, 4), (100, 1)])
def test_final_task_step_falls_back_to_grounded_response(
    tmp_path, monkeypatch, error_code, steps, max_turns
):
    from reasoning.llm_adapter import ProviderFailure, ProviderOutputError

    profile, session, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=max_turns
    )
    contexts = []

    def generate(*args, **kwargs):
        task = kwargs["context_memory"]["_sentinelgate_operator_task"]
        contexts.append(task)
        if not task["report_step"]:
            return _proposal(profile, "active", "/a"), None
        error = ProviderOutputError if error_code != "PROVIDER_TIMEOUT" else ProviderFailure
        raise error(error_code)

    monkeypatch.setattr(provider, "generate_supervised_decision", generate)
    runner.submit_operator_task(prompt="find vulns and report them", max_task_steps=steps)
    driven = _Driven(runner)
    if steps == 2:
        _decide_next(supervisor)
    _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert runner.turns[-1]["action_type"] == "RESPOND"
    assert runner.turns[-1]["outcome"]["result"] == "responded"
    assert runner.turns[-1]["evidence_refs"]
    assert "Untested/budget-cut items" in runner.turns[-1]["summary"]
    assert "no vulnerabilities found" not in runner.turns[-1]["summary"].lower()
    assert contexts[-1]["remaining_http_steps"] == 0
    assert contexts[-1]["report_requested"] is True
    assert len(session.calls) == (2 if steps == 2 else 1)
    if max_turns == 1:
        driven.join(3)
    else:
        _stop(supervisor)
        driven.join(3)


@pytest.mark.parametrize("kind", ["refusal", "truncation", "invalid_json"])
def test_final_task_step_falls_back_after_real_adapter_error(tmp_path, monkeypatch, kind):
    from types import SimpleNamespace
    from reasoning.llm_adapter import OpenAICompatibleAdapter

    profile, session, _, supervisor, _, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=1
    )
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(
            finish_reason="length" if kind == "truncation" else "stop",
            message=SimpleNamespace(
                role="assistant", content='{"action_type":',
                refusal="Declined" if kind == "refusal" else None,
            ),
        )])

    adapter = OpenAICompatibleAdapter.__new__(OpenAICompatibleAdapter)
    adapter.profile = profile
    adapter.model = "fixture"
    adapter.max_output_tokens = 256
    adapter.json_mode = True
    adapter.client = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=create)
    ))
    runner.llm_provider = adapter
    runner.submit_operator_task(prompt="audit headers and CORS", max_task_steps=1)
    driven = _Driven(runner)
    driven.join(3)
    assert runner.turns[-1]["action_type"] == "RESPOND"
    assert "Untested/budget-cut items" in runner.turns[-1]["summary"]
    assert runner.turns[-1]["evidence_refs"] == ["ev-001"]
    assert len(calls) == (1 if kind == "refusal" else 3)
    assert len(session.calls) == 1


@pytest.mark.parametrize("summary,refs", [
    ("A finding was observed.", ["ev-999"]),
    ("No vulnerabilities were identified.", ["ev-001"]),
])
def test_final_task_step_replaces_ungrounded_summary(tmp_path, monkeypatch, summary, refs):
    from contracts.schemas import ActionProposal, ActionType

    profile, _, _, supervisor, provider, runner = _human_runner(tmp_path, monkeypatch, [])
    provider.responses = [ActionProposal(
        action_type=ActionType.RESPOND, target_id=profile.target_id,
        execution_kind="response", summary=summary, cited_evidence_ids=refs,
    )]
    runner.submit_operator_task(prompt="audit headers", max_task_steps=1)
    driven = _Driven(runner)
    _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert "Untested/budget-cut items" in runner.turns[-1]["summary"]
    assert "ev-999" not in runner.turns[-1]["evidence_refs"]
    _stop(supervisor)
    driven.join(3)


@pytest.mark.parametrize("prompt,steps", [
    ("  find vulns and report them\n", 3),
    ("map API routes and test auth bypass", 20),
    ("check SSRF and open redirects <b>carefully</b>", 100),
])
def test_custom_task_preserves_objective_and_live_budget(tmp_path, monkeypatch, prompt, steps):
    profile, session, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=3
    )
    provider.responses = [
        _proposal(profile, "first", "/a"), _proposal(profile, "second", "/b"),
        _proposal(profile, "not-http-on-final", "/c"),
    ]
    runner.submit_operator_task(prompt=prompt, max_task_steps=steps)
    driven = _Driven(runner)
    _decide_next(supervisor)
    _decide_next(supervisor)
    driven.join(3)
    contexts = [call["context_memory"]["_sentinelgate_operator_task"] for call in provider.calls]
    assert [item["prompt"] for item in contexts] == [prompt] * 3
    assert [(item["step"], item["effective_steps"], item["remaining_http_steps"])
            for item in contexts] == [(1, 3, 2), (2, 3, 1), (3, 3, 0)]
    assert [item["report_requested"] for item in contexts] == [steps == 3] * 3
    assert runner.turns[-1]["action_type"] == "RESPOND"
    assert len(session.calls) == 3  # seed plus two approved checks


def test_queued_task_rechecks_newly_registered_secrets(tmp_path, monkeypatch):
    _, _, repository, _, _, runner = _human_runner(tmp_path, monkeypatch, [])
    task = runner.build_operator_task(prompt="inspect token newly-registered-secret")
    monkeypatch.setattr(repository, "_secret_values", lambda: ("newly-registered-secret",))
    with pytest.raises(ValueError, match="registered secret"):
        runner._task_memory(task)


def test_task_above_old_step_limit_runs_all_reserved_checks(tmp_path, monkeypatch):
    profile, session, _, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=20
    )
    provider.responses = [
        _proposal(profile, f"check-{index}", f"/route-{index}")
        for index in range(20)
    ]
    runner.submit_operator_task(prompt="map API routes", max_task_steps=20)
    driven = _Driven(runner)
    for _ in range(19):
        _decide_next(supervisor)
    driven.join(10)
    assert len(provider.calls) == 20
    assert len(session.calls) == 20  # initial observation plus nineteen task checks
    assert runner.turns[-1]["action_type"] == "RESPOND"


@pytest.mark.parametrize("decision", ["approve", "reject", "gate_deny"])
def test_active_stage_escalation_requires_gate_and_human_approval(tmp_path, monkeypatch, decision):
    from contracts.schemas import ActionProposal, ActionType

    profile, session, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=3
    )
    supervisor.record_event("AUTHORIZATION_CONFIRMED", target_id=profile.target_id)
    provider.responses = [
        ActionProposal(
            proposal_id="enum", target_id=profile.target_id,
            action_type=ActionType.ENUMERATION, target_url=profile.base_url + "/api",
            http_method="GET", cited_evidence_ids=["ev-999" if decision == "gate_deny" else "ev-001"],
            reasoning_note="Map an observed application surface.",
        ),
        _proposal(profile, "unused-final", "/other"),
    ]
    runner.submit_operator_task(prompt="map API routes and test auth bypass", max_task_steps=2)
    driven = _Driven(runner)
    if decision != "gate_deny":
        _wait_for(lambda: supervisor.snapshot()["pending"])
        assert repository.review_projection()["current_stage"] == "DISCOVERY_BASELINE"
        assert not _events(supervisor, "STAGE_TRANSITIONED")
        _decide_next(supervisor, decision.upper())
    _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    expected = "SURFACE_INVENTORY" if decision == "approve" else "DISCOVERY_BASELINE"
    assert repository.review_projection()["current_stage"] == expected
    transitions = _events(supervisor, "STAGE_TRANSITIONED")
    assert len(transitions) == (1 if decision == "approve" else 0)
    assert len(session.calls) == (2 if decision == "approve" else 1)
    _stop(supervisor)
    driven.join(3)


def test_edited_escalation_with_invalid_citation_cannot_transition(tmp_path, monkeypatch):
    from contracts.schemas import ActionProposal

    profile, session, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=2
    )
    provider.responses = [
        ActionProposal(
            proposal_id="enum", target_id=profile.target_id, action_type="ENUMERATION",
            target_url=profile.base_url + "/api", http_method="GET",
            cited_evidence_ids=["ev-001"], reasoning_note="Map observed surface.",
        ),
    ]
    runner.submit_operator_task(prompt="map API routes", max_task_steps=2)
    driven = _Driven(runner)
    snapshot = _wait_for(lambda: (lambda s: s if s["pending"] else None)(supervisor.snapshot()))
    pending = snapshot["pending"][0]
    edited = dict(pending["proposal"])
    edited["cited_evidence_ids"] = ["ev-999"]
    with pytest.raises(ValueError, match="failed revalidation"):
        supervisor.decide(
            pending["action_id"], "EDIT_APPROVE", snapshot["revision"], edited_proposal=edited
        )
    assert repository.review_projection()["current_stage"] == "DISCOVERY_BASELINE"
    assert not _events(supervisor, "STAGE_TRANSITIONED")
    assert len(session.calls) == 1
    driven.join(3)


@pytest.mark.parametrize("action_type", ["VERIFICATION", "EXPLOIT"])
def test_approved_control_escalation_uses_required_stage(tmp_path, monkeypatch, action_type):
    from contracts.schemas import ActionProposal

    profile, _, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=3
    )
    supervisor.record_event("AUTHORIZATION_CONFIRMED", target_id=profile.target_id)
    supervisor.record_event(
        "STAGE_TRANSITIONED", target_id=profile.target_id,
        from_stage="DISCOVERY_BASELINE", to_stage="SURFACE_INVENTORY",
    )
    provider.responses = [
        ActionProposal(
            proposal_id="control", target_id=profile.target_id, action_type=action_type,
            vuln_id="custom_check", target_url=profile.base_url + "/api",
            http_method="GET", cited_evidence_ids=["ev-001"],
            reasoning_note="Check the observed application surface.",
        ),
        _proposal(profile, "unused-final", "/other"),
    ]
    runner.submit_operator_task(prompt="audit headers and CORS", max_task_steps=2)
    driven = _Driven(runner)
    _wait_for(lambda: supervisor.snapshot()["pending"])
    assert repository.review_projection()["current_stage"] == "SURFACE_INVENTORY"
    _decide_next(supervisor)
    _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    assert repository.review_projection()["current_stage"] == "CONTROL_VERIFICATION"
    _stop(supervisor)
    driven.join(3)


@pytest.mark.parametrize("stage", [
    "PLANNING", "REVIEW_AND_REPORTING", "SIGNED_OFF_AND_ARCHIVED",
])
def test_stage_escalation_does_not_unlock_inactive_stages(tmp_path, monkeypatch, stage):
    from contracts.schemas import ActionProposal, ActionType, AssessmentStage

    profile, session, _, supervisor, _, runner = _human_runner(tmp_path, monkeypatch, [])
    monkeypatch.setattr(runner.mediator, "_current_active_stage", lambda: AssessmentStage(stage))
    result = runner.mediator.process_stage_escalation(ActionProposal(
        proposal_id="enum", target_id=profile.target_id, action_type=ActionType.ENUMERATION,
        target_url=profile.base_url + "/api", http_method="GET", cited_evidence_ids=["ev-001"],
    ))
    assert result["result"] == "rejected"
    assert result["failed_stage"] == "SyntacticSanityFilter"
    assert not _events(supervisor, "STAGE_TRANSITIONED") and not session.calls


def test_planning_session_with_no_stage_history_remains_locked(tmp_path, monkeypatch):
    from evidence_store.repository import AuditObserver
    from evidence_store.repository import EvidenceRepository
    from mediator.pipeline_mediator import PipelineMediator
    from sentinelgate.supervisor import SupervisorSession

    profile, session, _, _, _, runner = _human_runner(tmp_path, monkeypatch, [])
    repository = EvidenceRepository(storage_dir=str(tmp_path / "planning"))
    supervisor = SupervisorSession(evidence_repository=repository)
    mediator = PipelineMediator(
        runner.mediator.execution_client, repository, AuditObserver(),
        profile=profile, supervisor=supervisor,
    )
    supervisor.record_event("SESSION_CREATED", session_id="planning-only", target_id=profile.target_id)
    result = mediator.process_stage_escalation(_proposal(profile, "recon", "/api"))
    assert repository.review_projection()["current_stage"] == "PLANNING"
    assert result["result"] == "rejected" and result["failed_stage"] == "SyntacticSanityFilter"
    assert not session.calls


def test_operator_task_queue_is_bounded_and_prompts_never_widen_scope(tmp_path, monkeypatch):
    from sentinelgate.autonomous_runner import OperatorTaskError
    from sentinelgate.supervisor import MAX_OPERATOR_TASKS

    profile, _, _, supervisor, _, runner = _human_runner(tmp_path, monkeypatch, [])
    for index in range(MAX_OPERATOR_TASKS):
        runner.submit_operator_task(prompt=f"Read {profile.base_url}/p{index}")
    with pytest.raises(OperatorTaskError) as raised:
        runner.submit_operator_task(prompt="one more")
    assert (raised.value.code, raised.value.status) == ("TASK_QUEUE_FULL", 409)
    assert len(supervisor.snapshot()["operator_tasks"]) == MAX_OPERATOR_TASKS
    with pytest.raises(ValueError):
        supervisor.set_driver_mode("robot")


def test_driver_mode_and_task_api_validation_and_authentication(tmp_path, monkeypatch):
    app, broker = _runtime_test_app(tmp_path)
    origin = "http://127.0.0.1:8000"
    with TestClient(app, base_url=origin) as client:
        for path, body in (
            ("/api/v1/supervisor/task", {"prompt": "hello"}),
            ("/api/v1/supervisor/mode", {"driver_mode": "autonomous"}),
        ):
            assert client.post(path, json=body).status_code == 403
        client.headers.update({"X-SG-Operator-Token": broker.token, "Origin": origin})
        assert client.post("/api/v1/supervisor/task", json={"prompt": "hi"}).status_code == 404
        assert client.post("/api/v1/supervisor/task", json={"prompt": "hi", "x": 1}).status_code == 400
        assert client.post("/api/v1/supervisor/task", json={}).status_code == 400
        for bad in ({"driver_mode": "robot"}, {"driver_mode": 1}, {}, {"driver_mode": "autonomous", "x": 1}):
            response = client.post("/api/v1/supervisor/mode", json=bad)
            assert response.status_code == 400
            assert response.json()["detail"]["code"] == "INVALID_DRIVER_MODE"
        assert client.post(
            "/api/v1/supervisor/mode", json={"driver_mode": "autonomous"}
        ).status_code == 404
        started = client.post("/api/v1/supervisor/start", json={
            "target_url": "http://127.0.0.1:3000/", "authorized_scope": True,
            "policy_mode": "balanced", "driver_mode": "robot", "provider": {"kind": "mock"},
            "max_steps": 1, "prerequisites": {},
        })
        assert started.status_code == 400
        assert started.json()["detail"]["code"] == "INVALID_DRIVER_MODE"


def test_human_driven_api_session_accepts_tasks_switches_modes_and_stops_cleanly(tmp_path, monkeypatch):
    from reasoning.llm_adapter import DeterministicMockLLMProvider

    monkeypatch.setenv("AUDIT_LOG_DIR", str(tmp_path / "audit"))
    app, broker = _runtime_test_app(tmp_path)
    from dataclasses import replace

    profile = replace(
        load_target_profile(
            Path(__file__).resolve().parents[1] / "docs/examples/supervised/profile.json"
        ),
        allowed_methods=frozenset({"GET", "HEAD"}),
    )
    monkeypatch.setattr(workspace, "_browser_supervisor_profile",
                        lambda _: (profile, profile.base_url + "/"))

    class ApiProvider(DeterministicMockLLMProvider):
        def __init__(self):
            super().__init__(profile=profile)
            self.calls = []
            self.max_output_tokens = 0
            self.client = SimpleNamespace(close=Mock(), models=SimpleNamespace(list=Mock()))

        def model_identity(self):
            return "fixture"

        def generate_supervised_decision(self, context_evidence, rejection_history=None, **kwargs):
            self.calls.append(kwargs)
            return _proposal(profile, "api-p%d" % len(self.calls), "/robots.txt"), None

    provider = ApiProvider()
    monkeypatch.setattr(workspace, "build_configured_provider", lambda *a, **k: provider)

    def fake_send(self, endpoint, *, method, **kwargs):
        return {
            "status_code": 200, "response_data": "ok", "response_length": 2,
            "original_response_length": 2, "retained_content_length": 2,
            "displayed_excerpt_length": 2, "truncated": False, "content_sha256": "0" * 64,
            "duration_ms": 1.0, "resolved_url": endpoint, "tags": [],
        }

    monkeypatch.setattr("execution.http_client.HTTPClient.send_request", fake_send)
    origin = "http://127.0.0.1:8000"
    headers = {"X-SG-Operator-Token": broker.token, "Origin": origin}
    provider_config = {"kind": "ollama", "model": "fixture", "base_url": "http://127.0.0.1:11434/v1"}
    target_url = profile.base_url + "/"
    with TestClient(app, base_url=origin, headers=headers) as client:
        prerequisites = _supervisor_prerequisites(client, target_url, provider_config)
        started = client.post("/api/v1/supervisor/start", json={
            "target_url": target_url, "authorized_scope": True, "policy_mode": "double_check_all",
            "provider": provider_config, "prerequisites": prerequisites, "max_steps": 4,
        })
        assert started.status_code == 200, started.text
        run_id = started.json()["runner"]["run_id"]
        assert started.json()["driver_mode"] == "human_driven"

        def snapshot():
            return client.get("/api/v1/supervisor").json()

        # The fixed initial observation is the only automatic action; it needs approval here.
        pending = _wait_for(lambda: snapshot()["pending"])
        client.post("/api/v1/supervisor/decision", json={
            "action_id": pending[0]["action_id"], "decision": "approve",
            "revision": snapshot()["revision"],
        })
        _wait_for(lambda: snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")
        assert provider.calls == [] and snapshot()["operator_tasks"] == []

        queued = client.post("/api/v1/supervisor/task", json={
            "prompt": "Read /robots.txt", "max_task_steps": 2,
        })
        assert queued.status_code == 200, queued.text
        assert queued.json()["task"]["max_task_steps"] == 2
        pending = _wait_for(lambda: snapshot()["pending"])
        pending_snapshot = client.get("/api/v1/supervisor")
        assert pending_snapshot.headers["cache-control"] == "no-store"
        pending_activity = pending_snapshot.json()["activity"][-1]
        assert pending_activity["occurrence_id"] == pending[0]["occurrence_id"]
        assert pending_activity["decision"] == "Awaiting approval"
        assert pending_activity["llm_input"]["occurrence_id"] == pending[0]["occurrence_id"]
        client.post("/api/v1/supervisor/decision", json={
            "action_id": pending[0]["action_id"], "decision": "reject",
            "revision": snapshot()["revision"], "reason": "Denied for this test.",
        })
        _wait_for(lambda: snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")
        activity = snapshot()["activity"]
        rejected = next(row for row in activity if row["occurrence_id"] == pending[0]["occurrence_id"])
        assert rejected["initiator"] == "human_prompt" and rejected["task_id"]
        assert rejected["decision"] == "Human rejected"
        assert rejected["method"] == "GET"
        assert rejected["endpoint"].endswith("/robots.txt")

        assert client.post("/api/v1/supervisor/task", json={
            "prompt": "Read https://other.invalid/"}).json()["detail"]["code"] == "OUT_OF_SCOPE"
        assert client.post("/api/v1/supervisor/task", json={
            "prompt": "go", "max_task_steps": 0}).json()["detail"]["code"] == "INVALID_TASK_STEPS"
        assert client.post("/api/v1/supervisor/task", json={
            "prompt": "go", "behavior": "queue_next"}).json()["detail"]["code"] == "INVALID_TASK_BEHAVIOR"

        switched = client.post("/api/v1/supervisor/mode", json={"driver_mode": "autonomous"})
        assert switched.json()["changed"] is True and switched.json()["driver_mode"] == "autonomous"
        again = client.post("/api/v1/supervisor/mode", json={"driver_mode": "autonomous"})
        assert again.json()["changed"] is False
        client.post("/api/v1/supervisor/mode", json={"driver_mode": "human_driven"})
        _wait_for(lambda: snapshot()["task_state"] == "AWAITING_OPERATOR_TASK")

        # Stopping while idle must wake the worker and finalize the archive metadata.
        stopped = client.post("/api/v1/supervisor/decision", json={
            "action_id": "", "decision": "kill", "revision": snapshot()["revision"],
        })
        assert stopped.status_code == 200
        _wait_for(lambda: snapshot()["runner"]["status"] == "killed")
        metadata = json.loads(
            (broker.root / ("sg-" + run_id) / "supervisor-session.json").read_text(encoding="utf-8"))
        assert metadata["status"] == "killed" and metadata["driver_mode"] == "human_driven"
        assert metadata["session_state"] != "RUNNING"


# --- Candidate signals, provenance and export consistency ---------------------


def _candidate_proposal(profile, proposal_id, path, vuln_id, severity):
    from contracts.schemas import ActionProposal

    return ActionProposal(
        proposal_id=proposal_id, target_id=profile.target_id,
        target_url=profile.base_url + path, http_method="GET", action_type="RECON",
        vuln_id=vuln_id, suggested_severity=severity,
        reasoning_note="Possible " + vuln_id + " in " + path,
    )


def _run_candidate_task(tmp_path, monkeypatch, proposals, *, mode="human_driven"):
    from types import SimpleNamespace

    profile, session, repository, supervisor, provider, runner = _human_runner(
        tmp_path, monkeypatch, [], max_turns=6, mode=mode
    )

    def indicator_get(url, **kwargs):
        session.calls.append(("GET", url))
        body = "Traceback (most recent call last): test indicator"
        return SimpleNamespace(
            status_code=500,
            headers={"Content-Type": "text/plain"},
            text=body,
            content=body.encode("utf-8"),
            cookies={},
            url=url,
        )

    session.get = indicator_get
    provider.responses = list(proposals(profile)) + [None]
    runner.submit_operator_task(prompt="Review the page", max_task_steps=len(provider.responses))
    driven = _Driven(runner)
    for _ in range(len(provider.responses) - 1):
        _decide_next(supervisor)
    _wait_for(lambda: _events(supervisor, "OPERATOR_TASK_FINISHED"))
    _stop(supervisor)
    driven.join(3)
    return profile, repository, supervisor, runner


def _promote(repository, profile, evidence_id, finding_id, vuln_class, wstg, cwe, severity):
    record = next(item for item in repository.get_evidence_records(target_id=profile.target_id)
                  if item.evidence_id == evidence_id)
    finding = {
        "status": "FINDING_VERIFIED", "finding_id": finding_id, "finding_verified": True,
        "verified": True, "verification_status": "VERIFIED", "target_id": profile.target_id,
        "vuln_class": vuln_class, "wstg_category": wstg, "cwe_id": cwe, "severity": severity,
        "remediation_note": "Fix it.", "evidence_id": evidence_id, "evidence_ids": [evidence_id],
        "reviewer_id": "authenticated-supervisor-operator", "justification": "Confirmed manually.",
        "severity_reason": "Operator assessment.",
    }
    repository.record_control_evaluation(
        target_id=profile.target_id,
        asset_identity={"route": record.route_template or record.endpoint, "auth_role": record.auth_role},
        control_id=wstg, status="VERIFIED", evidence_ids=[evidence_id], decision_ids=[finding_id],
        _finding=finding, reason="Confirmed manually.",
        reviewer_id="authenticated-supervisor-operator",
    )


def test_candidate_signals_are_bounded_validated_and_never_verified_findings(tmp_path, monkeypatch):
    from reporting.control_catalog import render_sarif

    profile, repository, supervisor, runner = _run_candidate_task(
        tmp_path, monkeypatch,
        lambda profile: [
            _candidate_proposal(profile, "c1", "/a", "csrf", "medium"),
            _candidate_proposal(profile, "c2", "/b", "made_up_weakness", "9.8"),
        ],
    )
    report = runner._report_snapshot()
    signals = report["candidate_signals"]
    assert [row["suggested_vuln_class"] for row in signals] == ["CSRF", "OTHER"]
    assert [row["suggested_severity"] for row in signals] == ["MEDIUM", None]
    assert [row["severity_source"] for row in signals] == ["llm_suggested", None]
    assert signals[0]["wstg_category"] == "WSTG-SESS-05" and signals[0]["owasp_top10_2025"] == "A01:2025"
    assert signals[1]["wstg_category"] is None and signals[1]["owasp_top10_2025"] is None
    for row in signals:
        assert row["status"] == "UNVERIFIED" and row["initiator"] == "human_prompt"
        assert row["task_id"].startswith("task-") and row["stage"] == "RECON"
        assert row["evidence_ids"] and set(row["evidence_ids"]) <= {
            item.evidence_id for item in repository.get_evidence_records(target_id=profile.target_id)}
        assert "cvss" not in json.dumps(row).lower()
    assert report["verified_findings"] == [] and report["finding_count"] == 0
    assert report["executive_summary"]["verified_findings"] == 0
    assert report["executive_summary"]["candidate_signals"] == 2
    assert report["executive_summary"]["driver_mode"] == "human_driven"
    assert render_sarif(report)["runs"][0]["results"] == []
    assert repository.get_session_accounting()["verified_findings"] == 0


@pytest.mark.parametrize(
    "severity,level",
    [("CRITICAL", "error"), ("HIGH", "error"), ("MEDIUM", "warning"), ("LOW", "note"), ("INFO", "note")],
)
def test_candidate_promotion_remediation_and_withdrawal_keep_json_html_sarif_consistent(
    tmp_path, monkeypatch, severity, level
):
    from reporting.assessment_report import render_assessment_html
    from reporting.control_catalog import render_sarif

    profile, repository, supervisor, runner = _run_candidate_task(
        tmp_path, monkeypatch,
        lambda profile: [_candidate_proposal(profile, "c1", "/a", "csrf", "low")],
    )

    def view():
        report = runner._report_snapshot()
        html = render_assessment_html(report)
        results = render_sarif(report)["runs"][0]["results"]
        return report, html, results

    report, html, results = view()
    signal = report["candidate_signals"][0]
    assert signal["initiator"] == "human_prompt" and signal["status"] == "UNVERIFIED"
    assert report["verified_findings"] == [] and results == []
    assert "Unverified, model-suggested signals" in html and signal["signal_id"] in html

    evidence_id = signal["evidence_ids"][0]
    _promote(repository, profile, evidence_id, "finding-promoted", "CSRF", "WSTG-SESS-05",
             "CWE-352", severity)
    report, html, results = view()
    finding = report["verified_findings"][0]
    assert report["candidate_signals"][0]["status"] == "PROMOTED"
    assert report["candidate_signals"][0]["promoted_finding_id"] == "finding-promoted"
    assert report["executive_summary"]["candidate_signals"] == 0
    assert report["executive_summary"]["severity_counts"][severity] == 1
    assert finding["severity"] == severity and finding["owasp_top10_2025"] == "A01:2025"
    assert finding["initiator"] == "human_prompt" and finding["task_id"] == signal["task_id"]
    assert [row["level"] for row in results] == [level] == [
        "error" if severity in {"CRITICAL", "HIGH"} else "warning" if severity == "MEDIUM" else "note"]
    assert results[0]["properties"]["findingId"] == "finding-promoted"
    assert results[0]["properties"]["owaspTop10"] == "A01:2025"
    assert "finding-promoted" in html

    supervisor_reviews = [("REMEDIATION_REVIEWED", "RESOLVED"), ("FINDING_WITHDRAWN", "WITHDRAWN")]
    for event, resolution in supervisor_reviews:
        supervisor.record_event(
            event, subject_id="finding-promoted", target_id=profile.target_id,
            resolution=resolution, reviewer_id="authenticated-supervisor-operator", reason="Reviewed.",
        )
        report, html, results = view()
        if event == "REMEDIATION_REVIEWED":
            assert len(report["verified_findings"]) == len(results) == 1
        else:
            assert report["verified_findings"] == [] and results == []
            assert report["candidate_signals"][0]["status"] == "UNVERIFIED"
            assert report["executive_summary"]["candidate_signals"] == 1
            assert [row["event"] for row in report["finding_history"]][-1] == "FINDING_WITHDRAWN"


def test_owasp_top10_2025_tag_is_deterministic_and_report_totals_stay_compatible():
    from gate.taxonomy import owasp_top10_2025
    from reporting.assessment_report import build_assessment_overview, verify_report_totals

    assert owasp_top10_2025("SQL Injection") == "A05:2025"
    assert owasp_top10_2025("idor") == "A01:2025"
    assert owasp_top10_2025("information_disclosure") is None
    assert owasp_top10_2025("not a weakness!") is None and owasp_top10_2025("none") is None
    overview = build_assessment_overview([
        {"status": "RUN_DECISION", "decision_result": {"decision": "DENY",
         "rule_code": "SCOPE_REJECTED", "trace": []}},
    ])
    report = {
        "decision_events": 1, "decision_counts": {"ALLOW": 0, "DENY": 1},
        "input_error_counts": {"DECODE_ERROR": 0, "VALIDATION_ERROR": 0},
        "response_outcome_counts": {"ABSTAIN": 0, "NO_RESPONSE": 0,
                                    "DECODE_ERROR": 0, "VALIDATION_ERROR": 0},
        "assessment_overview": overview,
        "candidate_signals": [{"status": "UNVERIFIED"}], "driver_mode": "human_driven",
    }
    verify_report_totals(report)


def test_dashboard_steering_and_candidate_ui_is_bilingual_text_only_and_blank():
    import re
    from html.parser import HTMLParser as HTMLParserBase

    html = (
        Path(__file__).resolve().parents[1] / "sentinelgate/assets/supervised.html"
    ).read_text(encoding="utf-8")
    translations = html.split("const I18N={", 1)[1].split("\n};", 1)[0]
    english, italian = translations.split("\n  it:{", 1)
    english = english.split("en:{", 1)[1]
    keys = r"(?:^|,|\n)\s*(\w+):"
    new_keys = {
        "driverMode", "driverHuman", "driverAutonomous", "steerTitle", "stepsPerPrompt",
        "attachContext", "recentTurns", "evidenceIdsLabel", "pathObservations", "runTask",
        "queueNext", "takeOver", "resumeAutonomous", "pauseStop", "initiatorHuman",
        "initiatorAutonomous", "taskStateAwaiting", "taskStateRunning", "taskStateAutonomous",
        "candidateTitle", "candidateUnverified", "candidateReview", "candidateSuggestion",
        "rationaleNote", "requestFieldsHeading", "taskError_OUT_OF_SCOPE",
        "taskError_INVALID_TASK_STEPS", "taskError_INVALID_TASK_PROMPT",
    }
    assert new_keys <= set(re.findall(keys, english))
    assert new_keys <= set(re.findall(keys, italian))
    assert set(re.findall(keys, english)) == set(re.findall(keys, italian))

    class Elements(HTMLParserBase):
        def __init__(self):
            super().__init__()
            self.by_id = {}

        def handle_starttag(self, tag, attrs):
            attributes = dict(attrs)
            if "id" in attributes:
                self.by_id[attributes["id"]] = (tag, attributes)

    parser = Elements()
    parser.feed(html)
    prompt = parser.by_id["steer-prompt"][1]
    assert prompt.get("autocomplete") == "off" and "value" not in prompt
    steps = parser.by_id["steer-steps"][1]
    assert (steps["min"], steps["value"]) == ("1", "1") and "max" not in steps
    for control in ("steer-run", "steer-queue", "steer-takeover", "steer-resume-auto",
                    "steer-pause", "steer-stop", "driver-mode", "candidate-list",
                    "verify-suggestion", "steer-state"):
        assert control in parser.by_id, control
    assert parser.by_id["steer-state"][1]["aria-live"] == "polite"
    assert html.index('data-i18n="driverMode"') < html.index('id="start"')
    assert html.index('id="steer-panel"') > html.index('data-i18n="step4"')
    assert html.count('<input type="radio" name="driver-mode"') == 2 and 'value="human_driven" checked' in html

    steering = html.split("function initiatorBadge(initiator){", 1)[1].split(
        "$('save-operator-focus').onclick", 1)[0]
    assert "event.key==='Enter'&&(event.ctrlKey||event.metaKey)" in steering
    assert "textContent" in steering and ".value=" in steering
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert sink not in html
    # Suggestions are shown read-only and the form fields stay blank until the operator chooses.
    handler = steering.split("$('candidate-list').addEventListener('click'", 1)[1].split(
        "$('steer-run').onclick", 1)[0]
    assert "$('verify-class').value=''" in handler and "$('verify-severity').value=''" in handler
    assert "describeSuggestion(row)" in handler
    # The AI rationale is kept out of the exact-request block.
    request_block = html.split("$('parameters').textContent=JSON.stringify({", 1)[1].split("},null,2)", 1)[0]
    assert "reasoning_note" not in request_block and "headers:" in request_block
