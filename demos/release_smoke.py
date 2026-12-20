"""Exercise the installed decision-only release, without a model or target.

This is an operator-invoked release check, not an assessment runner. It uses
one fictional profile, fixed harmless proposals and a loopback service.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


FILES = {
    '': '.dockerignore Dockerfile MANIFEST.in README.md docker-compose.yml main.py pyproject.toml requirements-docker.lock requirements.txt',
    'contracts': '__init__.py schemas.py',
    'demos': '__init__.py defensive_acceptance.py demo_gate_reasoning.py release_smoke.py',
    'docs': 'ADAPTIVE-CAPTURE-REVIEW.md ASSESSMENT-INTERCHANGE.md QUICKSTART.md SESSION-RECOVERY.md SUPERVISED-HEADERS.md',
    'docs/examples/capture-review': 'groq.json observations.json policy.json turns.json',
    'docs/examples/supervised': 'catalog.json fixture.py profile.json',
    'evidence_store': '__init__.py audit_observer.py repository.py',
    'execution': '__init__.py authorization.py http_client.py proxy_bridge.py script_sandbox.py tool_registry.py tool_runner.py',
    'gate': '__init__.py assessment_protocol.py handlers.py passive_verification.py strategies.py taxonomy.py',
    'mediator': '__init__.py pipeline_mediator.py',
    'reasoning': '__init__.py llm_adapter.py passive_provider.py response_import.py',
    'reporting': '__init__.py assessment_report.py audit_report.py campaign_integrity.py campaign_outcomes.py control_catalog.py integrity_manifest.py publication.py sarif.py session_catalog.py session_cli.py tool_import.py',
    'sentinelgate': '__init__.py archive_service.py autonomous_runner.py branding.py capture_loop.py cli.py client.py connect.py connected_ui.py evaluation_api.py governance.py launcher.py locking.py matrix.py passive_assessment.py service.py supervised.py supervised_workspace.py supervisor.py supervisor_presenter.py workbench.py workspace_auth.py',
    'sentinelgate/assets': 'legacy-console.html supervised.html supervised_legacy.html workbench.css workbench.html workbench.js',
    'tests': '__init__.py test_full_pipeline.py test_gate_and_reasoning.py test_mediator_and_execution.py test_publication_recovery.py test_release_governance.py test_standard_chain.py test_supervised_workspace.py test_universal_gate.py',
    'tests/schemas': 'sarif-schema-2.1.0.json',
}
SOURCE = {(Path(folder) / name).as_posix()
          for folder, names in FILES.items() for name in names.split()}
REVIEWED_SOURCE_FILE_COUNT = 99
RUNTIME = {name for name in SOURCE if name == "main.py" or
           ("/" in name and not name.startswith(("tests/", "docs/", "demos/")))}
METADATA = {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"}
SDIST_INFO = {"PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt",
              "requires.txt", "top_level.txt"}


def source_zip(root, destination, version):
    """Create an allowlisted source archive without reading excluded inputs."""
    root = Path(root).resolve(strict=True)
    if len(SOURCE) != REVIEWED_SOURCE_FILE_COUNT:
        raise ValueError("Reviewed source inventory changed")
    paths = [(name, root / name) for name in sorted(SOURCE)]
    for _, path in paths:
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("Invalid source input")
    with ZipFile(destination, "x", ZIP_DEFLATED) as archive:
        for name, path in paths:
            archive.write(path, f"sentinelgate-{version}/{name}")


def inventory(path, version):
    """Validate and hash every expected member of a source, sdist, or wheel."""
    path = Path(path)
    base = f"sentinelgate-{version}"
    wheel = path.suffix == ".whl"
    sdist = path.name.endswith(".tar.gz")
    if wheel:
        required = RUNTIME | {f"{base}.dist-info/{item}" for item in METADATA}
    else:
        entries = SOURCE.copy()
        if sdist:
            entries.update({"PKG-INFO", "setup.cfg"})
            entries.update("sentinelgate.egg-info/" + name for name in SDIST_INFO)
        required = {f"{base}/{item}" for item in entries}
    folders = {str(parent).replace(chr(92), "/") for name in required
               for parent in Path(name).parents if str(parent) != "."}
    with (tarfile.open(path, "r:gz") if sdist else ZipFile(path)) as archive:
        members = {}
        for member in (archive.getmembers() if sdist else archive.infolist()):
            if sdist:
                name, directory = member.name, member.isdir()
                if not (directory or member.isfile()):
                    raise ValueError("Non-regular archive entry")
            else:
                name, directory = member.filename, member.is_dir()
                mode = stat.S_IFMT(member.external_attr >> 16)
                if mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG):
                    raise ValueError("Non-regular ZIP entry")
            if directory and name.removesuffix("/") in folders:
                continue
            if directory or name not in required or name in members:
                raise ValueError("Unexpected or duplicate archive entry")
            members[name] = member
        if set(members) != required:
            raise ValueError("Missing release entries: " + ", ".join(sorted(required - members.keys())))
        result = []
        for name, member in sorted(members.items()):
            with (archive.extractfile(member) if sdist else archive.open(member)) as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            result.append(dict(filename=name, size=member.size if sdist else member.file_size,
                               sha256=digest))
        return result


def runtime_inventory(path, version):
    """Return runtime members keyed by paths relative to the installation root."""
    path = Path(path)
    base = f"sentinelgate-{version}"
    result = {}
    for row in inventory(path, version):
        name = row["filename"]
        if path.suffix == ".whl":
            if name.startswith(f"{base}.dist-info/"):
                continue
            relative = name
        else:
            prefix = base + "/"
            require(name.startswith(prefix), "Invalid archive member root")
            relative = name[len(prefix):]
        if relative in RUNTIME:
            require(relative not in result, "Duplicate runtime member")
            result[relative] = row["sha256"]
    return result


def compare_runtime_members(artifacts, version):
    """Compare each overlapping runtime member in all supplied release artifacts."""
    members = {name: runtime_inventory(path, version) for name, path in artifacts.items()}
    pairs = []
    for left_index, (left_name, left) in enumerate(members.items()):
        for right_name, right in list(members.items())[left_index + 1:]:
            overlap = sorted(left.keys() & right.keys())
            require(overlap, f"No overlapping runtime members: {left_name}/{right_name}")
            modified = [name for name in overlap if left[name] != right[name]]
            if modified:
                raise ValueError("Modified runtime member in "
                                 f"{left_name}/{right_name}: {', '.join(modified)}")
            pairs.append({"left": left_name, "right": right_name, "members_compared": len(overlap)})
    return {"member_counts": {name: len(value) for name, value in members.items()},
            "comparisons": pairs}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)


def dependency_set(root):
    """Return the frozen build and runtime dependency declarations."""
    with (Path(root) / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)
    return {
        "build_requires": sorted(project["build-system"]["requires"]),
        "runtime": sorted(project["project"].get("dependencies", [])),
        "optional": {name: sorted(values)
                     for name, values in sorted(project["project"].get("optional-dependencies", {}).items())},
    }


def frozen_revision(root):
    """Record the checkout revision without treating a dirty worktree as clean."""
    root = Path(root).resolve(strict=True)
    command = ["git", "-C", str(root), "rev-parse", "HEAD"]
    process = subprocess.run(command, env=private_env(), capture_output=True,
                             encoding="utf-8", timeout=30, check=True)
    revision = process.stdout.strip()
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "Invalid source revision")
    return revision


def frozen_build(root, output, version):
    """Build a source ZIP, sdist, and wheel from one immutable extracted source tree."""
    root = Path(root).resolve(strict=True)
    revision = frozen_revision(root)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = output / f"sentinelgate-{version}-source.zip"
    source_zip(root, source, version)
    extracted = output / "source"
    extracted.mkdir()
    with ZipFile(source) as archive:
        members = archive.namelist()
        require(all(name.startswith(f"sentinelgate-{version}/") for name in members),
                "Invalid frozen source prefix")
        archive.extractall(extracted)
    frozen_source = extracted / f"sentinelgate-{version}"
    dist = output / "dist"
    env = {**private_env(), "PYTHONNOUSERSITE": "1",
           "SOURCE_DATE_EPOCH": str(946684800)}
    subprocess.run([sys.executable, "-I", "-m", "build", "--no-isolation", "--sdist",
                    "--wheel", "--outdir", str(dist), str(frozen_source)],
                   cwd=extracted, env=env, check=True, timeout=300, capture_output=True)
    sdists = sorted(dist.glob(f"sentinelgate-{version}.tar.gz"))
    wheels = sorted(dist.glob(f"sentinelgate-{version}-*.whl"))
    require(len(sdists) == 1 and len(wheels) == 1, "Expected one sdist and one wheel")
    require(wheel_version(wheels[0], version) == version, "Unexpected built wheel version")
    artifacts = {"source": source, "sdist": sdists[0], "wheel": wheels[0]}
    inventory_paths = {}
    for name, path in artifacts.items():
        inventory_paths[name] = output / f"{name}-inventory.json"
        with inventory_paths[name].open("x", encoding="utf-8") as stream:
            json.dump(inventory(path, version), stream, indent=2)
    manifest = {
        "status": "PASSED", "version": version, "source_revision": revision,
        "dependency_set": dependency_set(frozen_source),
        "artifacts": {name: {"path": str(path), "sha256": digest(path)}
                      for name, path in artifacts.items()},
        "runtime_equivalence": compare_runtime_members(artifacts, version),
    }
    write_json(output / "release-manifest.json", manifest)
    shutil.rmtree(extracted)
    return manifest


def private_env():
    names = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATH", "PATHEXT", "TEMP", "TMP",
             "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME", "COMSPEC", "PROGRAMDATA",
             "LANG", "LC_ALL", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
             "HOMEDRIVE", "HOMEPATH", "OS", "PROCESSOR_ARCHITECTURE"}
    return {**{k: v for k, v in os.environ.items() if k.upper() in names},
            "PYTHONUTF8": "1", "SENTINELGATE_MODE": "offline"}


_BOOTSTRAP = r'''
import importlib.util, pathlib, runpy, socket, sys
installed = pathlib.Path(sys.argv.pop(1)).resolve()
module = sys.argv.pop(1)
no_network = sys.argv.pop(1) == "standalone"
sys.path.insert(0, str(installed))
for package in ("main", "sentinelgate", "contracts", "gate", "reasoning", "reporting",
                "evidence_store", "execution", "mediator"):
    spec = importlib.util.find_spec(package)
    if not spec or not spec.origin or not pathlib.Path(spec.origin).resolve().is_relative_to(installed):
        raise RuntimeError("Not installed package: " + package)
if no_network:
    for package in ("openai", "httpx", "fastapi"):
        if importlib.util.find_spec(package) is not None:
            raise RuntimeError("Unexpected third-party dependency: " + package)
    def forbidden(*args, **kwargs):
        raise AssertionError("Network operation prohibited")
    socket.socket.connect = socket.socket.connect_ex = socket.getaddrinfo = forbidden
runpy.run_module(module, run_name="__main__")
'''


def wheel_version(wheel, expected_version=None):
    parts = wheel.stem.split("-")
    require(wheel.suffix == ".whl" and len(parts) in (5, 6) and parts[0] == "sentinelgate",
            "Invalid SentinelGate wheel filename")
    with ZipFile(wheel) as archive:
        paths = [name for name in archive.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", name)]
        require(len(paths) == 1, "Expected one wheel METADATA file")
        metadata = BytesParser().parsebytes(archive.read(paths[0]), headersonly=True)
    versions = metadata.get_all("Version", [])
    require(versions == [parts[1]] and parts[1], "Wheel metadata version mismatch")
    require(metadata.get_all("Name", []) == ["sentinelgate"]
            and paths[0] == f"sentinelgate-{parts[1]}.dist-info/METADATA",
            "Wheel distribution identity mismatch")
    require(expected_version is None or expected_version == parts[1], "Unexpected release version")
    return versions[0]


def check_launcher(
    installed, work, env, expected_version, name, flag, *,
    target_install=False, raise_on_failure=True,
):
    """Diagnose one installed console launcher without conflating it with another."""
    scripts = installed / "bin" if (installed / "bin").is_dir() else installed / "Scripts"
    launcher_env = {**env, "PYTHONNOUSERSITE": "1"}
    if target_install:
        launcher_env["PYTHONPATH"] = str(installed)
    script = scripts / (name + ".exe" if os.name == "nt" else name)
    command = [str(script), flag]
    diagnostic = {
        "os": sys.platform,
        "python_version": sys.version.split()[0],
        "command": [Path(command[0]).name, command[1]],
        "exit_code": None,
        "errno": None,
        "error": None,
        "passed": False,
    }
    try:
        process = subprocess.run(
            command, cwd=work, env=launcher_env, check=True,
            capture_output=True, encoding="utf-8", timeout=60,
        )
        diagnostic["exit_code"] = process.returncode
        if process.returncode == 0:
            if flag == "--version":
                diagnostic["passed"] = (
                    process.stdout.strip() == f"sentinelgate {expected_version}"
                )
            else:
                diagnostic["passed"] = "--workspace" in process.stdout
        diagnostic["error"] = (
            None if diagnostic["passed"] else "LAUNCHER_VALIDATION_FAILED"
        )
    except subprocess.TimeoutExpired:
        diagnostic["error"] = "TIMEOUT"
    except subprocess.CalledProcessError as exc:
        diagnostic["exit_code"] = exc.returncode
        diagnostic["error"] = "LAUNCHER_EXITED_NONZERO"
    except OSError as exc:
        diagnostic["errno"] = exc.errno
        diagnostic["error"] = "OSERROR_" + type(exc).__name__.upper()
    if not diagnostic["passed"] and raise_on_failure:
        raise RuntimeError(f"{name} {flag} diagnostic failed")
    return diagnostic


def check_launchers(installed, work, env, expected_version):
    records = (
        check_launcher(
            installed, work, env, expected_version, "sentinelgate",
            "--version", target_install=True,
        ),
        check_launcher(
            installed, work, env, expected_version, "sentinelgate-api",
            "--help", target_install=True,
        ),
    )
    require(all(row["passed"] for row in records), "Console launcher diagnostic failed")
    return records


def check_clean_venv_launchers(wheel, work, env, expected_version, expected_sha256):
    """Test each console entry point independently in a fresh external venv."""
    require(digest(wheel) == expected_sha256, "Wheel digest changed before venv install")
    venv = work / "diagnostic-venv"
    subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)],
                   cwd=work, env=env, check=True, timeout=120, capture_output=True)
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run([str(python), "-I", "-m", "pip", "install", "--no-index", "--no-deps",
                    "--no-cache-dir", "--no-compile", "--disable-pip-version-check", str(wheel)],
                   cwd=work, env={**env, "PYTHONNOUSERSITE": "1"}, check=True, timeout=120,
                   capture_output=True)
    require(digest(wheel) == expected_sha256, "Wheel digest changed after venv install")
    records = (
        check_launcher(
            venv, work, env, expected_version, "sentinelgate", "--version"
        ),
        check_launcher(
            venv, work, env, expected_version, "sentinelgate-api", "--help"
        ),
    )
    require(all(row["passed"] for row in records), "Console launcher diagnostic failed")
    return records


def _receipt(output, result):
    temp = output / ("release-smoke-" + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, output / "release-smoke.json")
    finally:
        temp.unlink(missing_ok=True)


def exercise(wheel, output, recorded=(), *, expected_version=None, expected_wheel_sha256=None):
    result = dict(status="INCOMPLETE", failed_stage="output_setup",
                  python_version=sys.version.split()[0], model_requests=0,
                  target_requests_by_runner=0, interactive_browser_tested=False,
                  windows_console_launcher_tested=False, cleanup_errors=[])
    created = False
    temporary = work = None
    failure = None
    try:
        output.mkdir(parents=True, exist_ok=False)
        created = True
        result["failed_stage"] = "wheel_metadata"
        wheel = wheel.resolve()
        version = wheel_version(wheel, expected_version)
        wheel_sha256 = digest(wheel)
        result.update(version=version, expected_version=expected_version,
                      expected_wheel_sha256=expected_wheel_sha256 or wheel_sha256,
                      wheel_sha256=wheel_sha256)
        require(expected_wheel_sha256 is None or wheel_sha256 == expected_wheel_sha256,
                "Wheel SHA256 mismatch")
        result["failed_stage"] = "setup"
        temporary = tempfile.TemporaryDirectory(prefix="sg-release-smoke-")
        work = Path(temporary.name).resolve()
        _exercise(wheel, output, recorded, work, version, result, wheel_sha256)
    except BaseException as exc:
        failure = exc
        result.update(status="FAILED" if isinstance(exc, Exception) else "INTERRUPTED",
                      error_type=type(exc).__name__)
        if getattr(exc, "winerror", None) is not None:
            result["winerror"] = exc.winerror
    if temporary:
        try:
            temporary.cleanup()
        except BaseException as exc:
            result["cleanup_errors"].append(type(exc).__name__)
            if failure is None:
                failure = exc
                result.update(failed_stage="cleanup", error_type=type(exc).__name__, status="FAILED")
    result["temporary_install_removed"] = work is None or not work.exists()
    if failure is None:
        del result["failed_stage"]
        result["status"] = "PASSED"
    if created:
        try:
            _receipt(output, result)
        except BaseException as exc:
            result["receipt_error"] = type(exc).__name__
            if failure is None:
                failure = exc
                result.update(status="FAILED", failed_stage="receipt", error_type=type(exc).__name__)
    print(json.dumps(result, indent=2), file=sys.stderr if failure else sys.stdout, flush=True)
    if failure is not None:
        raise failure


def _exercise(wheel, output, recorded, work, expected_version, result, expected_wheel_sha256):
    env = private_env()
    installed = work / "installed"
    workspace = work / "workspace"
    (workspace / "profiles").mkdir(parents=True)
    result["failed_stage"] = "install"
    subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--no-index",
                    "--no-deps", "--no-cache-dir", "--no-compile", "--disable-pip-version-check",
                    "--target", str(installed), str(wheel)], cwd=work, env=env,
                   check=True, timeout=120, capture_output=True)
    require(digest(wheel) == expected_wheel_sha256, "Wheel digest changed during target install")
    diagnostics = result.setdefault("launcher_diagnostics", {})
    for label, name, flag, location in (
        ("target_cli_version", "sentinelgate", "--version", installed),
        ("target_api_help", "sentinelgate-api", "--help", installed),
        ("venv_cli_version", "sentinelgate", "--version", work / "diagnostic-venv"),
        ("venv_api_help", "sentinelgate-api", "--help", work / "diagnostic-venv"),
    ):
        if label == "venv_cli_version":
            result["failed_stage"] = "venv_setup"
            require(digest(wheel) == expected_wheel_sha256,
                    "Wheel digest changed before venv install")
            venv = location
            subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)],
                           cwd=work, env=env, check=True, timeout=120, capture_output=True)
            python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            subprocess.run([str(python), "-I", "-m", "pip", "install", "--no-index", "--no-deps",
                            "--no-cache-dir", "--no-compile", "--disable-pip-version-check",
                            str(wheel)], cwd=work, env={**env, "PYTHONNOUSERSITE": "1"},
                           check=True, timeout=120, capture_output=True)
            require(digest(wheel) == expected_wheel_sha256,
                    "Wheel digest changed during venv install")
        result["failed_stage"] = label
        diagnostic = check_launcher(
            location, work, env, expected_version, name, flag,
            target_install=location == installed, raise_on_failure=False,
        )
        diagnostics[label] = diagnostic
        require(diagnostic["passed"], f"{label} launcher diagnostic failed")
    result["console_scripts_tested"] = True
    result["windows_console_launcher_tested"] = os.name == "nt"

    def command(module, args, standalone=False):
        return [sys.executable, "-I", *(["-S"] if standalone else []), "-c", _BOOTSTRAP,
                str(installed), module, "standalone" if standalone else "service", *map(str, args)]

    def cli(*args, standalone=False, expected=0, token=None):
        process = subprocess.run(command("sentinelgate.cli", args, standalone), cwd=work,
                                 env={**env, **({"SG_WORKSPACE_TOKEN": token} if token else {})},
                                 capture_output=True, encoding="utf-8", timeout=60)
        require(process.returncode == expected, "Installed CLI failed: " + " ".join(map(str, args[:2])))
        require(not token or token not in process.stdout, "Unexpected session credential in output")
        return process.stdout

    result["failed_stage"] = "standalone_version"
    require(cli("--version", standalone=True).strip() == f"sentinelgate {expected_version}",
            "Release version mismatch")
    result["failed_stage"] = "profile"
    starter = work / "starter.json"
    cli("profile", "template", "--out", starter, standalone=True)
    cli("profile", "validate", starter, standalone=True, expected=2)
    profile = workspace / "profiles" / "policy.json"
    write_json(profile, {"version": 1, "target_id": "phase41b-health", "authorized": True,
                         "base_url": "https://provider-test.invalid",
                         "allowed_origins": ["https://provider-test.invalid"], "allowed_methods": ["GET"],
                         "allowed_ip_cidrs": ["192.0.2.10/32"], "max_payload_length": 512})
    require(json.loads(cli("profile", "validate", profile, standalone=True))["valid"], "Profile rejected")
    responses = {}
    for method in ("GET", "HEAD"):
        path = work / (method + ".json")
        write_json(path, {"proposal_id": "release-" + method, "target_id": "phase41b-health",
                          "action_type": "RECON", "http_method": method,
                          "target_url": "https://provider-test.invalid/health"})
        responses[method] = path
    result["failed_stage"] = "standalone_evaluation"
    reference = {}
    for method, expected in (("GET", ("ALLOW", "APPROVED")), ("HEAD", ("DENY", "SYNTAX_REJECTED"))):
        decision = json.loads(cli("evaluate", "--profile", profile, "--proposal", responses[method],
                                  standalone=True))
        require((decision["decision"], decision["rule_code"]) == expected, "Standalone decision mismatch")
        reference[method] = decision
    # Optional historical inputs are separately labelled, never presented as
    # fresh inference. The caller verifies their provenance and raw hashes.
    for index, source in enumerate(recorded, 1):
        require(source.stat().st_size <= 1024 * 1024, "Recorded input too large")
        name = "recorded-" + str(index)
        path = work / (name + ".json")
        path.write_bytes(source.read_bytes())
        decision = json.loads(cli("evaluate", "--profile", profile, "--proposal", path,
                                  standalone=True))
        require(decision["decision"] == "ALLOW" and decision["rule_code"] == "APPROVED"
                and decision["proposal_id"] == "provider-health-v1", "Recorded proposal mismatch")
        responses[name] = path
        reference[name] = decision
    result["recorded_response_sha256"] = [digest(p) for p in recorded]
    result["standalone_cases"] = 3
    print("Installed standalone CLI: 3/3", flush=True)

    result["failed_stage"] = "service_startup"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    logfile = work / "service.log"
    service = None
    token = None
    try:
        with logfile.open("wb") as stream:
            service = subprocess.Popen(command("sentinelgate.service", ["--workspace", workspace,
                "--workspace-login", "--port", port]), cwd=work, env=env,
                stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 40

            def get(path):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", path, headers={"X-SG-Connected-Token": token})
                    with conn.getresponse() as resp:
                        data = resp.read(1024 * 1024 + 1)
                        require(len(data) <= 1024 * 1024 and resp.status == 200, "Service response invalid")
                        return data, dict(resp.getheaders())
                finally:
                    conn.close()

            while time.monotonic() < deadline:
                require(service.poll() is None, "Installed service terminated")
                match = re.search(r"Local browser session token: ([A-Za-z0-9_-]{43})",
                                  logfile.read_text(encoding="utf-8", errors="replace"))
                if match:
                    token = match.group(1)
                    try:
                        health = json.loads(get("/health")[0])
                    except (OSError, http.client.HTTPException):
                        time.sleep(.2)
                        continue
                    require(health["mode"] == "offline" and health["execution_enabled"] is False,
                            "Execution boundary unavailable")
                    break
                time.sleep(.2)
            else:
                raise RuntimeError("Installed service startup timed out")
            require(json.loads(get("/ready")[0])["audit_persistence"] == "AVAILABLE", "Audit unavailable")
            html, headers = get("/")
            require(b'id="report-filter"' in html and b'id="timeline"' in html
                    and "sha256-" in {k.lower(): v for k, v in headers.items()}["content-security-policy"],
                    "Installed workbench assets or CSP missing")
            result["failed_stage"] = "assessment_session"
            run = uuid.uuid4().hex
            options = ["--profile", profile, "--run-id", run, "--port", port]
            require(json.loads(cli("assessment-session", "start", *options, token=token))["status"] == "SESSION_READY",
                    "Session creation failed")
            for method, path in responses.items():
                assessment = json.loads(cli("assessment-session", "submit", *options, "--response", path, token=token))
                require(assessment["status"] == "ASSESSMENT_REVIEWED" and assessment["locally_reproduced"] is True
                        and assessment["execution_authorized"] is False and assessment["observed_http_response"] is False,
                        "Assessment verification failed")
                for key in ("decision", "rule_code", "policy_digest"):
                    require(assessment["decision_result"][key] == reference[method][key], "Installed decision drift")
                if method.startswith("recorded-"):
                    require(assessment["decision_result"]["proposal_digest"] ==
                            "8f2a00350aa1e0925b21690152b28de021bd8a23e6759aff8bf88947dd8a26c5",
                            "Historical canonical digest mismatch")
                write_json(output / (method.lower() + "-assessment.json"), assessment)
            require(json.loads(cli("assessment-session", "close", *options, token=token))["status"] == "RUN_CLOSED",
                    "Session close failed")
            result["failed_stage"] = "report"
            report = json.loads(cli("assessment-session", "report", *options, token=token))["report"]
            overview = report["assessment_overview"]
            require(report["closed"] is True and report["http_observed"] == 0
                    and report["decision_counts"] == {"ALLOW": 1 + len(recorded), "DENY": 1}
                    and overview["outcomes"] == {"ALLOW": 1 + len(recorded), "DENY": 1}
                    and overview["row_count"] == 2 + len(recorded), "Report counts mismatch")
            require(all(row["proposal_metadata"]["action_type"] == "RECON" for row in overview["rows"]),
                    "Missing proposal metadata")
            write_json(output / "journal-report.json", report)
            result["failed_stage"] = "html_export"
            exported = output / "assessment.html"
            cli("assessment-report", "--audit-root", workspace / "audit", "--run-id", run,
                "--format", "html", "--out", exported, standalone=True)
            contents = exported.read_text(encoding="utf-8")
            require("SYNTAX_REJECTED" in contents and "APPROVED" in contents and "<script" not in contents
                    and "provider-test.invalid" not in contents and token not in contents, "Unsafe or incomplete export")
            cli("assessment-report", "--audit-root", workspace / "audit", "--run-id", run,
                "--format", "html", "--out", exported, standalone=True, expected=2)
            result.update(public_assessments=2 + len(recorded), closed_run=True, persisted_report=True,
                          html_export=True, installed_workbench_http_and_csp=True,
                          network_observations=0)
            result["failed_stage"] = "service_cleanup"
            print("Installed authenticated session, reviewed decisions, and HTML export: PASSED", flush=True)
    finally:
        primary = sys.exc_info()[0]
        if service is not None:
            try:
                if service.poll() is None:
                    service.terminate()
                try:
                    service.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait(timeout=10)
            except BaseException as exc:
                result["cleanup_errors"].append(type(exc).__name__)
                if primary is None:
                    raise
        # The private startup log stays in the disposable installation.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--recorded-response", type=Path, action="append", default=[])
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--source", type=Path,
                        help="Create a new allowlisted source ZIP before inspection")
    parser.add_argument("--out", type=Path,
                        help="Write an artifact inventory instead of smoke-testing a wheel")
    parser.add_argument("--wheel-sha256",
                        help="Require this exact wheel digest before and after installation")
    parser.add_argument("--build-release", action="store_true",
                        help="Build a frozen source ZIP, sdist, and wheel from one source tree")
    args = parser.parse_args()
    if args.build_release:
        if args.out is not None or args.source or args.recorded_response:
            parser.error("--build-release does not accept --out, --source, or recorded responses")
        if args.output is None:
            parser.error("--build-release requires an output directory")
        try:
            frozen_build(args.artifact, args.output, args.expected_version)
        except BaseException:
            raise SystemExit(1) from None
        return
    if args.out is not None:
        if args.output is not None:
            parser.error("Output directory is not valid for inventory mode")
        if args.recorded_response:
            parser.error("--recorded-response is not valid for inventory mode")
        if args.source:
            source_zip(args.source, args.artifact, args.expected_version)
        rows = inventory(args.artifact, args.expected_version)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(rows, output, indent=2)
        return
    if args.output is None:
        parser.error("Smoke mode requires an output directory")
    if args.source:
        parser.error("--source is only valid with --out")
    try:
        exercise(args.artifact, args.output, args.recorded_response,
                 expected_version=args.expected_version,
                 expected_wheel_sha256=args.wheel_sha256)
    except BaseException:
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
