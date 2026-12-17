"""Build an allowlisted source ZIP or inspect a release before reading any member."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import tarfile
import zipfile


FILES = {
    '': '.dockerignore Dockerfile MANIFEST.in README.md docker-compose.yml main.py pyproject.toml requirements-docker.lock requirements.txt',
    'contracts': '__init__.py schemas.py',
    'demos': '__init__.py defensive_acceptance.py demo_gate_reasoning.py release_artifacts.py release_smoke.py',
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
    'tests': '__init__.py test_distribution_artifacts.py test_full_pipeline.py test_gate_and_reasoning.py test_mediator_and_execution.py test_publication_recovery.py test_release_governance.py test_session_recovery.py test_standard_chain.py test_supervised_workspace.py test_universal_gate.py',
    'tests/schemas': 'sarif-schema-2.1.0.json',
}
SOURCE = {(Path(folder) / name).as_posix()
          for folder, names in FILES.items() for name in names.split()}
RUNTIME = {name for name in SOURCE if name == "main.py" or
           ("/" in name and not name.startswith(("tests/", "docs/", "demos/")))}
METADATA = {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"}
SDIST_INFO = {"PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt",
              "requires.txt", "top_level.txt"}


def source_zip(root, destination, version):
    root = Path(root).resolve(strict=True)
    paths = [(name, root / name) for name in sorted(SOURCE)]
    for _, path in paths:
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("Invalid source input")
    with zipfile.ZipFile(destination, "x", zipfile.ZIP_DEFLATED) as archive:
        for name, path in paths:
            archive.write(path, f"sentinelgate-{version}/{name}")


def inventory(path, version):
    path = Path(path)
    base = f"sentinelgate-{version}"
    wheel = path.suffix == ".whl"
    sdist = path.name.endswith(".tar.gz")
    if wheel:
        required = RUNTIME | {f"{base}.dist-info/{item}" for item in METADATA}
    else:
        entries = SOURCE.copy()
        if sdist:
            # Only backend-generated packaging metadata in this exact location.
            entries.update({"PKG-INFO", "setup.cfg"})
            entries.update("sentinelgate.egg-info/" + name for name in SDIST_INFO)
        required = {f"{base}/{item}" for item in entries}
    folders = {str(parent).replace(chr(92), "/") for name in required
               for parent in Path(name).parents if str(parent) != "."}
    with (tarfile.open(path, "r:gz") if sdist else zipfile.ZipFile(path)) as archive:
        members = {}
        for member in (archive.getmembers() if sdist else archive.infolist()):
            if sdist:
                name, directory = member.name, member.isdir()
                if not (directory or member.isfile()):
                    raise ValueError("Non-regular archive entry")
            else:
                name, directory = member.filename, member.is_dir()
                if stat.S_IFMT(member.external_attr >> 16) not in (0, stat.S_IFDIR if directory else stat.S_IFREG):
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--source", type=Path, help="Create a new source ZIP before inspection")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.source:
        source_zip(args.source, args.artifact, args.expected_version)
    rows = inventory(args.artifact, args.expected_version)
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(rows, output, indent=2)
