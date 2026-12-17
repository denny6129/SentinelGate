"""Release inputs, candidate identity and sanitized failure receipts."""
import json
from pathlib import Path
from zipfile import ZipFile

import pytest

from demos import release_artifacts as artifacts, release_smoke as smoke


def test_source_allowlist(tmp_path):
    path = tmp_path / "source.zip"
    artifacts.source_zip(Path(__file__).parents[1], path, "0.1.0rc6")
    rows = artifacts.inventory(path, "0.1.0rc6")
    assert len(rows) == len(artifacts.SOURCE)
    assert all(len(row["sha256"]) == 64 for row in rows)
    assert {"Dockerfile", "docker-compose.yml", ".dockerignore", "tests/test_standard_chain.py",
            "tests/schemas/sarif-schema-2.1.0.json"} <= artifacts.SOURCE
    assert "COPY . ." not in (Path(__file__).parents[1] / "Dockerfile").read_text()


@pytest.mark.parametrize("extra", [
    ".env", ".env.local", ".git/config", ".vscode/settings.json", ".sentinelgate/data",
    "audit_logs/x", "dist/x", "build/x", "x.egg-info/a", "__pycache__/x",
    ".pytest_cache/x", "release-smoke-out/a", "a.log", "../x", "other.json",
])
def test_reject_before_read(tmp_path, monkeypatch, extra):
    path = tmp_path / "candidate.zip"
    with ZipFile(path, "x") as archive:
        archive.writestr("sentinelgate-1/docs/" + extra, b"")
    monkeypatch.setattr(ZipFile, "open", lambda *a, **k: pytest.fail("read before validation"))
    with pytest.raises(ValueError, match="Unexpected"):
        artifacts.inventory(path, "1")


@pytest.mark.parametrize("name,folder,version,expected", [
    ("other", "sentinelgate-1", "1", "1"), ("sentinelgate", "other-1", "1", "1"),
    ("sentinelgate", "sentinelgate-1", "1", "2"),
    ("sentinelgate", "sentinelgate-1", "1\\nVersion: 1", "1"),
])
def test_wheel_identity(tmp_path, name, folder, version, expected):
    wheel = tmp_path / "sentinelgate-1-py3-none-any.whl"
    with ZipFile(wheel, "x") as archive:
        archive.writestr(folder + ".dist-info/METADATA", f"Name: {name}\\nVersion: {version}\\n")
    with pytest.raises(RuntimeError):
        smoke.wheel_version(wheel, expected)


@pytest.mark.parametrize("receipt_failure", [True, False])
def test_interrupt_receipt(tmp_path, monkeypatch, capsys, receipt_failure):
    def interrupt(*args):
        raise KeyboardInterrupt("private fixture")
    monkeypatch.setattr(smoke, "wheel_version", interrupt)
    if receipt_failure:
        monkeypatch.setattr(smoke.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("private fixture")))
    output = tmp_path / "out"
    with pytest.raises(KeyboardInterrupt):
        smoke.exercise(tmp_path / "x", output, expected_version="1")
    raw = capsys.readouterr().err
    assert "private fixture" not in raw
    result = json.loads(raw)
    assert result["status"] == "INTERRUPTED" and result["failed_stage"] == "wheel_metadata"
    if receipt_failure:
        assert result["receipt_error"] == "OSError" and not list(output.iterdir())
    else:
        assert json.loads((output / "release-smoke.json").read_bytes()) == result
