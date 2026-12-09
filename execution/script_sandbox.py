import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

from contracts.schemas import GateDecision, TargetProfile


class ScriptSandbox:
    """Restricted, non-privileged runner for operator-approved validation scripts."""

    def __init__(
        self,
        profile: TargetProfile,
        *,
        subprocess_runner=None,
        docker_executable: Optional[str] = None,
    ) -> None:
        if not isinstance(profile, TargetProfile) or not profile.authorized:
            raise ValueError("Script sandbox requires an authorized target profile")
        self.profile = profile
        self.subprocess_runner = subprocess_runner or subprocess.run
        self.docker_executable = docker_executable

    def validate_targets(self, targets: Iterable[str]) -> tuple[str, ...]:
        validated = []
        for target in targets:
            if type(target) is not str or not target.strip():
                raise ValueError("Invalid script target")
            target = target.strip()
            host = urlsplit(target).hostname if "://" in target else target.split("/", 1)[0]
            if not host:
                raise ValueError("Invalid script target host")
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                if not self.profile.is_host_allowed(host):
                    raise ValueError("Script egress target is outside scope")
            else:
                if self.profile.allowed_ip_cidrs:
                    if not any(address in ipaddress.ip_network(cidr, strict=False)
                               for cidr in self.profile.allowed_ip_cidrs):
                        raise ValueError("Script egress IP is outside scope")
                elif address.is_private or address.is_loopback or address.is_link_local:
                    raise ValueError("Script egress IP is outside public scope")
            validated.append(target)
        return tuple(validated)

    def enforce_approval(self, gate_decision: Any) -> None:
        if isinstance(gate_decision, GateDecision):
            gate_decision = gate_decision.value
        if gate_decision != GateDecision.REQUIRE_APPROVAL.value:
            raise PermissionError("Script execution always requires supervisor approval")

    def _extract_targets(self, script: str) -> tuple[str, ...]:
        found = set()
        for match in re.findall(r"https?://[^\s\"'`<>)]+", script):
            parsed = urlsplit(match)
            if parsed.hostname:
                found.add(parsed.hostname)
        for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", script):
            found.add(match)
        return tuple(sorted(found))

    def run(
        self,
        script: str,
        *,
        language: str = "python",
        targets: Optional[Iterable[str]] = None,
        timeout_seconds: float = 10.0,
        gate_decision: Any = GateDecision.REQUIRE_APPROVAL,
        authority: Optional[Any] = None,
        cpu_limit: str = "1",
        memory_limit: str = "256m",
    ) -> Dict[str, Any]:
        self.enforce_approval(gate_decision)
        if type(script) is not str or not script.strip() or len(script) > 64 * 1024:
            raise ValueError("Script must be bounded, non-empty text")
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= 300:
            raise ValueError("Invalid script timeout")
        language = str(language or "python").strip().lower()
        allowed_languages = {"python", "python3", "bash", "sh", "go", "node", "javascript"}
        if language not in allowed_languages:
            raise ValueError("Unsupported script language")

        literal_targets = tuple(targets or ()) + self._extract_targets(script)
        if literal_targets:
            self.validate_targets(literal_targets)

        docker = self.docker_executable or shutil.which("docker")
        if docker:
            suffix = {
                "python": ".py", "python3": ".py", "bash": ".sh", "sh": ".sh",
                "go": ".go", "node": ".js", "javascript": ".js",
            }[language]
            command = [
                docker, "run", "--rm", "--read-only", "--network", "none",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--cpus", str(cpu_limit), "--memory", str(memory_limit),
            ]
        else:
            suffix = {
                "python": ".py", "python3": ".py", "bash": ".sh", "sh": ".sh",
                "go": ".go", "node": ".js", "javascript": ".js",
            }[language]
            command = None

        with tempfile.TemporaryDirectory(prefix="sentinelgate-script-") as temp_dir:
            os.chmod(temp_dir, 0o700)
            script_path = os.path.join(temp_dir, "payload" + suffix)
            with open(script_path, "x", encoding="utf-8") as stream:
                os.chmod(script_path, 0o400)
                stream.write(script)
            if command:
                image = {
                    "python": "python:3.12-slim", "python3": "python:3.12-slim",
                    "bash": "bash:5", "sh": "alpine:3.20",
                    "go": "golang:1.22", "node": "node:20-slim",
                    "javascript": "node:20-slim",
                }[language]
                command.extend(["-v", temp_dir + ":/sandbox:ro", image])
                entry = {
                    "python": ["python", "-I", "-S", "/sandbox/payload.py"],
                    "python3": ["python", "-I", "-S", "/sandbox/payload.py"],
                    "bash": ["bash", "/sandbox/payload.sh"],
                    "sh": ["sh", "/sandbox/payload.sh"],
                    "go": ["go", "run", "/sandbox/payload.go"],
                    "node": ["node", "/sandbox/payload.js"],
                    "javascript": ["node", "/sandbox/payload.js"],
                }[language]
                command.extend(entry)
            else:
                entry = {
                    "python": ["python", "-I", "-S", script_path],
                    "python3": ["python", "-I", "-S", script_path],
                    "bash": ["bash", script_path],
                    "sh": ["sh", script_path],
                    "go": ["go", "run", script_path],
                    "node": ["node", script_path],
                    "javascript": ["node", script_path],
                }[language]
                command = entry

            started = time.monotonic()
            completed = self.subprocess_runner(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
                env={"PATH": os.environ.get("PATH", ""), "HOME": temp_dir},
            )
            stdout = str(completed.get("stdout", "") if isinstance(completed, dict)
                         else getattr(completed, "stdout", "") or "")
            stderr = str(completed.get("stderr", "") if isinstance(completed, dict)
                         else getattr(completed, "stderr", "") or "")
            exit_code = int(completed.get("returncode", 0) if isinstance(completed, dict)
                           else getattr(completed, "returncode", 0))
            return {
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": exit_code,
                "success": exit_code == 0,
                "duration_seconds": time.monotonic() - started,
            }

    execute = run
