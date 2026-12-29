"""Consolidated execution tools (proxy bridge, script sandbox, registry, runner)."""

# --- Merged from execution/proxy_bridge.py ---
import ipaddress
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from contracts.schemas import TargetProfile


class ProxyBridge:
    """Scope-checking bridge for replay, proxy and daemon/MCP actions."""

    def __init__(
        self,
        profile: TargetProfile,
        *,
        client: Optional[Any] = None,
        proxy_client: Optional[Any] = None,
    ) -> None:
        if not isinstance(profile, TargetProfile) or not profile.authorized:
            raise ValueError("Proxy bridge requires an authorized target profile")
        self.profile = profile
        self.client = client or proxy_client

    def validate_target(self, target: str) -> str:
        if type(target) is not str or not target.strip():
            raise ValueError("Proxy target is required")
        target = target.strip()
        if "://" in target:
            parsed = urlsplit(target)
            host = parsed.hostname
            if not self.profile.is_url_allowed(target):
                raise ValueError("Proxy target is outside the authorized origin")
        else:
            host = target.split("/", 1)[0].strip("[]")
            if not host:
                raise ValueError("Invalid proxy target")
        if not host:
            raise ValueError("Invalid proxy host")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if not self.profile.is_host_allowed(host):
                raise ValueError("Proxy target host is outside scope")
        else:
            if self.profile.allowed_ip_cidrs:
                if not any(address in ipaddress.ip_network(cidr, strict=False)
                           for cidr in self.profile.allowed_ip_cidrs):
                    raise ValueError("Proxy target IP is outside scope")
            elif address.is_private or address.is_loopback or address.is_link_local:
                raise ValueError("Proxy target IP is outside public scope")
        return target

    def inspect(self, target: str, **kwargs: Any) -> Dict[str, Any]:
        target = self.validate_target(target)
        if self.client is not None and hasattr(self.client, "inspect"):
            return dict(self.client.inspect(target, **kwargs))
        return {"target": target, "operation": "inspect", "traffic": []}

    def replay(self, target: str, request: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        target = self.validate_target(target)
        if type(request) is not dict:
            raise ValueError("Proxy replay request must be an object")
        request_url = request.get("url") or request.get("target_url")
        if request_url:
            self.validate_target(request_url)
        if self.client is not None:
            for method_name in ("replay", "send", "replay_request"):
                method = getattr(self.client, method_name, None)
                if callable(method):
                    return dict(method(target, request, **kwargs))
        return {"target": target, "operation": "replay", "request": dict(request)}

    replay_request = replay

    def invoke(self, target: str, action: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        target = self.validate_target(target)
        if type(action) is not dict:
            raise ValueError("Daemon/MCP action must be an object")
        if self.client is not None:
            for method_name in ("invoke", "call", "invoke_daemon", "invoke_mcp"):
                method = getattr(self.client, method_name, None)
                if callable(method):
                    return dict(method(target, action, **kwargs))
        return {"target": target, "operation": "invoke", "action": dict(action)}

    invoke_daemon = invoke
    invoke_mcp = invoke
    execute = replay


InterceptingProxyBridge = ProxyBridge

# --- Merged from execution/script_sandbox.py ---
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

# --- Merged from execution/tool_registry.py ---
import json
import os
from typing import Dict, List, Optional

from contracts.schemas import ToolManifest


_DEFAULT_HTTP_MANIFEST = ToolManifest(
    name="http_request",
    manifest_id="http_request",
    kind="proxy",
    read_only=True,
    argument_schema={
        "type": "object",
        "required": ["target_url", "method"],
        "properties": {
            "target_url": {"type": "string", "maxLength": 2048},
            "method": {"type": "string", "enum": ["GET", "HEAD"]},
        },
    },
)
_MANIFEST_FIELDS = {
    "name", "tool_id", "executable", "binary", "manifest_id", "kind", "type",
    "tool_type", "command", "container_image", "image", "argument_schema",
    "arguments_schema", "schema", "timeout_seconds", "timeout", "output_format",
    "output", "allowed_targets", "targets", "environment", "workdir",
    "network_mode", "read_only", "script", "script_language", "language",
}


class ToolRegistry:
    """Store validated manifests; registering a schema never grants execution."""

    def __init__(self, *, include_defaults: bool = True) -> None:
        self._manifests: Dict[str, ToolManifest] = {}
        if include_defaults:
            self.register(_DEFAULT_HTTP_MANIFEST)

    @property
    def manifests(self) -> Dict[str, ToolManifest]:
        return dict(self._manifests)

    def get(self, name: str) -> Optional[ToolManifest]:
        return self._manifests.get(name)

    def register(self, manifest: ToolManifest) -> ToolManifest:
        if not isinstance(manifest, ToolManifest):
            raise TypeError("Expected a validated ToolManifest")
        self._validate_argument_schema(manifest.argument_schema)
        if manifest.name in self._manifests:
            raise ValueError("A tool manifest with this name is already registered")
        if any(item.manifest_id == manifest.manifest_id for item in self._manifests.values()):
            raise ValueError("A tool manifest with this ID is already registered")
        self._manifests[manifest.name] = manifest
        return manifest

    @classmethod
    def _validate_argument_schema(cls, schema: Dict[str, object]) -> None:
        if type(schema) is not dict:
            raise ValueError("Tool argument schema must be a JSON object")
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if schema.get("type", "object") != "object":
            raise ValueError("Tool argument schema type must be object")
        if type(properties) is not dict or type(required) is not list:
            raise ValueError("Invalid tool argument schema")
        if any(type(name) is not str or not name for name in properties):
            raise ValueError("Invalid tool argument name")
        if any(type(name) is not str or name not in properties for name in required):
            raise ValueError("Required tool arguments must be declared properties")
        for name, spec in properties.items():
            if type(spec) is not dict:
                raise ValueError("Tool argument definitions must be objects")
            value_type = spec.get("type")
            if value_type not in {
                "string", "integer", "number", "boolean", "array", "object"
            }:
                raise ValueError("Unsupported tool argument type: " + name)
            enum = spec.get("enum")
            if enum is not None and (type(enum) is not list or not enum):
                raise ValueError("Tool argument enum must be a non-empty array")

    def load_directory(self, path: str) -> List[ToolManifest]:
        if type(path) is not str or not path:
            raise ValueError("Manifest directory path must be a non-empty string")
        if not os.path.isdir(path):
            raise FileNotFoundError(path)

        loaded = []
        for filename in sorted(os.listdir(path)):
            if not filename.lower().endswith(".json"):
                continue
            filepath = os.path.join(path, filename)
            if os.path.islink(filepath) or not os.path.isfile(filepath):
                continue
            try:
                with open(filepath, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                if type(data) is not dict:
                    raise ValueError("Manifest JSON must contain an object")
                if set(data) - _MANIFEST_FIELDS:
                    raise ValueError("Manifest contains unsupported fields")
                if "read_only" in data and type(data["read_only"]) is not bool:
                    raise ValueError("Manifest read_only must be a boolean")
                command = data.get("command", [])
                if type(command) not in (list, tuple) or any(
                    type(item) is not str for item in command
                ):
                    raise ValueError("Manifest command must be a list of strings")
                manifest = ToolManifest.from_dict(data)
                self.register(manifest)
            except (json.JSONDecodeError, UnicodeError) as exc:
                raise ValueError("Invalid manifest JSON: " + filename) from exc
            loaded.append(manifest)
        return loaded

    def render_prompt_catalog(self) -> str:
        lines = []
        for name in sorted(self._manifests):
            manifest = self._manifests[name]
            schema = json.dumps(
                manifest.argument_schema, ensure_ascii=True, separators=(",", ":")
            )
            mode = "read-only" if manifest.read_only else "approval-required"
            lines.append(f"- {name} ({mode}): {schema}")
        return "\n".join(lines)

# --- Merged from execution/tool_runner.py ---
import json
import os
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

from contracts.schemas import TargetProfile, ToolManifest


@dataclass
class ToolExecutionResult:
    stdout: str
    stderr: str = ""
    exit_code: int = 0
    parsed_output: Any = None
    duration_seconds: float = 0.0

    @property
    def success(self) -> bool:
        return self.exit_code == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "parsed_output": self.parsed_output,
            "duration_seconds": self.duration_seconds,
            "success": self.success,
        }


class ToolRunner:
    def __init__(
        self,
        profile: Optional[TargetProfile] = None,
        *,
        registry: Optional[Any] = None,
        subprocess_runner=None,
        container_runner=None,
    ) -> None:
        self.profile = profile
        self.registry = registry
        self.subprocess_runner = subprocess_runner or subprocess.run
        self.container_runner = container_runner

    def _validate_target(self, target: str) -> None:
        if not self.profile:
            raise ValueError("Tool execution requires an active target profile")
        host = target
        if "://" in target:
            host = urlsplit(target).hostname or ""
        elif "/" in target:
            host = target.split("/", 1)[0]
        if not host:
            raise ValueError("Invalid tool target")
        import ipaddress
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if not self.profile.is_host_allowed(host):
                raise ValueError("Tool target host is outside scope")
            return
        if self.profile.allowed_ip_cidrs:
            if not any(address in ipaddress.ip_network(cidr, strict=False)
                       for cidr in self.profile.allowed_ip_cidrs):
                raise ValueError("Tool target IP is outside scope")
        elif address.is_private or address.is_loopback or address.is_link_local:
            raise ValueError("Tool target IP is outside public scope")

    def _validate_arguments(self, manifest: ToolManifest, arguments: Dict[str, Any]) -> None:
        if type(arguments) is not dict:
            raise ValueError("Tool arguments must be a JSON object")
        schema = manifest.argument_schema
        properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
        if not isinstance(properties, dict):
            raise ValueError("Invalid tool argument properties")
        required = schema.get("required", []) if isinstance(schema, dict) else []
        if not isinstance(required, list) or any(type(item) is not str for item in required):
            raise ValueError("Invalid required argument schema")
        unknown = set(arguments) - set(properties)
        if unknown:
            raise ValueError("Unknown tool argument: " + sorted(unknown)[0])
        missing = set(required) - set(arguments)
        if missing:
            raise ValueError("Missing required tool argument: " + sorted(missing)[0])
        for name, value in arguments.items():
            spec = properties.get(name)
            if not isinstance(spec, dict):
                continue
            expected = spec.get("type")
            valid = (
                (expected == "string" and type(value) is str)
                or (expected == "integer" and type(value) is int)
                or (expected == "number" and type(value) in (int, float) and not isinstance(value, bool))
                or (expected == "boolean" and type(value) is bool)
                or (expected == "array" and type(value) is list)
                or (expected == "object" and type(value) is dict)
            )
            if expected and not valid:
                raise ValueError("Invalid type for tool argument: " + name)
            if "enum" in spec and value not in spec["enum"]:
                raise ValueError("Tool argument is not allowed: " + name)
            if type(value) is str:
                if "pattern" in spec:
                    import re
                    if re.fullmatch(spec["pattern"], value) is None:
                        raise ValueError("Tool argument does not match schema: " + name)
                if len(value) > spec.get("maxLength", 4096):
                    raise ValueError("Tool argument exceeds maximum length: " + name)

    def _build_command(self, manifest: ToolManifest, arguments: Dict[str, Any]) -> list:
        base = list(manifest.command)
        if not base:
            if manifest.executable:
                base = [manifest.executable]
            elif manifest.kind == "container" and manifest.container_image:
                base = ["docker", "run", "--rm", "--read-only", "--network", "none",
                        "--cap-drop", "ALL", manifest.container_image]
            else:
                raise ValueError("Tool manifest has no executable or container image")
        properties = manifest.argument_schema.get("properties", {}) if manifest.argument_schema else {}
        command = list(base)
        for name, value in arguments.items():
            spec = properties.get(name, {}) if isinstance(properties, dict) else {}
            flag = spec.get("flag") or spec.get("argument")
            if flag:
                command.append(str(flag))
                if type(value) is not bool:
                    command.append(str(value))
                elif value:
                    pass
                else:
                    continue
            elif spec.get("positional"):
                command.append(str(value))
            else:
                if type(value) is not bool or value:
                    command.append(str(name))
                    if type(value) is not bool:
                        command.append(str(value))
        return command

    def _parse_output(self, manifest: ToolManifest, stdout: str) -> Any:
        if manifest.output_format == "json":
            try:
                return json.loads(stdout)
            except json.JSONDecodeError as exc:
                raise ValueError("Tool returned invalid JSON") from exc
        if manifest.output_format == "xml":
            try:
                return ET.fromstring(stdout)
            except ET.ParseError as exc:
                raise ValueError("Tool returned invalid XML") from exc
        return stdout

    def run(
        self,
        manifest: ToolManifest,
        arguments: Optional[Dict[str, Any]] = None,
        targets: Optional[Iterable[str]] = None,
        *,
        authority: Optional[Any] = None,
    ) -> ToolExecutionResult:
        if not isinstance(manifest, ToolManifest):
            raise ValueError("Validated ToolManifest required")
        args = arguments or {}
        self._validate_arguments(manifest, args)
        selected_targets = tuple(targets or manifest.allowed_targets)
        if not selected_targets and manifest.allowed_targets:
            selected_targets = manifest.allowed_targets
        for target in selected_targets:
            self._validate_target(target)

        command = self._build_command(manifest, args)
        started = time.monotonic()
        if manifest.kind == "container" and callable(self.container_runner):
            completed = self.container_runner(
                command,
                timeout=manifest.timeout_seconds,
                environment=manifest.environment,
            )
        else:
            completed = self.subprocess_runner(
            command,
            capture_output=True,
            text=True,
            timeout=manifest.timeout_seconds,
            check=False,
            env={**os.environ, **manifest.environment},
            )
        stdout = str(completed.get("stdout", "") if isinstance(completed, dict)
                     else getattr(completed, "stdout", "") or "")
        stderr = str(completed.get("stderr", "") if isinstance(completed, dict)
                     else getattr(completed, "stderr", "") or "")
        exit_code = int(completed.get("returncode", completed.get("exit_code", 0))
                       if isinstance(completed, dict)
                       else getattr(completed, "returncode", getattr(completed, "exit_code", 0)))
        parsed = self._parse_output(manifest, stdout) if stdout else None
        return ToolExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            parsed_output=parsed,
            duration_seconds=time.monotonic() - started,
        )

    execute = run
    run_tool = run
    execute_tool = run


CLIRunner = ToolRunner
ContainerRunner = ToolRunner
