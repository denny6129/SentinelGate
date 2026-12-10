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
