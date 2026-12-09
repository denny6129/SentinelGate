"""Declarative action schemas available to reasoning providers."""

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
