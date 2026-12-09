import ipaddress
from typing import Any, Dict, Iterable, Optional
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
