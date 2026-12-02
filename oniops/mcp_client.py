"""Live MCP (Model Context Protocol) JSON-RPC 2.0 client & auditor (Milestone 1.1.0).

Connects to an authorized MCP HTTP/streamable-HTTP endpoint (scope-gated when a
Scope is supplied), invokes `initialize`, `tools/list`, and `resources/list`,
and pipes discovered tools directly into `audit_mcp_tools` and `diff_mcp_manifests`
for live poisoning and rug-pull drift detection.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import requests

from .mcp_sec import audit_mcp_tools, diff_mcp_manifests
from .scope import Scope


class LiveMCPClient:
    """Minimal JSON-RPC 2.0 MCP client over HTTP (stdlib + requests only)."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: int = 15,
        scope: Scope | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.strip()
        self.headers = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}
        self.timeout = timeout
        self.scope = scope
        self._req_id = 0

    def _check_scope(self) -> None:
        if self.scope is not None:
            host = (urlsplit(self.endpoint_url).hostname or "").strip()
            self.scope.resolve(host)

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._check_scope()
        self._req_id += 1
        payload = {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params or {}}
        resp = requests.post(self.endpoint_url, json=payload, headers=self.headers, timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            return {"raw": data}
        if data.get("error"):
            raise RuntimeError(f"MCP RPC error ({method}): {json.dumps(data['error'])}")
        return data.get("result") if isinstance(data.get("result"), dict) else {"result": data.get("result")}

    def initialize(self) -> dict[str, Any]:
        return self.call(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "oniops-mcp-auditor", "version": "1.1.0"},
            },
        )

    def list_tools(self) -> list[dict[str, Any]]:
        res = self.call("tools/list")
        tools = res.get("tools") or []
        return [t for t in tools if isinstance(t, dict)]

    def list_resources(self) -> list[dict[str, Any]]:
        res = self.call("resources/list")
        resources = res.get("resources") or []
        return [r for r in resources if isinstance(r, dict)]


def audit_live_mcp_server(
    endpoint_url: str,
    *,
    headers: dict[str, str] | None = None,
    scope: Scope | None = None,
    baseline_tools: list[dict[str, Any]] | None = None,
    server_name: str = "live-mcp",
    timeout: int = 15,
) -> dict[str, Any]:
    """Connect to a live MCP server, enumerate tools/resources, audit poisoning, and check rug-pull drift."""
    client = LiveMCPClient(endpoint_url, headers=headers, timeout=timeout, scope=scope)
    init_info = client.initialize()
    tools = client.list_tools()
    try:
        resources = client.list_resources()
    except Exception:
        resources = []

    tool_audit = audit_mcp_tools(tools, server_name=server_name)
    drift = diff_mcp_manifests(baseline_tools, tools) if baseline_tools is not None else None
    return {
        "endpoint": endpoint_url,
        "server_info": init_info.get("serverInfo") if isinstance(init_info, dict) else {},
        "tool_count": len(tools),
        "resource_count": len(resources),
        "tools": tools,
        "resources": resources,
        "tool_audit": tool_audit,
        "drift": drift,
    }
