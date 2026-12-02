"""Live MCP (Model Context Protocol) JSON-RPC 2.0 client & auditor.

Connects to an authorized MCP streamable-HTTP endpoint, runs the MCP handshake
(`initialize` + `notifications/initialized`, session id and protocol-version
headers), lists `tools/list` and `resources/list`, and passes the tools to
`audit_mcp_tools` and `diff_mcp_manifests` for poisoning and rug-pull drift
checks. The endpoint host is checked against the OniOps scope before every
request when a Scope is supplied (the CLI always supplies one).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import requests

from . import __version__
from .mcp_sec import audit_mcp_tools, diff_mcp_manifests
from .scope import Scope

_MAX_BODY = 5_000_000


def _parse_sse(text: str, req_id: int | None) -> dict[str, Any] | None:
    """Return the JSON-RPC message for ``req_id`` from a text/event-stream body."""
    data_lines: list[str] = []
    messages: list[str] = []
    for line in text.splitlines() + [""]:
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif line.strip() == "" and data_lines:
            messages.append("\n".join(data_lines))
            data_lines = []
    for raw in messages:
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        if isinstance(msg, dict) and (req_id is None or msg.get("id") == req_id):
            return msg
    return None


class LiveMCPClient:
    """Minimal JSON-RPC 2.0 MCP client over streamable HTTP (requests only)."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: int = 15,
        scope: Scope | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.strip()
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(headers or {}),
        }
        self.timeout = timeout
        self.scope = scope
        self.session_id = ""
        self.protocol_version = ""
        self._req_id = 0

    def _check_scope(self) -> None:
        if self.scope is not None:
            host = (urlsplit(self.endpoint_url).hostname or "").strip()
            self.scope.resolve(host)

    def _post(self, payload: dict[str, Any]):
        self._check_scope()
        hdrs = dict(self.headers)
        if self.session_id:
            hdrs["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            hdrs["MCP-Protocol-Version"] = self.protocol_version
        resp = requests.post(self.endpoint_url, json=payload, headers=hdrs,
                             timeout=self.timeout, allow_redirects=False)
        sid = (getattr(resp, "headers", None) or {}).get("Mcp-Session-Id")
        if sid:
            self.session_id = str(sid)
        return resp

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        req_id = self._req_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        resp = self._post(payload)
        resp.raise_for_status()
        ctype = str((getattr(resp, "headers", None) or {}).get("Content-Type", "")).lower()
        if "text/event-stream" in ctype:
            data = _parse_sse(str(resp.text)[:_MAX_BODY], req_id)
            if data is None:
                raise RuntimeError(f"MCP server sent no response for {method} in its event stream")
        else:
            data = resp.json()
        if not isinstance(data, dict):
            return {"raw": data}
        if data.get("error"):
            raise RuntimeError(f"MCP RPC error ({method}): {json.dumps(data['error'])[:500]}")
        return data.get("result") if isinstance(data.get("result"), dict) else {"result": data.get("result")}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params:
            payload["params"] = params
        try:
            self._post(payload)
        except requests.RequestException:
            pass

    def initialize(self) -> dict[str, Any]:
        res = self.call(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "oniops-mcp-auditor", "version": __version__},
            },
        )
        self.protocol_version = str(res.get("protocolVersion") or "") if isinstance(res, dict) else ""
        self.notify("notifications/initialized")
        return res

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
        "protocol_version": client.protocol_version,
        "tool_count": len(tools),
        "resource_count": len(resources),
        "tools": tools,
        "resources": resources,
        "tool_audit": tool_audit,
        "drift": drift,
    }
