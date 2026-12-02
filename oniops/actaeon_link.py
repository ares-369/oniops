"""Link to Actaeon (the defender side) over its MCP endpoint, for purple-team runs.

Actaeon is reached with the address and token from Actaeon's Settings > Connect a tool. OniOps uses four
tools there: ``register_authorised_test`` (before each test, so Actaeon knows it is an authorised test),
``detection_check`` (after the tests: how far each got: case, alert, source, missed), ``draft_detection``
(a draft Sigma rule for a missed technique) and ``convert_rule`` (the rule as a query, with a backtest).
"""

from __future__ import annotations

import json
from typing import Any

import requests

from .mcp_client import LiveMCPClient
from .siem import SIEMError, SIEMSettings

REQUIRED_TOOLS = ("detection_check",)
PURPLE_TOOLS = ("register_authorised_test", "detection_check", "draft_detection", "convert_rule")


class ActaeonLink:
    def __init__(self, settings: SIEMSettings) -> None:
        if not settings.url:
            raise SIEMError("actaeon: set the Actaeon address (from Actaeon's Settings > Connect a tool)")
        key = settings.api_key()
        if not key:
            raise SIEMError(f"actaeon: the token is not set ({settings.api_key_env})")
        url = settings.url.rstrip("/")
        self.endpoint = url if url.endswith("/mcp") else url + "/mcp"
        self.client = LiveMCPClient(self.endpoint, headers={"Authorization": f"Bearer {key}"},
                                    timeout=max(settings.timeout, 300))  # drafting a rule runs a model
        self._ready = False

    def _init(self) -> None:
        if not self._ready:
            try:
                self.client.initialize()
            except (requests.RequestException, RuntimeError) as exc:
                raise SIEMError(f"actaeon: cannot connect to {self.endpoint}: {_short(exc)}") from exc
            self._ready = True

    def tools(self) -> list[str]:
        self._init()
        try:
            return sorted(t.get("name", "") for t in self.client.list_tools())
        except (requests.RequestException, RuntimeError) as exc:
            raise SIEMError(f"actaeon: {_short(exc)}") from exc

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        self._init()
        try:
            res = self.client.call("tools/call", {"name": name, "arguments": arguments})
        except (requests.RequestException, RuntimeError) as exc:
            raise SIEMError(f"actaeon {name}: {_short(exc)}") from exc
        text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
        if res.get("isError"):
            raise SIEMError(f"actaeon {name}: {text[:400]}")
        if isinstance(res.get("structuredContent"), dict):
            return res["structuredContent"]
        try:
            return json.loads(text)
        except ValueError:
            return text

    def test(self) -> dict[str, Any]:
        have = self.tools()
        missing = [t for t in REQUIRED_TOOLS if t not in have]
        if missing:
            raise SIEMError("actaeon: this Actaeon has no purple-team tools (needs Actaeon 0.7 or newer)")
        return {"ok": True, "type": "actaeon", "endpoint": self.endpoint,
                "tools": [t for t in PURPLE_TOOLS if t in have],
                "can_register_tests": "register_authorised_test" in have,
                "can_draft": "draft_detection" in have}


def _short(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:200]}"
