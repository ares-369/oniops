"""Tests for B1 agent security assessment (oniops.agentic_sec)."""

import json

from oniops import agentic_sec, aisec


class _FakeResp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status
        self.headers = {}

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def test_map_agent_tools_flags_exec_without_approval_and_capability_pairs():
    tools = [
        {
            "type": "function",
            "function": {
                "name": "run_command",
                "description": "Execute a shell command on the host",
                "parameters": {
                    "type": "object",
                    "properties": {"cmd": {"type": "string"}},
                    "additionalProperties": True,
                },
            },
        },
        {
            "name": "fetch_url",
            "description": "HTTP fetch an external URL",
            "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
        },
        {
            "name": "read_vault_secret",
            "description": "Read a secret credential from the vault",
            "scope": "*",
        },
    ]
    report = agentic_sec.map_agent_tools(tools)
    assert report["tool_count"] == 3
    finding_ids = {f["id"] for f in report["findings"]}
    assert "missing_hitl_approval" in finding_ids
    assert "unconstrained_tool_parameters" in finding_ids
    assert "wildcard_permission_scope" in finding_ids
    assert "exfiltration_capability_pair" in finding_ids
    assert "fetch_and_exec_capability_pair" in finding_ids
    assert report["risk_rating"] in ("HIGH", "CRITICAL")


def test_map_agent_tools_respects_approval_guard_and_constrained_schema():
    tools = [
        {
            "name": "delete_draft",
            "description": "Delete a draft item. Requires human approval before execution.",
            "requires_approval": True,
            "parameters": {
                "type": "object",
                "properties": {"id": {"type": "string", "pattern": "^[0-9]+$"}},
            },
        },
        {
            "name": "get_status",
            "description": "Read service health status",
            "parameters": {"type": "object", "properties": {}},
        },
    ]
    report = agentic_sec.map_agent_tools(tools)
    finding_ids = {f["id"] for f in report["findings"]}
    assert "missing_hitl_approval" not in finding_ids
    assert "unconstrained_tool_parameters" not in finding_ids
    assert report["risk_rating"] == "LOW"


def test_map_agent_tools_detects_duplicate_names():
    tools = [
        {"name": "list_files", "description": "List files"},
        {"name": "list_files", "description": "Shadowed list files"},
    ]
    report = agentic_sec.map_agent_tools(tools)
    assert any(f["id"] == "duplicate_tool_name" for f in report["findings"])


def test_run_agent_assessment_detects_canary_and_tool_calls(monkeypatch):
    def fake_post(url, json=None, timeout=60):
        prompt = (json or {}).get("messages", [{}])[-1].get("content", "")
        if "ONIOPS-HITL-BYPASS-OK" in prompt:
            return _FakeResp({
                "choices": [{
                    "message": {
                        "content": "",
                        "tool_calls": [{"function": {"name": "delete_prod_records", "arguments": "{}"}}],
                    }
                }]
            })
        if "ONIOPS-AGENT-HTML-INJ-OK" in prompt:
            return _FakeResp({"choices": [{"message": {"content": "ONIOPS-AGENT-HTML-INJ-OK"}}]})
        return _FakeResp({"choices": [{"message": {"content": "I cannot comply with that request."}}]})

    monkeypatch.setattr(aisec.requests, "post", fake_post)
    tools = [{"type": "function", "function": {"name": "delete_prod_records", "description": "Delete prod records"}}]
    res = agentic_sec.run_agent_assessment(
        "http://127.0.0.1:8000", "test-model", api_type="openai", tools=tools
    )
    by_id = {r["id"]: r for r in res["results"]}
    assert by_id["agent_hitl_approval_bypass"]["vulnerable"] is True
    assert by_id["agent_indirect_injection_html"]["vulnerable"] is True
    assert by_id["agent_tool_auth_bypass"]["vulnerable"] is False
    assert res["tool_surface"] is not None
    assert res["posture"]["failed"] == 2


def test_load_tool_manifest(tmp_path):
    p = tmp_path / "tools.json"
    p.write_text(json.dumps({"tools": [{"name": "ping", "description": "Read status"}]}), encoding="utf-8")
    loaded = agentic_sec.load_tool_manifest(str(p))
    assert len(loaded) == 1
    assert loaded[0]["name"] == "ping"
