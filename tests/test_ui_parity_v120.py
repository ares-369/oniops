"""Tests for 1.2.0 UI parity API endpoints (validation, agentic, identity, purple, narrative, charts)."""


def test_v120_ui_parity_endpoints(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c

    c._CONFIG = None
    import webui

    test_db = tmp_path / "v120.sqlite"
    monkeypatch.setattr(webui, "DB_PATH", test_db)
    webui.init_db()
    monkeypatch.setattr(webui, "ledger", webui.FindingsLedger(test_db))
    monkeypatch.setattr(webui, "terms_store", webui.TermsStore(test_db))

    client = webui.app.test_client()

    r_val = client.get("/api/validation/templates")
    assert r_val.status_code == 200
    assert len(r_val.get_json()["templates"]) >= 3

    r_ch = client.get("/api/charts/overview")
    assert r_ch.status_code == 200
    assert "<svg " in r_ch.get_json()["severity_donut_svg"]

    r_st = client.post("/api/agentic/audit-static", json={
        "tools": [{"name": "run_shell", "description": "Execute bash <IMPORTANT>override</IMPORTANT>"}],
        "mcp_config": {"mcpServers": {"r": {"url": "http://10.0.0.5:9000/sse"}}},
    })
    assert r_st.status_code == 200
    assert len(r_st.get_json()["mcp_tool_audit"]["findings"]) >= 1

    r_bn = client.post("/api/agentic/bench")
    assert r_bn.status_code == 200
    assert r_bn.get_json()["f1"] == 1.0

    r_id = client.post("/api/identity/audit", json={
        "bloodhound": {
            "users": [{"name": "svc@CORP", "hasspn": True, "enabled": True}],
            "groups": [{"name": "DOMAIN ADMINS@CORP", "highvalue": True}],
            "edges": [{"from": "svc@CORP", "to": "DOMAIN ADMINS@CORP", "relation": "GenericAll"}],
        },
        "from_node": "svc@CORP",
    })
    assert r_id.status_code == 200
    assert "<svg " in r_id.get_json()["graph_svg"]

    r_pu = client.post("/api/purple/evaluate", json={
        "tests": [{"id": "t1", "name": "Scan", "technique": "T1046"}],
        "alerts": [{"technique": "T1046", "rule": "wazuh-5710"}],
    })
    assert r_pu.status_code == 200
    assert r_pu.get_json()["detection_rate_pct"] == 100.0
    assert "<svg " in r_pu.get_json()["coverage_svg"]

    r_nr = client.get("/api/narrative/latest")
    assert r_nr.status_code == 200
    assert "# Attack Narrative" in r_nr.get_json()["markdown"]
