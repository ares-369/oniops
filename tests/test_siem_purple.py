"""SIEM connectors (Wazuh, Elastic, Splunk, Sentinel, file) and time/host-aware purple-team matching."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from oniops import siem
from oniops.purple_team import (
    evaluate_purple_coverage,
    export_navigator_layer,
    techniques_for_command,
)
from oniops.purple_team import (
    tests_from_history as history_tests,
)
from oniops.siem import SIEMError, SIEMSettings, get_connector, load_alert_file, normalise_alert

T0 = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)


class _Resp:
    def __init__(self, payload=None, text="", status=200):
        self._p, self.text, self.status_code = payload, text, status

    def json(self):
        if self._p is None:
            raise ValueError("no json")
        return self._p


WAZUH_DOC = {
    "timestamp": "2026-12-02T15:31:10.123+0530",
    "rule": {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user",
             "mitre": {"id": ["T1110.001", "T1021.004"], "tactic": ["Credential Access", "Lateral Movement"]}},
    "agent": {"id": "012", "name": "honeypot", "ip": "10.0.0.186"},
    "data": {"srcip": "10.0.0.191", "srcuser": "oniops-purple"},
    "id": "1764669670.123",
}


def test_normalise_wazuh_alert():
    a = normalise_alert(WAZUH_DOC, "wazuh")
    assert a["techniques"] == ["T1110.001", "T1021.004"]
    assert a["rule_id"] == "5710" and a["host"] == "honeypot" and a["host_ip"] == "10.0.0.186"
    assert a["src_ip"] == "10.0.0.191"
    assert a["timestamp"] == "2026-12-02T10:01:10Z"


def test_wazuh_connector_queries_only_window_days_and_pages(monkeypatch):
    calls = []

    def fake_request(method, url, **kw):
        calls.append((method, url, kw))
        body = kw["json"]
        start = body.get("search_after", [-1])[0] + 1
        hits = [{"_id": f"x{i}", "_source": WAZUH_DOC, "sort": [i]} for i in range(start, min(start + body["size"], 700))]
        return _Resp({"hits": {"hits": hits}})

    monkeypatch.setattr(siem.requests, "request", fake_request)
    monkeypatch.setenv("ONIOPS_SIEM_PASSWORD", "pw")
    s = SIEMSettings.from_dict({"type": "wazuh", "url": "https://10.0.0.200:9200/", "username": "ro",
                                "verify_tls": False, "max_alerts": 600})
    out = get_connector(s).fetch_alerts(T0 - timedelta(days=1), T0)
    assert len(out) == 600
    assert "wazuh-alerts-4.x-2026.12.01,wazuh-alerts-4.x-2026.12.02/_search" in calls[0][1]
    assert calls[0][2]["auth"] == ("ro", "pw") and calls[0][2]["verify"] is False
    assert calls[0][2]["json"]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"] == "2026-12-01T10:00:00Z"
    assert "pw" not in json.dumps(s.describe())


def test_connector_reports_circuit_breaker_cleanly(monkeypatch):
    err = {"error": {"type": "circuit_breaking_exception", "reason": "[parent] Data too large"}, "status": 429}
    monkeypatch.setattr(siem.requests, "request", lambda *a, **k: _Resp(err, status=429))
    with pytest.raises(SIEMError, match=r"HTTP 429 .*Data too large"):
        get_connector(SIEMSettings.from_dict({"type": "wazuh", "url": "https://w:9200"})).fetch_alerts(T0, T0)


def test_elastic_security_alert_fields(monkeypatch):
    doc = {"@timestamp": "2026-12-02T10:05:00Z", "kibana.alert.rule.name": "SSH brute force",
           "kibana.alert.rule.rule_id": "abc", "kibana.alert.rule.threat": [
               {"technique": [{"id": "T1110", "subtechnique": [{"id": "T1110.001"}]}]}],
           "host": {"name": "web01", "ip": ["10.1.1.5"]}, "source": {"ip": "10.1.1.9"}}
    monkeypatch.setattr(siem.requests, "request",
                        lambda *a, **k: _Resp({"hits": {"hits": [{"_id": "1", "_source": doc}]}}))
    out = get_connector(SIEMSettings.from_dict({"type": "elastic", "url": "https://es:9200"})).fetch_alerts(T0, T0)
    assert out[0]["techniques"] == ["T1110.001", "T1110"]
    assert out[0]["rule_name"] == "SSH brute force" and out[0]["host_ip"] == "10.1.1.5"


def test_splunk_export_parsing(monkeypatch):
    lines = "\n".join(json.dumps({"result": r}) for r in [
        {"_time": "2026-12-02T10:02:00.000+00:00", "search_name": "Brute Force", "annotations.mitre_attack": ["T1110"],
         "dest": "web01", "src": "10.1.1.9"},
        {"_time": "2026-12-02T10:03:00.000+00:00", "search_name": "No tech"}])
    seen = {}

    def fake(method, url, **kw):
        seen.update(url=url, data=kw["data"], headers=kw["headers"])
        return _Resp(text=lines)

    monkeypatch.setattr(siem.requests, "request", fake)
    monkeypatch.setenv("ONIOPS_SIEM_TOKEN", "tok")
    out = get_connector(SIEMSettings.from_dict({"type": "splunk", "url": "https://splunk:8089"})).fetch_alerts(T0, T0)
    assert seen["url"].endswith("/services/search/jobs/export")
    assert seen["data"]["search"].startswith("search index=notable")
    assert seen["headers"]["Authorization"] == "Bearer tok"
    assert out[0]["techniques"] == ["T1110"] and out[1]["techniques"] == []


def test_sentinel_table_parsing(monkeypatch):
    payload = {"tables": [{"columns": [{"name": "TimeGenerated"}, {"name": "AlertName"}, {"name": "Techniques"},
                                       {"name": "CompromisedEntity"}],
                           "rows": [["2026-12-02T10:04:00Z", "Password spray", '["T1110.003"]', "dc01"]]}]}
    monkeypatch.setattr(siem.requests, "request", lambda *a, **k: _Resp(payload))
    monkeypatch.setenv("ONIOPS_SIEM_TOKEN", "tok")
    out = get_connector(SIEMSettings.from_dict({"type": "sentinel", "workspace_id": "ws"})).fetch_alerts(T0, T0)
    assert out[0]["techniques"] == ["T1110.003"] and out[0]["host"] == "dc01"


def test_sentinel_needs_token(monkeypatch):
    monkeypatch.delenv("ONIOPS_SIEM_TOKEN", raising=False)
    with pytest.raises(SIEMError, match="bearer token"):
        get_connector(SIEMSettings.from_dict({"type": "sentinel", "workspace_id": "ws"})).fetch_alerts(T0, T0)


def test_file_connector_ndjson_csv_and_field_map(tmp_path):
    nd = tmp_path / "a.ndjson"
    nd.write_text(json.dumps({"_source": WAZUH_DOC}) + "\n")
    assert load_alert_file(nd)[0]["rule_id"] == "5710"
    c = tmp_path / "a.csv"
    c.write_text("when,attack,box\n2026-12-02T10:00:30Z,T1046,10.0.0.5\n")
    out = load_alert_file(c, {"time": "when", "techniques": "attack", "host": "box"})
    assert out[0]["techniques"] == ["T1046"] and out[0]["host"] == "10.0.0.5"


def test_unconfigured_siem():
    with pytest.raises(SIEMError, match="No SIEM configured"):
        get_connector(SIEMSettings.from_config(SimpleNamespace(integrations={})))


def test_matching_uses_time_window_host_and_parent_technique():
    alerts = [normalise_alert(WAZUH_DOC, "wazuh")]
    test = {"name": "ssh bad user", "technique": "T1110", "target": "10.0.0.186",
            "start": "2026-12-02T10:00:00Z", "end": "2026-12-02T10:01:00Z"}
    r = evaluate_purple_coverage([test], alerts)
    assert r["detected"] == 1 and r["results"][0]["rules_fired"] == ["5710"]
    assert r["results"][0]["first_alert_after_s"] == 70.0
    late = {**test, "start": "2026-12-02T08:00:00Z", "end": "2026-12-02T08:01:00Z"}
    assert evaluate_purple_coverage([late], alerts)["detected"] == 0
    other_host = {**test, "target": "10.0.0.150"}
    assert evaluate_purple_coverage([other_host], alerts)["detected"] == 0
    assert evaluate_purple_coverage([other_host], alerts, match_hosts=False)["detected"] == 1
    # legacy shape (no times, no hosts, 'rule' key) still works
    legacy = evaluate_purple_coverage([{"id": "t", "technique": "T1046"}], [{"technique": "T1046", "rule": "r1"}])
    assert legacy["detected"] == 1 and legacy["results"][0]["rules_fired"] == ["r1"]


def test_tool_technique_map():
    assert techniques_for_command("nmap -sV -F 10.0.0.5") == ["T1046"]
    assert techniques_for_command("nmap -p 445 --script=smb-security-mode 10.0.0.5") == ["T1046", "T1135"]
    assert techniques_for_command("ffuf -u http://x/FUZZ") == ["T1595.003"]
    assert techniques_for_command("searchsploit openssh") == []


def test_tests_from_history(tmp_path):
    db = tmp_path / "o.sqlite"
    with sqlite3.connect(db) as con:
        con.execute("CREATE TABLE assessments (id INTEGER PRIMARY KEY, timestamp TEXT, target_ip TEXT, target_name TEXT,"
                    " profile TEXT, severity TEXT, open_ports TEXT, finding_count INT, commands_run TEXT,"
                    " raw_output TEXT, ai_report TEXT)")
        con.execute("INSERT INTO assessments VALUES (1, ?, '10.0.0.186', 'hp', 'fast_recon', 'LOW', '', 0, ?, '', '')",
                    ("2026-12-02T10:20:00+00:00", json.dumps(["nmap -sV -F 10.0.0.186", "searchsploit x"])))
    tests = history_tests(db, T0, T0 + timedelta(hours=1))
    assert [t["technique"] for t in tests] == ["T1046"]
    assert tests[0]["target"] == "10.0.0.186" and tests[0]["start"].startswith("2026-12-02T10:00")
    layer = export_navigator_layer(evaluate_purple_coverage(tests, []))
    assert layer["techniques"][0]["techniqueID"] == "T1046" and layer["techniques"][0]["score"] == 0


def test_purple_report_cli_with_alert_file(tmp_path, capsys):
    from oniops import cli
    tests = tmp_path / "t.json"
    tests.write_text(json.dumps([{"name": "ssh", "technique": "T1110.001", "target": "10.0.0.186",
                                  "start": "2026-12-02T10:00:00Z", "end": "2026-12-02T10:01:00Z"}]))
    alerts = tmp_path / "a.ndjson"
    alerts.write_text(json.dumps(WAZUH_DOC) + "\n")
    rc = cli.cli_main(["purple-report", "--tests", str(tests), "--alerts", str(alerts),
                       "--since", "2026-12-02T09:00:00Z", "--until", "2026-12-02T11:00:00Z",
                       "--navigator", str(tmp_path / "l.json")])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["detected"] == 1
    assert json.loads((tmp_path / "l.json").read_text())["techniques"][0]["color"] == "#2e7d32"


def test_purple_api_endpoints(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    monkeypatch.setattr(webui, "DB_PATH", tmp_path / "w.sqlite")
    webui.init_db()
    monkeypatch.setattr(webui, "terms_store", webui.TermsStore(tmp_path / "w.sqlite"))
    monkeypatch.setattr(webui.cfg, "integrations", {"siem": {"type": "wazuh", "url": "https://w:9200"}})
    monkeypatch.setattr(siem.requests, "request",
                        lambda *a, **k: _Resp({"hits": {"hits": [{"_id": "1", "_source": WAZUH_DOC}]}}))
    client = webui.app.test_client()
    assert client.get("/api/purple/siem").get_json()["type"] == "wazuh"
    t = client.post("/api/purple/siem/test").get_json()
    assert t["ok"] is True and t["alerts_last_24h"] == 1
    r = client.post("/api/purple/run", json={"hours": 24, "tests": [
        {"name": "ssh", "technique": "T1110", "target": "10.0.0.186"}]}).get_json()
    assert r["detected"] == 1 and "<svg" in r["coverage_svg"]


def test_fetch_for_tests_filters_on_server(monkeypatch):
    from oniops.siem import fetch_for_tests
    bodies = []

    def fake(method, url, **kw):
        bodies.append(kw["json"])
        return _Resp({"hits": {"hits": []}})

    monkeypatch.setattr(siem.requests, "request", fake)
    conn = get_connector(SIEMSettings.from_dict({"type": "wazuh", "url": "https://w:9200"}))
    tests = [{"technique": "T1110.001", "target": "10.0.0.186",
              "start": "2026-12-02T10:00:00Z", "end": "2026-12-02T10:01:00Z"}]
    fetch_for_tests(conn, tests, T0 - timedelta(days=1), T0 + timedelta(days=1))
    q = json.dumps(bodies[0])
    assert '"prefix": {"rule.mitre.id": "T1110"}' in q
    assert '"terms": {"agent.ip": ["10.0.0.186"]}' in q
    rng = bodies[0]["query"]["bool"]["filter"][0]["range"]["timestamp"]
    assert rng["gte"] == "2026-12-02T09:58:00Z" and rng["lte"] == "2026-12-02T10:16:00Z"
    assert fetch_for_tests(conn, [], T0, T0) == []


def test_unfiltered_fetch_only_asks_for_alerts_with_a_technique(monkeypatch):
    bodies = []
    monkeypatch.setattr(siem.requests, "request",
                        lambda m, u, **kw: bodies.append(kw["json"]) or _Resp({"hits": {"hits": []}}))
    get_connector(SIEMSettings.from_dict({"type": "wazuh", "url": "https://w:9200"})).fetch_alerts(T0, T0)
    assert '"exists": {"field": "rule.mitre.id"}' in json.dumps(bodies[0])


def test_file_connector_post_filters(tmp_path):
    p = tmp_path / "a.ndjson"
    other = {**WAZUH_DOC, "agent": {"name": "x", "ip": "10.0.0.9"}}
    p.write_text(json.dumps(WAZUH_DOC) + "\n" + json.dumps(other) + "\n")
    conn = get_connector(SIEMSettings.from_dict({"type": "file", "path": str(p)}))
    got = conn.fetch_alerts(T0 - timedelta(hours=1), T0 + timedelta(hours=1), techniques=["T1110"], hosts=["10.0.0.186"])
    assert len(got) == 1 and got[0]["host_ip"] == "10.0.0.186"


def _capture(monkeypatch):
    seen = {}

    def fake(method, url, **kw):
        seen.update(kw)
        return _Resp({"hits": {"hits": []}})

    monkeypatch.setattr(siem.requests, "request", fake)
    return seen


def test_elastic_api_key_header(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setenv("ONIOPS_SIEM_API_KEY", "aWQ6a2V5")
    s = SIEMSettings.from_dict({"type": "elastic", "url": "https://es:9200"})
    get_connector(s).fetch_alerts(T0, T0)
    assert seen["headers"]["Authorization"] == "ApiKey aWQ6a2V5" and seen["auth"] is None
    d = s.describe()
    assert d["auth"] == "api_key" and d["credential_present"] is True and "aWQ6a2V5" not in json.dumps(d)


def test_custom_api_key_header(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setenv("MY_SIEM_KEY", "k1")
    s = SIEMSettings.from_dict({"type": "opensearch", "url": "https://os:9200", "auth": "api_key",
                                "api_key_env": "MY_SIEM_KEY", "api_key_header": "SEC", "api_key_prefix": ""})
    get_connector(s).fetch_alerts(T0, T0)
    assert seen["headers"]["SEC"] == "k1"


def test_wazuh_has_no_api_keys(monkeypatch):
    _capture(monkeypatch)
    monkeypatch.setenv("ONIOPS_SIEM_API_KEY", "x")
    with pytest.raises(SIEMError, match="no API keys"):
        get_connector(SIEMSettings.from_dict({"type": "wazuh", "url": "https://w:9200"})).fetch_alerts(T0, T0)


def test_client_certificate_auth(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    monkeypatch.delenv("ONIOPS_SIEM_API_KEY", raising=False)
    monkeypatch.delenv("ONIOPS_SIEM_TOKEN", raising=False)
    (tmp_path / "c.pem").write_text("x")
    s = SIEMSettings.from_dict({"type": "wazuh", "url": "https://w:9200", "cert_file": str(tmp_path / "c.pem"),
                                "key_file": str(tmp_path / "k.pem")})
    assert s.auth_method() == "cert" and s.describe()["credential_present"] is True
    get_connector(s).fetch_alerts(T0, T0)
    assert seen["cert"] == (str(tmp_path / "c.pem"), str(tmp_path / "k.pem")) and seen["auth"] is None


def test_sentinel_app_registration(monkeypatch):
    monkeypatch.delenv("ONIOPS_SIEM_API_KEY", raising=False)
    monkeypatch.delenv("ONIOPS_SIEM_TOKEN", raising=False)
    monkeypatch.setenv("ONIOPS_SIEM_CLIENT_SECRET", "sec")
    posts = []

    class TokResp:
        status_code = 200
        headers = {"Content-Type": "application/json"}

        def json(self):
            return {"access_token": "AT", "expires_in": 3600}

    monkeypatch.setattr(siem.requests, "post", lambda url, **kw: posts.append((url, kw["data"])) or TokResp())
    seen = {}
    monkeypatch.setattr(siem.requests, "request", lambda m, u, **kw: seen.update(kw) or _Resp({"tables": []}))
    conn = get_connector(SIEMSettings.from_dict({"type": "sentinel", "workspace_id": "ws", "tenant_id": "t1",
                                                 "client_id": "c1"}))
    conn.fetch_alerts(T0, T0)
    conn.fetch_alerts(T0, T0)
    assert len(posts) == 1 and "t1/oauth2/v2.0/token" in posts[0][0]
    assert posts[0][1]["scope"] == "https://api.loganalytics.io/.default"
    assert seen["headers"]["Authorization"] == "Bearer AT"


def test_invalid_auth_value():
    s = SIEMSettings.from_dict({"type": "elastic", "url": "https://es", "auth": "magic"})
    assert s.describe()["auth"].startswith("invalid")
    with pytest.raises(SIEMError, match="auth must be one of"):
        get_connector(s).fetch_alerts(T0, T0)
