"""Frontend-parity endpoints: plan launch + traffic replay from the UI."""
from __future__ import annotations


class _Resolved:
    def __init__(self, ip):
        self.ip = ip


class _FakeScope:
    cidrs = ["10.0.0.0/24"]

    def resolve(self, host):
        return _Resolved("10.0.0.5")


class _FakeRunner:
    def run(self, cmd, timeout=0):
        r = type("R", (), {})()
        r.out = "HTTP/1.1 200 OK\nhello"
        r.rc = 0
        r.ok = True
        return r


def test_plan_start_launches_job(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    monkeypatch.setattr(webui, "DB_PATH", tmp_path / "p.sqlite")
    webui.init_db()
    monkeypatch.setattr(webui, "run_plan",
                        lambda *a, **k: {"goal_status": "reported", "intents": []})
    client = webui.app.test_client()
    ok = client.post("/api/plan/start", json={"objective": "assess the API host"})
    assert ok.status_code == 200 and "job_id" in ok.get_json()
    bad = client.post("/api/plan/start", json={"objective": ""})
    assert bad.status_code == 400


def test_traffic_replay_endpoint(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    from oniops.traffic import TrafficStore
    db = tmp_path / "r.sqlite"
    monkeypatch.setattr(webui, "DB_PATH", db)
    webui.init_db()
    monkeypatch.setattr(webui, "scope", _FakeScope())
    monkeypatch.setattr(webui, "active_runner", lambda: _FakeRunner())

    rec = TrafficStore(str(db)).record_exchange(
        url="http://10.0.0.5/a", method="GET", target_ip="10.0.0.5",
        status=200, resp_body="x")
    client = webui.app.test_client()

    r = client.post("/api/traffic/replay", json={"capture_id": rec["evidence_id"]})
    assert r.status_code == 200
    assert "replay_evidence_id" in r.get_json()

    bad = client.post("/api/traffic/replay", json={"capture_id": 0})
    assert bad.status_code == 400
