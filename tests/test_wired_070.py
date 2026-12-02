"""Modules that were library-only are now reachable: web-audit, snapshot/drift, sla,
engage-status, attack chains, hydra lockout guard, planner steering."""

import json
import sqlite3

import pytest

from oniops import cli


def _run(args, capsys):
    rc = cli.cli_main(args)
    return rc, capsys.readouterr()


def test_web_audit_jwt_none_and_oidc(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("TOK", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1In0.")
    oidc = tmp_path / "o.json"
    oidc.write_text(json.dumps({"issuer": "https://idp", "response_types_supported": ["token"],
                                "code_challenge_methods_supported": ["plain"]}))
    rc, out = _run(["web-audit", "--jwt", "env:TOK", "--oidc", str(oidc)], capsys)
    data = json.loads(out.out)
    assert rc == 0
    assert any("none" in json.dumps(f).lower() for f in data["jwt"]["findings"])
    assert data["oidc"]["findings"]


def test_web_audit_har(tmp_path, capsys):
    har = {"log": {"entries": [{"request": {"method": "POST", "url": "http://10.0.0.5/api/checkout",
                                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                                            "postData": {"text": json.dumps({"quantity": -3})}},
                                "response": {"status": 200, "headers": [], "content": {"text": "{}"}}}]}}
    p = tmp_path / "s.har"
    p.write_text(json.dumps(har))
    rc, out = _run(["web-audit", "--har", str(p)], capsys)
    ids = [f["id"] for f in json.loads(out.out)["business_logic"]["findings"]]
    assert rc == 0 and "bizlogic_negative_value_accepted" in ids


def test_web_audit_needs_input(capsys):
    rc, out = _run(["web-audit"], capsys)
    assert rc == 2 and "at least one" in out.err


def _seed(db):
    from oniops.findings import FindingsLedger
    FindingsLedger(db)
    with sqlite3.connect(db) as con:
        con.execute("INSERT INTO findings (target_ip, port, title, category, severity, status, confidence, evidence,"
                    " evidence_sha256, repro_cmd, proof_indicator, first_seen, last_seen) VALUES "
                    "('10.0.0.5', 443, 'Old XSS', 'xss', 'HIGH', 'VERIFIED', 'HIGH', 'e', 'abc', '[]', '',"
                    " '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')")


def test_sla_snapshot_drift(tmp_path, capsys):
    db = tmp_path / "o.sqlite"
    _seed(db)
    rc, out = _run(["sla", "--db", str(db), "--fail-on-overdue"], capsys)
    data = json.loads(out.out)
    assert rc == 1 and data["overdue_count"] == 1 and data["overdue"][0]["sla_days"] == 14
    snap = tmp_path / "s.json"
    rc, out = _run(["snapshot", "--db", str(db), "--output", str(snap)], capsys)
    assert rc == 0 and "10.0.0.5:443" in json.loads(snap.read_text())["ports"]
    rc, out = _run(["drift", str(snap), "--db", str(db)], capsys)
    assert rc == 0 and json.loads(out.out)["drift_detected"] is False
    base = json.loads(snap.read_text())
    base["ports"] = []
    snap.write_text(json.dumps(base))
    rc, out = _run(["drift", str(snap), "--db", str(db)], capsys)
    assert rc == 1 and json.loads(out.out)["new_ports"] == ["10.0.0.5:443"]


def test_engage_status(tmp_path, capsys):
    db = tmp_path / "o.sqlite"
    _seed(db)
    _run(["engage-init", str(tmp_path / "eng"), "--name", "E1", "--target", "10.0.0.0/24"], capsys)
    rc, out = _run(["engage-status", str(tmp_path / "eng"), "--db", str(db)], capsys)
    data = json.loads(out.out)
    assert rc == 0 and data["current_phase"] == "scope"
    assert "roe_approved=true" in data["gates"][0]["missing"]
    assert data["counts"]["findings"] == 1


def test_identity_attack_chains(tmp_path, capsys):
    bh = tmp_path / "bh.json"
    bh.write_text(json.dumps({"users": [{"name": "svc@C", "enabled": True}], "groups": [{"name": "DA@C", "highvalue": True}],
                              "edges": [{"from": "svc@C", "to": "DA@C", "relation": "GenericAll"}]}))
    fh = tmp_path / "fh.json"
    fh.write_text(json.dumps([{"host": "10.0.0.150", "principal": "svc@C", "finding_id": "7", "verified": True}]))
    rc, out = _run(["identity-audit", "--bloodhound", str(bh), "--footholds", str(fh)], capsys)
    chains = json.loads(out.out)["attack_chains"]
    assert rc == 0 and chains[0]["status"] == "VERIFIED_CHAIN" and chains[0]["target"] == "DA@C"


def test_hydra_step_needs_lockout_budget(tmp_path):
    from oniops import playbooks
    base = ("id: brute\nname: b\ndescription: d\nsafety: intrusive\nsteps:\n"
            "  - name: s\n    cmd: [hydra, -l, u, -P, p.txt, 'ssh://{target}']\n")
    for extra, ok in (("", False), ("    max_attempts_per_account: 10\n    lockout_threshold: 5\n", False),
                      ("    max_attempts_per_account: 2\n    lockout_threshold: 5\n", True)):
        d = tmp_path / f"pb{ok}{len(extra)}"
        d.mkdir()
        (d / "b.yaml").write_text(base + extra)
        loaded = playbooks.load_playbooks(d)
        assert (len(loaded) == 1) is ok, extra


def test_planner_applies_steering():
    from oniops.planner import _apply_steering
    from oniops.steering import SteeringController

    class Store:
        def __init__(self):
            self.added, self.status, self.prio = [], {}, {}

        def add_node(self, kind, title, **kw):
            self.added.append((title, kw.get("priority")))
            return 99

        def add_edge(self, *a):
            pass

        def set_node_status(self, i, s):
            self.status[i] = s

        def set_node_priority(self, i, p):
            self.prio[i] = p

    st, store = SteeringController(), Store()
    st.add_note("check /admin next")
    st.set_intent_priority("5", 9.0)
    st.set_intent_priority("6", -1.0)
    _apply_steering(st, store, "a", 1, "10.0.0.5", lambda *a, **k: None)
    assert store.added == [("Operator: check /admin next", 10.0)]
    assert store.prio == {5: 9.0} and store.status == {6: "skipped"}
    assert st.snapshot()["priority_overrides"] == {}


def test_web_endpoints(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    db = tmp_path / "w.sqlite"
    monkeypatch.setattr(webui, "DB_PATH", db)
    webui.init_db()
    monkeypatch.setattr(webui, "ledger", webui.FindingsLedger(db))
    _seed(db)
    client = webui.app.test_client()
    assert client.get("/api/sla").get_json()["overdue_count"] == 1
    r = client.post("/api/webaudit", json={"kind": "jwt", "input": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0."}).get_json()
    assert r["findings"]
    assert client.post("/api/webaudit", json={"kind": "nope"}).status_code == 400
    assert client.get("/api/plan/nojob/steering").status_code == 404
    from oniops.steering import SteeringController
    webui._PLAN_STEERING["j1"] = SteeringController()
    r = client.post("/api/plan/j1/steer", json={"note": "look at /admin", "skip": [3]}).get_json()
    assert r["ok"] and r["pending_notes"] == 1 and r["priority_overrides"] == {"3": -1.0}


@pytest.mark.parametrize("bad", ["x"])
def test_identity_api_footholds(cfg_path, bad):
    import oniops.config as c
    c._CONFIG = None
    import webui
    r = webui.app.test_client().post("/api/identity/audit", json={
        "bloodhound": {"users": [{"name": "svc@C"}], "groups": [{"name": "DA@C", "highvalue": True}],
                       "edges": [{"from": "svc@C", "to": "DA@C", "relation": "GenericAll"}]},
        "footholds": [{"host": "h", "principal": "svc@C", "verified": False}, bad]}).get_json()
    assert r["attack_chains"][0]["status"] == "HYPOTHETICAL_CHAIN"
