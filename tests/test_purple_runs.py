"""Purple-team runs: state machine, verifiers (Actaeon, SIEM, none), schedules, recovery, API, CLI."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from oniops import purple_runs as pr
from oniops.scope import Scope, ScopeViolation
from oniops.siem import SIEMError, SIEMSettings


def _scope():
    return Scope(SimpleNamespace(scope=SimpleNamespace(allowed_cidrs=["10.0.0.0/24"], exclude=[],
                                                       allowed_domains=[], allow_private_only=False)))


class FakeLink:
    def __init__(self):
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        if name == "detection_check":
            return {"tests": [{"layer": "case" if i == 0 else "missed", "verdict": "authorised_test" if i == 0 else None,
                               "rules": ["5710: sshd non-existent user"] if i == 0 else [], "first_min": 0.1 if i == 0 else None,
                               "note": ""} for i, _ in enumerate(args["tests"])]}
        if name == "draft_detection":
            return {"id": "r1", "title": "Port scan", "status": "draft", "sigma": "title: x"}
        if name == "convert_rule":
            return {"converted": [{"connector": "wazuh", "matches": 3}]}
        return {"ok": True}


def _engine(tmp_path, verifier=None, settings=None, **kw):
    store = pr.PurpleStore(tmp_path / "p.sqlite")
    eng = pr.PurpleEngine(store, settings=lambda: settings or SIEMSettings(), scope=_scope(),
                          run_assessment=kw.pop("run_assessment", lambda t, p, ctl=None: {"ports_list": [22], "commands_run": [f"nmap -sV {t}"]}),
                          attack_source=lambda: "10.0.0.32", submit=None,
                          probe=kw.pop("probe", lambda t: {"status": "ok", "commands_run": ["ssh x@" + t]}), **kw)
    if verifier is not None:
        eng.verifier = lambda: verifier
    return eng


def _drive(eng, rid, steps=10):
    now = datetime.now(timezone.utc)
    for i in range(steps):
        eng.tick(now + timedelta(hours=i))
        if eng.store.run(rid)["status"] not in pr.ACTIVE:
            break
    return eng.store.run(rid)


def test_run_with_actaeon_registers_then_scores(tmp_path):
    v = pr.ActaeonVerifier.__new__(pr.ActaeonVerifier)
    v.link = FakeLink()
    eng = _engine(tmp_path, verifier=v)
    rid = eng.start("baseline", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    r = _drive(eng, rid)
    assert r["status"] == "done"
    names = [c[0] for c in v.link.calls]
    assert names.count("register_authorised_test") == 2 and names[-1] == "detection_check"
    reg = v.link.calls[0][1]
    assert reg["target"] == "10.0.0.186" and reg["source"]
    t0, t1 = r["tests"]
    assert t0["layer"] == "case" and t0["first_alert_min"] == 0.1 and t1["layer"] == "missed"
    assert t1["source"] == "10.0.0.32" and "T1046" in t1["techniques"]
    assert r["summary"]["detected"] == 1 and r["summary"]["scored"] == 2


def test_registration_failure_skips_test(tmp_path):
    class Bad(pr.Verifier):
        def register(self, test, planned_end):
            raise SIEMError("actaeon: token has the viewer role")
    eng = _engine(tmp_path, verifier=Bad())
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    r = _drive(eng, rid)
    assert r["tests"][0]["status"] == "skipped" and "could not record" in r["tests"][0]["note"]


def test_out_of_scope_is_refused(tmp_path):
    with pytest.raises(ScopeViolation):
        _engine(tmp_path).start("ssh-login", "192.168.9.9", created_by="t")
    with pytest.raises(ValueError):
        _engine(tmp_path).start("nope", "10.0.0.5", created_by="t")


def test_no_verifier_marks_unknown(tmp_path):
    eng = _engine(tmp_path)
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    r = _drive(eng, rid)
    assert r["tests"][0]["layer"] == "unknown" and "SIEM Connection" in r["tests"][0]["note"]


def test_siem_verifier_with_alert_file(tmp_path):
    now = datetime.now(timezone.utc)
    alerts = tmp_path / "a.ndjson"
    eng = _engine(tmp_path, settings=SIEMSettings.from_dict({"type": "file", "path": str(alerts)}))
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    eng.tick(now)                                        # runs the probe
    t = eng.store.run(rid)["tests"][0]
    alerts.write_text(json.dumps({"timestamp": t["started"], "rule": {"id": "5710", "description": "ssh",
                                  "mitre": {"id": ["T1110.001"]}}, "agent": {"ip": "10.0.0.186"}}) + "\n")
    r = eng.score(rid)
    assert r["tests"][0]["layer"] == "source" and r["verifier"] == "siem"


def test_gap_default_depends_on_verifier(tmp_path):
    eng = _engine(tmp_path, settings=SIEMSettings.from_dict({"type": "actaeon", "url": "http://a:8601", "api_key_env": "X"}))
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", grace_min=10)
    assert eng.store.run(rid)["gap_min"] == 35 and eng.store.run(rid)["verifier"] == "actaeon"


def test_schedule_creates_runs(tmp_path):
    eng = _engine(tmp_path)
    sid = eng.store.add_schedule("ssh-login", "10.0.0.186", 24, created_by="t")
    eng.tick(datetime.now(timezone.utc))
    assert not eng.store.runs()
    eng.tick(datetime.now(timezone.utc) + timedelta(hours=25))
    runs = eng.store.runs()
    assert len(runs) == 1 and runs[0]["schedule_id"] == sid
    assert eng.store.delete_schedule(sid)


def test_interrupted_test_is_recovered(tmp_path):
    jobs = []
    eng = _engine(tmp_path, job_alive=lambda jid: False)
    eng.submit = lambda kind, meta, fn: jobs.append(fn) or "job1"
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    eng.tick()
    assert eng.store.run(rid)["status"] == "running" and jobs        # job never ran: OniOps "restarted"
    eng.tick(datetime.now(timezone.utc) + timedelta(minutes=1))
    t = eng.store.run(rid)["tests"][0]
    assert t["status"].startswith("error: interrupted")


def test_draft_needs_actaeon_and_stores_result(tmp_path):
    eng = _engine(tmp_path)
    rid = eng.start("recon", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    tid = eng.store.run(rid)["tests"][0]["id"]
    with pytest.raises(ValueError, match="needs Actaeon"):
        eng.draft(tid)
    v = pr.ActaeonVerifier.__new__(pr.ActaeonVerifier)
    v.link = FakeLink()
    eng.verifier = lambda: v
    out = eng.draft(tid)
    assert out["rule"]["id"] == "r1" and out["backtest"]["converted"][0]["matches"] == 3
    assert eng.store.test(tid)["draft"]["rule"]["title"] == "Port scan"
    assert v.link.calls[0][1]["technique"] == "T1046"


def test_probe_reports_permission_denied(monkeypatch):
    class P:
        returncode = 255
        stderr = "oniops-purple-x@10.0.0.186: Permission denied (publickey,password)."
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: P())
    assert pr.probe_ssh_invalid_user("10.0.0.186")["status"] == "ok"
    P.stderr = "ssh: connect to host 10.0.0.186 port 22: Connection refused"
    assert pr.probe_ssh_invalid_user("10.0.0.186")["status"].startswith("error")


def test_purple_api(cfg_path, tmp_path, monkeypatch):
    import oniops.config as c
    c._CONFIG = None
    import webui
    db = tmp_path / "w.sqlite"
    monkeypatch.setattr(webui, "DB_PATH", db)
    webui.init_db()
    monkeypatch.setattr(webui, "terms_store", webui.TermsStore(db))
    monkeypatch.setattr(webui, "_PURPLE", None)
    monkeypatch.setattr(webui.terms_store, "has_accepted", lambda u: True)
    eng = webui._purple_engine()
    eng.probe = lambda t: {"status": "ok", "commands_run": []}
    eng.submit = None
    monkeypatch.setattr(webui, "scope", _scope())
    client = webui.app.test_client()
    packs = client.get("/api/purple/packs").get_json()
    assert {p["id"] for p in packs["packs"]} >= {"ssh-login", "recon", "web", "baseline"}
    assert client.post("/api/purple/runs", json={"pack": "ssh-login", "target": "8.8.8.8"}).status_code == 400
    r = client.post("/api/purple/runs", json={"pack": "ssh-login", "target": "10.0.0.186", "every_hours": 168}).get_json()
    rid = r["run_id"]
    assert r["schedule_id"]
    assert client.get(f"/api/purple/runs/{rid}").get_json()["target"] == "10.0.0.186"
    assert client.get("/api/purple/schedules").get_json()["schedules"][0]["every_hours"] == 168
    assert client.post(f"/api/purple/runs/{rid}/score").status_code == 200
    layer = client.get(f"/api/purple/runs/{rid}/navigator.json").get_json()
    assert layer["name"].startswith("OniOps purple run")


def test_purple_cli_packs(capsys):
    from oniops import cli
    assert cli.cli_main(["purple", "packs"]) == 0
    assert "ssh-login" in capsys.readouterr().out


def test_logged_counts_as_not_detected(tmp_path):
    v = pr.ActaeonVerifier.__new__(pr.ActaeonVerifier)

    class L(FakeLink):
        def call(self, name, args):
            if name == "detection_check":
                return {"tests": [{"layer": "logged", "rules": ["5710: ssh"], "note": "below rule.level:>=10"}]}
            return super().call(name, args)
    v.link = L()
    eng = _engine(tmp_path, verifier=v)
    rid = eng.start("ssh-login", "10.0.0.186", created_by="t", gap_min=0, grace_min=0)
    r = _drive(eng, rid)
    assert r["tests"][0]["layer"] == "logged" and r["summary"]["detected"] == 0 and r["summary"]["scored"] == 1
