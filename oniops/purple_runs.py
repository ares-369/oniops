"""Purple-team runs: run authorised tests against an in-scope target, then ask the defender side what it saw.

A run is a pack of tests (see PACKS) against one target. It is stored as a small state machine in SQLite and
advanced by ``PurpleEngine.tick()`` (a background thread in the web server, or a loop in ``oniops purple run``):

1. before each test, the test window is registered with the verifier (Actaeon), so the defender side knows
   it is an authorised test;
2. the test runs (an OniOps assessment from the attack host, or a small probe from the OniOps host) and its
   exact start, end and source address are stored;
3. tests are spaced ``gap_min`` apart so their alerts cannot be confused;
4. ``grace_min`` after the last test, the run is scored: Actaeon's detection_check (case / alert / source /
   missed / unknown) or, with a SIEM connected directly, OniOps' own matching (source / missed).

Runs never go outside the configured scope and use only OniOps' non-destructive checks.
"""

from __future__ import annotations

import json
import secrets
import socket
import sqlite3
import subprocess  # nosec B404 - fixed argument list, no shell
import threading
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .purple_team import evaluate_purple_coverage, techniques_for_command
from .siem import SIEMError, SIEMSettings, fetch_for_tests, get_connector, parse_time

PACKS: dict[str, dict[str, Any]] = {
    "ssh-login": {
        "name": "SSH login as a non-existent user",
        "description": "One SSH login attempt with a made-up user name, from the OniOps host. Most SIEMs alert on "
                       "this (Wazuh rule 5710). Needs no attack host; the target must run SSH.",
        "tests": [{"kind": "probe", "profile": "ssh_invalid_user", "techniques": ["T1110.001"],
                   "name": "SSH login as a non-existent user"}],
    },
    "recon": {
        "name": "Service scan",
        "description": "Fast nmap service scan from the attack host (T1046).",
        "tests": [{"kind": "assessment", "profile": "fast_recon", "techniques": ["T1046"], "name": "Fast service scan"}],
    },
    "services": {
        "name": "Deep service scan",
        "description": "nmap version and default-script scan of the top 100 ports from the attack host (T1046).",
        "tests": [{"kind": "assessment", "profile": "deep_service", "techniques": ["T1046"], "name": "Deep service scan"}],
    },
    "web": {
        "name": "Web checks",
        "description": "TLS audit, then the web application checks (vulnerability and content discovery scans) "
                       "from the attack host.",
        "tests": [{"kind": "assessment", "profile": "web_tls_audit", "techniques": ["T1046"], "name": "Web TLS audit"},
                  {"kind": "assessment", "profile": "web_app_pt", "techniques": ["T1595.002", "T1595.003"],
                   "name": "Web application checks"}],
    },
    "baseline": {
        "name": "Baseline (SSH login + service scan)",
        "description": "The SSH login test, then the fast service scan: a quick check that the SIEM sees both "
                       "an authentication attempt and a scan.",
        "tests": [{"kind": "probe", "profile": "ssh_invalid_user", "techniques": ["T1110.001"],
                   "name": "SSH login as a non-existent user"},
                  {"kind": "assessment", "profile": "fast_recon", "techniques": ["T1046"], "name": "Fast service scan"}],
    },
}
LAYERS = ("case", "alert", "source", "logged", "missed", "unknown")
DETECTED = ("case", "alert", "source")
ACTIVE = ("queued", "running", "waiting")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime | None) -> str:
    return d.astimezone(timezone.utc).isoformat(timespec="seconds") if d else ""


class PurpleStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        with self._conn() as con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS purple_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '',
                pack TEXT NOT NULL, target TEXT NOT NULL, verifier TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL, next_at TEXT NOT NULL DEFAULT '', score_at TEXT NOT NULL DEFAULT '',
                schedule_id INTEGER, summary TEXT NOT NULL DEFAULT '{}', note TEXT NOT NULL DEFAULT '',
                gap_min REAL NOT NULL DEFAULT 35, grace_min REAL NOT NULL DEFAULT 10);
            CREATE TABLE IF NOT EXISTS purple_tests (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER NOT NULL, seq INTEGER NOT NULL,
                name TEXT NOT NULL, kind TEXT NOT NULL, profile TEXT NOT NULL, techniques TEXT NOT NULL DEFAULT '[]',
                target TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', started TEXT NOT NULL DEFAULT '',
                finished TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
                job_id TEXT NOT NULL DEFAULT '', layer TEXT NOT NULL DEFAULT '', verdict TEXT NOT NULL DEFAULT '',
                rules TEXT NOT NULL DEFAULT '[]', first_alert_min REAL, note TEXT NOT NULL DEFAULT '',
                draft TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS purple_schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT, pack TEXT NOT NULL, target TEXT NOT NULL,
                every_hours REAL NOT NULL, next_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                created TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', last_run_id INTEGER);
            CREATE INDEX IF NOT EXISTS idx_purple_tests_run ON purple_tests(run_id);
            """)

    @contextmanager
    def _conn(self):
        con = sqlite3.connect(self.db_path, timeout=10)
        con.row_factory = sqlite3.Row
        try:
            yield con
            con.commit()
        finally:
            con.close()

    @staticmethod
    def _test_row(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["techniques"] = json.loads(d["techniques"] or "[]")
        d["rules"] = json.loads(d["rules"] or "[]")
        d["draft"] = json.loads(d["draft"]) if d["draft"] else None
        return d

    def create_run(self, pack: str, target: str, *, created_by: str, verifier: str, gap_min: float,
                   grace_min: float, schedule_id: int | None = None) -> int:
        spec = PACKS[pack]
        with self._conn() as con:
            cur = con.execute(
                "INSERT INTO purple_runs (created, created_by, pack, target, verifier, status, next_at, schedule_id,"
                " gap_min, grace_min) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (_iso(_now()), created_by[:80], pack, target, verifier, "queued", _iso(_now()), schedule_id,
                 float(gap_min), float(grace_min)))
            rid = int(cur.lastrowid)
            for i, t in enumerate(spec["tests"]):
                con.execute("INSERT INTO purple_tests (run_id, seq, name, kind, profile, techniques, target)"
                            " VALUES (?,?,?,?,?,?,?)",
                            (rid, i, t["name"], t["kind"], t["profile"], json.dumps(t["techniques"]), target))
        return rid

    def run(self, run_id: int) -> dict[str, Any] | None:
        with self._conn() as con:
            r = con.execute("SELECT * FROM purple_runs WHERE id=?", (int(run_id),)).fetchone()
            if not r:
                return None
            tests = con.execute("SELECT * FROM purple_tests WHERE run_id=? ORDER BY seq", (int(run_id),)).fetchall()
        d = dict(r)
        d["summary"] = json.loads(d["summary"] or "{}")
        d["tests"] = [self._test_row(t) for t in tests]
        d["pack_name"] = PACKS.get(d["pack"], {}).get("name", d["pack"])
        return d

    def runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as con:
            ids = [r["id"] for r in con.execute("SELECT id FROM purple_runs ORDER BY id DESC LIMIT ?",
                                                (max(1, min(limit, 500)),))]
        return [r for r in (self.run(i) for i in ids) if r]

    def active_runs(self) -> list[dict[str, Any]]:
        with self._conn() as con:
            ids = [r["id"] for r in con.execute(
                "SELECT id FROM purple_runs WHERE status IN ('queued','running','waiting') ORDER BY id")]
        return [r for r in (self.run(i) for i in ids) if r]

    def update_run(self, run_id: int, **fields: Any) -> None:
        if "summary" in fields:
            fields["summary"] = json.dumps(fields["summary"])
        cols = ", ".join(f"{k}=?" for k in fields)
        with self._conn() as con:
            con.execute(f"UPDATE purple_runs SET {cols} WHERE id=?", (*fields.values(), int(run_id)))  # nosec B608 - keys are code-defined

    def update_test(self, test_id: int, **fields: Any) -> None:
        for k in ("techniques", "rules", "draft"):
            if k in fields and not isinstance(fields[k], str):
                fields[k] = json.dumps(fields[k])
        cols = ", ".join(f"{k}=?" for k in fields)
        with self._conn() as con:
            con.execute(f"UPDATE purple_tests SET {cols} WHERE id=?", (*fields.values(), int(test_id)))  # nosec B608 - keys are code-defined

    def test(self, test_id: int) -> dict[str, Any] | None:
        with self._conn() as con:
            r = con.execute("SELECT * FROM purple_tests WHERE id=?", (int(test_id),)).fetchone()
        return self._test_row(r) if r else None

    # schedules
    def add_schedule(self, pack: str, target: str, every_hours: float, *, created_by: str) -> int:
        with self._conn() as con:
            cur = con.execute("INSERT INTO purple_schedules (pack, target, every_hours, next_at, created, created_by)"
                              " VALUES (?,?,?,?,?,?)",
                              (pack, target, float(every_hours), _iso(_now() + timedelta(hours=float(every_hours))),
                               _iso(_now()), created_by[:80]))
            return int(cur.lastrowid)

    def schedules(self) -> list[dict[str, Any]]:
        with self._conn() as con:
            return [dict(r) for r in con.execute("SELECT * FROM purple_schedules ORDER BY id")]

    def delete_schedule(self, sid: int) -> bool:
        with self._conn() as con:
            return con.execute("DELETE FROM purple_schedules WHERE id=?", (int(sid),)).rowcount > 0

    def due_schedules(self, now: datetime) -> list[dict[str, Any]]:
        return [s for s in self.schedules() if s["enabled"] and (parse_time(s["next_at"]) or now) <= now]

    def schedule_ran(self, sid: int, run_id: int, every_hours: float, now: datetime) -> None:
        with self._conn() as con:
            con.execute("UPDATE purple_schedules SET last_run_id=?, next_at=? WHERE id=?",
                        (run_id, _iso(now + timedelta(hours=every_hours)), int(sid)))


# ── tests ────────────────────────────────────────────────────────────────

def local_source_for(target: str) -> str:
    """The OniOps host's address as the target sees it (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target, 22))
            return s.getsockname()[0]
    except OSError:
        return ""


def probe_ssh_invalid_user(target: str, *, timeout: int = 20) -> dict[str, Any]:
    """One SSH login attempt with a random non-existent user and no key: the server logs an invalid-user attempt."""
    user = "oniops-purple-" + secrets.token_hex(3)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "PubkeyAuthentication=no", "-o", f"ConnectTimeout={timeout // 2}", "-o", "LogLevel=ERROR",
           f"{user}@{target}", "true"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
        err = (p.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": f"error: {type(exc).__name__}", "commands_run": [" ".join(cmd[:-2] + [f"<user>@{target}"])]}
    ok = "permission denied" in err.lower()
    return {"status": "ok" if ok else f"error: {err.splitlines()[-1][:120] if err else 'no SSH answer'}",
            "commands_run": [f"ssh -o PubkeyAuthentication=no {user}@{target} true"]}


# ── verifiers ────────────────────────────────────────────────────────────

class Verifier:
    name = "none"

    def register(self, test: dict[str, Any], planned_end: datetime) -> str:
        return ""

    def score(self, tests: list[dict[str, Any]], grace_min: float) -> list[dict[str, Any]]:
        return [{"layer": "unknown", "note": "no SIEM or Actaeon is connected (Settings > SIEM Connection)"}
                for _ in tests]


class ActaeonVerifier(Verifier):
    name = "actaeon"

    def __init__(self, settings: SIEMSettings) -> None:
        from .actaeon_link import ActaeonLink
        self.link = ActaeonLink(settings)

    def register(self, test: dict[str, Any], planned_end: datetime) -> str:
        self.link.call("register_authorised_test", {
            "name": f"OniOps purple: {test['name']}"[:120], "source": test["source"], "target": test["target"],
            "started": _iso(_now()), "finished": _iso(planned_end)})
        return "registered with Actaeon"

    def score(self, tests: list[dict[str, Any]], grace_min: float) -> list[dict[str, Any]]:
        payload = [{"name": f"{t['id']}:{t['name']}"[:120], "target": t["target"], "source": t["source"],
                    "started": t["started"], "finished": t["finished"],
                    "status": "ok" if t["status"] == "ok" else t["status"]} for t in tests]
        res = self.link.call("detection_check", {"tests": payload, "grace_min": round(grace_min)})
        rows = (res.get("tests") or []) if isinstance(res, dict) else []
        out = []
        for i, _t in enumerate(tests):
            r = rows[i] if i < len(rows) else {}
            out.append({"layer": r.get("layer") or "unknown", "verdict": r.get("verdict") or "",
                        "rules": r.get("rules") or [], "first_alert_min": r.get("first_min"),
                        "note": r.get("note") or ""})
        return out


class SiemVerifier(Verifier):
    name = "siem"

    def __init__(self, settings: SIEMSettings) -> None:
        self.settings = settings
        self.connector = get_connector(settings)

    def score(self, tests: list[dict[str, Any]], grace_min: float) -> list[dict[str, Any]]:
        out = []
        for t in tests:
            if t["status"] != "ok":
                out.append({"layer": "unknown", "note": f"the test did not complete ({t['status'][:80]})"})
                continue
            item = {"name": t["name"], "techniques": t["techniques"], "target": t["target"],
                    "source": t["source"], "start": t["started"], "end": t["finished"]}
            a, b = parse_time(t["started"]), parse_time(t["finished"])
            try:
                alerts = fetch_for_tests(self.connector, [item], a - timedelta(minutes=2),
                                         b + timedelta(minutes=grace_min), window_minutes=grace_min)
            except SIEMError as exc:
                out.append({"layer": "unknown", "note": str(exc)[:300]})
                continue
            r = evaluate_purple_coverage([item], alerts, window_minutes=grace_min)["results"][0]
            out.append({"layer": "source" if r["detected"] else "missed",
                        "rules": [f"{x}" for x in (r.get("rule_names") or r.get("rules_fired") or [])],
                        "first_alert_min": (round(r["first_alert_after_s"] / 60, 1)
                                            if r.get("first_alert_after_s") is not None else None),
                        "note": ""})
        return out


def verifier_for(settings: SIEMSettings) -> Verifier:
    if not settings.configured:
        return Verifier()
    if settings.type == "actaeon":
        return ActaeonVerifier(settings)
    return SiemVerifier(settings)


# ── engine ───────────────────────────────────────────────────────────────

class PurpleEngine:
    """Advances runs. ``run_assessment(target, profile, ctl) -> dict`` runs an OniOps assessment;
    ``attack_source()`` is the attack host's address; ``submit(kind, meta, fn)`` runs fn in the background
    (the web server's job manager) or ``None`` to run inline (CLI)."""

    def __init__(self, store: PurpleStore, *, settings: Callable[[], SIEMSettings], scope,
                 run_assessment: Callable[..., dict], attack_source: Callable[[], str],
                 submit: Callable[..., Any] | None = None, emit: Callable[..., Any] | None = None,
                 probe: Callable[[str], dict] = probe_ssh_invalid_user,
                 job_alive: Callable[[str], bool] | None = None) -> None:
        self.store, self.settings, self.scope = store, settings, scope
        self.run_assessment, self.attack_source = run_assessment, attack_source
        self.submit, self.emit, self.probe = submit, emit or (lambda *a, **k: None), probe
        self.job_alive = job_alive
        self._lock = threading.Lock()

    def verifier(self) -> Verifier:
        return verifier_for(self.settings())

    def start(self, pack: str, target: str, *, created_by: str, gap_min: float | None = None,
              grace_min: float = 10.0, schedule_id: int | None = None) -> int:
        if pack not in PACKS:
            raise ValueError(f"unknown pack {pack!r} (one of: {', '.join(PACKS)})")
        rt = self.scope.resolve(target)        # raises ScopeViolation
        v = self.settings()
        name = "actaeon" if v.type == "actaeon" else ("siem" if v.configured else "none")
        if gap_min is None:
            # Actaeon compares each test with an equally long window before it, so tests on one address
            # need room: test (up to 15 min) + grace on both sides.
            gap_min = 2 * grace_min + 15 if name == "actaeon" else grace_min + 2
        rid = self.store.create_run(pack, rt.ip, created_by=created_by, verifier=name, gap_min=gap_min,
                                    grace_min=grace_min, schedule_id=schedule_id)
        self.emit("PURPLE", "busy", f"Purple run #{rid} ({PACKS[pack]['name']}) on {rt.ip} queued")
        return rid

    def tick(self, now: datetime | None = None) -> None:
        if not self._lock.acquire(blocking=False):
            return
        try:
            now = now or _now()
            for s in self.store.due_schedules(now):
                if any(r["schedule_id"] == s["id"] for r in self.store.active_runs()):
                    continue
                try:
                    rid = self.start(s["pack"], s["target"], created_by=f"schedule #{s['id']}", schedule_id=s["id"])
                except Exception as exc:  # out of scope now, etc.
                    self.emit("PURPLE", "warn", f"Scheduled purple run #{s['id']} skipped: {str(exc)[:120]}")
                    rid = 0
                self.store.schedule_ran(s["id"], rid, s["every_hours"], now)
            for run in self.store.active_runs():
                self._advance(run, now)
        finally:
            self._lock.release()

    def _advance(self, run: dict[str, Any], now: datetime) -> None:
        if run["status"] == "running":
            # A test whose background job is gone (OniOps restarted mid-test) would block the run forever.
            for t in run["tests"]:
                if t["status"] == "running" and t["job_id"] and self.job_alive and not self.job_alive(t["job_id"]):
                    self.store.update_test(t["id"], status="error: interrupted (OniOps restarted?)",
                                           started=t["started"] or _iso(now), finished=_iso(now))
                    self.store.update_run(run["id"], status="waiting", next_at=_iso(now),
                                          score_at=_iso(now + timedelta(minutes=run["grace_min"] + 1)))
            return
        pending = [t for t in run["tests"] if t["status"] == "pending"]
        if pending:
            if (parse_time(run["next_at"]) or now) <= now:
                self._start_test(run, pending[0])
            return
        if (parse_time(run["score_at"]) or now) <= now:
            self.score(run["id"])

    def _start_test(self, run: dict[str, Any], t: dict[str, Any]) -> None:
        try:
            self.scope.resolve(t["target"])
        except Exception as exc:
            self.store.update_test(t["id"], status="skipped", note=f"out of scope now: {str(exc)[:200]}")
            self.store.update_run(run["id"], next_at=_iso(_now()))
            return
        source = local_source_for(t["target"]) if t["kind"] == "probe" else self.attack_source()
        t = {**t, "source": source}
        note = ""
        try:
            note = self.verifier().register(t, _now() + timedelta(minutes=25))
        except SIEMError as exc:
            self.store.update_test(t["id"], status="skipped", source=source,
                                   note=f"not run: the defender side could not record it ({str(exc)[:200]})")
            self.store.update_run(run["id"], next_at=_iso(_now()), note="could not register a test with Actaeon")
            return
        self.store.update_test(t["id"], status="running", source=source, note=note)
        self.store.update_run(run["id"], status="running")
        self.emit("PURPLE", "busy", f"Purple run #{run['id']}: {t['name']} on {t['target']}")

        def work(ctl=None) -> dict:
            return self._execute(run, t, ctl)
        if self.submit is None:
            work()
        else:
            jid = self.submit("purple-test", {"run": run["id"], "test": t["id"]}, work)
            self.store.update_test(t["id"], job_id=str(jid))

    def _execute(self, run: dict[str, Any], t: dict[str, Any], ctl=None) -> dict:
        started = _now()
        status, techniques = "error: not run", list(t["techniques"])
        try:
            if t["kind"] == "probe":
                res = self.probe(t["target"])
            else:
                res = self.run_assessment(t["target"], t["profile"], ctl)
                res["status"] = "ok" if res.get("ports_list") else "error: no open port seen"
            status = str(res.get("status") or "ok")
            found = [x for c in res.get("commands_run") or [] for x in techniques_for_command(str(c))]
            if found:
                techniques = list(dict.fromkeys(techniques + found))
        except Exception as exc:
            status = f"error: {type(exc).__name__}: {str(exc)[:150]}"
        finished = _now()
        self.store.update_test(t["id"], status=status if status == "ok" else status[:200], started=_iso(started),
                               finished=_iso(finished), techniques=techniques)
        fresh = self.store.run(run["id"]) or run
        more = any(x["status"] == "pending" for x in fresh["tests"])
        if more:
            self.store.update_run(run["id"], status="waiting",
                                  next_at=_iso(finished + timedelta(minutes=fresh["gap_min"])))
        else:
            self.store.update_run(run["id"], status="waiting",
                                  score_at=_iso(finished + timedelta(minutes=fresh["grace_min"] + 1)))
        return {"run": run["id"], "test": t["id"], "status": status}

    def score(self, run_id: int) -> dict[str, Any]:
        run = self.store.run(run_id)
        if not run:
            raise ValueError("no such run")
        done = [t for t in run["tests"] if t["status"] not in ("pending", "running", "skipped")]
        try:
            results = self.verifier().score(done, run["grace_min"]) if done else []
        except SIEMError as exc:
            results = [{"layer": "unknown", "note": str(exc)[:300]} for _ in done]
        for t, r in zip(done, results, strict=False):
            self.store.update_test(t["id"], layer=r.get("layer") or "unknown", verdict=r.get("verdict") or "",
                                   rules=r.get("rules") or [], first_alert_min=r.get("first_alert_min"),
                                   note="; ".join(filter(None, [t["note"] if t["note"].startswith("not run") else "",
                                                                r.get("note") or ""]))[:500])
        fresh = self.store.run(run_id)
        counts = {k: sum(1 for t in fresh["tests"] if t["layer"] == k) for k in LAYERS}
        scored = sum(counts[k] for k in ("case", "alert", "source", "logged", "missed"))
        summary = {"counts": counts, "scored": scored, "detected": sum(counts[k] for k in DETECTED),
                   "scored_at": _iso(_now())}
        self.store.update_run(run_id, status="done", summary=summary)
        self.emit("PURPLE", "ok", f"Purple run #{run_id}: {summary['detected']}/{scored} detected")
        return self.store.run(run_id)

    def cancel(self, run_id: int) -> None:
        run = self.store.run(run_id)
        if run and run["status"] in ACTIVE:
            for t in run["tests"]:
                if t["status"] == "pending":
                    self.store.update_test(t["id"], status="skipped", note="run cancelled")
            self.store.update_run(run_id, status="cancelled")

    def draft(self, test_id: int) -> dict[str, Any]:
        """Ask Actaeon to draft a detection for a test's technique, and backtest it."""
        t = self.store.test(test_id)
        if not t:
            raise ValueError("no such test")
        v = self.verifier()
        if not isinstance(v, ActaeonVerifier):
            raise ValueError("drafting detections needs Actaeon (Settings > SIEM Connection > actaeon)")
        if not t["techniques"]:
            raise ValueError("this test has no ATT&CK technique")
        ctx = (f"OniOps purple-team test '{t['name']}' from {t['source'] or 'the attack host'} against {t['target']} "
               f"at {t['started']} reached layer '{t['layer'] or 'unknown'}' (not a case). Commands like: "
               f"{t['profile']}. Write a rule that would alert on this activity.")
        rule = v.link.call("draft_detection", {"technique": t["techniques"][0], "context": ctx})
        out: dict[str, Any] = {"rule": rule}
        try:
            out["backtest"] = v.link.call("convert_rule", {"id": rule.get("id"), "backtest": True, "days": 2})
        except SIEMError as exc:
            out["backtest_error"] = str(exc)[:300]
        self.store.update_test(test_id, draft=out)
        return out
