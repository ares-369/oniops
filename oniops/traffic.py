"""Scope-gated HTTP traffic evidence engine (phase 3).

Captures the HTTP request/response exchanges OniOps produces during an
AUTHORIZED, scope-locked assessment as tamper-evident, secret-redacted
evidence with stable evidence IDs. An exchange can be bound to a ledger
finding and replayed (re-issued) against the same in-scope target for
deterministic re-verification.

This records OniOps' OWN authorized test traffic - it is not a general-purpose
man-in-the-middle for third-party traffic. Every capture is scope-checked (or
carries an already-scope-validated target IP), its secrets are redacted, and
its content is SHA-256 hashed for integrity. Replay is limited to idempotent
methods (GET/HEAD) so it never re-submits a potentially destructive request,
and auth is supplied fresh at replay time rather than stored.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .findings import connect_sqlite, mask_command, redact_secrets

_IDEMPOTENT = ("GET", "HEAD")


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").strip()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"unsupported or malformed URL: {url!r}")
    return url


class TrafficStore:
    """SQLite-backed, scope-gated capture of authorized HTTP test exchanges."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init()

    def _conn(self):
        return connect_sqlite(self.db_path)

    def _init(self) -> None:
        with self._conn() as con:
            con.execute("""
            CREATE TABLE IF NOT EXISTS traffic_captures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment TEXT NOT NULL DEFAULT '',
                target_ip TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT 'GET',
                url TEXT NOT NULL,
                req_headers TEXT NOT NULL DEFAULT '',
                req_body TEXT NOT NULL DEFAULT '',
                status INTEGER NOT NULL DEFAULT 0,
                resp_headers TEXT NOT NULL DEFAULT '',
                resp_body TEXT NOT NULL DEFAULT '',
                sha256 TEXT NOT NULL DEFAULT '',
                finding_id INTEGER,
                created TEXT NOT NULL
            )""")
            con.execute("CREATE INDEX IF NOT EXISTS idx_traffic_assessment ON traffic_captures(assessment)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_traffic_target ON traffic_captures(target_ip)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_traffic_finding ON traffic_captures(finding_id)")
            con.commit()

    @staticmethod
    def _hash(method: str, url: str, status: int, resp_body: str) -> str:
        canon = f"{method.upper()} {url}\n{status}\n{resp_body}"
        return hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()

    def record_exchange(self, *, url: str, method: str = "GET",
                        req_headers: str = "", req_body: str = "",
                        status: int = 0, resp_headers: str = "", resp_body: str = "",
                        assessment: str = "", finding_id: int | None = None,
                        scope=None, target_ip: str = "") -> dict:
        """Store one exchange as redacted, hashed evidence. Gating: if ``scope``
        is given the URL host must resolve in-scope (ScopeViolation otherwise);
        otherwise ``target_ip`` (already scope-validated upstream) is required."""
        _safe_url(url)
        host = _host_of(url)
        if scope is not None:
            ip = scope.resolve(host).ip  # raises ScopeViolation if out of scope
        elif target_ip:
            ip = target_ip
        else:
            raise ValueError("record_exchange needs a scope to gate on, or a pre-validated target_ip")

        method = (method or "GET").upper()[:10]
        r_req_h = redact_secrets(req_headers)[:4000]
        r_req_b = redact_secrets(req_body)[:8000]
        r_res_h = redact_secrets(resp_headers)[:4000]
        r_res_b = redact_secrets(resp_body)[:8000]
        sha = self._hash(method, url, int(status or 0), r_res_b)
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO traffic_captures
                   (assessment, target_ip, method, url, req_headers, req_body,
                    status, resp_headers, resp_body, sha256, finding_id, created)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (assessment[:120], ip, method, url[:2048], r_req_h, r_req_b,
                 int(status or 0), r_res_h, r_res_b, sha,
                 int(finding_id) if finding_id is not None else None, _now_iso()),
            )
            con.commit()
            return {"evidence_id": int(cur.lastrowid), "sha256": sha, "target_ip": ip}

    def get_capture(self, capture_id: int) -> dict | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM traffic_captures WHERE id=?",
                              (int(capture_id),)).fetchone()
        return dict(row) if row else None

    def list_captures(self, *, assessment: str = "", target_ip: str = "",
                      finding_id: int | None = None, limit: int = 100) -> list[dict]:
        clauses, params = [], []
        if assessment:
            clauses.append("assessment=?"); params.append(assessment)
        if target_ip:
            clauses.append("target_ip=?"); params.append(target_ip)
        if finding_id is not None:
            clauses.append("finding_id=?"); params.append(int(finding_id))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 1000)))
        with self._conn() as con:
            rows = con.execute(
                f"SELECT * FROM traffic_captures{where} ORDER BY id DESC LIMIT ?",
                params).fetchall()
        return [dict(r) for r in rows]

    def replay(self, capture_id: int, runner, scope, *, auth_header: str = "") -> dict:
        """Re-issue a stored idempotent request (GET/HEAD) against the same
        in-scope target and compare. Auth is supplied fresh (not from storage).
        Non-idempotent methods are refused so replay is never destructive."""
        cap = self.get_capture(capture_id)
        if not cap:
            return {"error": f"no capture with id {capture_id}"}
        method = str(cap["method"]).upper()
        from .approvals import ApprovalLedger
        appr = ApprovalLedger(self.db_path)
        if method not in _IDEMPOTENT:
            appr.evaluate_and_record(action=f"replay {cap['url']}", method=method,
                                     target=cap["target_ip"], assessment=cap["assessment"],
                                     approved=False, reason="non-idempotent replay refused")
            return {"error": f"replay refused: {method} is not idempotent; "
                             "only GET/HEAD are replayed to avoid destructive requests"}
        url = cap["url"]
        host = _host_of(url)
        ip = scope.resolve(host).ip  # re-check scope at replay time
        appr.evaluate_and_record(action=f"replay {url}", method=method, target=ip,
                                 assessment=cap["assessment"])
        cmd = ["curl", "-ksS", "--max-time", "8", "--max-filesize", "1048576",
               "--max-redirs", "0", "--proto", "=http,https"]
        cmd += ["-I"] if method == "HEAD" else ["-i"]
        if auth_header:
            from .greybox import sanitize_auth_header
            cmd += ["-H", sanitize_auth_header(auth_header)]
        cmd.append(url)
        result = runner.run(cmd, timeout=12)
        out = getattr(result, "out", "") or ""
        rc = getattr(result, "rc", 0 if getattr(result, "ok", False) else 1)
        # Parse a status code from the response head if present.
        status = 0
        import re
        m = re.search(r"HTTP/[\d.]+\s+(\d{3})", out)
        if m:
            status = int(m.group(1))
        body = out
        new_sha = self._hash(method, url, status, redact_secrets(body)[:8000])
        rec = self.record_exchange(url=url, method=method, status=status,
                                   resp_body=body, assessment=cap["assessment"],
                                   finding_id=cap["finding_id"], target_ip=ip)
        return {
            "original_id": capture_id,
            "original_sha256": cap["sha256"],
            "replay_evidence_id": rec["evidence_id"],
            "replay_sha256": new_sha,
            "matched": bool(new_sha == cap["sha256"]),
            "exit_code": rc,
            "command": mask_command(cmd),
        }
