"""Interception-approval records (F).

A policy classifier + tamper-evident decision ledger for actions an assessment
takes. It does NOT replace scope enforcement (scope.py) or the responsible-use
terms (terms.py) - it sits alongside them, classifying each action's risk and
recording an auditable decision (auto-approved / approved / denied / pending)
with a content hash.

The classifier auto-approves read-only, in-scope activity (the overwhelming
majority of OniOps' work) and flags state-changing or destructive actions for
an explicit decision, so a reviewer can see exactly what was and wasn't run.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from .findings import connect_sqlite, redact_secrets

_STATE_CHANGING = frozenset({"POST", "PUT", "DELETE", "PATCH"})
_DESTRUCTIVE_HINTS = ("delete", "drop table", "rm -rf", "shutdown", "mkfs", "format ", "truncate")
_DECISIONS = frozenset({"auto-approved", "approved", "denied", "pending"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def classify_action(method: str = "", action: str = "") -> dict:
    """Classify an action's risk. Read-only verbs are low; state-changing verbs
    high; destructive hints critical. Returns {risk, requires_approval}."""
    m = (method or "").upper()
    a = (action or "").lower()
    if any(h in a for h in _DESTRUCTIVE_HINTS):
        risk = "critical"
    elif m in _STATE_CHANGING:
        risk = "high"
    elif m in ("GET", "HEAD", "OPTIONS", ""):
        risk = "low"
    else:
        risk = "medium"
    return {"risk": risk, "requires_approval": risk in ("high", "critical")}


class ApprovalLedger:
    """SQLite-backed, tamper-evident record of action approval decisions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init()

    def _conn(self):
        return connect_sqlite(self.db_path)

    def _init(self) -> None:
        with self._conn() as con:
            con.execute("""
            CREATE TABLE IF NOT EXISTS approval_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '',
                risk TEXT NOT NULL DEFAULT 'low',
                decision TEXT NOT NULL DEFAULT 'auto-approved',
                approver TEXT NOT NULL DEFAULT 'auto',
                reason TEXT NOT NULL DEFAULT '',
                sha256 TEXT NOT NULL DEFAULT '',
                created TEXT NOT NULL
            )""")
            con.execute("CREATE INDEX IF NOT EXISTS idx_appr_assessment ON approval_decisions(assessment)")
            con.commit()

    @staticmethod
    def _hash(assessment: str, action: str, method: str, decision: str, ts: str) -> str:
        canon = f"{assessment}\n{method} {action}\n{decision}\n{ts}"
        return hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()

    def record(self, *, action: str, decision: str, target: str = "", method: str = "",
               assessment: str = "", approver: str = "auto", reason: str = "") -> dict:
        if decision not in _DECISIONS:
            raise ValueError(f"unknown decision {decision!r}; expected one of {sorted(_DECISIONS)}")
        risk = classify_action(method, action)["risk"]
        ts = _now_iso()
        action_r = redact_secrets(action)[:1000]
        sha = self._hash(assessment, action_r, method, decision, ts)
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO approval_decisions
                   (assessment, action, target, method, risk, decision, approver, reason, sha256, created)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (assessment[:120], action_r, target[:64], (method or "").upper()[:10],
                 risk, decision, approver[:60], redact_secrets(reason)[:500], sha, ts),
            )
            con.commit()
            return {"id": int(cur.lastrowid), "risk": risk, "decision": decision, "sha256": sha}

    def evaluate_and_record(self, *, action: str, target: str = "", method: str = "",
                            assessment: str = "", approver: str = "auto",
                            approved: bool | None = None, reason: str = "") -> dict:
        """Classify, decide and record in one step. With ``approved`` unset, a
        low/medium action is auto-approved and a high/critical one is left
        pending; with it set, the decision is the explicit approve/deny."""
        cls = classify_action(method, action)
        if approved is None:
            decision = "pending" if cls["requires_approval"] else "auto-approved"
        else:
            decision = "approved" if approved else "denied"
        return self.record(action=action, decision=decision, target=target, method=method,
                           assessment=assessment, approver=approver, reason=reason)

    def list_decisions(self, *, assessment: str = "", target: str = "",
                       limit: int = 100) -> list[dict]:
        clauses, params = [], []
        if assessment:
            clauses.append("assessment=?"); params.append(assessment)
        if target:
            clauses.append("target=?"); params.append(target)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 1000)))
        with self._conn() as con:
            rows = con.execute(
                f"SELECT * FROM approval_decisions{where} ORDER BY id DESC LIMIT ?",
                params).fetchall()
        return [dict(r) for r in rows]

    def get_decision(self, decision_id: int) -> dict | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM approval_decisions WHERE id=?",
                              (int(decision_id),)).fetchone()
        return dict(row) if row else None
