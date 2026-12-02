"""Exploration graph + cross-worker trace store (phase 2A / 2B).

Two concerns, one SQLite-backed store, kept separate from the asset knowledge
in the attack-surface graph (``graph.py``) and the proven findings in the
evidence ledger (``findings.py``):

* **Exploration graph** - what OniOps has investigated: nodes of kind
  goal / intent / fact / hypothesis / finding / hint, joined by typed edges
  (spawns / derived_from / yields / proves / relates). Each node may be
  *anchored* to an asset (target_ip) and/or a ledger finding (finding_id), so
  investigation knowledge references the assets it concerns.

* **Worker traces** - each agent step's raw activity, searchable across
  workers so a later investigation can reuse observations an earlier worker
  never formalised into a finding (ARTEX-style cross-worker memory). A worker
  can exclude its own job from a search so it only learns from *others*.

Separating these from the ledger keeps the verification-first contract: traces
and hypotheses are unverified agent observations, not proven facts.
"""
from __future__ import annotations

import json
from pathlib import Path

from .findings import connect_sqlite, redact_secrets

NODE_KINDS = frozenset({"goal", "intent", "fact", "hypothesis", "finding", "hint"})
EDGE_RELS = frozenset({"spawns", "derived_from", "yields", "proves", "relates"})


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ExplorationStore:
    """SQLite-backed exploration graph and worker-trace memory."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init()

    def _conn(self):
        return connect_sqlite(self.db_path)

    def _init(self) -> None:
        with self._conn() as con:
            con.execute("""
            CREATE TABLE IF NOT EXISTS exploration_nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                target_ip TEXT NOT NULL DEFAULT '',
                finding_id INTEGER,
                status TEXT NOT NULL DEFAULT '',
                priority INTEGER NOT NULL DEFAULT 0,
                created TEXT NOT NULL
            )""")
            cols = {r["name"] for r in
                    con.execute("PRAGMA table_info(exploration_nodes)").fetchall()}
            if "status" not in cols:
                con.execute("ALTER TABLE exploration_nodes ADD COLUMN status TEXT NOT NULL DEFAULT ''")
            if "priority" not in cols:
                con.execute("ALTER TABLE exploration_nodes ADD COLUMN priority INTEGER NOT NULL DEFAULT 0")
            con.execute("""
            CREATE TABLE IF NOT EXISTS exploration_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_id INTEGER NOT NULL,
                dst_id INTEGER NOT NULL,
                rel TEXT NOT NULL,
                created TEXT NOT NULL,
                UNIQUE(src_id, dst_id, rel)
            )""")
            con.execute("""
            CREATE TABLE IF NOT EXISTS worker_traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL DEFAULT '',
                worker TEXT NOT NULL DEFAULT '',
                step INTEGER NOT NULL DEFAULT 0,
                tool TEXT NOT NULL DEFAULT '',
                args TEXT NOT NULL DEFAULT '',
                observation TEXT NOT NULL DEFAULT '',
                created TEXT NOT NULL
            )""")
            con.execute("CREATE INDEX IF NOT EXISTS idx_traces_job ON worker_traces(job_id)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_nodes_assessment ON exploration_nodes(assessment)")
            con.commit()

    # --- exploration graph ---------------------------------------------------

    def add_node(self, kind: str, title: str, *, assessment: str = "",
                 detail: str = "", target_ip: str = "",
                 finding_id: int | None = None, status: str = "",
                 priority: int = 0) -> int:
        """Add an exploration node. kind must be one of NODE_KINDS. detail is
        secret-redacted. Returns the new node id."""
        k = (kind or "").lower().strip()
        if k not in NODE_KINDS:
            raise ValueError(f"unknown node kind {kind!r}; expected one of {sorted(NODE_KINDS)}")
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO exploration_nodes
                   (assessment, kind, title, detail, target_ip, finding_id, status, priority, created)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (assessment[:120], k, str(title)[:300], redact_secrets(detail)[:4000],
                 target_ip[:64], int(finding_id) if finding_id is not None else None,
                 str(status)[:20], int(priority), _now_iso()),
            )
            con.commit()
            return int(cur.lastrowid)

    def add_edge(self, src_id: int, dst_id: int, rel: str) -> int:
        """Link two nodes with a typed relation (idempotent on src/dst/rel)."""
        r = (rel or "").lower().strip()
        if r not in EDGE_RELS:
            raise ValueError(f"unknown edge rel {rel!r}; expected one of {sorted(EDGE_RELS)}")
        with self._conn() as con:
            cur = con.execute(
                """INSERT OR IGNORE INTO exploration_edges (src_id, dst_id, rel, created)
                   VALUES (?, ?, ?, ?)""",
                (int(src_id), int(dst_id), r, _now_iso()),
            )
            con.commit()
            if cur.lastrowid:
                return int(cur.lastrowid)
            row = con.execute(
                "SELECT id FROM exploration_edges WHERE src_id=? AND dst_id=? AND rel=?",
                (int(src_id), int(dst_id), r),
            ).fetchone()
            return int(row["id"]) if row else 0

    def get_graph(self, assessment: str = "") -> dict:
        """Return the exploration graph as {nodes, edges}. Optionally scope to
        one assessment."""
        with self._conn() as con:
            if assessment:
                nodes = con.execute(
                    "SELECT * FROM exploration_nodes WHERE assessment=? ORDER BY id",
                    (assessment,),
                ).fetchall()
            else:
                nodes = con.execute("SELECT * FROM exploration_nodes ORDER BY id").fetchall()
            node_rows = [dict(n) for n in nodes]
            ids = {n["id"] for n in node_rows}
            edges = [dict(e) for e in
                     con.execute("SELECT * FROM exploration_edges ORDER BY id").fetchall()]
        # Only return edges whose endpoints are in the returned node set.
        edges = [e for e in edges if e["src_id"] in ids and e["dst_id"] in ids] if assessment else edges
        return {"nodes": node_rows, "edges": edges}

    def set_node_priority(self, node_id: int, priority: float) -> None:
        with self._conn() as con:
            con.execute("UPDATE exploration_nodes SET priority=? WHERE id=?", (float(priority), int(node_id)))
            con.commit()

    def set_node_status(self, node_id: int, status: str) -> None:
        with self._conn() as con:
            con.execute("UPDATE exploration_nodes SET status=? WHERE id=?",
                        (str(status)[:20], int(node_id)))
            con.commit()

    def open_intents(self, assessment: str = "") -> list[dict]:
        """Open (not-yet-run) intent nodes in dependency (creation) order."""
        with self._conn() as con:
            if assessment:
                rows = con.execute(
                    "SELECT * FROM exploration_nodes WHERE kind='intent' AND "
                    "status='open' AND assessment=? ORDER BY priority DESC, id ASC",
                    (assessment,)).fetchall()
            else:
                rows = con.execute(
                    "SELECT * FROM exploration_nodes WHERE kind='intent' AND "
                    "status='open' ORDER BY priority DESC, id ASC").fetchall()
        return [dict(r) for r in rows]

    def next_open_intent(self, assessment: str = "") -> dict | None:
        intents = self.open_intents(assessment)
        return intents[0] if intents else None

    def prior_hypotheses(self, target_ip: str, *, exclude_assessment: str = "",
                         limit: int = 20) -> list[dict]:
        """Supported/disproven hypotheses recorded for this target in OTHER
        assessments — the raw material for cross-assessment memory."""
        if not target_ip:
            return []
        with self._conn() as con:
            rows = con.execute(
                "SELECT * FROM exploration_nodes WHERE kind='hypothesis' "
                "AND target_ip=? AND assessment != ? "
                "AND status IN ('supported', 'disproven') "
                "ORDER BY id DESC LIMIT ?",
                (target_ip, exclude_assessment, max(1, min(limit, 100)))).fetchall()
        return [dict(r) for r in rows]

    # --- worker traces -------------------------------------------------------

    def record_trace(self, *, job_id: str, worker: str, step: int, tool: str,
                     args, observation: str) -> int:
        """Persist one worker step. args and observation are secret-redacted."""
        if isinstance(args, (dict, list)):
            args_str = json.dumps(args, sort_keys=True)
        else:
            args_str = str(args or "")
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO worker_traces
                   (job_id, worker, step, tool, args, observation, created)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (str(job_id)[:120], str(worker)[:120], int(step or 0), str(tool)[:80],
                 redact_secrets(args_str)[:2000], redact_secrets(observation)[:4000],
                 _now_iso()),
            )
            con.commit()
            return int(cur.lastrowid)

    def list_traces(self, job_id: str = "", limit: int = 100) -> list[dict]:
        with self._conn() as con:
            if job_id:
                rows = con.execute(
                    "SELECT * FROM worker_traces WHERE job_id=? ORDER BY id DESC LIMIT ?",
                    (job_id, max(1, min(limit, 1000))),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT * FROM worker_traces ORDER BY id DESC LIMIT ?",
                    (max(1, min(limit, 1000)),),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_trace(self, trace_id: int) -> dict | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM worker_traces WHERE id=?",
                              (int(trace_id),)).fetchone()
        return dict(row) if row else None

    def search_traces(self, query: str, *, exclude_job: str = "",
                      limit: int = 20) -> list[dict]:
        """Keyword search across worker traces (tool, args, observation).

        Pass exclude_job to omit the caller's own job, so a worker only reuses
        *other* workers' observations. Empty query returns nothing."""
        q = (query or "").strip()
        if not q:
            return []
        like = f"%{q}%"
        sql = ("SELECT * FROM worker_traces WHERE "
               "(tool LIKE ? OR args LIKE ? OR observation LIKE ?)")
        params: list = [like, like, like]
        if exclude_job:
            sql += " AND job_id != ?"
            params.append(exclude_job)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 200)))
        with self._conn() as con:
            rows = con.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
