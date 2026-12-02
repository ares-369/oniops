"""Read-only Model Context Protocol server for OniOps (phase 1C).

Exposes an assessment's findings, attack-surface graph, coverage summary and
job history to any MCP client (e.g. a Claude session) as query-only tools.
There are deliberately NO write/exploit tools here: this surfaces evidence that
already passed the ledger's verification, it does not run the scanner.

The ``mcp`` SDK is imported lazily so this module (and its pure data helpers)
import fine without it; only ``oniops mcp`` needs the optional dependency.
"""
from __future__ import annotations

from pathlib import Path

from .approvals import ApprovalLedger
from .exploration import ExplorationStore
from .findings import FindingsLedger
from .graph import build_graph
from .jobs import JobManager
from .traffic import TrafficStore

_VERIFIED = ("VERIFIED", "FIXED")


# --- pure data helpers (unit-testable, no MCP dependency) --------------------

def list_findings_data(db_path: str | Path, target: str = "",
                       status: str = "", limit: int = 100) -> list[dict]:
    """Findings from the ledger, already secret-redacted. Optional target IP and
    status filter (case-insensitive)."""
    ledger = FindingsLedger(db_path)
    rows = ledger.list_findings(target_ip=target or "", limit=max(1, min(limit, 1000)))
    if status:
        want = status.upper()
        rows = [r for r in rows if str(r.get("status", "")).upper() == want]
    return rows


def get_finding_data(db_path: str | Path, finding_id: int) -> dict:
    """One finding by id (redacted), or an error dict if it is unknown."""
    f = FindingsLedger(db_path).get(int(finding_id))
    return f if f else {"error": f"no finding with id {finding_id}"}


def coverage_data(db_path: str | Path, target: str = "") -> dict:
    """Assessment coverage rollup: finding counts by status/severity and, per
    target, whether it has any independently verified finding."""
    rows = FindingsLedger(db_path).list_findings(target_ip=target or "", limit=10000)
    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    targets: dict[str, dict] = {}
    for f in rows:
        st = str(f.get("status", "")).upper() or "UNKNOWN"
        sev = str(f.get("severity", "")).upper() or "UNKNOWN"
        ip = str(f.get("target_ip", "")) or "(none)"
        by_status[st] = by_status.get(st, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        t = targets.setdefault(ip, {"findings": 0, "verified": 0})
        t["findings"] += 1
        if st in _VERIFIED:
            t["verified"] += 1
    return {
        "total_findings": len(rows),
        "by_status": by_status,
        "by_severity": by_severity,
        "targets": [
            {"target_ip": ip, "findings": v["findings"], "verified": v["verified"],
             "has_verified": v["verified"] > 0}
            for ip, v in sorted(targets.items())
        ],
    }


def attack_paths_data(db_path: str | Path, cidrs: list[str]) -> dict:
    """The attack-surface graph with correlated multi-stage paths. Defensive:
    returns an empty graph with a note if the surface tables are not populated
    yet (e.g. before any assessment has run)."""
    try:
        return build_graph(db_path, list(cidrs or []))
    except Exception as exc:  # surface, do not crash the MCP server
        return {"nodes": [], "edges": [], "attack_paths": [],
                "note": f"graph unavailable: {exc}"}


def list_jobs_data(db_path: str | Path, limit: int = 20) -> list[dict]:
    """Recent background jobs (id, kind, status, timestamps)."""
    return JobManager(db_path).list(limit=max(1, min(limit, 200)))


def exploration_graph_data(db_path: str | Path, assessment: str = "") -> dict:
    """The exploration graph (what was investigated), optionally scoped to one
    assessment. Nodes/edges are unverified investigation knowledge, distinct
    from the proven findings ledger."""
    return ExplorationStore(db_path).get_graph(assessment or "")


def search_traces_data(db_path: str | Path, query: str,
                       exclude_job: str = "", limit: int = 20) -> list[dict]:
    """Keyword search across worker step traces (unverified observations)."""
    return ExplorationStore(db_path).search_traces(
        query, exclude_job=exclude_job or "", limit=limit)


def list_captures_data(db_path: str | Path, assessment: str = "",
                       target: str = "", limit: int = 100) -> list[dict]:
    """Captured HTTP evidence exchanges (already redacted)."""
    return TrafficStore(db_path).list_captures(
        assessment=assessment or "", target_ip=target or "", limit=limit)


def get_capture_data(db_path: str | Path, capture_id: int) -> dict:
    """One captured HTTP exchange by evidence id, or an error dict."""
    c = TrafficStore(db_path).get_capture(int(capture_id))
    return c if c else {"error": f"no capture with id {capture_id}"}


def list_approvals_data(db_path: str | Path, assessment: str = "",
                        target: str = "", limit: int = 100) -> list[dict]:
    """Recorded action approval decisions (interception log)."""
    return ApprovalLedger(db_path).list_decisions(
        assessment=assessment or "", target=target or "", limit=limit)


def get_approval_data(db_path: str | Path, decision_id: int) -> dict:
    """One approval decision by id, or an error dict."""
    d = ApprovalLedger(db_path).get_decision(int(decision_id))
    return d if d else {"error": f"no decision with id {decision_id}"}


# --- MCP server --------------------------------------------------------------

def build_server(db_path: str | Path, cidrs: list[str]):
    """Construct a FastMCP server with read-only tools bound to this DB/scope."""
    try:  # mcp >= 2 renamed FastMCP to MCPServer; support both SDKs
        from mcp.server.mcpserver import MCPServer as _Server
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP as _Server
        except ImportError as exc:  # pragma: no cover - only without the extra
            raise SystemExit(
                "The MCP server needs the optional 'mcp' dependency.\n"
                "Install it with:  pip install 'oniops[mcp]'"
            ) from exc

    server = _Server("oniops")
    db = str(db_path)
    scope_cidrs = list(cidrs or [])

    @server.tool()
    def oniops_list_findings(target: str = "", status: str = "", limit: int = 100) -> list[dict]:
        """List evidence-ledger findings. Filter by target IP and/or status
        (e.g. VERIFIED, UNCONFIRMED). Secrets are already redacted."""
        return list_findings_data(db, target, status, limit)

    @server.tool()
    def oniops_get_finding(finding_id: int) -> dict:
        """Fetch one finding (with redacted evidence) by its numeric id."""
        return get_finding_data(db, finding_id)

    @server.tool()
    def oniops_attack_paths() -> dict:
        """Return the attack-surface graph and correlated multi-stage attack
        paths (OBSERVED vs INFERRED, with blast-radius scores) for the scope."""
        return attack_paths_data(db, scope_cidrs)

    @server.tool()
    def oniops_coverage(target: str = "") -> dict:
        """Summarise assessment coverage: finding counts and which targets have
        independently verified findings."""
        return coverage_data(db, target)

    @server.tool()
    def oniops_list_jobs(limit: int = 20) -> list[dict]:
        """List recent background assessment jobs and their status."""
        return list_jobs_data(db, limit)

    @server.tool()
    def oniops_exploration_graph(assessment: str = "") -> dict:
        """Return the exploration graph (investigation nodes/edges), optionally
        scoped to one assessment. Unverified investigation knowledge."""
        return exploration_graph_data(db, assessment)

    @server.tool()
    def oniops_search_traces(query: str, exclude_job: str = "", limit: int = 20) -> list[dict]:
        """Search worker step traces by keyword to reuse prior observations
        (unverified). Optionally exclude one job id."""
        return search_traces_data(db, query, exclude_job, limit)

    @server.tool()
    def oniops_list_captures(assessment: str = "", target: str = "", limit: int = 100) -> list[dict]:
        """List captured HTTP evidence exchanges (redacted)."""
        return list_captures_data(db, assessment, target, limit)

    @server.tool()
    def oniops_get_capture(capture_id: int) -> dict:
        """Fetch one captured HTTP exchange (redacted) by evidence id."""
        return get_capture_data(db, capture_id)

    @server.tool()
    def oniops_list_approvals(assessment: str = "", target: str = "", limit: int = 100) -> list[dict]:
        """List recorded action approval decisions (auto-approved/approved/denied/pending)."""
        return list_approvals_data(db, assessment, target, limit)

    @server.tool()
    def oniops_get_approval(decision_id: int) -> dict:
        """Fetch one approval decision by id."""
        return get_approval_data(db, decision_id)

    return server


def run_stdio(db_path: str | Path, cidrs: list[str]) -> int:
    """Run the MCP server over stdio (the default MCP transport)."""
    build_server(db_path, cidrs).run()
    return 0
