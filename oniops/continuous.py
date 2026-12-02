"""Change-aware continuous reassessment & remediation SLA tracking (Milestone 1.0.0 — E3)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

_DEFAULT_SLA_DAYS = {"CRITICAL": 7, "HIGH": 14, "MEDIUM": 30, "LOW": 90}


def diff_surface_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two attack-surface snapshots to drive change-aware reassessment."""
    base_ports = set(baseline.get("ports") or [])
    curr_ports = set(current.get("ports") or [])
    base_routes = set(baseline.get("routes") or [])
    curr_routes = set(current.get("routes") or [])
    base_mcp = dict(baseline.get("mcp_fingerprints") or {})
    curr_mcp = dict(current.get("mcp_fingerprints") or {})
    base_findings = set(baseline.get("finding_keys") or [])
    curr_findings = set(current.get("finding_keys") or [])

    new_ports = sorted(curr_ports - base_ports)
    closed_ports = sorted(base_ports - curr_ports)
    new_routes = sorted(curr_routes - base_routes)
    removed_routes = sorted(base_routes - curr_routes)
    mutated_mcp = sorted(k for k in set(base_mcp) & set(curr_mcp) if base_mcp[k] != curr_mcp[k])
    added_mcp = sorted(set(curr_mcp) - set(base_mcp))
    new_findings = sorted(curr_findings - base_findings)
    remediated_findings = sorted(base_findings - curr_findings)

    drift = bool(new_ports or new_routes or mutated_mcp or added_mcp or new_findings)
    reinvestigate_targets = sorted({*new_ports, *new_routes, *mutated_mcp, *added_mcp})
    return {
        "drift_detected": drift,
        "new_ports": new_ports,
        "closed_ports": closed_ports,
        "new_routes": new_routes,
        "removed_routes": removed_routes,
        "mutated_mcp_tools": mutated_mcp,
        "added_mcp_tools": added_mcp,
        "new_findings": new_findings,
        "remediated_findings": remediated_findings,
        "reinvestigate_targets": reinvestigate_targets,
    }


def compute_remediation_sla(
    findings: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    sla_days: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Evaluate open findings against severity-based remediation SLAs."""
    ref = now or datetime.now(timezone.utc)
    policy = {**_DEFAULT_SLA_DAYS, **(sla_days or {})}
    overdue: list[dict[str, Any]] = []
    within_sla = 0
    closed = 0

    for f in findings or []:
        status = str(f.get("status") or "OPEN").upper()
        if status in ("FIXED", "CLOSED", "REMEDIATED"):
            closed += 1
            continue
        sev = str(f.get("severity") or "MEDIUM").upper()
        limit_days = policy.get(sev, 30)
        created_str = str(f.get("created") or "").strip()
        try:
            created_dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            within_sla += 1
            continue
        age_days = (ref - created_dt).total_seconds() / 86400.0
        if age_days > limit_days:
            overdue.append({
                "id": f.get("id"),
                "title": f.get("title") or "",
                "severity": sev,
                "age_days": round(age_days, 1),
                "sla_days": limit_days,
            })
        else:
            within_sla += 1

    return {
        "total": len(findings or []),
        "closed": closed,
        "within_sla": within_sla,
        "overdue_count": len(overdue),
        "overdue": overdue,
    }
