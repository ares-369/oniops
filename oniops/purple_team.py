"""Purple-team detection coverage verification & ATT&CK Navigator export (Milestone 1.0.0 — E4)."""

from __future__ import annotations

from typing import Any


def evaluate_purple_coverage(
    executed_tests: list[dict[str, Any]],
    observed_alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Correlate authorized test executions against observed SIEM/Wazuh/Sigma alerts."""
    alert_techs: dict[str, list[dict[str, Any]]] = {}
    for a in observed_alerts or []:
        tid = str(a.get("technique") or a.get("mitre_id") or "").upper().strip()
        if tid:
            alert_techs.setdefault(tid, []).append(a)

    rows: list[dict[str, Any]] = []
    detected = 0
    rule_gaps: list[str] = []

    for t in executed_tests or []:
        tid = str(t.get("technique") or "").upper().strip()
        name = str(t.get("name") or tid or "unnamed")
        matched = alert_techs.get(tid, [])
        is_det = bool(matched)
        if is_det:
            detected += 1
        elif tid:
            rule_gaps.append(tid)
        rows.append({
            "test_id": t.get("id") or name,
            "name": name,
            "technique": tid,
            "detected": is_det,
            "alert_count": len(matched),
            "rules_fired": sorted({str(a.get("rule") or a.get("rule_id") or "") for a in matched if a.get("rule") or a.get("rule_id")}),
        })

    total = len(rows)
    rate = round((detected / total) * 100.0, 1) if total else 0.0
    return {
        "total_tests": total,
        "detected": detected,
        "missed": total - detected,
        "detection_rate_pct": rate,
        "rule_gaps": sorted(set(rule_gaps)),
        "results": rows,
    }


def export_navigator_layer(
    coverage: dict[str, Any],
    *,
    name: str = "OniOps Purple-Team Coverage",
) -> dict[str, Any]:
    """Export an ATT&CK Navigator v4.5 layer coloring detected (green) vs missed (red) techniques."""
    techniques = []
    for row in coverage.get("results") or []:
        tid = str(row.get("technique") or "").strip()
        if not tid or not tid.upper().startswith("T"):
            continue
        det = bool(row.get("detected"))
        techniques.append({
            "techniqueID": tid.upper(),
            "color": "#2e7d32" if det else "#c62828",
            "score": 100 if det else 0,
            "comment": f"{'DETECTED' if det else 'MISSED'} ({row.get('name', '')})",
            "enabled": True,
        })
    return {
        "name": name,
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Detection rate: {coverage.get('detection_rate_pct', 0)}% ({coverage.get('detected', 0)}/{coverage.get('total_tests', 0)})",
        "techniques": techniques,
    }
