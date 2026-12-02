"""Tests for 1.0.0 narrative (E1), steering (E2), continuous drift (E3), and purple-team (E4)."""

from datetime import datetime, timezone

from oniops.continuous import compute_remediation_sla, diff_surface_snapshots
from oniops.narrative import build_attack_narrative
from oniops.purple_team import evaluate_purple_coverage, export_navigator_layer
from oniops.steering import SteeringController


def test_attack_narrative_generation():
    res = build_attack_narrative(
        "Q4-Lab",
        [
            {"title": "BOLA on /orders", "severity": "HIGH", "status": "VERIFIED", "target": "10.0.0.10", "attack_technique": "T1190", "evidence_sha256": "a" * 64, "remediation": "Enforce object ownership"},
            {"title": "CORS reflection", "severity": "MEDIUM", "status": "VERIFIED", "target": "10.0.0.10", "remediation": "Allowlist origins"},
        ],
        chains=[{"status": "VERIFIED_CHAIN", "foothold_principal": "web", "target": "admin", "hops": [{"from": "web", "relation": "AssumeRole", "to": "admin"}]}],
    )
    assert res["finding_count"] == 2
    assert "T1190" in res["techniques"]
    assert "# Attack Narrative — Q4-Lab" in res["markdown"]
    assert "Enforce object ownership" in res["markdown"]


def test_steering_controller_pause_priority_and_approvals():
    sc = SteeringController()
    sc.pause()
    assert sc.is_paused() is True
    sc.resume()
    assert sc.is_paused() is False
    sc.set_intent_priority("intent-1", 9.5)
    assert sc.get_priority("intent-1") == 9.5
    sc.add_note("Focus on /admin API")
    assert sc.drain_notes() == ["Focus on /admin API"]
    assert sc.drain_notes() == []

    sc.request_approval("act-1", "Run intrusive auth check", risk="high", target="10.0.0.10")
    assert sc.is_approved("act-1") is False
    sc.decide_approval("act-1", "approved", operator="arun", note="authorized window")
    assert sc.is_approved("act-1") is True


def test_continuous_surface_diff_and_sla():
    diff = diff_surface_snapshots(
        {"ports": ["80", "443"], "routes": ["/login"], "mcp_fingerprints": {"calc": "aaa"}, "finding_keys": ["F1"]},
        {"ports": ["80", "443", "8443"], "routes": ["/login", "/admin"], "mcp_fingerprints": {"calc": "bbb"}, "finding_keys": ["F2"]},
    )
    assert diff["drift_detected"] is True
    assert diff["new_ports"] == ["8443"]
    assert diff["mutated_mcp_tools"] == ["calc"]
    assert diff["remediated_findings"] == ["F1"]
    assert diff["new_findings"] == ["F2"]

    now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
    sla = compute_remediation_sla([
        {"id": 1, "title": "Old crit", "severity": "CRITICAL", "status": "OPEN", "created": "2026-11-20T00:00:00Z"},
        {"id": 2, "title": "Fresh high", "severity": "HIGH", "status": "OPEN", "created": "2026-12-01T00:00:00Z"},
        {"id": 3, "title": "Closed", "severity": "LOW", "status": "FIXED", "created": "2026-01-01T00:00:00Z"},
    ], now=now)
    assert sla["overdue_count"] == 1
    assert sla["within_sla"] == 1
    assert sla["closed"] == 1


def test_purple_team_coverage_and_navigator_layer():
    cov = evaluate_purple_coverage(
        [
            {"id": "t1", "name": "Port scan", "technique": "T1046"},
            {"id": "t2", "name": "Kerberoasting", "technique": "T1558.003"},
        ],
        [{"technique": "T1046", "rule": "wazuh-5710"}],
    )
    assert cov["detected"] == 1
    assert cov["missed"] == 1
    assert cov["detection_rate_pct"] == 50.0
    assert cov["rule_gaps"] == ["T1558.003"]

    layer = export_navigator_layer(cov)
    assert layer["domain"] == "enterprise-attack"
    colors = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    assert colors["T1046"] == "#2e7d32"
    assert colors["T1558.003"] == "#c62828"
