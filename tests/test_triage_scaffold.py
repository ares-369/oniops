"""Tests for 1.2.1 7-Question Triage Gate, VRT mapping, Surface Ranker, and Scaffolder."""

from oniops.engagement_scaffold import export_agent_skills, scaffold_engagement
from oniops.triage_vrt import map_to_vrt, rank_attack_surface, run_triage_gate


def test_triage_gate_and_vrt_mapping():
    vrt = map_to_vrt("mcp_poisoning", "CRITICAL")
    assert vrt["priority"] == "P1"
    assert vrt["cwe"] == "CWE-74"

    good = {
        "target_ip": "10.0.0.150",
        "title": "Horizontal BOLA",
        "category": "bola",
        "severity": "CRITICAL",
        "status": "VERIFIED",
        "evidence": "200 OK peer body",
        "repro_cmd": ["curl", "http://10.0.0.150/api/orders/1"],
        "remediation": "Enforce object ownership",
    }
    res = run_triage_gate(good)
    assert res["ready_to_report"] is True
    assert res["score"] == "7/7"

    leaked = {**good, "evidence": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdef123456"}
    res2 = run_triage_gate(leaked, existing_keys={res["dedup_key"]})
    assert res2["ready_to_report"] is False
    assert res2["passed_count"] == 5


def test_rank_attack_surface():
    ranked = rank_attack_surface([
        {"url": "https://app.lab/about"},
        {"url": "https://app.lab/mcp/sse", "service": "mcp"},
        {"url": "https://app.lab/graphql", "notes": "introspection enabled"},
        {"url": "https://app.lab/oauth/authorize?redirect=https://x"},
    ])
    by_url = {r["target"]: r for r in ranked}
    assert by_url["https://app.lab/mcp/sse"]["recommended_next"] == "oniops mcp-audit"
    assert ranked[0]["priority_score"] > ranked[-1]["priority_score"]
    assert ranked[-1]["target"] == "https://app.lab/about"


def test_scaffold_engagement_and_export_skills(tmp_path):
    eng = scaffold_engagement(tmp_path / "eng1", "ACME-Q4", preset="ai-redteam", targets=["10.0.0.10"])
    assert len(eng["files"]) == 3
    assert (tmp_path / "eng1" / "scope.yaml").exists()
    assert (tmp_path / "eng1" / "checkpoint.json").exists()

    sk = export_agent_skills(tmp_path / "skills")
    assert sk["skill_count"] == 3
    assert (tmp_path / "skills" / "oniops-agentic-redteam" / "SKILL.md").exists()
