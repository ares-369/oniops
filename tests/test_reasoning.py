"""Tests for cross-evidence reasoning (A4)."""
from __future__ import annotations

from oniops.reasoning import aggregate_confidence, detect_contradictions, path_proven


class TestConfidence:
    def test_weakest_link(self):
        assert aggregate_confidence(["HIGH", "HIGH", "LOW"]) == "LOW"
        assert aggregate_confidence(["HIGH", "MEDIUM"]) == "MEDIUM"
        assert aggregate_confidence(["HIGH"]) == "HIGH"
        assert aggregate_confidence([]) == "LOW"

    def test_path_proven(self):
        assert path_proven([{"status": "VERIFIED"}, {"status": "FIXED"}]) is True
        assert path_proven([{"status": "VERIFIED"}, {"status": "UNCONFIRMED"}]) is False
        assert path_proven([]) is False


class TestContradictions:
    def test_disproven_vs_verified(self):
        findings = [{"target_ip": "10.0.0.5", "port": 80, "title": "Open admin panel", "status": "VERIFIED"}]
        hyps = [{"target_ip": "10.0.0.5", "title": "Open admin panel", "status": "disproven"}]
        out = detect_contradictions(findings, hyps)
        assert len(out) == 1 and out[0]["type"] == "disproven_vs_verified"

    def test_no_contradiction_when_supported(self):
        findings = [{"target_ip": "10.0.0.5", "port": 80, "title": "Open admin", "status": "VERIFIED"}]
        hyps = [{"target_ip": "10.0.0.5", "title": "Open admin", "status": "supported"}]
        assert detect_contradictions(findings, hyps) == []

    def test_opposite_outcomes(self):
        findings = [
            {"target_ip": "10.0.0.5", "port": 443, "title": "Admin API exposed", "status": "VERIFIED"},
            {"target_ip": "10.0.0.5", "port": 443, "title": "Admin API protected", "status": "VERIFIED"},
        ]
        out = detect_contradictions(findings, [])
        assert any(o["type"] == "opposite_outcomes" for o in out)

    def test_unverified_findings_ignored(self):
        findings = [{"target_ip": "10.0.0.5", "port": 80, "title": "Open admin", "status": "UNCONFIRMED"}]
        hyps = [{"target_ip": "10.0.0.5", "title": "Open admin", "status": "disproven"}]
        assert detect_contradictions(findings, hyps) == []
