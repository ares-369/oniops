"""Tests for proof-of-exploit scoring and benchmark detection scoring (phase 5)."""
from __future__ import annotations

from oniops.benchmark import score_detection
from oniops.findings import FindingsLedger, compute_proof_score
from oniops.traffic import TrafficStore


class TestProofScore:
    def test_verified_beats_unconfirmed(self):
        hi = compute_proof_score("VERIFIED", "HIGH", has_repro=True,
                                 has_evidence_hash=True, capture_count=2)
        lo = compute_proof_score("UNCONFIRMED", "LOW")
        assert hi > lo
        assert hi <= 100 and lo >= 0

    def test_captures_and_repro_raise_score(self):
        bare = compute_proof_score("VERIFIED", "MEDIUM")
        rich = compute_proof_score("VERIFIED", "MEDIUM", has_repro=True,
                                   has_evidence_hash=True, capture_count=3)
        assert rich > bare

    def test_unconfirmed_stays_low_regardless(self):
        # No severity input here: proof is about evidence, not claimed impact.
        assert compute_proof_score("UNCONFIRMED", "HIGH") < 40

    def test_ledger_exposes_proof_score_and_captures(self, tmp_path):
        db = str(tmp_path / "f.sqlite")
        led = FindingsLedger(db)
        fid = led.upsert(target_ip="10.0.0.5", port=80, title="Open admin",
                         category="service_exposure", severity="HIGH",
                         status="VERIFIED", evidence="HTTP/1.1 200 OK",
                         repro_cmd=["curl", "http://10.0.0.5/admin"])
        TrafficStore(db).record_exchange(url="http://10.0.0.5/admin",
                                         target_ip="10.0.0.5", finding_id=fid,
                                         status=200, resp_body="ok")
        f = led.get(fid)
        assert f["capture_count"] == 1
        assert f["proof_score"] > 70  # verified + repro + hash + a capture


class TestScoreDetection:
    def test_perfect(self):
        found = [{"category": "bola", "title": "x", "status": "VERIFIED"},
                 {"category": "sqli", "title": "y", "status": "VERIFIED"}]
        r = score_detection(["bola", "sqli"], found)
        assert r["recall"] == 1.0 and r["false_negatives"] == 0 and r["score"] == 100

    def test_misses_and_false_positives(self):
        found = [{"category": "bola", "title": "x", "status": "VERIFIED"},
                 {"category": "noise", "title": "z", "status": "VERIFIED"}]
        r = score_detection(["bola", "sqli"], found)
        assert r["true_positives"] == 1
        assert r["false_negatives"] == 1  # sqli missed
        assert r["false_positives"] == 1  # noise is unexpected
        assert 0 < r["score"] < 100

    def test_unverified_findings_do_not_count(self):
        found = [{"category": "bola", "title": "x", "status": "UNCONFIRMED"}]
        r = score_detection(["bola"], found)
        assert r["true_positives"] == 0 and r["recall"] == 0.0
