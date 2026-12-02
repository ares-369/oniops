"""Tests for the adaptive target noise governor (G)."""
from __future__ import annotations

from oniops.ratelimit import NoiseGovernor


def _feed(gov, target, pattern):
    for ch in pattern:
        gov.observe(target, status=503 if ch == "x" else 200)


class TestNoiseGovernor:
    def test_clean_target_is_normal(self):
        g = NoiseGovernor(window=10)
        _feed(g, "t", "..........")  # all good
        assert g.level("t") == "normal"
        assert g.extra_delay("t") == 0.0
        assert g.should_pause("t") is False

    def test_escalates_with_bad_ratio(self):
        g = NoiseGovernor(window=10)
        _feed(g, "t", "x.........")   # 10% bad -> normal
        assert g.level("t") == "normal"
        g = NoiseGovernor(window=10)
        _feed(g, "t", "xx........")   # 20% -> throttled
        assert g.level("t") == "throttled" and g.extra_delay("t") > 0
        g = NoiseGovernor(window=10)
        _feed(g, "t", "xxxx......")   # 40% -> minimal
        assert g.level("t") == "minimal"
        g = NoiseGovernor(window=10)
        _feed(g, "t", "xxxxxxx...")   # 70% -> paused
        assert g.level("t") == "paused" and g.should_pause("t") is True

    def test_signal_types(self):
        g = NoiseGovernor(window=4)
        g.observe("t", error=True)
        g.observe("t", blocked=True)
        g.observe("t", latency=5.0, latency_budget=1.0)
        g.observe("t", status=429)
        assert g.should_pause("t")  # all four bad

    def test_recommended_concurrency(self):
        g = NoiseGovernor(window=4)
        for _ in range(4):
            g.observe("t", status=200)
        assert g.recommended_concurrency("t", 8) == 8
        g2 = NoiseGovernor(window=4)
        for _ in range(4):
            g2.observe("t", status=503)
        assert g2.recommended_concurrency("t", 8) == 0  # paused

    def test_targets_are_independent(self):
        g = NoiseGovernor(window=4)
        for _ in range(4):
            g.observe("bad", status=503)
        for _ in range(4):
            g.observe("good", status=200)
        assert g.should_pause("bad") and not g.should_pause("good")

    def test_window_slides(self):
        g = NoiseGovernor(window=4)
        for _ in range(4):
            g.observe("t", status=503)   # paused
        assert g.should_pause("t")
        for _ in range(4):
            g.observe("t", status=200)   # recovers as window fills with good
        assert g.level("t") == "normal"
