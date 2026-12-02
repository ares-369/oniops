"""Tests for interception-approval records (F)."""
from __future__ import annotations

import pytest

from oniops.approvals import ApprovalLedger, classify_action


class TestClassify:
    def test_read_only_low(self):
        c = classify_action("GET", "http://app.lab/x")
        assert c["risk"] == "low" and c["requires_approval"] is False

    def test_state_changing_high(self):
        c = classify_action("POST", "http://app.lab/users")
        assert c["risk"] == "high" and c["requires_approval"] is True

    def test_destructive_critical(self):
        c = classify_action("POST", "drop table users")
        assert c["risk"] == "critical" and c["requires_approval"] is True


@pytest.fixture()
def led(tmp_path):
    return ApprovalLedger(str(tmp_path / "appr.sqlite"))


class TestLedger:
    def test_auto_approve_low(self, led):
        d = led.evaluate_and_record(action="GET /x", method="GET", target="10.0.0.5",
                                    assessment="A1")
        assert d["decision"] == "auto-approved" and d["risk"] == "low"
        assert len(d["sha256"]) == 64

    def test_high_risk_pending(self, led):
        d = led.evaluate_and_record(action="POST /users", method="POST", assessment="A1")
        assert d["decision"] == "pending" and d["risk"] == "high"

    def test_explicit_deny(self, led):
        d = led.evaluate_and_record(action="DELETE /u/1", method="DELETE",
                                    approved=False, reason="out of RoE")
        assert d["decision"] == "denied"

    def test_bad_decision_rejected(self, led):
        with pytest.raises(ValueError):
            led.record(action="x", decision="maybe")

    def test_list_and_get(self, led):
        a = led.evaluate_and_record(action="GET /a", method="GET", assessment="A1",
                                    target="10.0.0.5")
        led.evaluate_and_record(action="GET /b", method="GET", assessment="A2")
        assert len(led.list_decisions()) == 2
        assert len(led.list_decisions(assessment="A1")) == 1
        assert len(led.list_decisions(target="10.0.0.5")) == 1
        assert led.get_decision(a["id"])["action"] == "GET /a"

    def test_secrets_redacted(self, led):
        d = led.evaluate_and_record(
            action="GET /x?token=sk-abcdef0123456789", method="GET")
        got = led.get_decision(d["id"])
        assert "sk-abcdef0123456789" not in got["action"]
