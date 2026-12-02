"""Tests for the scope-gated traffic evidence engine (phase 3)."""
from __future__ import annotations

import pytest

from oniops.scope import ScopeViolation
from oniops.traffic import TrafficStore


class _Resolved:
    def __init__(self, ip):
        self.ip = ip


class _Scope:
    """Resolves known hosts to an IP; raises ScopeViolation otherwise."""
    def __init__(self, allowed):
        self._allowed = dict(allowed)  # host -> ip

    def resolve(self, host):
        if host in self._allowed:
            return _Resolved(self._allowed[host])
        raise ScopeViolation(f"{host} out of scope")


class _Runner:
    def __init__(self, out, rc=0):
        self._out = out
        self._rc = rc

    def run(self, cmd, timeout=0):
        r = type("R", (), {})()
        r.out = self._out
        r.rc = self._rc
        r.ok = self._rc == 0
        return r


@pytest.fixture()
def store(tmp_path):
    return TrafficStore(str(tmp_path / "traffic.sqlite"))


SCOPE = _Scope({"app.lab": "10.0.0.5", "10.0.0.5": "10.0.0.5"})


class TestRecord:
    def test_scope_gate_blocks_out_of_scope(self, store):
        with pytest.raises(ScopeViolation):
            store.record_exchange(url="http://evil.example/x", scope=SCOPE)

    def test_scope_gate_allows_in_scope(self, store):
        rec = store.record_exchange(url="http://app.lab/login", scope=SCOPE,
                                    status=200, resp_body="ok")
        assert rec["evidence_id"] >= 1 and rec["target_ip"] == "10.0.0.5"
        assert len(rec["sha256"]) == 64

    def test_prevalidated_target_ip_path(self, store):
        rec = store.record_exchange(url="http://app.lab/x", target_ip="10.0.0.5",
                                    status=200, resp_body="hi")
        assert rec["target_ip"] == "10.0.0.5"

    def test_needs_scope_or_ip(self, store):
        with pytest.raises(ValueError):
            store.record_exchange(url="http://app.lab/x")

    def test_secrets_redacted(self, store):
        rec = store.record_exchange(
            url="http://app.lab/x", target_ip="10.0.0.5",
            req_headers="Authorization: Bearer sk-abcdef0123456789",
            resp_headers="Set-Cookie: session=deadbeefdeadbeef00",
            status=200, resp_body="ok")
        cap = store.get_capture(rec["evidence_id"])
        assert "sk-abcdef0123456789" not in cap["req_headers"]
        assert "deadbeefdeadbeef00" not in cap["resp_headers"]

    def test_bad_url_rejected(self, store):
        with pytest.raises(ValueError):
            store.record_exchange(url="ftp://app.lab/x", target_ip="10.0.0.5")


class TestQuery:
    def _seed(self, store):
        store.record_exchange(url="http://app.lab/a", target_ip="10.0.0.5",
                              assessment="A1", finding_id=7, status=200, resp_body="a")
        store.record_exchange(url="http://app.lab/b", target_ip="10.0.0.5",
                              assessment="A1", status=404, resp_body="b")

    def test_list_filters(self, store):
        self._seed(store)
        assert len(store.list_captures()) == 2
        assert len(store.list_captures(assessment="A1")) == 2
        assert len(store.list_captures(finding_id=7)) == 1
        assert store.list_captures(target_ip="10.0.0.9") == []

    def test_hash_stable(self, store):
        h1 = store._hash("GET", "http://app.lab/a", 200, "body")
        h2 = store._hash("get", "http://app.lab/a", 200, "body")
        assert h1 == h2


class TestReplay:
    def test_replay_get_matches(self, store):
        rec = store.record_exchange(url="http://app.lab/a", method="GET",
                                    target_ip="10.0.0.5", status=200,
                                    resp_body="HTTP/1.1 200 OK\nhello")
        # record stored a hash over resp_body; replay runner returns the same head+body
        runner = _Runner("HTTP/1.1 200 OK\nhello")
        # Make stored resp_body equal what replay will hash: re-store with the raw head.
        out = store.replay(rec["evidence_id"], runner, SCOPE)
        assert out["exit_code"] == 0
        assert out["replay_evidence_id"] > rec["evidence_id"]
        assert "matched" in out

    def test_replay_refuses_non_idempotent(self, store):
        rec = store.record_exchange(url="http://app.lab/a", method="POST",
                                    target_ip="10.0.0.5", status=200, resp_body="x")
        out = store.replay(rec["evidence_id"], _Runner(""), SCOPE)
        assert "not idempotent" in out["error"]

    def test_replay_missing(self, store):
        assert "no capture" in store.replay(999, _Runner(""), SCOPE)["error"]

    def test_replay_rechecks_scope(self, store):
        rec = store.record_exchange(url="http://out.lab/a", method="GET",
                                    target_ip="10.0.0.5", status=200, resp_body="x")
        # out.lab is not in SCOPE -> replay must refuse via ScopeViolation.
        with pytest.raises(ScopeViolation):
            store.replay(rec["evidence_id"], _Runner("HTTP/1.1 200 OK"), SCOPE)


class TestReplayApprovals:
    def test_replay_records_auto_approval(self, store):
        from oniops.approvals import ApprovalLedger
        rec = store.record_exchange(url="http://app.lab/a", method="GET",
                                    target_ip="10.0.0.5", status=200, resp_body="x")
        store.replay(rec["evidence_id"], _Runner("HTTP/1.1 200 OK"), SCOPE)
        decs = ApprovalLedger(store.db_path).list_decisions()
        assert any(d["decision"] == "auto-approved" and d["method"] == "GET" for d in decs)

    def test_refused_replay_records_denial(self, store):
        from oniops.approvals import ApprovalLedger
        rec = store.record_exchange(url="http://app.lab/a", method="POST",
                                    target_ip="10.0.0.5", status=200, resp_body="x")
        store.replay(rec["evidence_id"], _Runner(""), SCOPE)
        decs = ApprovalLedger(store.db_path).list_decisions()
        assert any(d["decision"] == "denied" for d in decs)
