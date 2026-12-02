"""Tests for the read-only MCP data helpers (phase 1C).

The pure data helpers must not require the optional ``mcp`` package; only the
server build does (guarded with importorskip).
"""
from __future__ import annotations

import pytest

from oniops import mcp_server as M
from oniops.findings import FindingsLedger


@pytest.fixture()
def db(tmp_path):
    path = str(tmp_path / "f.sqlite")
    led = FindingsLedger(path)
    led.upsert(target_ip="10.0.0.5", port=80, title="Open admin",
               category="service_exposure", severity="HIGH", status="VERIFIED",
               evidence="HTTP/1.1 200 OK", repro_cmd=[])
    led.upsert(target_ip="10.0.0.5", port=443, title="Weak TLS",
               category="service_exposure", severity="LOW", status="UNCONFIRMED",
               evidence="tls1.0", repro_cmd=[])
    led.upsert(target_ip="10.0.0.9", port=22, title="SSH banner",
               category="service_exposure", severity="LOW", status="UNCONFIRMED",
               evidence="OpenSSH", repro_cmd=[])
    return path


class TestListFindings:
    def test_all(self, db):
        assert len(M.list_findings_data(db)) == 3

    def test_target_filter(self, db):
        rows = M.list_findings_data(db, target="10.0.0.5")
        assert {r["target_ip"] for r in rows} == {"10.0.0.5"}

    def test_status_filter(self, db):
        rows = M.list_findings_data(db, status="verified")
        assert [r["title"] for r in rows] == ["Open admin"]

    def test_limit_bounds(self, db):
        assert len(M.list_findings_data(db, limit=0)) >= 1  # clamped to >=1


class TestGetFinding:
    def test_missing(self, db):
        assert "error" in M.get_finding_data(db, 9999)

    def test_present(self, db):
        rows = M.list_findings_data(db, status="verified")
        got = M.get_finding_data(db, rows[0]["id"])
        assert got["title"] == "Open admin"


class TestCoverage:
    def test_rollup(self, db):
        cov = M.coverage_data(db)
        assert cov["total_findings"] == 3
        assert cov["by_status"]["VERIFIED"] == 1
        assert cov["by_status"]["UNCONFIRMED"] == 2
        tgt = {t["target_ip"]: t for t in cov["targets"]}
        assert tgt["10.0.0.5"]["has_verified"] is True
        assert tgt["10.0.0.9"]["has_verified"] is False


class TestAttackPathsDefensive:
    def test_empty_db_does_not_crash(self, db):
        out = M.attack_paths_data(db, ["10.0.0.0/24"])
        assert "attack_paths" in out


class TestJobs:
    def test_empty(self, db):
        assert M.list_jobs_data(db) == []


class TestServerBuild:
    def test_tools_registered(self, db):
        pytest.importorskip("mcp")
        import asyncio
        srv = M.build_server(db, ["10.0.0.0/24"])
        names = {t.name for t in asyncio.run(srv.list_tools())}
        assert names == {
            "oniops_list_findings", "oniops_get_finding", "oniops_attack_paths",
            "oniops_coverage", "oniops_list_jobs", "oniops_exploration_graph",
            "oniops_search_traces", "oniops_list_captures", "oniops_get_capture",
            "oniops_list_approvals", "oniops_get_approval",
        }

    def test_approval_tools_data(self, db):
        from oniops.approvals import ApprovalLedger
        ApprovalLedger(db).evaluate_and_record(action="GET /x", method="GET",
                                               assessment="A1", target="10.0.0.5")
        assert len(M.list_approvals_data(db, assessment="A1")) == 1
        assert "error" in M.get_approval_data(db, 9999)


class TestTrafficTools:
    def test_list_and_get(self, db):
        from oniops.traffic import TrafficStore
        ts = TrafficStore(db)
        rec = ts.record_exchange(url="http://app.lab/x", target_ip="10.0.0.5",
                                 assessment="A1", status=200, resp_body="ok")
        assert len(M.list_captures_data(db, assessment="A1")) == 1
        got = M.get_capture_data(db, rec["evidence_id"])
        assert got["target_ip"] == "10.0.0.5"
        assert "error" in M.get_capture_data(db, 9999)


class TestExplorationTools:
    def test_graph_and_trace_search(self, db):
        from oniops.exploration import ExplorationStore
        st = ExplorationStore(db)
        g = st.add_node("goal", "assess", assessment="A1", target_ip="10.0.0.5")
        f = st.add_node("finding", "open admin", assessment="A1", target_ip="10.0.0.5")
        st.add_edge(g, f, "proves")
        st.record_trace(job_id="j1", worker="recon", step=1, tool="nmap",
                        args={}, observation="nginx on 80")
        graph = M.exploration_graph_data(db, "A1")
        assert len(graph["nodes"]) == 2 and len(graph["edges"]) == 1
        hits = M.search_traces_data(db, "nginx")
        assert len(hits) == 1 and hits[0]["worker"] == "recon"
