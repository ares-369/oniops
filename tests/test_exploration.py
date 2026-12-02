"""Tests for the exploration graph + worker-trace store (phase 2A/2B)."""
from __future__ import annotations

import pytest

from oniops.exploration import EDGE_RELS, NODE_KINDS, ExplorationStore


@pytest.fixture()
def store(tmp_path):
    return ExplorationStore(str(tmp_path / "expl.sqlite"))


class TestExplorationGraph:
    def test_add_node_and_anchor(self, store):
        nid = store.add_node("fact", "port 80 open", assessment="A1",
                             target_ip="10.0.0.5", finding_id=7, detail="nmap said so")
        g = store.get_graph("A1")
        assert len(g["nodes"]) == 1
        n = g["nodes"][0]
        assert n["id"] == nid and n["kind"] == "fact"
        assert n["target_ip"] == "10.0.0.5" and n["finding_id"] == 7

    def test_all_kinds_accepted(self, store):
        for k in NODE_KINDS:
            store.add_node(k, f"a {k}", assessment="K")
        assert len(store.get_graph("K")["nodes"]) == len(NODE_KINDS)

    def test_bad_kind_rejected(self, store):
        with pytest.raises(ValueError):
            store.add_node("exploit", "nope")

    def test_edges_typed_and_idempotent(self, store):
        a = store.add_node("goal", "assess app", assessment="A1")
        b = store.add_node("intent", "find auth", assessment="A1")
        e1 = store.add_edge(a, b, "spawns")
        e2 = store.add_edge(a, b, "spawns")  # duplicate
        assert e1 == e2
        assert len(store.get_graph("A1")["edges"]) == 1

    def test_bad_rel_rejected(self, store):
        a = store.add_node("goal", "g")
        b = store.add_node("fact", "f")
        with pytest.raises(ValueError):
            store.add_edge(a, b, "owns")

    def test_graph_scope_filters_foreign_edges(self, store):
        a = store.add_node("goal", "g", assessment="A1")
        b = store.add_node("fact", "f", assessment="A2")
        store.add_edge(a, b, "relates")  # crosses assessments
        g1 = store.get_graph("A1")
        assert [n["id"] for n in g1["nodes"]] == [a]
        assert g1["edges"] == []  # dst not in A1's node set


class TestWorkerTraces:
    def _seed(self, store):
        store.record_trace(job_id="job-recon", worker="recon", step=1,
                           tool="nmap", args={"target": "10.0.0.5"},
                           observation="80/tcp open http nginx")
        store.record_trace(job_id="job-web", worker="web", step=1,
                           tool="httpx", args={"target": "10.0.0.5", "path": "/admin"},
                           observation="200 OK title=Admin Login")

    def test_list_and_get(self, store):
        self._seed(store)
        assert len(store.list_traces()) == 2
        assert len(store.list_traces(job_id="job-recon")) == 1
        t = store.list_traces(job_id="job-web")[0]
        assert store.get_trace(t["id"])["tool"] == "httpx"

    def test_search_matches_observation(self, store):
        self._seed(store)
        hits = store.search_traces("nginx")
        assert len(hits) == 1 and hits[0]["tool"] == "nmap"

    def test_search_excludes_own_job(self, store):
        self._seed(store)
        # The web worker searches for the target but must not see its own job.
        hits = store.search_traces("10.0.0.5", exclude_job="job-web")
        assert {h["job_id"] for h in hits} == {"job-recon"}

    def test_empty_query_returns_nothing(self, store):
        self._seed(store)
        assert store.search_traces("") == []

    def test_observation_secrets_redacted(self, store):
        store.record_trace(job_id="j", worker="w", step=1, tool="httpx",
                           args={"h": "Authorization: Bearer sk-abcdef0123456789"},
                           observation="Set-Cookie: session=deadbeefdeadbeef00")
        t = store.list_traces(job_id="j")[0]
        assert "deadbeefdeadbeef00" not in t["observation"]
        assert "sk-abcdef0123456789" not in t["args"]


def test_edge_rels_and_kinds_are_frozen():
    assert "proves" in EDGE_RELS and "hypothesis" in NODE_KINDS
