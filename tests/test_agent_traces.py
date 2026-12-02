"""Integration: run_agent records worker traces and the search_traces tool
reuses another worker's observation (phase 2B)."""
from __future__ import annotations

from oniops.agent import run_agent
from oniops.exploration import ExplorationStore


class _Bound:
    def __init__(self, replies):
        self._replies = list(replies)
        self._i = 0

    def chat(self, messages, **kw):
        txt = self._replies[self._i] if self._i < len(self._replies) else '{"final": "done"}'
        self._i += 1

        class _Res:
            text = txt
            error = None
        return _Res()


class _LLM:
    def __init__(self, replies):
        self._b = _Bound(replies)

    def for_role(self, role):
        return self._b


class _Resolved:
    def __init__(self, ip):
        self.ip = ip


class _Scope:
    cidrs = ["10.0.0.0/24"]

    def resolve(self, host):
        return _Resolved(host)


class _Runner:
    def run(self, cmd, timeout=0):
        class _R:
            out = "mocked"
        return _R()


def test_agent_records_and_reuses_traces(tmp_path):
    db = str(tmp_path / "data.sqlite")
    # Another worker already saw nginx on this host.
    ExplorationStore(db).record_trace(
        job_id="job-recon", worker="recon", step=1, tool="nmap",
        args={"target": "10.0.0.5"}, observation="80/tcp open http nginx 1.18")

    llm = _LLM([
        '{"thought": "check what others saw", "action": "search_traces", "args": {"query": "nginx"}}',
        '{"thought": "enough", "final": "reused prior recon"}',
    ])
    out = run_agent("probe web", "10.0.0.5", llm=llm, scope=_Scope(),
                    runner=_Runner(), db_path=db, worker="web", max_steps=4)

    assert out["completed"] is True
    assert out["goal_status"] == "reported"
    # The search step observed the recon worker's nginx note.
    search_step = next(s for s in out["steps"] if s["tool"] == "search_traces")
    assert "nginx" in search_step["observation"]
    # The web worker's own step was persisted as a trace.
    all_traces = ExplorationStore(db).list_traces()
    assert any(t["worker"] == "web" and t["tool"] == "search_traces" for t in all_traces)



def test_prove_goal_populates_exploration_graph(tmp_path):
    from oniops.findings import FindingsLedger
    db = str(tmp_path / "data.sqlite")
    # A verified finding already exists for the target.
    FindingsLedger(db).upsert(
        target_ip="10.0.0.5", port=80, title="Open admin panel",
        category="service_exposure", severity="HIGH", status="VERIFIED",
        evidence="HTTP/1.1 200 OK", repro_cmd=[])

    llm = _LLM([
        '{"thought": "it is proven", "prove_goal": "admin panel is open"}',
    ])
    out = run_agent("assess the web app", "10.0.0.5", llm=llm, scope=_Scope(),
                    runner=_Runner(), db_path=db, worker="web", max_steps=4)
    assert out["goal_status"] == "proven"

    graph = ExplorationStore(db).get_graph("assess the web app")
    kinds = sorted(n["kind"] for n in graph["nodes"])
    assert kinds == ["finding", "goal"]
    assert len(graph["edges"]) == 1 and graph["edges"][0]["rel"] == "proves"
    finding_node = next(n for n in graph["nodes"] if n["kind"] == "finding")
    assert finding_node["finding_id"] is not None  # anchored to the ledger
