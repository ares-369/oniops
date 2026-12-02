"""Tests for the event-driven investigation planner (phase 4)."""
from __future__ import annotations

from oniops.exploration import ExplorationStore
from oniops.findings import FindingsLedger
from oniops.planner import run_plan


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


def test_plan_reaches_proven_on_verified_finding(tmp_path):
    db = str(tmp_path / "data.sqlite")
    FindingsLedger(db).upsert(
        target_ip="10.0.0.5", port=80, title="Open admin panel",
        category="service_exposure", severity="HIGH", status="VERIFIED",
        evidence="HTTP/1.1 200 OK", repro_cmd=[])

    llm = _LLM([
        '{"intents": ["check authentication", "test access control"]}',  # decompose
        '{"prove_goal": "admin panel is open"}',                          # worker 1
    ])
    out = run_plan("assess the admin panel", "10.0.0.5", llm=llm, scope=_Scope(),
                   runner=_Runner(), db_path=db, max_intents=6, max_worker_steps=4)

    assert out["goal_status"] == "proven"
    assert out["intents_run"] == 1
    assert len(out["verified_findings"]) == 1

    graph = ExplorationStore(db).get_graph("assess the admin panel")
    kinds = sorted(n["kind"] for n in graph["nodes"])
    # goal + 2 intents + 1 finding
    assert kinds == ["finding", "goal", "intent", "intent"]
    assert any(e["rel"] == "proves" for e in graph["edges"])
    assert any(e["rel"] == "spawns" for e in graph["edges"])


def test_plan_reports_when_nothing_proven(tmp_path):
    db = str(tmp_path / "data.sqlite")
    llm = _LLM([
        '{"intents": ["probe the service"]}',   # decompose -> 1 intent
        '{"final": "nothing conclusive"}',       # worker 1 finalises, no proof
        '{"new_intents": []}',                   # reassess adds nothing
    ])
    out = run_plan("look at the service", "10.0.0.5", llm=llm, scope=_Scope(),
                   runner=_Runner(), db_path=db, max_intents=6, max_worker_steps=4)

    assert out["goal_status"] == "reported"
    assert out["intents_run"] == 1
    assert out["verified_findings"] == []
    # The run intent is marked done, none left open.
    assert ExplorationStore(db).next_open_intent("look at the service") is None


def test_plan_requires_db():
    import pytest
    with pytest.raises(ValueError):
        run_plan("x", "10.0.0.5", llm=_LLM([]), scope=_Scope(),
                 runner=_Runner(), db_path="")


def test_plan_forwards_auth_header(tmp_path, monkeypatch):
    import oniops.planner as P
    seen = []
    monkeypatch.setattr(P, "run_agent", lambda *a, **k: (seen.append(k.get("auth_header")) or
                                                          {"goal_status": "reported", "final": "x"}))
    llm = _LLM(['{"intents": ["one"]}', '{"new_intents": []}'])
    run_plan("g", "10.0.0.5", llm=llm, scope=_Scope(), runner=_Runner(),
             db_path=str(tmp_path / "a.sqlite"), auth_header="Authorization: Bearer abc")
    assert seen == ["Authorization: Bearer abc"]



def test_plan_records_counter_reviewed_hypothesis(tmp_path):
    from oniops.exploration import ExplorationStore
    planner_bound = _Bound(['{"intents": ["probe the service"]}',
                            '{"final": "the service returned 200"}',
                            '{"new_intents": []}'])
    verifier_bound = _Bound(['{"stance": "disconfirmed", "reasons": ["a 200 on a public page is benign"]}'])

    class _RoleLLM:
        def for_role(self, role):
            return verifier_bound if role == "verifier" else planner_bound

    db = str(tmp_path / "c.sqlite")
    out = run_plan("assess", "10.0.0.5", llm=_RoleLLM(), scope=_Scope(), runner=_Runner(),
                   db_path=db, max_intents=6, challenge=True)
    g = ExplorationStore(db).get_graph("assess")
    hyps = [n for n in g["nodes"] if n["kind"] == "hypothesis"]
    assert len(hyps) == 1 and hyps[0]["status"] == "disproven"
    assert any(e["rel"] == "yields" for e in g["edges"])
    assert out["intents"][0]["hypothesis"] == "disproven"


def test_plan_challenge_can_be_disabled(tmp_path):
    from oniops.exploration import ExplorationStore
    llm = _LLM(['{"intents": ["probe"]}', '{"final": "x"}', '{"new_intents": []}'])
    db = str(tmp_path / "d.sqlite")
    run_plan("noassess", "10.0.0.5", llm=llm, scope=_Scope(), runner=_Runner(),
             db_path=db, max_intents=6, challenge=False)
    g = ExplorationStore(db).get_graph("noassess")
    assert [n for n in g["nodes"] if n["kind"] == "hypothesis"] == []
