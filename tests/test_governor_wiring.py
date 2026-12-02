"""Governor wiring: run_agent pauses on instability; planner stops on pause (G)."""
from __future__ import annotations

from oniops.agent import run_agent
from oniops.planner import run_plan
from oniops.ratelimit import NoiseGovernor


class _Bound:
    def __init__(self, replies):
        self._r = list(replies); self._i = 0

    def chat(self, messages, **kw):
        txt = self._r[self._i] if self._i < len(self._r) else '{"final": "done"}'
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


def test_run_agent_pauses_under_governed_instability(tmp_path):
    gov = NoiseGovernor(window=10)
    for _ in range(10):
        gov.observe("10.0.0.5", status=503)   # target is already unstable
    llm = _LLM(['{"action": "search_traces", "args": {"query": "x"}}'])
    out = run_agent("probe", "10.0.0.5", llm=llm, scope=_Scope(), runner=_Runner(),
                    db_path=str(tmp_path / "d.sqlite"), governor=gov,
                    sleep=lambda _s: None, max_steps=5)
    assert out["goal_status"] == "paused"
    assert out["completed"] is False


def test_plan_stops_on_paused_worker(tmp_path, monkeypatch):
    import oniops.planner as P
    monkeypatch.setattr(
        P, "run_agent",
        lambda *a, **k: {"goal_status": "paused", "final": "paused", "steps": []})
    llm = _LLM(['{"intents": ["one", "two", "three"]}'])
    out = run_plan("assess", "10.0.0.5", llm=llm, scope=_Scope(), runner=_Runner(),
                   db_path=str(tmp_path / "p.sqlite"), max_intents=6)
    assert out["goal_status"] == "paused"
    assert out["intents_run"] == 1  # stopped after the first paused worker
