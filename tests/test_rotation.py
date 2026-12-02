"""Per-intent LLM provider rotation (E)."""
from __future__ import annotations

from oniops.agent import run_agent
from oniops.planner import run_plan


class _ReplyBound:
    def __init__(self, text):
        self._text = text
        self.calls = 0

    def chat(self, messages, **kw):
        self.calls += 1
        t = self._text

        class _Res:
            text = t
            error = None
        return _Res()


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


def test_run_agent_uses_bound_override():
    # When a bound is supplied, run_agent must not fall back to for_role.
    override = _ReplyBound('{"final": "done"}')

    class _LLM:
        def for_role(self, role):
            raise AssertionError("for_role should not be called when bound is given")

    out = run_agent("probe", "10.0.0.5", llm=_LLM(), scope=_Scope(), runner=_Runner(),
                    bound=override, max_steps=3)
    assert out["completed"] is True and override.calls >= 1


def test_planner_rotates_providers(tmp_path):
    decompose = _ReplyBound('{"intents": ["i1", "i2"]}')

    class _LLM:
        def __init__(self):
            self.rotated = []

        def configured_providers(self):
            return ["alpha", "beta"]

        def for_role(self, role):
            return decompose  # decompose + reassess reuse this

        def for_provider(self, name, role="planner"):
            self.rotated.append(name)
            return _ReplyBound(f'{{"final": "done by {name}"}}')

    llm = _LLM()
    out = run_plan("assess", "10.0.0.5", llm=llm, scope=_Scope(), runner=_Runner(),
                   db_path=str(tmp_path / "p.sqlite"), max_intents=6)

    assert out["goal_status"] == "reported"
    assert out["intents_run"] == 2
    assert out["providers_used"] == ["alpha", "beta"]
    assert llm.rotated == ["alpha", "beta"]
