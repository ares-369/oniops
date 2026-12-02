"""A5: cross-assessment memory."""
from __future__ import annotations

from oniops.exploration import ExplorationStore
from oniops.planner import _decompose


class _Cap:
    def __init__(self, reply):
        self.reply = reply
        self.seen = None

    def chat(self, messages, **kw):
        self.seen = messages

        class _R:
            text = self.reply
        _R.text = self.reply
        return _R()


class _Scope:
    cidrs = ["10.0.0.0/24"]


def test_prior_hypotheses_cross_assessment(tmp_path):
    st = ExplorationStore(str(tmp_path / "e.sqlite"))
    st.add_node("hypothesis", "SQLi on /login", assessment="old", target_ip="10.0.0.5", status="disproven")
    st.add_node("hypothesis", "BOLA on /users", assessment="old", target_ip="10.0.0.5", status="supported")
    st.add_node("hypothesis", "current one", assessment="new", target_ip="10.0.0.5", status="supported")
    out = st.prior_hypotheses("10.0.0.5", exclude_assessment="new")
    titles = {h["title"] for h in out}
    assert titles == {"SQLi on /login", "BOLA on /users"}
    assert st.prior_hypotheses("10.0.0.9", exclude_assessment="new") == []


def test_decompose_includes_prior_memory():
    cap = _Cap('{"intents": [{"intent": "x", "gain": 3}]}')
    _decompose(cap, "assess", "10.0.0.5", _Scope(), prior="previously disproven (skip): SQLi on /login")
    user = cap.seen[-1]["content"]
    assert "Prior investigation memory" in user and "SQLi on /login" in user

    cap2 = _Cap('{"intents": []}')
    _decompose(cap2, "assess", "10.0.0.5", _Scope())
    assert "Prior investigation memory" not in cap2.seen[-1]["content"]
