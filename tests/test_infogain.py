"""A3: information-gain intent parsing and priority ordering."""
from __future__ import annotations

from oniops.exploration import ExplorationStore
from oniops.planner import _parse_intents


def test_parse_intents_strings_and_objects():
    assert _parse_intents(["a", "b"]) == [("a", 3), ("b", 3)]
    out = _parse_intents([{"intent": "x", "gain": 5}, {"intent": "y", "gain": 1}])
    assert out == [("x", 5), ("y", 1)]


def test_parse_intents_clamps_and_defaults():
    assert _parse_intents([{"intent": "x", "gain": 99}]) == [("x", 5)]
    assert _parse_intents([{"intent": "x", "gain": "bad"}]) == [("x", 3)]
    assert _parse_intents([{"intent": ""}, None, {"gain": 2}]) == []


def test_next_open_intent_is_highest_gain_first(tmp_path):
    st = ExplorationStore(str(tmp_path / "e.sqlite"))
    st.add_node("intent", "low", assessment="A", status="open", priority=1)
    st.add_node("intent", "high", assessment="A", status="open", priority=5)
    st.add_node("intent", "mid", assessment="A", status="open", priority=3)
    assert st.next_open_intent("A")["title"] == "high"
    order = [n["title"] for n in st.open_intents("A")]
    assert order == ["high", "mid", "low"]
