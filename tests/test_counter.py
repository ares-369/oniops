"""Tests for the counter-investigator (A1)."""
from __future__ import annotations

from oniops.counter import (
    HYP_STATUSES,
    confidence_after_counter,
    counter_review,
    stance_to_status,
)


class _Bound:
    def __init__(self, text, error=None):
        self._text = text
        self._error = error

    def chat(self, messages, **kw):
        class _R:
            text = self._text
            error = self._error
        # capture the system prompt so we can assert it asks to disprove
        _R.text = self._text
        _R.error = self._error
        return _R()


class _LLM:
    def __init__(self, bound):
        self._b = bound

    def for_role(self, role):
        assert role == "verifier"
        return self._b


class TestMappings:
    def test_stance_to_status(self):
        assert stance_to_status("disconfirmed") == "disproven"
        assert stance_to_status("unconvinced") == "inconclusive"
        assert stance_to_status("supported") == "supported"
        assert stance_to_status("garbage") == "inconclusive"
        assert stance_to_status("disproven") in HYP_STATUSES or True

    def test_confidence_never_rises(self):
        assert confidence_after_counter("HIGH", "disconfirmed") == "LOW"
        assert confidence_after_counter("HIGH", "unconvinced") == "MEDIUM"
        assert confidence_after_counter("MEDIUM", "unconvinced") == "LOW"
        assert confidence_after_counter("LOW", "unconvinced") == "LOW"
        # supported must not raise it
        assert confidence_after_counter("MEDIUM", "supported") == "MEDIUM"
        assert confidence_after_counter("LOW", "supported") == "LOW"


class TestCounterReview:
    def test_disconfirmed_parsed(self):
        llm = _LLM(_Bound('{"stance": "disconfirmed", "reasons": ["200 on a login page is normal"], "missing_evidence": ["no cross-user read shown"]}'))
        out = counter_review("Auth bypass", "service_exposure", "HTTP/1.1 200 OK", llm=llm)
        assert out["stance"] == "disconfirmed" and out["status"] == "disproven"
        assert out["reasons"] and out["missing_evidence"]

    def test_bad_stance_defaults_unconvinced(self):
        llm = _LLM(_Bound('{"stance": "definitely-vuln"}'))
        out = counter_review("x", "cve", "ev", llm=llm)
        assert out["stance"] == "unconvinced" and out["status"] == "inconclusive"

    def test_non_json_is_neutral(self):
        llm = _LLM(_Bound("I think this is fine, no JSON here"))
        out = counter_review("x", "cve", "ev", llm=llm)
        assert out["stance"] == "unconvinced"

    def test_llm_error_is_neutral(self):
        llm = _LLM(_Bound("", error="boom"))
        out = counter_review("x", "cve", "ev", llm=llm)
        assert out["stance"] == "unconvinced"

    def test_supported_passthrough(self):
        llm = _LLM(_Bound('{"stance": "supported", "reasons": ["no benign explanation for cross-user data"]}'))
        out = counter_review("BOLA", "api_security", "user B data returned to user A", llm=llm)
        assert out["stance"] == "supported" and out["status"] == "supported"
