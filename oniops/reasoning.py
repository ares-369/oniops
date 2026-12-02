"""Cross-evidence reasoning helpers (A4): contradiction detection and
weakest-link confidence propagation.

Pure functions over findings and exploration-graph hypotheses, so an assessment
can surface where its own evidence disagrees with itself and how confident a
multi-step chain really is. Deterministic - no model calls here.
"""
from __future__ import annotations

import re

_CONF_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 1}
_PROVEN = ("VERIFIED", "FIXED")


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def aggregate_confidence(confidences: list[str]) -> str:
    """Weakest-link confidence for a chain: a path is only as strong as its
    least-confident step. Empty -> LOW."""
    if not confidences:
        return "LOW"
    worst = min(confidences, key=lambda c: _CONF_RANK.get((c or "").upper(), 1))
    return (worst or "LOW").upper()


def path_proven(findings: list[dict]) -> bool:
    """True only if every step in the chain is independently verified."""
    return bool(findings) and all(
        str(f.get("status", "")).upper() in _PROVEN for f in findings)


def detect_contradictions(findings: list[dict], hypotheses: list[dict]) -> list[dict]:
    """Flag where an assessment's evidence disagrees with itself:

    - a hypothesis the counter-investigator *disproved* that nonetheless has a
      verified finding on the same subject (the skeptic and the proof disagree);
    - two verified findings on the same target+port whose titles claim opposite
      outcomes (one says exposed, one says protected).
    Returns a list of {type, target_ip, subject, detail}.
    """
    out: list[dict] = []
    verified: dict[tuple, dict] = {}
    for f in findings:
        if str(f.get("status", "")).upper() in _PROVEN:
            verified[(str(f.get("target_ip", "")), _norm(f.get("title", "")))] = f

    for h in hypotheses:
        if str(h.get("status", "")).lower().strip() == "disproven":
            key = (str(h.get("target_ip", "")), _norm(h.get("title", "")))
            if key in verified:
                out.append({
                    "type": "disproven_vs_verified",
                    "target_ip": key[0],
                    "subject": h.get("title", ""),
                    "detail": "a hypothesis was disproven by the counter-investigator "
                              "but a verified finding supports the same subject - review both.",
                })

    # Opposite-outcome verified findings on the same target+port.
    _POS = ("exposed", "open", "vulnerable", "accessible", "bypass", "leak")
    _NEG = ("protected", "denied", "not vulnerable", "secure", "hardened", "blocked")
    by_tp: dict[tuple, list[dict]] = {}
    for f in verified.values():
        by_tp.setdefault((str(f.get("target_ip", "")), f.get("port")), []).append(f)
    for (tip, _port), group in by_tp.items():
        pos = any(any(w in _norm(f.get("title", "")) for w in _POS) for f in group)
        neg = any(any(w in _norm(f.get("title", "")) for w in _NEG) for f in group)
        if pos and neg:
            out.append({
                "type": "opposite_outcomes",
                "target_ip": tip,
                "subject": "; ".join(f.get("title", "") for f in group)[:200],
                "detail": "verified findings on the same target claim opposite outcomes.",
            })
    return out
