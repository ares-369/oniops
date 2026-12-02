"""Counter-investigator: a disconfirmation pass (A1).

Before OniOps trusts a non-deterministic conclusion, a second model pass tries
to DISPROVE it: to find a benign explanation, missing evidence, or a known
false-positive pattern. This fights the main failure mode of autonomous agents
- confirmation bias - and reinforces the verification-first contract.

It can only LOWER confidence or mark a hypothesis unproven; it can never raise
something to VERIFIED. Deterministic proof (findings.validate_* + a real replay)
is the only path to VERIFIED, and this pass never touches that.

The review runs on the ``verifier`` role, so an operator can route it to a
DIFFERENT provider than the one that produced the claim (independent review).
"""
from __future__ import annotations

from .agent import _extract_json

# Stance the counter-investigator takes on a claim.
STANCES = ("disconfirmed", "unconvinced", "supported")

# Exploration-graph hypothesis lifecycle.
HYP_STATUSES = ("proposed", "investigating", "supported", "disproven", "inconclusive")

_STANCE_TO_STATUS = {
    "disconfirmed": "disproven",
    "unconvinced": "inconclusive",
    "supported": "supported",
}

_CONF_ORDER = ("LOW", "MEDIUM", "HIGH")


def stance_to_status(stance: str) -> str:
    """Map a counter-investigator stance to a hypothesis lifecycle status."""
    return _STANCE_TO_STATUS.get((stance or "").lower().strip(), "inconclusive")


def confidence_after_counter(current: str, stance: str) -> str:
    """Adjust a confidence label given the counter-investigator's stance.

    disconfirmed -> floor (LOW); unconvinced -> one notch down; supported -> no
    change. The counter pass NEVER raises confidence - only deterministic proof
    does that."""
    cur = (current or "LOW").upper()
    idx = _CONF_ORDER.index(cur) if cur in _CONF_ORDER else 0
    st = (stance or "").lower().strip()
    if st == "disconfirmed":
        return "LOW"
    if st == "unconvinced":
        return _CONF_ORDER[max(0, idx - 1)]
    return cur


def counter_review(title: str, category: str, evidence: str, *, llm,
                   bound=None) -> dict:
    """Run one disconfirmation pass over a claimed weakness.

    Returns {stance, status, reasons, missing_evidence}. Best-effort: any error
    yields a neutral 'unconvinced' verdict so it never breaks an assessment."""
    try:
        b = bound or llm.for_role("verifier")
        system = (
            "You are OniOps' counter-investigator, a strict skeptical reviewer. "
            "Your ONLY job is to find why a claimed security weakness might be "
            "WRONG or unproven: a benign explanation, insufficient or ambiguous "
            "evidence, or a known false-positive pattern. Do not help prove it. "
            "Weigh ONLY the evidence given; do not assume facts not present.\n"
            "Reply with ONLY one JSON object:\n"
            '  {"stance": "disconfirmed|unconvinced|supported", '
            '"reasons": ["..."], "missing_evidence": ["..."]}\n'
            "stance=disconfirmed: the evidence more likely reflects benign or "
            "non-vulnerable behaviour. stance=unconvinced: the evidence is "
            "insufficient to conclude. stance=supported: you could not find a "
            "plausible benign explanation for this evidence."
        )
        user = (
            f"Claimed weakness: {str(title)[:200]}\n"
            f"Category: {str(category)[:60]}\n"
            f"Evidence:\n{str(evidence)[:2000]}\n\n"
            "Return your JSON verdict."
        )
        res = b.chat([{"role": "system", "content": system},
                      {"role": "user", "content": user}],
                     temperature=0.1, max_tokens=400)
        if getattr(res, "error", None):
            return _neutral("counter LLM error")
        data = _extract_json(getattr(res, "text", "") or "") or {}
    except Exception as exc:  # never break an assessment on the skeptic pass
        return _neutral(f"counter unavailable: {exc}")

    stance = str(data.get("stance", "")).lower().strip()
    if stance not in STANCES:
        stance = "unconvinced"
    reasons = [str(x)[:200] for x in (data.get("reasons") or []) if str(x).strip()][:5]
    missing = [str(x)[:200] for x in (data.get("missing_evidence") or []) if str(x).strip()][:5]
    return {"stance": stance, "status": stance_to_status(stance),
            "reasons": reasons, "missing_evidence": missing}


def _neutral(note: str) -> dict:
    return {"stance": "unconvinced", "status": "inconclusive",
            "reasons": [note], "missing_evidence": []}
