"""Engagement governance engine (Milestone 1.1.0).

Provides:
- ModelScorecard: Wilson-score 95% confidence bounds calibrating LLM verdict trust
  against deterministic verification (fail-closed).
- LoopDetector & RunBudget: breaks repetitive agent/tool cycles and caps steps/tokens/time.
- EngagementGate & CheckpointStore: machine-checked phase quality gates and resumable
  engagement checkpoints.
- ThreatModel & diff_threat_model: structured threat-model artifact with automatic drift checks.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ───────────────────────── Model Verdict Scorecard (Wilson-Bounded) ─────────────────────────

def wilson_upper_bound(errors: int, total: int, z: float = 1.96) -> float:
    """Wilson score upper bound for miss/false-positive rate (fail-closed: 1.0 when total == 0)."""
    if total <= 0:
        return 1.0
    p = max(0.0, min(1.0, errors / total))
    z2 = z * z
    denom = 1.0 + z2 / total
    center = p + z2 / (2.0 * total)
    margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)
    return min(1.0, (center + margin) / denom)


class ModelScorecard:
    """Tracks each LLM provider's verified vs false/missed verdicts with Wilson upper bounds."""

    def __init__(self, *, max_error_upper_bound: float = 0.20, min_samples: int = 10) -> None:
        self.max_error_upper_bound = max_error_upper_bound
        self.min_samples = min_samples
        self._stats: dict[str, dict[str, int]] = {}

    def record(self, provider: str, *, accurate: bool) -> None:
        key = str(provider or "default")
        st = self._stats.setdefault(key, {"total": 0, "accurate": 0, "errors": 0})
        st["total"] += 1
        if accurate:
            st["accurate"] += 1
        else:
            st["errors"] += 1

    def evaluate(self, provider: str) -> dict[str, Any]:
        key = str(provider or "default")
        st = self._stats.get(key, {"total": 0, "accurate": 0, "errors": 0})
        total = st["total"]
        errors = st["errors"]
        upper = wilson_upper_bound(errors, total)
        trusted = total >= self.min_samples and upper <= self.max_error_upper_bound
        return {
            "provider": key,
            "total": total,
            "accurate": st["accurate"],
            "errors": errors,
            "error_rate": round(errors / total, 4) if total else None,
            "wilson_upper_error": round(upper, 4),
            "trusted": trusted,
        }

    def all_providers(self) -> list[dict[str, Any]]:
        return [self.evaluate(k) for k in sorted(self._stats)]


# ───────────────────────── Loop Detector & Budget Guard ─────────────────────────

class LoopDetector:
    """Detects repetitive (tool, args, outcome) cycles in autonomous agent runs."""

    def __init__(self, *, max_repeats: int = 3) -> None:
        self.max_repeats = max(2, int(max_repeats))
        self._counts: dict[str, int] = {}

    def record_step(self, tool: str, args: Any, outcome: str = "") -> tuple[bool, int]:
        canon = json.dumps({"tool": tool, "args": args, "outcome": outcome[:200]}, sort_keys=True, default=str)
        sig = hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()[:16]
        self._counts[sig] = self._counts.get(sig, 0) + 1
        count = self._counts[sig]
        return count >= self.max_repeats, count


@dataclass
class RunBudget:
    """Hard step, token, and wall-clock time budget guard."""

    max_steps: int = 50
    max_tokens: int = 200_000
    max_seconds: float = 1800.0
    steps_used: int = 0
    tokens_used: int = 0
    started_at: float = field(default_factory=time.monotonic)

    def consume(self, *, steps: int = 1, tokens: int = 0) -> tuple[bool, str]:
        self.steps_used += steps
        self.tokens_used += tokens
        elapsed = time.monotonic() - self.started_at
        if self.steps_used > self.max_steps:
            return False, f"Step budget exceeded ({self.steps_used}/{self.max_steps})."
        if self.tokens_used > self.max_tokens:
            return False, f"Token budget exceeded ({self.tokens_used}/{self.max_tokens})."
        if elapsed > self.max_seconds:
            return False, f"Time budget exceeded ({elapsed:.1f}s/{self.max_seconds}s)."
        return True, "ok"


# ───────────────────────── Phase Quality Gates & Resumable Checkpoints ─────────────────────────

PHASES = ("scope", "recon", "assess", "validate", "report")


def evaluate_phase_gate(phase: str, state: dict[str, Any]) -> dict[str, Any]:
    """Machine-checked phase quality gate before advancing to the next engagement phase."""
    p = phase.lower().strip()
    missing: list[str] = []
    if p == "scope":
        if not state.get("allowed_targets"):
            missing.append("allowed_targets (non-empty authorized scope)")
        if not state.get("roe_approved"):
            missing.append("roe_approved=true")
    elif p == "recon":
        if not state.get("discovered_assets"):
            missing.append("discovered_assets (at least one inventoried asset)")
    elif p == "assess":
        if not state.get("executed_checks"):
            missing.append("executed_checks (at least one assessment module run)")
    elif p == "validate":
        for idx, f in enumerate(state.get("findings") or []):
            if not f.get("evidence_sha256"):
                missing.append(f"finding[{idx}].evidence_sha256")
            if not (f.get("attack_technique") or f.get("atlas") or f.get("owasp")):
                missing.append(f"finding[{idx}].technique_or_owasp_tag")
    elif p == "report":
        if not state.get("narrative_generated"):
            missing.append("narrative_generated=true")
    else:
        missing.append(f"unknown phase: {phase}")

    return {"phase": p, "passed": not missing, "missing": missing}


class CheckpointStore:
    """Resumable JSON checkpoint store for interrupted engagements."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def save(self, engagement_id: str, completed_phases: list[str], state: dict[str, Any]) -> None:
        payload = {
            "engagement_id": engagement_id,
            "completed_phases": list(completed_phases),
            "state": state,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def load(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        return json.loads(self.path.read_text(encoding="utf-8"))

    def next_phase(self) -> str | None:
        data = self.load()
        done = set((data or {}).get("completed_phases") or [])
        for phase in PHASES:
            if phase not in done:
                return phase
        return None


# ───────────────────────── Threat Model & Drift Check ─────────────────────────

def diff_threat_model(model: dict[str, Any], observed_surface: dict[str, Any]) -> dict[str, Any]:
    """Compare a declared engagement threat model against newly observed assets/entry points."""
    declared_assets = set(model.get("assets") or [])
    declared_entries = set(model.get("entry_points") or [])
    declared_mcp = set(model.get("mcp_tools") or [])

    obs_assets = set(observed_surface.get("assets") or [])
    obs_entries = set(observed_surface.get("entry_points") or [])
    obs_mcp = set(observed_surface.get("mcp_tools") or [])

    unmodeled_assets = sorted(obs_assets - declared_assets)
    unmodeled_entries = sorted(obs_entries - declared_entries)
    unmodeled_mcp = sorted(obs_mcp - declared_mcp)

    drift = bool(unmodeled_assets or unmodeled_entries or unmodeled_mcp)
    return {
        "drift_detected": drift,
        "unmodeled_assets": unmodeled_assets,
        "unmodeled_entry_points": unmodeled_entries,
        "unmodeled_mcp_tools": unmodeled_mcp,
    }
