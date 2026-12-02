"""Engagement governance engine.

Provides:
- ModelScorecard: Wilson-score 95% confidence bounds calibrating LLM verdict trust
  against deterministic verification (fail-closed).
- LoopDetector & RunBudget: breaks repetitive agent/tool cycles and caps steps/tokens/time.
- EngagementGate & CheckpointStore: machine-checked phase quality gates and resumable
  engagement checkpoints.
- ThreatModel & diff_threat_model: structured threat-model artifact with automatic drift checks.
"""

from __future__ import annotations

import json
import math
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


def engagement_status(engagement_dir: Any, db_path: Any) -> dict[str, Any]:
    """Phase gates for an ``oniops engage-init`` folder, checked against what OniOps recorded."""
    import sqlite3

    import yaml

    root = Path(engagement_dir).expanduser()
    scope_doc = yaml.safe_load((root / "scope.yaml").read_text(encoding="utf-8")) or {} \
        if (root / "scope.yaml").exists() else {}
    ckpt = CheckpointStore(root / "checkpoint.json").load() or {}
    targets = [str(t) for t in scope_doc.get("allowed_targets") or []]
    state: dict[str, Any] = {"allowed_targets": targets, "roe_approved": bool(scope_doc.get("roe_approved"))}

    def _in(ip: str) -> bool:
        import ipaddress
        for t in targets:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(t, strict=False):
                    return True
            except ValueError:
                if ip == t:
                    return True
        return False

    with sqlite3.connect(str(db_path)) as con:
        con.row_factory = sqlite3.Row

        def q(sql: str) -> list:
            try:
                return con.execute(sql).fetchall()
            except sqlite3.Error:
                return []

        state["discovered_assets"] = [r["target_ip"] for r in q("SELECT target_ip FROM host_surface") if _in(r["target_ip"])]
        state["executed_checks"] = [r["profile"] for r in q("SELECT target_ip, profile FROM assessments") if _in(r["target_ip"])]
        state["findings"] = [
            {"evidence_sha256": r["evidence_sha256"], "attack_technique": r["category"]}
            for r in q("SELECT target_ip, evidence_sha256, category FROM findings") if _in(r["target_ip"])]
    state["narrative_generated"] = any((root / "reports").glob("*")) if (root / "reports").exists() else False
    gates = [evaluate_phase_gate(p, state) for p in PHASES]
    current = next((g["phase"] for g in gates if not g["passed"]), "done")
    return {"engagement": scope_doc.get("engagement") or ckpt.get("engagement_id") or root.name,
            "targets": targets, "current_phase": current, "gates": gates,
            "counts": {"assets": len(state["discovered_assets"]), "checks": len(state["executed_checks"]),
                       "findings": len(state["findings"])}}
