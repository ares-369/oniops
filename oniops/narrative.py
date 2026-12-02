"""Chronological attack-narrative report generator (Milestone 1.0.0 — E1)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def build_attack_narrative(
    assessment_name: str,
    findings: list[dict[str, Any]],
    *,
    chains: list[dict[str, Any]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate structured JSON + Markdown chronological attack storyline."""
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    ordered = sorted(
        findings or [],
        key=lambda f: (sev_order.get(str(f.get("severity") or "INFO").upper(), 5), str(f.get("created") or "")),
    )
    techniques: set[str] = set()
    timeline: list[dict[str, Any]] = []
    for idx, f in enumerate(ordered, 1):
        tech = str(f.get("attack_technique") or f.get("atlas") or f.get("owasp") or "").strip()
        if tech:
            techniques.add(tech)
        timeline.append({
            "step": idx,
            "title": str(f.get("title") or f.get("name") or f.get("id") or "Finding"),
            "severity": str(f.get("severity") or "INFO").upper(),
            "status": str(f.get("status") or "OBSERVED").upper(),
            "target": str(f.get("target") or f.get("target_ip") or f.get("url") or ""),
            "technique": tech,
            "evidence_sha256": str(f.get("evidence_sha256") or f.get("sha256") or ""),
            "remediation": str(f.get("remediation") or ""),
        })

    lines = [
        f"# Attack Narrative — {assessment_name}",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"Findings: {len(timeline)} | Chains: {len(chains or [])} | Techniques Observed: {len(techniques)}",
        "",
        "## Chronological Storyline",
    ]
    for item in timeline:
        tech_str = f" [{item['technique']}]" if item["technique"] else ""
        ev_str = f" (sha256: `{item['evidence_sha256'][:12]}`)" if item["evidence_sha256"] else ""
        lines.append(
            f"{item['step']}. **[{item['severity']} / {item['status']}]** {item['title']} "
            f"on `{item['target']}`{tech_str}{ev_str}"
        )

    if chains:
        lines += ["", "## Validated Multi-Hop Paths"]
        for c in chains:
            hop_str = " -> ".join(f"{h['from']} -[{h['relation']}]-> {h['to']}" for h in (c.get("hops") or []))
            lines.append(f"- **{c.get('status', 'CHAIN')}** from `{c.get('foothold_principal', '')}` to `{c.get('target', '')}`: {hop_str}")

    if hypotheses:
        lines += ["", "## Reasoning & Hypothesis Verdicts"]
        for h in hypotheses:
            lines.append(f"- `{h.get('status', 'unknown')}`: {h.get('claim') or h.get('text') or ''}")

    remediations = [t["remediation"] for t in timeline if t["remediation"]]
    if remediations:
        lines += ["", "## Prioritized Remediations"]
        for r in dict.fromkeys(remediations):
            lines.append(f"- {r}")

    return {
        "assessment": assessment_name,
        "finding_count": len(timeline),
        "techniques": sorted(techniques),
        "timeline": timeline,
        "chains": list(chains or []),
        "markdown": "\n".join(lines),
    }
