"""Zero-dependency SVG chart & graph renderer for OniOps Web UI and reports.

Generates offline-safe, XSS-escaped inline SVG visualizations:
- Severity distribution donut chart
- Purple-team detection coverage radial gauge
- Model verdict scorecard horizontal bar chart
- Directed Identity / Attack-Chain graph with highlighted escalation paths
"""

from __future__ import annotations

import html
import math
from typing import Any

_SEV_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
    "INFO": "#64748b",
}


def render_severity_donut_svg(counts: dict[str, int], *, title: str = "Findings by Severity") -> str:
    """Render a clean SVG donut chart of finding counts by severity."""
    ordered = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    norm = {k: max(0, int(counts.get(k, counts.get(k.lower(), 0)) or 0)) for k in ordered}
    total = sum(norm.values())
    cx, cy, r = 90, 95, 58
    circ = 2.0 * math.pi * r

    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 340 190" width="100%" height="190" role="img" '
        f'aria-label="{html.escape(title)}">',
        f'<text x="16" y="22" font-family="system-ui,sans-serif" font-size="13" font-weight="600" fill="currentColor">{html.escape(title)}</text>',
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="rgba(148,163,184,0.22)" stroke-width="20"/>',
    ]

    offset = 0.0
    if total > 0:
        for sev in ordered:
            val = norm[sev]
            if val <= 0:
                continue
            seg = (val / total) * circ
            parts.append(
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_SEV_COLORS[sev]}" '
                f'stroke-width="20" stroke-dasharray="{seg:.2f} {circ:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})"/>'
            )
            offset += seg

    parts.append(
        f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" font-family="system-ui,sans-serif" '
        f'font-size="22" font-weight="700" fill="currentColor">{total}</text>'
    )
    parts.append(
        f'<text x="{cx}" y="{cy + 20}" text-anchor="middle" font-family="system-ui,sans-serif" '
        f'font-size="10" fill="#94a3b8">TOTAL</text>'
    )

    ly = 48
    for sev in ordered:
        parts.append(f'<rect x="184" y="{ly - 9}" width="10" height="10" rx="2" fill="{_SEV_COLORS[sev]}"/>')
        parts.append(
            f'<text x="200" y="{ly}" font-family="system-ui,sans-serif" font-size="12" fill="currentColor">'
            f"{sev}</text>"
        )
        parts.append(
            f'<text x="322" y="{ly}" text-anchor="end" font-family="ui-monospace,monospace" '
            f'font-size="12" font-weight="600" fill="currentColor">{norm[sev]}</text>'
        )
        ly += 24

    parts.append("</svg>")
    return "".join(parts)


def render_purple_coverage_svg(detected: int, missed: int, *, title: str = "Purple-Team Detection Coverage",
                               labels: tuple[str, str, str] = ("Detected", "Missed", "Total Tests")) -> str:
    """Render a radial gauge SVG showing detected vs missed test ratio."""
    det = max(0, int(detected))
    mis = max(0, int(missed))
    total = det + mis
    pct = round((det / total) * 100.0, 1) if total else 0.0
    cx, cy, r = 95, 100, 56
    circ = 2.0 * math.pi * r
    fill_len = (pct / 100.0) * circ
    color = "#22c55e" if pct >= 75 else ("#eab308" if pct >= 40 else "#ef4444")

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 340 190" width="100%" height="190" role="img" '
        f'aria-label="{html.escape(title)}">'
        f'<text x="16" y="22" font-family="system-ui,sans-serif" font-size="13" font-weight="600" fill="currentColor">{html.escape(title)}</text>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="rgba(148,163,184,0.22)" stroke-width="18"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="18" '
        f'stroke-linecap="round" stroke-dasharray="{fill_len:.2f} {circ:.2f}" transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" font-family="system-ui,sans-serif" font-size="20" font-weight="700" fill="currentColor">{pct}%</text>'
        f'<text x="190" y="78" font-family="system-ui,sans-serif" font-size="12" fill="#22c55e">{html.escape(labels[0])}: {det}</text>'
        f'<text x="190" y="102" font-family="system-ui,sans-serif" font-size="12" fill="#ef4444">{html.escape(labels[1])}: {mis}</text>'
        f'<text x="190" y="126" font-family="system-ui,sans-serif" font-size="12" fill="#94a3b8">{html.escape(labels[2])}: {total}</text>'
        "</svg>"
    )


def render_scorecard_bars_svg(providers: list[dict[str, Any]], *, title: str = "LLM Verdict Trust Scorecard") -> str:
    """Render horizontal accuracy bars for ModelScorecard providers."""
    rows = providers[:8]
    height = max(120, 44 + len(rows) * 32)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 380 {height}" width="100%" height="{height}" role="img" '
        f'aria-label="{html.escape(title)}">',
        f'<text x="14" y="22" font-family="system-ui,sans-serif" font-size="13" font-weight="600" fill="currentColor">{html.escape(title)}</text>',
    ]
    if not rows:
        parts.append('<text x="14" y="64" font-family="system-ui,sans-serif" font-size="12" fill="#94a3b8">No provider samples recorded yet.</text>')
    y = 48
    for p in rows:
        name = html.escape(str(p.get("provider") or "unknown")[:18])
        err = p.get("error_rate")
        acc_pct = round((1.0 - float(err)) * 100.0, 1) if err is not None else 0.0
        trusted = bool(p.get("trusted"))
        bar_w = max(2.0, (acc_pct / 100.0) * 180.0)
        color = "#22c55e" if trusted else "#f59e0b"
        parts.append(f'<text x="14" y="{y}" font-family="system-ui,sans-serif" font-size="11" fill="currentColor">{name}</text>')
        parts.append(f'<rect x="130" y="{y - 10}" width="180" height="12" rx="3" fill="rgba(148,163,184,0.2)"/>')
        parts.append(f'<rect x="130" y="{y - 10}" width="{bar_w:.1f}" height="12" rx="3" fill="{color}"/>')
        parts.append(f'<text x="366" y="{y}" text-anchor="end" font-family="ui-monospace,monospace" font-size="11" fill="currentColor">{acc_pct}%</text>')
        y += 30
    parts.append("</svg>")
    return "".join(parts)


def render_identity_graph_svg(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    highlight_path: list[str] | None = None,
    title: str = "Identity & Attack-Path Graph",
) -> str:
    """Render a layered SVG graph of identity/cloud nodes with optional highlighted escalation path."""
    hl_nodes = set(highlight_path or [])
    hl_pairs = set(zip(highlight_path or [], (highlight_path or [])[1:], strict=False))
    nlist = nodes[:16]
    width = max(420, 110 + len(nlist) * 115)
    height = 200
    coords: dict[str, tuple[int, int]] = {}
    for idx, n in enumerate(nlist):
        nid = str(n.get("id") or f"n{idx}")
        x = 70 + (idx * 110)
        y = 75 if idx % 2 == 0 else 135
        coords[nid] = (x, y)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" height="{height}" role="img" '
        f'aria-label="{html.escape(title)}">',
        '<defs><marker id="oni-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker></defs>',
        f'<text x="14" y="22" font-family="system-ui,sans-serif" font-size="13" font-weight="600" fill="currentColor">{html.escape(title)}</text>',
    ]

    for e in edges or []:
        src = str(e.get("from") or e.get("src") or "")
        dst = str(e.get("to") or e.get("dst") or "")
        if src in coords and dst in coords:
            x1, y1 = coords[src]
            x2, y2 = coords[dst]
            is_hl = (src, dst) in hl_pairs
            stroke = "#ef4444" if is_hl else "#64748b"
            sw = "2.5" if is_hl else "1.4"
            parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{sw}" marker-end="url(#oni-arr)"/>')

    for n in nlist:
        nid = str(n.get("id") or f"n{nlist.index(n)}")
        x, y = coords[nid]
        hv = bool(n.get("high_value"))
        fill = "#dc2626" if hv else ("#f97316" if nid in hl_nodes else "#2563eb")
        short = nid if len(nid) <= 18 else nid[:16] + "\u2026"
        label = html.escape(short)
        parts.append(f'<g><title>{html.escape(nid)}</title>')
        parts.append(f'<circle cx="{x}" cy="{y}" r="16" fill="{fill}" stroke="#ffffff" stroke-width="1.5"/>')
        parts.append(
            f'<text x="{x}" y="{y + 29}" text-anchor="middle" font-family="ui-monospace,monospace" '
            f'font-size="10" fill="currentColor">{label}</text></g>'
        )

    parts.append("</svg>")
    return "".join(parts)
