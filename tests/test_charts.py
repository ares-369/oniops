"""Tests for zero-dependency SVG chart & graph renderer (oniops.charts)."""

from oniops.charts import (
    render_identity_graph_svg,
    render_purple_coverage_svg,
    render_scorecard_bars_svg,
    render_severity_donut_svg,
)


def test_severity_donut_svg_escapes_and_totals():
    svg = render_severity_donut_svg({"CRITICAL": 2, "HIGH": 3, "MEDIUM": 1}, title="Test <SVG>")
    assert svg.startswith("<svg ") and svg.endswith("</svg>")
    assert ">6<" in svg
    assert "&lt;SVG&gt;" in svg


def test_purple_coverage_and_scorecard_svgs():
    psvg = render_purple_coverage_svg(3, 1)
    assert "75.0%" in psvg
    ssvg = render_scorecard_bars_svg([{"provider": "ollama", "error_rate": 0.05, "trusted": True}])
    assert "95.0%" in ssvg and "ollama" in ssvg


def test_identity_graph_svg_highlights_path():
    svg = render_identity_graph_svg(
        [{"id": "svc_web"}, {"id": "DOMAIN ADMINS", "high_value": True}],
        [{"from": "svc_web", "to": "DOMAIN ADMINS", "relation": "GenericAll"}],
        highlight_path=["svc_web", "DOMAIN ADMINS"],
    )
    assert 'stroke="#ef4444"' in svg
    assert "DOMAIN ADMINS" in svg
