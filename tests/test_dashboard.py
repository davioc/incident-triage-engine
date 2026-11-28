"""Dashboard route tests: the page the browser gets, not just the API.

The dashboard is served by src/main.py, which mounts the same router as src/api, so the
only thing to check here is the substitution the HTML file relies on.
"""

import re

from fastapi.testclient import TestClient
from src.api.routes import (
    AMBER_FLAG_CLASSES,
    GLASS_PANEL_CLASSES,
    GLASS_RULE_CLASSES,
    render_triage_html,
)
from src.config import settings
from src.log_parser import parse_log_line
from src.main import app

client = TestClient(app)


def test_dashboard_renders_with_badge_version():
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    html = response.text
    # Nothing is left to substitute: a stray placeholder would render as literal text.
    assert "{{VERSION}}" not in html
    assert f"v{settings.VERSION}" in html


def test_dashboard_keeps_the_triage_controls():
    html = client.get("/").text
    assert "/api/v1/triage" in html
    assert "Analyze" in html


def test_dashboard_wires_the_stored_report_notice():
    """The notice fills itself from /api/v1/reports/summary on load and after a triage,
    so the page must carry the hook rather than a hardcoded count."""
    html = client.get("/").text
    assert 'id="storage-status"' in html
    assert 'hx-get="/api/v1/reports/summary"' in html
    assert "storage-refresh" in html


def test_dashboard_sample_logs_all_parse():
    """The sample burst is the project's own example, so pressing the button must load
    lines the parser accepts. parse_log_line anchors at the start of the line and
    process_raw_logs strips only the whole string, so indented lines silently count as
    unparseable — which is what this guards against."""
    html = client.get("/").text
    block = html.split("function loadSampleLogs")[1]
    block = block.split("getElementById('raw_logs')")[0]
    lines = re.findall(r"'(\d{4}-\d{2}-\d{2}[^']*)'", block)

    assert len(lines) == 5
    entries = [parse_log_line(line) for line in lines]
    unparseable = [line for line, entry in zip(lines, entries) if entry is None]
    assert not unparseable, f"sample lines the parser rejects: {unparseable}"

    # Four of the five carry a 4xx/5xx status, which is what the engine filters on.
    assert sum(1 for entry in entries if entry["status"] >= 400) == 4


def test_dashboard_glass_covers_the_output_surfaces():
    """The output column is glass in both themes and the input column stays solid. The two
    halves differ on purpose: controls behind a blur are harder to read than the report
    they feed."""
    html = client.get("/").text
    assert "bg-white/60 dark:bg-white/10" in html
    assert "border border-slate-900/10 dark:border-white/15" in html
    assert "backdrop-blur-sm" in html
    assert "bg-black/20" not in html
    assert "flex flex-col bg-white dark:bg-slate-900" in html


def test_dashboard_background_is_the_plain_canvas():
    """The radial wash is reverted. It existed to give the blur something to work on, and
    the page read as tinted rather than glassed because of it."""
    html = client.get("/").text
    assert "radial-gradient" not in html


def test_dashboard_carries_both_themes():
    """Dark is a ``.dark`` class the page controls rather than an operating-system-only
    setting: the toggle stores a choice, and the system preference applies until one is
    made."""
    html = client.get("/").text
    assert "@custom-variant dark (&:where(.dark, .dark *));" in html
    assert 'id="theme-toggle"' in html
    assert "prefers-color-scheme" in html
    assert "triage-theme" in html
    assert "dark:bg-slate-950" in html


def test_dashboard_names_the_major_sections():
    """Section ids let someone find one part of the page in the inspector instead of
    reading the markup end to end; these are the names DESIGN.md lists."""
    html = client.get("/").text
    for section in (
        "header-nav",
        "dashboard-grid",
        "ingestion-column",
        "analysis-column",
        "action-row",
        "triage-results",
    ):
        assert f'id="{section}"' in html


def test_empty_results_panel_is_canvas_not_a_slot():
    """The empty state is a surface, not a dashed outline waiting to be filled. The orb
    is its only colour, and whatever HTMX swaps in keeps its own classes."""
    html = client.get("/").text
    assert "border-2 border-dashed" not in html
    assert 'id="triage-results"' in html
    assert "bg-slate-50 dark:bg-slate-950" in html
    assert "bg-indigo-400/30 dark:bg-indigo-600/30" in html


def test_rendered_report_card_is_glass():
    """The fragment has to carry the same fill and border as the column it is swapped
    into, and the severity chip keeps its colour so a label still means the same thing.
    """
    fragment = render_triage_html({"title": "Pool exhaustion", "severity": "HIGH"})
    assert GLASS_PANEL_CLASSES in fragment
    assert "bg-slate-800" not in fragment
    assert GLASS_RULE_CLASSES in fragment
    assert "text-amber-400 border-amber-500/30 bg-amber-500/10" in fragment


def test_degraded_note_reads_in_both_themes():
    """The amber note sits on a glass fill, so it needs a light-theme value too: the dark
    amber alone is nearly invisible on a near-white panel."""
    fragment = render_triage_html(
        {"title": "Heuristic run", "metadata": {"degraded": "provider timeout"}}
    )
    assert AMBER_FLAG_CLASSES in fragment
