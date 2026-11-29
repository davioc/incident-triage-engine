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


def test_dashboard_offers_the_sizes_the_endpoint_serves():
    """The chips name sizes the endpoint accepts, and the loader fetches from it rather
    than carrying its own lines. A chip asking for a size the endpoint rejects would leave
    the pane empty and read like a broken demo."""
    html = client.get("/").text
    chips = re.findall(r'data-size="([a-z]+)"', html)
    assert sorted(chips) == ["large", "medium", "small"]
    assert "/api/v1/sample_logs" in html


def test_dashboard_explains_the_chips_above_them():
    """A reader has to know what the sizes load before pressing one, so the info line sits
    above the chips and names randomized cloud incident logs rather than describing the
    generator."""
    html = client.get("/").text
    info = "Randomized cloud incident logs"
    assert info in html
    assert html.index(info) < html.index('data-size="small"')


def test_dashboard_marks_the_pressed_chip_and_clears_the_pane():
    """The picker shows which size produced the text on screen, and picking a size again
    replaces the previous burst instead of leaving it in the pane."""
    loader = client.get("/").text.split("function loadSampleLogs")[1]
    assert "aria-pressed" in loader
    assert "pane.value = ''" in loader


def test_dashboard_sample_burst_parses():
    """What the chips load must survive the parser. parse_log_line anchors at the start
    of the line and process_raw_logs strips only the whole string, so indented lines
    silently count as unparseable — which is what issue #16 hid."""
    for size in ("small", "medium", "large"):
        response = client.get(f"/api/v1/sample_logs?size={size}")
        assert response.status_code == 200
        lines = response.text.splitlines()
        unparseable = [line for line in lines if parse_log_line(line) is None]
        assert not unparseable, f"{size} lines the parser rejects: {unparseable[:3]}"


def test_dashboard_chips_read_in_both_themes():
    """The chips arrived on a dark-only page, and this branch makes the theme a choice, so
    an unpressed chip needs a light fill as well as a dark one. The pressed chip keeps its
    indigo fill in both themes because white text on indigo-600 reads either way."""
    html = client.get("/").text
    assert "border border-slate-900/10 bg-slate-900/5 text-slate-700" in html
    assert "dark:border-white/15 dark:bg-white/10 dark:text-slate-200" in html
    assert "border border-white/15 bg-white/10 text-slate-300" not in html


def test_dashboard_glass_covers_the_output_surfaces():
    """The output column is glass in both themes. The input column keeps an opaque fill
    because that is where a reader types, but the controls inside it are translucent."""
    html = client.get("/").text
    assert "bg-white/60 dark:bg-white/10" in html
    assert "border border-slate-900/10 dark:border-white/15" in html
    assert "backdrop-blur-sm" in html
    assert "bg-black/20" not in html
    assert "flex flex-col bg-white dark:bg-slate-900" in html


def test_dashboard_controls_read_on_glass():
    """A translucent panel makes every control beside it look equally pressable, so the
    primary action is the only saturated fill, secondaries carry a hairline border, and
    the input sinks instead of lifting."""
    html = client.get("/").text
    assert "bg-indigo-600 hover:bg-indigo-500" in html
    assert "shadow-lg shadow-indigo-500/25" in html
    assert "bg-slate-900/5 hover:bg-slate-900/10" in html
    assert "dark:bg-white/10 dark:hover:bg-white/15" in html
    assert "bg-white/80 dark:bg-slate-950/60" in html
    assert "focus:border-indigo-500" in html
    assert "focus:ring-2 focus:ring-indigo-500/20" in html


def test_dashboard_accent_is_one_hue():
    """Sky was the accent before glass and indigo is now, so the CTA, the links and the
    orb are the same colour rather than two competing ones. Severity chips keep their own
    classes, so a label's meaning never changes with the surface it sits on."""
    html = client.get("/").text
    assert "text-indigo-600 dark:text-indigo-300" in html
    assert "bg-sky-600" not in html
    assert "focus:ring-sky-500" not in html


def test_rendered_pills_are_translucent_tints():
    """Badges and status pills are a tint over the panel they sit on, not an opaque
    sticker that covers it, spelled for both themes."""
    fragment = render_triage_html(
        {"title": "Pool exhaustion", "affected_services": ["gateway"]}
    )
    assert "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300" in fragment
    assert "bg-rose-500/15 text-rose-700 dark:text-rose-300" in fragment
    assert "bg-slate-200 text-slate-700" not in fragment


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
