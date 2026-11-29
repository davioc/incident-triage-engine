"""Dashboard route tests: the page the browser gets, not just the API.

The dashboard is served by src/main.py, which mounts the same router as src/api, so the
only thing to check here is the substitution the HTML file relies on.
"""

import re

from fastapi.testclient import TestClient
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
