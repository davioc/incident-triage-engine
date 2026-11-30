"""The ``/docs`` page: this application's own operations, rendered as glass.

The page is built from ``app.openapi()`` at request time, so it cannot describe an
endpoint the code no longer has. These tests compare the rows against the live schema
rather than against a list written into this file, and check that the page carries a way
back -- which the interactive console underneath it does not.
"""

from fastapi.testclient import TestClient
from src.api.routes import (
    DOT_DEGRADED_CLASSES,
    NAV_ACTIVE_CSS,
    NAV_PILL_CLASSES,
)
from src.config import settings
from src.main import app

client = TestClient(app)
PLACEHOLDERS = (
    "{{VERSION}}",
    "{{STATUS_DOT_CLASS}}",
    "{{NAV_ACTIVE_CSS}}",
    "{{API_ROWS}}",
)


def _contract_paths() -> list:
    """The ``/api/v1`` operations the live schema documents, as ``METHOD path``."""
    paths = app.openapi()["paths"]
    return [
        f"{method.upper()} {path}"
        for path, operations in paths.items()
        if path.startswith("/api/v1")
        for method in operations
    ]


def test_docs_page_answers_with_html():
    response = client.get("/docs")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    html = response.text
    for placeholder in PLACEHOLDERS:
        assert placeholder not in html
    assert 'id="api-reference-panel"' in html
    assert f"v{settings.VERSION}" in html


def test_docs_page_lists_every_documented_operation():
    """One row per operation, path and verb both present. A hand-written list would go
    stale the first time an endpoint is added or renamed; this one is read from the
    schema the same request answers with."""
    html = client.get("/docs").text
    operations = _contract_paths()
    assert operations
    for operation in operations:
        method, path = operation.split(" ", 1)
        assert path in html
        assert f">{method}</span>" in html
    # One row per operation: the count comes from the schema, not from a guess here.
    assert html.count('class="flex items-start justify-between') == len(operations)


def test_docs_page_leaves_the_served_pages_out_of_the_contract():
    """The pages are surfaces, not part of the contract. Listing them would put two kinds
    of thing in one list, and a reader would try to POST to a page."""
    html = client.get("/docs").text
    for surface in ("/docs", "/health", "/swagger"):
        assert f">{surface}</span>" not in html


def test_docs_page_states_the_summary_the_endpoint_written():
    """The summary beside a path comes from the endpoint's own docstring, so the page
    cannot promise behaviour the code changed underneath it."""
    paths = app.openapi()["paths"]
    summary = paths["/api/v1/triage"]["post"]["summary"]
    assert summary in client.get("/docs").text


def test_docs_page_links_to_the_console_and_the_schema():
    """The glass page points at the interactive console and the raw schema; the console
    keeps Swagger UI's own palette, which is why it was moved off ``/docs``."""
    html = client.get("/docs").text
    assert 'href="/swagger"' in html
    assert "/openapi.json" in html

    console = client.get("/swagger")
    assert console.status_code == 200
    assert "swagger" in console.text.lower()
    assert client.get("/redoc").status_code == 404


def test_docs_page_links_back_to_the_other_views(nav_block):
    """A reader who reached the reference has a way home without the browser's back
    button, and *Docs* is the current view rather than *Dashboard*."""
    html = client.get("/docs").text
    cluster = nav_block(html)
    assert 'href="/"' in cluster
    assert 'href="/health"' in cluster
    assert cluster.count('aria-current="page"') == 1
    current = next(
        line for line in cluster.splitlines() if 'aria-current="page"' in line
    )
    assert current.strip().startswith("<a")
    assert 'href="/docs"' in current
    assert "Docs" in current


def test_docs_page_shares_the_nav_tokens_with_the_other_pages(nav_block):
    """The pills and the active rule are spelled once and substituted into all three
    pages, so navigation cannot look different on the surfaces a reader moves between.
    """
    cluster = nav_block(client.get("/docs").text)
    assert NAV_PILL_CLASSES in cluster
    assert cluster.count("nav-pill") == 3
    assert NAV_ACTIVE_CSS in client.get("/docs").text
    assert "bg-white/25" not in cluster


def test_docs_page_dot_matches_the_other_pages(dot_classes):
    """The dot beside *Health* reads the same payload here as on the dashboard, so it
    cannot disagree about the deployment from one page to another."""
    assert dot_classes(client.get("/docs").text) == dot_classes(client.get("/").text)
    assert dot_classes(client.get("/docs").text) == DOT_DEGRADED_CLASSES


def test_docs_page_carries_both_themes():
    """The page is glass in both themes and shares the dashboard's theme key, so a choice
    made on one page carries to all three."""
    html = client.get("/docs").text
    assert "@custom-variant dark (&:where(.dark, .dark *));" in html
    assert 'id="theme-toggle"' in html
    assert "triage-theme" in html
    assert "dark:bg-slate-950" in html
