"""The ``/health`` page: the facts ``/api/v1/health`` reports, rendered as glass.

The JSON endpoint is for probes and scripts; the page is for a person who wants to know
whether a development run is degraded without reading a payload. Both come from
``page_context``, so these tests compare the page against the endpoint rather than
against expectations written into this file.
"""

import re

from fastapi.testclient import TestClient
from src.api.routes import (
    DOT_DEGRADED_CLASSES,
    DOT_HEALTHY_CLASSES,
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
    "{{MODE}}",
    "{{STORAGE_STATE}}",
    "{{STORAGE_REASON}}",
    "{{READY_STATE}}",
    "{{READY_REASON}}",
    "{{HOSTNAME}}",
    "{{PID}}",
    "{{ADDRESS}}",
    "{{GITHUB_SECRET}}",
    "{{LINEAR_SECRET}}",
)


def _line_containing(html: str, marker: str) -> str:
    """The markup line that carries a marker, so a check names the surface it landed on."""
    return next(line for line in html.splitlines() if marker in line)


def _rendered_text(html: str) -> str:
    """The copy a reader sees, with markup folded away, so prose is checked as prose and
    not against the tags that carry it."""
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def test_health_page_answers_with_html():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    html = response.text
    # Nothing is left to substitute: a stray placeholder would render as literal text.
    for placeholder in PLACEHOLDERS:
        assert placeholder not in html
    assert f"v{settings.VERSION}" in html


def test_health_page_names_the_backend_and_the_storage_reason():
    """Mode and storage are the two facts that decide whether a run is worth trusting,
    and the reason string is the endpoint's own, not a paraphrase of it."""
    facts = client.get("/api/v1/health").json()
    html = client.get("/health").text
    assert client.get("/api/v1/mode").json()["mode"] in html
    assert facts["storage"]["reason"] in html
    assert "disabled" in html


def test_health_page_names_the_process_that_answered():
    """A dev machine can hold the same port twice, so the page says which process
    produced it: hostname, pid and the address the request was addressed to."""
    facts = client.get("/api/v1/health").json()["server"]
    html = client.get("/health").text
    assert facts["hostname"] in html
    assert str(facts["pid"]) in html
    assert facts["address"] in html


def test_health_page_names_both_webhook_sources():
    """Whether each source can verify a signature is a configuration fact an operator
    reads before pointing a sender at the tunnel."""
    sources = client.get("/api/v1/webhooks").json()["sources"]
    html = client.get("/health").text
    for entry in sources:
        state = "configured" if entry["configured"] else "not configured"
        assert f"{entry['source']} {state}" in html


def test_health_page_links_back_to_the_dashboard(nav_block):
    """The cluster on the health page reaches the dashboard and the API docs, and marks
    *Health* current rather than *Dashboard*: one current view per page."""
    html = client.get("/health").text
    cluster = nav_block(html)
    assert 'href="/"' in cluster
    assert 'href="/docs"' in cluster
    assert cluster.count('aria-current="page"') == 1
    current = _line_containing(cluster, 'aria-current="page"')
    assert current.strip().startswith("<a")
    assert 'href="/health"' in current
    assert "Health" in current


def test_health_page_shares_the_nav_tokens_with_the_dashboard(nav_block):
    """The pills and the active rule are spelled once and substituted into both pages, so
    navigation cannot look different on the two surfaces a reader moves between."""
    cluster = nav_block(client.get("/health").text)
    assert NAV_PILL_CLASSES in cluster
    assert cluster.count("nav-pill") == 3
    assert NAV_ACTIVE_CSS in client.get("/health").text
    assert "bg-white/25" not in cluster


def test_health_page_dot_matches_the_dashboard(dot_classes):
    """The dot is the same classes on both pages because both read the same payload, so
    the dot cannot disagree about the deployment. With storage disabled the run is
    degraded, so neither page may show emerald."""
    assert dot_classes(client.get("/health").text) == dot_classes(client.get("/").text)
    assert dot_classes(client.get("/health").text) == DOT_DEGRADED_CLASSES


def test_health_page_dot_pulses_only_when_storage_is_enabled(
    dot_classes, configured_storage
):
    """Enabled storage makes the dot emerald with the pulse on the health page too, and
    the reason line names the backend rather than the disabled message."""
    html = client.get("/health").text
    assert dot_classes(html) == DOT_HEALTHY_CLASSES
    assert "enabled" in html
    assert "triage_reports" in html


def test_health_page_carries_both_themes():
    """The page is glass in both themes and the theme choice is the same key the
    dashboard stores, so a choice made on one page carries to the other."""
    html = client.get("/health").text
    assert "@custom-variant dark (&:where(.dark, .dark *));" in html
    assert 'id="theme-toggle"' in html
    assert "triage-theme" in html
    assert "dark:bg-slate-950" in html


def test_health_page_notes_are_one_idea_per_bullet():
    """The closing block is a labelled list, and every fact the paragraph carried is kept.

    The five sentences sat in one block, so a reader looking for the amber dot's meaning
    read past two endpoint contracts to reach it, and a reader looking for the readiness
    contract read the dot wording twice. Copy is pinned here the way the dashboard labels
    are, so a rewrite that drops a fact fails instead of passing quietly.
    """
    html = client.get("/health").text
    copy = _rendered_text(html)
    assert ">Notes<" in html
    assert (
        '<ul class="text-xs text-slate-600 dark:text-slate-300 space-y-1 list-disc pl-4">'
        in html
    )
    assert html.count("<li>") == 4
    assert "The amber dot means degraded, not broken." in copy
    assert (
        "The dot is emerald only when the process also stores its reports, and a pulse "
        "means live rather than decorated." in copy
    )
    assert "/api/v1/health returns these facts as JSON." in copy
    assert (
        "answers readiness as a status code an orchestrator can act on: 200 when every "
        "configured dependency passes, 503 naming the one that is failing." in copy
    )
    assert (
        "In Ollama mode /api/v1/ready asks the host whether the model is loaded."
        in copy
    )
    assert "so it says not checked here instead of guessing." in copy


def test_health_page_notes_link_each_endpoint_once():
    """Each contract is named once with a link, so the list is not a wall of blue."""
    html = client.get("/health").text
    assert html.count('href="/api/v1/health"') == 1
    assert html.count('href="/api/v1/ready"') == 1
    assert (
        "text-indigo-600 hover:text-indigo-700 dark:text-indigo-300 dark:hover:text-indigo-200"
        in html
    )
