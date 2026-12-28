"""Stitch 3: the engine asks the AfterAction corpus what it already knows and
hands the answer to the analyzer as grounding context.

Offline like the rest of the suite: the bridge's read side is stubbed, never
reached over the network, and conftest keeps the bridge disabled by default.
"""

from unittest.mock import MagicMock

import pytest

from src import afteraction
from src.config import settings
from src.context_budget import ContextWindow, SOURCE_NOT_APPLICABLE
from src.engine import IncidentTriageEngine
from src.schema import IncidentReport, SeverityLevel

RAW = (
    "2026-12-28 00:00:01 [ERROR] 500 120ms - payments webhook delivery failed upstream 500\n"
    "2026-12-28 00:00:02 [ERROR] 500 130ms - payments webhook retry exhausted for order 4412\n"
)

CORPUS_ANSWER = (
    "PAYMENTS RETRY STORM: the 2026-06-02 postmortem traced the same shape to "
    "missing idempotency and uncapped replay throughput."
)


def canned_report() -> IncidentReport:
    return IncidentReport(
        incident_id="INC-GROUND-1",
        title="Payments webhook failures",
        severity=SeverityLevel.HIGH,
        summary="Webhook deliveries failing upstream.",
        affected_services=["payments"],
        anomalies=[],
        recommended_actions=["Inspect the retry ceiling"],
        requires_escalation=True,
    )


def offline_analyzer() -> MagicMock:
    analyzer = MagicMock()
    analyzer.mode = "mock"
    analyzer.model = "offline-heuristic"
    analyzer.degraded_reason = None
    analyzer.degraded_cause = None
    analyzer.degraded_message = None
    analyzer.context_window.return_value = ContextWindow(
        None,
        SOURCE_NOT_APPLICABLE,
        "the test double answers with no model",
    )
    analyzer.prompt_overhead_tokens.return_value = 0
    analyzer.analyze_logs.return_value = canned_report()
    return analyzer


@pytest.fixture
def bridge_enabled(monkeypatch):
    monkeypatch.setattr(settings, "AFTERACTION_ENABLED", True)
    monkeypatch.setattr(settings, "AFTERACTION_URL", "http://afteraction.test")


def test_the_corpus_answer_reaches_the_analyzer(bridge_enabled, monkeypatch):
    captured = {}

    def fake_ask(question):
        captured["question"] = question
        return CORPUS_ANSWER

    monkeypatch.setattr(afteraction, "ask_context", fake_ask)
    analyzer = offline_analyzer()
    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(RAW)

    assert result["metadata"]["postmortems_used"] is True
    assert result["metadata"]["postmortem_warning"] is None
    assert "payments" in captured["question"]
    _, kwargs = analyzer.analyze_logs.call_args
    assert kwargs["prior_postmortems"] == CORPUS_ANSWER


def test_an_outage_degrades_to_no_grounding(bridge_enabled, monkeypatch):
    def broken_ask(question):
        raise afteraction.AfteractionPushError("AfterAction ingest unreachable")

    monkeypatch.setattr(afteraction, "ask_context", broken_ask)
    analyzer = offline_analyzer()
    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(RAW)

    meta = result["metadata"]
    assert meta["postmortems_used"] is False
    assert "postmortem grounding unavailable" in meta["postmortem_warning"]


def test_the_bridge_stays_off_unless_configured(monkeypatch):
    # The gate lives inside ask_context, so the stub is one layer below it: a
    # conftest-disabled bridge must never touch the network at all.
    def unexpected_post(*args, **kwargs):
        raise AssertionError("the bridge posted while AFTERACTION_ENABLED is off")

    monkeypatch.setattr(afteraction.httpx, "post", unexpected_post)
    analyzer = offline_analyzer()
    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(RAW)

    assert result["metadata"]["postmortems_used"] is False
    assert afteraction.ask_context("payments webhook") is None
