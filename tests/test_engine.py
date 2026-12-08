"""
Unit tests for IncidentTriageEngine using mocked LLM analyzer.
Tests context filtering, IncidentReport creation, and alert payload generation.
"""

from unittest.mock import MagicMock
import pytest
from src.context_budget import (
    ContextWindow,
    SOURCE_HOST_ALLOCATION,
    SOURCE_NOT_APPLICABLE,
)
from src.engine import IncidentTriageEngine
from src.sample_logs import SAMPLE_SEED, sample_text
from src.schema import IncidentReport, LogAnomaly, SeverityLevel


def offline_analyzer(report: IncidentReport) -> MagicMock:
    """A stand-in analyzer that answers with no model, so no window applies.

    The engine sizes a prompt against the context the answering endpoint holds, so a
    stand-in has to say what it holds: a bare mock would hand back an unset result and the
    engine would do arithmetic on it, and the number a test reads would be meaningless.
    """
    analyzer = MagicMock()
    analyzer.mode = "mock"
    analyzer.model = "offline-heuristic"
    analyzer.degraded_reason = None
    analyzer.degraded_cause = None
    analyzer.degraded_message = None
    analyzer.context_window.return_value = ContextWindow(
        None,
        SOURCE_NOT_APPLICABLE,
        "the offline analyzer answers with no model and no key",
    )
    analyzer.prompt_overhead_tokens.return_value = 0
    analyzer.analyze_logs.return_value = report
    return analyzer


@pytest.fixture
def sample_raw_logs():
    # Formatted to strictly match LOG_PATTERN:
    # "YYYY-MM-DD HH:MM:SS [LEVEL] STATUS LATENCYms - MESSAGE"
    return """2026-09-04 18:00:00 [INFO] 200 45ms - auth-service User login success
2026-09-04 18:00:01 [ERROR] 500 5200ms - auth-service DB connection timeout
2026-09-04 18:00:02 [ERROR] 500 3100ms - user-service Failed to fetch profile
2026-09-04 18:00:03 [INFO] 200 12ms - api-gateway GET /health 200 OK"""


@pytest.fixture
def mock_analyzer():
    mock_report = IncidentReport(
        incident_id="INC-2026-100",
        title="Authentication Service Database Outage",
        severity=SeverityLevel.HIGH,
        summary="Auth service lost connectivity to database, impacting dependent downstream services.",
        affected_services=["auth-service", "user-service"],
        anomalies=[
            LogAnomaly(
                timestamp="2026-09-04 18:00:01",
                service_name="auth-service",
                error_code="500",
                message="DB connection timeout",
                raw_log_line="2026-09-04 18:00:01 ERROR auth-service DB connection timeout",
            )
        ],
        recommended_actions=[
            "Check database cluster status",
            "Restart auth-service pool",
        ],
        requires_escalation=True,
    )
    return offline_analyzer(mock_report)


def test_engine_process_raw_logs(sample_raw_logs, mock_analyzer):
    engine = IncidentTriageEngine(analyzer=mock_analyzer)
    result = engine.process_raw_logs(sample_raw_logs)

    # Assert analyzer received filtered logs
    mock_analyzer.analyze_logs.assert_called_once()

    # Assert output structure
    assert "incident_report" in result
    assert "notification_payload" in result
    assert result["metadata"]["error_logs_analyzed"] == 2
    assert result["metadata"]["requires_escalation"] is True

    # Assert notification payload formatting
    payload = result["notification_payload"]
    assert payload["channel"] == "#alerts-critical"
    assert (
        payload["attachments"][0]["title"]
        == "[HIGH] Authentication Service Database Outage"
    )


def test_format_notification_payload_info_level():
    mock_report = IncidentReport(
        incident_id="INC-2026-101",
        title="Routine System Warning",
        severity=SeverityLevel.LOW,
        summary="Minor latency spike resolved automatically.",
        affected_services=["gateway"],
        recommended_actions=["Monitor gateway latency"],
        requires_escalation=False,
    )

    engine = IncidentTriageEngine(analyzer=MagicMock())
    payload = engine.format_notification_payload(mock_report)

    assert payload["channel"] == "#alerts-info"
    assert payload["attachments"][0]["escalation_triggered"] is False


def test_degraded_run_travels_with_cause_and_message(sample_raw_logs, mock_analyzer):
    """A degraded run names its cause in metadata so a reader sees what to fix first,
    and the raw error stays reachable beside it, in the alert and in the record."""
    mock_analyzer.degraded_reason = (
        "AuthenticationError: Error code: 401 - invalid_api_key"
    )
    mock_analyzer.degraded_cause = "key_rejected"
    mock_analyzer.degraded_message = (
        "The provider rejected the API key — check the key in .env."
    )

    engine = IncidentTriageEngine(analyzer=mock_analyzer)
    result = engine.process_raw_logs(sample_raw_logs)

    metadata = result["metadata"]
    assert metadata["degraded"] == mock_analyzer.degraded_reason
    assert metadata["degraded_cause"] == "key_rejected"
    assert metadata["degraded_message"].startswith("The provider rejected the API key")
    fields = result["notification_payload"]["attachments"][0]["fields"]
    assert any(field["title"] == "Provider error" for field in fields)


def test_healthy_run_carries_no_provider_error_field(sample_raw_logs, mock_analyzer):
    """The raw error field appears only when a run degraded, so a healthy alert never
    carries it."""
    engine = IncidentTriageEngine(analyzer=mock_analyzer)
    result = engine.process_raw_logs(sample_raw_logs)
    fields = result["notification_payload"]["attachments"][0]["fields"]
    assert not any(field["title"] == "Provider error" for field in fields)


def _report_without_anomalies() -> IncidentReport:
    """The shape a local model answers with: summary, services and actions filled, and
    the failure list left empty. The report validates, so nothing flags the gap."""
    return IncidentReport(
        incident_id="INC-2026-102",
        title="Pool exhaustion across the checkout stack",
        severity=SeverityLevel.HIGH,
        summary="Connection pool exhaustion and upstream resets across the checkout stack.",
        affected_services=["checkout-service"],
        anomalies=[],
        recommended_actions=["Raise the pgbouncer pool limit"],
        requires_escalation=True,
    )


def test_backfills_anomaly_rows_from_the_filtered_lines():
    """A report over a failing stream never reads as "no anomalies flagged"."""
    analyzer = offline_analyzer(_report_without_anomalies())
    engine = IncidentTriageEngine(analyzer=analyzer)

    result = engine.process_raw_logs(sample_text("small", seed=SAMPLE_SEED))
    rows = result["incident_report"]["anomalies"]

    assert len(rows) == 4  # the five-line burst carries four failing lines
    assert result["metadata"]["anomaly_source"] == "pipeline"
    assert result["metadata"]["anomalies_backfilled"] == 4
    assert all(row["raw_log_line"].startswith("2026-11-28") for row in rows)
    assert {row["error_code"] for row in rows} == {"500", "503", "429", "504"}


def test_backfilled_rows_name_a_host_not_a_parameter():
    """Attribution reads the keys that name a component, so a row never carries
    `attempt` or `path` where a service name belongs."""
    line = (
        "2026-11-28T09:12:00.001Z [ERROR] status=503 latency=900ms "
        'msg="envoy upstream connect error (UF) host=checkout-service:8080 attempt=2"'
    )
    analyzer = offline_analyzer(_report_without_anomalies())
    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(line)

    row = result["incident_report"]["anomalies"][0]
    assert row["service_name"] == "checkout-service"
    assert row["error_code"] == "503"
    assert row["raw_log_line"].startswith("2026-11-28T09:12:00.001Z [ERROR] 503")


def test_backfilled_row_says_unattributed_when_no_component_is_named():
    """A line that names no component is labeled rather than given an invented service."""
    line = (
        '2026-11-28T09:12:00.001Z [ERROR] status=500 latency=120ms msg="pool exhausted"'
    )
    analyzer = offline_analyzer(_report_without_anomalies())
    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(line)

    assert result["incident_report"]["anomalies"][0]["service_name"] == "unattributed"


def test_model_rows_are_never_replaced(sample_raw_logs, mock_analyzer):
    """Rows the model produced stay as they are, and the report says the model wrote them."""
    result = IncidentTriageEngine(analyzer=mock_analyzer).process_raw_logs(
        sample_raw_logs
    )

    assert result["metadata"]["anomaly_source"] == "model"
    assert result["metadata"]["anomalies_backfilled"] == 0
    assert len(result["incident_report"]["anomalies"]) == 1
    assert result["incident_report"]["anomalies"][0]["service_name"] == "auth-service"


def test_records_the_error_lines_the_model_never_saw():
    """A burst larger than the ceiling says how much the analysis skipped."""
    analyzer = offline_analyzer(_report_without_anomalies())
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=2)

    result = engine.process_raw_logs(sample_text("medium", seed=SAMPLE_SEED))
    meta = result["metadata"]

    assert meta["context_lines_sent"] == 2
    assert meta["error_logs_analyzed"] > 2
    assert meta["error_lines_beyond_context"] == meta["error_logs_analyzed"] - 2
    assert len(result["incident_report"]["anomalies"]) == 2
    # With no window in effect, the ceiling is what decided the size, and the report
    # says so rather than naming a context window nothing read.
    assert meta["context_window_source"] == SOURCE_NOT_APPLICABLE
    assert meta["context_line_ceiling"] == 2


def test_a_small_endpoint_allocation_shortens_the_prompt_below_the_ceiling():
    """The prompt is sized from the room the endpoint holds, not from the line ceiling.

    Fifty lines is the ceiling, but instructions, schema and reserved reply room leave
    far less than fifty lines of context on a small allocation, and sending the ceiling
    anyway is the request that errors. The budget cuts the lines to fit, and the report
    records both numbers so a reader can see which limit was the one that stopped it.
    """
    analyzer = offline_analyzer(_report_without_anomalies())
    analyzer.mode = "ollama"
    analyzer.model = "llama3.2"
    analyzer.context_window.return_value = ContextWindow(
        4000, SOURCE_HOST_ALLOCATION, "allocated by http://localhost:11434 for llama3.2"
    )
    analyzer.prompt_overhead_tokens.return_value = 2000
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(sample_text("large", seed=SAMPLE_SEED))
    meta = result["metadata"]

    assert meta["context_line_ceiling"] == 50
    assert meta["context_budget_lines"] < 50
    assert meta["context_lines_sent"] == meta["context_budget_lines"]
    assert meta["context_window_tokens"] == 4000
    assert meta["context_window_source"] == SOURCE_HOST_ALLOCATION
    assert meta["prompt_tokens_estimate"] <= 4000
    assert meta["error_lines_beyond_context"] > meta["error_logs_analyzed"] - 50


def test_clean_stream_is_left_clean():
    """Backfill is a repair for a silent under-report, not a reason to invent failures."""
    analyzer = offline_analyzer(
        IncidentReport(
            incident_id="INC-2026-103",
            title="Traffic within normal bounds",
            severity=SeverityLevel.LOW,
            summary="No failing lines in the stream.",
            affected_services=["api-gateway"],
            anomalies=[],
            recommended_actions=["None"],
            requires_escalation=False,
        )
    )

    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(
        '2026-11-28T09:12:00.000Z [INFO] status=200 latency=20ms msg="GET /health operational"'
    )

    assert result["incident_report"]["anomalies"] == []
    assert result["metadata"]["anomaly_source"] == "model"
    assert result["metadata"]["error_lines_beyond_context"] == 0


def test_retrieved_runbooks_become_a_block_the_prompt_is_grounded_in(monkeypatch):
    """Matches turn into one block per runbook, and a match without a title says so.

    Retrieval is faked here rather than indexed: the offline suite must not load an
    embedding model, and the block the analyzer receives is the thing worth pinning. The
    largest sample burst used to cover this by happening to match a real index, so the
    guarantee rode on whichever draw the chip produced.
    """
    matches = [
        {
            "content": "Restart the pgbouncer pool.",
            "metadata": {"title": "Pool exhaustion"},
        },
        {"content": "Drain the node before restarting it.", "metadata": {}},
    ]
    store = MagicMock()
    store.query_runbooks.return_value = matches
    monkeypatch.setattr("src.vector_store.get_vector_store", lambda: store)

    context, count, warning = IncidentTriageEngine(
        use_runbooks=True, runbook_top_k=2
    )._retrieve_runbooks("pool exhausted")

    assert count == 2
    assert warning is None
    assert context.splitlines()[0] == "--- Runbook: Pool exhaustion ---"
    assert "Restart the pgbouncer pool." in context
    assert "Runbook: untitled" in context
    assert store.query_runbooks.call_args.args[0] == "pool exhausted"
    assert store.query_runbooks.call_args.kwargs["n_results"] == 2


def test_retrieved_runbooks_name_an_empty_index_without_inventing_one(monkeypatch):
    """A host that answers with no matches is reported as no matches, not as a runbook."""
    store = MagicMock()
    store.query_runbooks.return_value = []
    monkeypatch.setattr("src.vector_store.get_vector_store", lambda: store)

    context, count, warning = IncidentTriageEngine(
        use_runbooks=True
    )._retrieve_runbooks("pool exhausted")

    assert context == ""
    assert count == 0
    assert warning is None
