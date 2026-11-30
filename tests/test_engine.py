"""
Unit tests for IncidentTriageEngine using mocked LLM analyzer.
Tests context filtering, IncidentReport creation, and alert payload generation.
"""

from unittest.mock import MagicMock
import pytest
from src.engine import IncidentTriageEngine
from src.sample_logs import SAMPLE_SEED, sample_text
from src.schema import IncidentReport, LogAnomaly, SeverityLevel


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
    analyzer = MagicMock()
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
    analyzer.analyze_logs.return_value = mock_report
    return analyzer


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
    analyzer = MagicMock()
    analyzer.analyze_logs.return_value = _report_without_anomalies()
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
    analyzer = MagicMock()
    analyzer.analyze_logs.return_value = _report_without_anomalies()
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
    analyzer = MagicMock()
    analyzer.analyze_logs.return_value = _report_without_anomalies()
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
    """A burst larger than the context window says how much the analysis skipped."""
    analyzer = MagicMock()
    analyzer.analyze_logs.return_value = _report_without_anomalies()
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=2)

    result = engine.process_raw_logs(sample_text("medium", seed=SAMPLE_SEED))
    meta = result["metadata"]

    assert meta["context_lines_sent"] == 2
    assert meta["error_logs_analyzed"] > 2
    assert meta["error_lines_beyond_context"] == meta["error_logs_analyzed"] - 2
    assert len(result["incident_report"]["anomalies"]) == 2


def test_clean_stream_is_left_clean():
    """Backfill is a repair for a silent under-report, not a reason to invent failures."""
    analyzer = MagicMock()
    analyzer.analyze_logs.return_value = IncidentReport(
        incident_id="INC-2026-103",
        title="Traffic within normal bounds",
        severity=SeverityLevel.LOW,
        summary="No failing lines in the stream.",
        affected_services=["api-gateway"],
        anomalies=[],
        recommended_actions=["None"],
        requires_escalation=False,
    )

    result = IncidentTriageEngine(analyzer=analyzer).process_raw_logs(
        '2026-11-28T09:12:00.000Z [INFO] status=200 latency=20ms msg="GET /health operational"'
    )

    assert result["incident_report"]["anomalies"] == []
    assert result["metadata"]["anomaly_source"] == "model"
    assert result["metadata"]["error_lines_beyond_context"] == 0
