"""Tests for the provider log shape adapters (issue #71).

Each adapter must map its provider's fields onto the parsed-entry shape, name
every field it could not map, and count every record it could not yield an entry
from — and the engine must hand the adapted entries to the same pipeline the
native parser feeds, so a pasted CloudWatch batch or nginx access log produces
triage rows instead of an unparseable count.
"""

import gzip
import json
from unittest.mock import MagicMock

import pytest

from src.context_budget import ContextWindow, SOURCE_NOT_APPLICABLE
from src.engine import IncidentTriageEngine
from src.provider_log_shapes import (
    adapt_provider_text,
    detect_provider_shape,
)
from src.schema import IncidentReport, SeverityLevel

NATIVE_STREAM = """2026-09-04 18:00:00 [INFO] 200 45ms - auth-service User login success
2026-09-04 18:00:01 [ERROR] 500 5200ms - auth-service DB connection timeout"""

CLOUDWATCH_DOC = json.dumps(
    {
        "events": [
            {
                "id": "evt-1",
                "timestamp": 1767549600000,
                "message": "auth-service DB connection timeout",
                "ingestionTime": 1767549601000,
            },
            {
                "id": "evt-2",
                "timestamp": "2026-09-04T18:00:05Z",
                "message": "auth-service user login success",
            },
        ]
    }
)

CLOUDTRAIL_DOC = json.dumps(
    {
        "Records": [
            {
                "eventTime": "2026-09-04T18:00:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "DeleteObject",
                "errorCode": "AccessDenied",
                "errorMessage": "User is not authorized",
                "awsRegion": "us-east-1",
                "requestID": "req-1",
            },
            {
                "eventTime": "2026-09-04T18:00:01Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "awsRegion": "us-east-1",
            },
        ]
    }
)

GCP_LIST = json.dumps(
    [
        {
            "insertId": "abc123",
            "severity": "ERROR",
            "timestamp": "2026-09-04T18:00:00Z",
            "logName": "projects/p/logs/app",
            "httpRequest": {"status": 503, "requestUrl": "/checkout"},
            "textPayload": "checkout-service payment provider unreachable",
        },
        {
            "severity": "WARNING",
            "timestamp": "2026-09-04T18:00:01Z",
            "textPayload": "retry budget low",
        },
        {
            "severity": "NOTICE",
            "textPayload": "config reloaded",
            "jsonPayload": {"key": "value"},
        },
    ]
)

NGINX_LINES = (
    '10.0.0.7 - - [04/Sep/2026:18:00:00 -0700] "GET /checkout HTTP/1.1" 503 152 '
    '"-" "curl/8.4.0" 5.001\n'
    '10.0.0.8 - - [04/Sep/2026:18:00:01 -0700] "POST /pay HTTP/1.1" 429 0\n'
    "not-an-nginx-line\n"
)

K8S_LINES = (
    "2026-09-04T18:00:00.123456789Z stdout F payment provider unreachable, "
    "circuit opened\n"
    "2026-09-04T18:00:01.000000000Z stderr F health check passed\n"
)


def offline_analyzer(report: IncidentReport) -> MagicMock:
    """A stand-in analyzer that answers with no model, so no window applies."""
    analyzer = MagicMock()
    analyzer.mode = "mock"
    analyzer.model = "offline-heuristic"
    analyzer.degraded_reason = None
    analyzer.context_window.return_value = ContextWindow(
        None,
        SOURCE_NOT_APPLICABLE,
        "the offline analyzer answers with no model and no key",
    )
    analyzer.prompt_overhead_tokens.return_value = 0
    analyzer.analyze_logs.return_value = report
    return analyzer


def canned_report() -> IncidentReport:
    return IncidentReport(
        incident_id="INC-2026-71",
        title="Checkout Outage",
        severity=SeverityLevel.HIGH,
        summary="Payment provider unreachable.",
        affected_services=["checkout-service"],
        anomalies=[],
        recommended_actions=["Fail over to the secondary provider."],
        requires_escalation=True,
    )


# --- Detection -------------------------------------------------------------


def test_native_stream_is_not_a_provider_shape():
    assert detect_provider_shape(NATIVE_STREAM) is None
    assert adapt_provider_text(NATIVE_STREAM) is None


def test_empty_text_is_not_a_provider_shape():
    assert detect_provider_shape("") is None
    assert detect_provider_shape("   \n  ") is None


def test_detects_each_provider_shape():
    assert detect_provider_shape(CLOUDWATCH_DOC) == "cloudwatch"
    assert detect_provider_shape(CLOUDTRAIL_DOC) == "cloudtrail"
    assert detect_provider_shape(GCP_LIST) == "gcp_logging"
    assert detect_provider_shape(NGINX_LINES) == "nginx"
    assert detect_provider_shape(K8S_LINES) == "kubernetes"


def test_detects_jsonl_shapes_from_the_first_line():
    jsonl = "\n".join(
        json.dumps({"timestamp": 1767549600000, "message": "boom"}) for _ in range(3)
    )
    assert detect_provider_shape(jsonl) == "cloudwatch"


def test_detects_gzip_encoded_delivery_files():
    payload = gzip.compress(CLOUDTRAIL_DOC.encode("utf-8"))
    assert detect_provider_shape(payload) == "cloudtrail"


# --- CloudWatch ------------------------------------------------------------


def test_cloudwatch_events_map_onto_entries():
    adaptation = adapt_provider_text(CLOUDWATCH_DOC)
    assert adaptation["shape"] == "cloudwatch"
    entries = adaptation["entries"]
    assert len(entries) == 2
    # Epoch milliseconds become an ISO stamp; an ISO stamp passes through.
    assert entries[0]["timestamp"] == "2026-01-04T18:00:00.000Z"
    assert entries[1]["timestamp"] == "2026-09-04T18:00:05Z"
    # The shape carries no severity, so failure words make the level.
    assert entries[0]["level"] == "ERROR"
    assert entries[1]["level"] == "INFO"
    assert entries[0]["status"] == 0
    assert entries[0]["latency_ms"] == 0.0


def test_cloudwatch_unmapped_fields_are_counted_not_dropped():
    adaptation = adapt_provider_text(CLOUDWATCH_DOC)
    # `id` rode along on both events; `ingestionTime` on the first only.
    assert adaptation["unmapped_fields"] == {"id": 2, "ingestionTime": 1}
    assert adaptation["missed_lines"] == 0


def test_cloudwatch_events_without_a_message_are_missed():
    doc = json.dumps({"events": [{"timestamp": 1, "message": "ok"}, {"id": "x"}]})
    adaptation = adapt_provider_text(doc)
    assert len(adaptation["entries"]) == 1
    assert adaptation["missed_lines"] == 1


# --- CloudTrail ------------------------------------------------------------


def test_cloudtrail_records_map_with_error_codes():
    adaptation = adapt_provider_text(CLOUDTRAIL_DOC)
    assert adaptation["shape"] == "cloudtrail"
    entries = adaptation["entries"]
    assert len(entries) == 2
    failed, passed = entries
    assert failed["level"] == "ERROR"
    assert "DeleteObject" in failed["message"]
    assert "errorCode=AccessDenied" in failed["message"]
    assert passed["level"] == "INFO"
    # Every field beyond the four the entry consumes is counted.
    assert adaptation["unmapped_fields"] == {
        "eventSource": 2,
        "awsRegion": 2,
        "requestID": 1,
    }


def test_cloudtrail_accepts_gzip_delivery_file_bytes():
    payload = gzip.compress(CLOUDTRAIL_DOC.encode("utf-8"))
    adaptation = adapt_provider_text(payload)
    assert adaptation["shape"] == "cloudtrail"
    assert len(adaptation["entries"]) == 2
    assert adaptation["missed_lines"] == 0


# --- Cloud Logging ----------------------------------------------------------


def test_gcp_entries_map_severity_status_and_payload():
    adaptation = adapt_provider_text(GCP_LIST)
    assert adaptation["shape"] == "gcp_logging"
    entries = adaptation["entries"]
    assert len(entries) == 3
    failed = entries[0]
    assert failed["level"] == "ERROR"
    assert failed["status"] == 503
    assert failed["timestamp"] == "2026-09-04T18:00:00Z"
    # The severity map folds the wider GCP scale onto the engine's levels.
    assert entries[1]["level"] == "WARN"  # WARNING
    assert entries[2]["level"] == "INFO"  # NOTICE
    # `jsonPayload` did not map. `httpRequest` carried fields beyond the status
    # the entry consumes, so it is counted too rather than half-mapped silently.
    assert adaptation["unmapped_fields"] == {
        "insertId": 1,
        "logName": 1,
        "httpRequest": 1,
        "jsonPayload": 1,
    }
    assert adaptation["missed_lines"] == 0


def test_gcp_entry_without_text_payload_is_missed_not_flattened():
    doc = json.dumps(
        [
            {"severity": "ERROR", "protoPayload": {"serviceName": "x"}},
            {"severity": "INFO", "textPayload": "fine"},
        ]
    )
    adaptation = adapt_provider_text(doc)
    assert len(adaptation["entries"]) == 1
    assert adaptation["missed_lines"] == 1


# --- nginx -----------------------------------------------------------------


def test_nginx_combined_lines_map_status_and_time():
    adaptation = adapt_provider_text(NGINX_LINES)
    assert adaptation["shape"] == "nginx"
    entries = adaptation["entries"]
    assert len(entries) == 2
    failed = entries[0]
    # 5xx is ERROR, the same rule the sample bursts use.
    assert failed["level"] == "ERROR"
    assert failed["status"] == 503
    # The trailing request time becomes latency in milliseconds.
    assert failed["latency_ms"] == pytest.approx(5001.0)
    assert failed["message"] == "GET /checkout"
    # The stamp is normalised to ISO 8601 in UTC (-0700 shifts it a day).
    assert failed["timestamp"] == "2026-09-05T01:00:00Z"
    assert entries[1]["level"] == "WARN"  # 429
    assert entries[1]["latency_ms"] == 0.0
    # The line that is not nginx is counted, not dropped.
    assert adaptation["missed_lines"] == 1
    assert adaptation["unmapped_fields"]["remote"] == 2
    assert "agent" in adaptation["unmapped_fields"]


# --- Kubernetes ------------------------------------------------------------


def test_kubernetes_cri_lines_map_with_derived_levels():
    adaptation = adapt_provider_text(K8S_LINES)
    assert adaptation["shape"] == "kubernetes"
    entries = adaptation["entries"]
    assert len(entries) == 2
    assert entries[0]["level"] == "ERROR"  # "unreachable" is a failure word
    assert entries[1]["level"] == "INFO"
    assert entries[0]["timestamp"] == "2026-09-04T18:00:00.123456789Z"
    # The stream and the tag are counted as unmapped, once per line.
    assert adaptation["unmapped_fields"] == {"stream": 2, "tag": 2}
    assert adaptation["missed_lines"] == 0


# --- Engine integration ----------------------------------------------------


@pytest.mark.parametrize(
    ("stream", "shape", "expected_entries", "expected_errors", "expected_missed"),
    [
        (CLOUDWATCH_DOC, "cloudwatch", 2, 1, 0),
        (CLOUDTRAIL_DOC, "cloudtrail", 2, 1, 0),
        # WARNING is not a filtered level and carries no status, so only the
        # ERROR/503 entry reaches the analysis.
        (GCP_LIST, "gcp_logging", 3, 1, 0),
        # Both nginx entries carry a 4xx+ status, so both are filtered in; the
        # trailing non-nginx line is counted as missed, not dropped.
        (NGINX_LINES, "nginx", 2, 2, 1),
        (K8S_LINES, "kubernetes", 2, 1, 0),
    ],
)
def test_provider_streams_reach_the_pipeline_as_triage_rows(
    stream, shape, expected_entries, expected_errors, expected_missed
):
    report = canned_report()
    engine = IncidentTriageEngine(analyzer=offline_analyzer(report))
    result = engine.process_raw_logs(stream)

    metadata = result["metadata"]
    assert metadata["provider_shape"] == shape
    assert metadata["unparseable_lines"] == expected_missed
    assert metadata["total_logs_ingested"] == expected_entries
    # The adapted entries flowed through the error filter into the analysis.
    assert metadata["error_logs_analyzed"] == expected_errors
    assert result["incident_report"]["incident_id"] == "INC-2026-71"


def test_native_run_reports_no_provider_shape():
    engine = IncidentTriageEngine(analyzer=offline_analyzer(canned_report()))
    result = engine.process_raw_logs(NATIVE_STREAM)
    metadata = result["metadata"]
    assert metadata["provider_shape"] is None
    assert metadata["unmapped_fields"] == {}
    assert metadata["unparseable_lines"] == 0
    assert metadata["error_logs_analyzed"] == 1
