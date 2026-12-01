"""
Tests for structured logging and request tracing.

The engine writes its records as JSON objects so a container log can be filtered, and one
line per request so a slow or failing call is findable by id. These tests read the lines
the handler actually produced rather than trusting the middleware to have run, and check
that a caller's own request id survives instead of being replaced.
"""

import io
import json
import logging
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.main import app as dashboard_app
from src.telemetry import (
    LOGGER_NAMESPACE,
    REQUEST_ID_HEADER,
    JsonLineFormatter,
    TextLineFormatter,
    attach_request_logging,
    configure_logging,
)


@pytest.fixture()
def log_lines():
    """The JSON lines the engine wrote during the test, as objects."""
    saved = logging.getLogger(LOGGER_NAMESPACE)
    handlers = saved.handlers[:]
    propagate = saved.propagate
    handler = configure_logging("json", "DEBUG")
    buffer = io.StringIO()
    handler.stream = buffer
    yield lambda: [
        json.loads(line) for line in buffer.getvalue().splitlines() if line.strip()
    ]
    handler.stream = sys.stdout
    saved.handlers = handlers
    saved.propagate = propagate


def emitted(lines, event):
    """Only the lines that describe one kind of event."""
    return [line for line in lines if line.get("event") == event]


def collected(handler):
    """A handler that keeps the formatted lines it was given, not the records."""

    def emit(record):
        handler.records.append(handler.format(record))  # type: ignore[attr-defined]

    handler.records = []  # type: ignore[attr-defined]
    handler.emit = emit  # type: ignore[method-assign]
    return handler


def test_a_record_becomes_one_json_object_with_fields_and_extra():
    logger = logging.getLogger(f"{LOGGER_NAMESPACE}.engine")
    handler = collected(logging.Handler())
    handler.setFormatter(JsonLineFormatter())
    logger.handlers = [handler]
    logger.propagate = False
    try:
        logger.warning(
            "runbook index is missing",
            extra={"event": "runbooks", "path": "docs/runbooks", "documents": 0},
        )
    finally:
        logger.handlers = []
        logger.propagate = True

    payload = json.loads(handler.records[0])
    assert payload["level"] == "WARNING"
    assert payload["logger"] == "incident-triage-engine.engine"
    assert payload["message"] == "runbook index is missing"
    assert "T" in payload["time"]
    assert payload["documents"] == 0
    assert payload["path"] == "docs/runbooks"


def test_a_text_format_stays_readable_for_someone_watching_a_terminal():
    logger = logging.getLogger(f"{LOGGER_NAMESPACE}.api")
    handler = collected(logging.Handler())
    handler.setFormatter(TextLineFormatter())
    logger.handlers = [handler]
    logger.propagate = False
    try:
        logger.warning("storage state could not be read: connection refused")
    finally:
        logger.handlers = []
        logger.propagate = True

    assert handler.records[0] == (
        "WARNING incident-triage-engine.api: "
        "storage state could not be read: connection refused"
    )


def test_every_request_is_logged_once_with_method_path_status_and_duration(
    log_lines,
):
    client = TestClient(dashboard_app)
    client.get("/api/v1/health")

    requests = emitted(log_lines(), "request")
    assert len(requests) == 1
    line = requests[0]
    assert line["method"] == "GET"
    assert line["path"] == "/api/v1/health"
    assert line["status"] == 200
    assert isinstance(line["duration_ms"], float)
    assert line["duration_ms"] >= 0
    assert len(line["request_id"]) == 32


def test_a_request_that_was_refused_is_still_logged(log_lines):
    client = TestClient(dashboard_app)
    response = client.get("/api/v1/sample_logs?size=impossible")

    assert response.status_code == 400
    requests = emitted(log_lines(), "request")
    assert len(requests) == 1
    assert requests[0]["status"] == 400
    assert requests[0]["path"] == "/api/v1/sample_logs"


def test_the_response_carries_the_id_the_log_line_names(log_lines):
    client = TestClient(dashboard_app)
    response = client.get("/api/v1/health")

    requests = emitted(log_lines(), "request")
    assert response.headers[REQUEST_ID_HEADER] == requests[0]["request_id"]


def test_a_caller_sending_its_own_id_keeps_it(log_lines):
    client = TestClient(dashboard_app)
    response = client.get("/api/v1/health", headers={REQUEST_ID_HEADER: "tracker-4092"})

    assert response.headers[REQUEST_ID_HEADER] == "tracker-4092"
    assert emitted(log_lines(), "request")[0]["request_id"] == "tracker-4092"


def test_an_id_a_caller_sends_is_cut_to_something_safe_to_echo():
    app = FastAPI()
    attach_request_logging(app)

    @app.get("/ping")
    async def ping():
        return {"pong": True}

    client = TestClient(app)
    junk = "abc\n\r\t" + "x" * 200
    response = client.get("/ping", headers={REQUEST_ID_HEADER: junk})

    echoed = response.headers[REQUEST_ID_HEADER]
    # Truncated to the first 64 characters, then stripped of what a header cannot hold:
    # three letters plus as many x's as fit inside the cut.
    assert echoed == "abc" + "x" * 58
    assert "\n" not in echoed and len(echoed) <= 64


def test_a_triage_response_names_how_long_the_analysis_took(log_lines):
    client = TestClient(dashboard_app)
    response = client.post(
        "/api/v1/triage",
        json={
            "raw_logs": "2026-01-01 10:00:00 ERROR payments: timeout",
            "max_context_lines": 5,
        },
    )

    assert response.status_code == 200
    duration = response.json()["metadata"]["duration_ms"]
    assert isinstance(duration, float)
    assert duration > 0

    # The request line measures the whole exchange, so both numbers exist side by side:
    # one is the analysis, the other is the request around it.
    assert emitted(log_lines(), "request")[0]["duration_ms"] >= duration
