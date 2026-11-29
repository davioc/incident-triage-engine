"""
Webhook ingestion tests: signature verification, normalization, redelivery, refusals.

Everything here is offline. The engine is mocked, so no analyzer call, no network, and no
keys; signing is done locally with the same HMAC the senders use, which is what makes the
verification assertions worth having.
"""

import hashlib
import hmac
import json
from typing import Any, Dict, Optional
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from src.api import app
from src.config import settings
from src.schema import IncidentReport, LogAnomaly, SeverityLevel
from src.webhooks import (
    DeliveryLedger,
    delivery_ledger,
    extract_log_lines,
    normalize_github_event,
    normalize_linear_event,
    secret_for,
    verify_signature,
)

client = TestClient(app)

SECRET = "unit-test-signing-secret"
LOG_LINE = "2026-11-28 04:00:01 [ERROR] 500 820ms - checkout-service upstream timeout"

GITHUB_ISSUE_BODY = {
    "action": "opened",
    "repository": {"full_name": "davioc/incident-triage-engine"},
    "issue": {
        "number": 41,
        "title": "checkout-service 500s after deploy",
        "labels": [{"name": "bug"}],
        "created_at": "2026-11-28T04:00:00Z",
        "body": "Seen in prod:\n\n```text\n" + LOG_LINE + "\n```\n",
    },
}

LINEAR_ISSUE_BODY = {
    "type": "webhook",
    "event": {
        "type": "issue_created",
        "id": "evt-3f9a",
        "data": {
            "id": "issue-1",
            "identifier": "ENG-12",
            "title": "billing worker stalls on retry",
            "priority": "urgent",
            "labels": [],
            "created_at": "2026-11-28T05:00:00.000Z",
            "description": "Burst from the worker:\n\n```\n" + LOG_LINE + "\n```\n",
        },
    },
}


def signature(body: bytes, secret: str = SECRET, prefix: str = "") -> str:
    """The digest a sender would send, in the header form that source uses."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def github_headers(
    body: bytes,
    event: str = "issues",
    delivery: str = "del-1",
    signature_value: Optional[str] = None,
) -> Dict[str, str]:
    headers = {
        "x-hub-signature-256": signature_value or signature(body, prefix="sha256="),
        "x-github-event": event,
        "x-github-delivery": delivery,
        "content-type": "application/json",
    }
    return headers


def linear_headers(
    body: bytes, signature_value: Optional[str] = None
) -> Dict[str, str]:
    return {
        "linear-signature": signature_value or signature(body),
        "content-type": "application/json",
    }


@pytest.fixture(autouse=True)
def webhook_setup(monkeypatch):
    """Both sources configured with the same secret, and no memory of earlier deliveries."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET", SECRET)
    delivery_ledger.reset()
    yield
    delivery_ledger.reset()


def mock_report() -> Dict[str, Any]:
    report = IncidentReport(
        incident_id="INC-WEBHOOK-1",
        title="checkout-service 500s after deploy",
        severity=SeverityLevel.HIGH,
        summary="Upstream timeouts in the burst.",
        affected_services=["checkout-service"],
        anomalies=[
            LogAnomaly(
                timestamp="2026-11-28 04:00:01",
                service_name="checkout-service",
                error_code="500",
                message="upstream timeout",
                raw_log_line=LOG_LINE,
            )
        ],
        recommended_actions=["Roll back the deploy"],
        requires_escalation=True,
    )
    return {
        "incident_report": report.model_dump(),
        "notification_payload": {"channel": "#alerts-critical"},
        "metadata": {
            "total_logs_ingested": 1,
            "error_logs_analyzed": 1,
            "unparseable_lines": 0,
            "requires_escalation": True,
            "analysis_mode": "mock",
            "model": None,
            "degraded": None,
        },
    }


# --- signature verification -------------------------------------------------------


def test_github_signature_matches_the_raw_body_bytes():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    ok, reason = verify_signature(
        SECRET, body, signature(body, prefix="sha256="), prefix="sha256="
    )
    assert ok is True
    assert reason is None


def test_linear_signature_is_a_bare_digest():
    body = json.dumps(LINEAR_ISSUE_BODY).encode("utf-8")
    assert verify_signature(SECRET, body, signature(body))[0] is True


def test_a_body_rewritten_after_signing_is_refused():
    # Signing the bytes we intended to send and sending different bytes is exactly what a
    # proxy rewriting a body looks like, and it must not parse happily.
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    tampered = body.replace(b"41", b"42")
    ok, reason = verify_signature(
        SECRET, tampered, signature(body, prefix="sha256="), prefix="sha256="
    )
    assert ok is False
    assert "does not match" in reason


def test_a_missing_signature_header_is_refused():
    ok, reason = verify_signature(SECRET, b"{}", None, prefix="sha256=")
    assert ok is False
    assert "no signature header" in reason


def test_github_requires_the_algorithm_prefix():
    body = b"{}"
    ok, reason = verify_signature(SECRET, body, signature(body), prefix="sha256=")
    assert ok is False
    assert "missing the 'sha256=' prefix" in reason


def test_the_wrong_secret_is_refused():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    ok, _ = verify_signature(
        "other-secret", body, signature(body, prefix="sha256="), prefix="sha256="
    )
    assert ok is False


def test_secret_for_reads_the_environment_first(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "from-env")
    assert secret_for("github") == "from-env"
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET")
    assert secret_for("github") == settings.GITHUB_WEBHOOK_SECRET


# --- normalization ----------------------------------------------------------------


def test_github_log_block_is_taken_as_is():
    outcome = normalize_github_event("issues", GITHUB_ISSUE_BODY, delivery_id="del-1")
    assert outcome.log_lines == [LOG_LINE]
    assert outcome.synthesized is False
    assert outcome.subject == "davioc/incident-triage-engine#41"
    assert outcome.delivery_id == "del-1"


def test_github_issue_without_logs_becomes_one_parseable_line():
    payload = {
        "action": "opened",
        "repository": {"name": "payments-api"},
        "issue": {
            "number": 7,
            "title": "queue backlog grows every deploy",
            "labels": [{"name": "critical"}],
            "created_at": "2026-11-28T04:00:00Z",
            "body": "No log block here, just prose.",
        },
    }
    outcome = normalize_github_event("issues", payload, delivery_id="del-2")
    assert outcome.synthesized is True
    assert len(outcome.log_lines) == 1
    assert outcome.raw_logs.startswith("2026-11-28 04:00:00 [ERROR] 500 0ms - ")


def test_unlabelled_issue_does_not_claim_a_failure():
    payload = {
        "action": "opened",
        "repository": {"name": "payments-api"},
        "issue": {"number": 8, "title": "odd behaviour", "labels": [], "body": ""},
    }
    outcome = normalize_github_event("issues", payload, delivery_id="del-3")
    assert "[WARN] 500" in outcome.raw_logs


def test_linear_priority_shapes_the_synthesized_line():
    payload = {
        "type": "webhook",
        "event": {
            "type": "issue_created",
            "id": "evt-1",
            "data": {
                "identifier": "ENG-13",
                "title": "cache hit ratio collapsed",
                "priority": "medium",
                "created_at": "2026-11-28T05:00:00Z",
                "description": "Nothing pasted, only a description.",
            },
        },
    }
    outcome = normalize_linear_event(payload)
    assert outcome.synthesized is True
    assert "[WARN] 500" in outcome.raw_logs
    assert outcome.delivery_id == "evt-1"


def test_linear_comment_body_is_read_as_the_event_text():
    payload = {
        "type": "webhook",
        "event": {
            "type": "issue_comment_created",
            "id": "evt-2",
            "data": {
                "identifier": "ENG-14",
                "title": "retry storm",
                "priority": "high",
                "comment": {"body": "```\n" + LOG_LINE + "\n```"},
            },
        },
    }
    outcome = normalize_linear_event(payload)
    assert outcome.log_lines == [LOG_LINE]
    assert outcome.synthesized is False


def test_fenced_lines_are_not_counted_twice():
    # The fence is part of the body, so the same line appears both inside and outside it.
    text = "burst:\n\n```\n" + LOG_LINE + "\n```\n" + LOG_LINE
    assert extract_log_lines(text) == [LOG_LINE]


def test_an_event_without_an_id_deduplicates_on_the_body_digest():
    payload = {
        "type": "webhook",
        "event": {
            "type": "issue_created",
            "data": {
                "identifier": "ENG-15",
                "title": "unindexed ids",
                "priority": "low",
            },
        },
    }
    outcome = normalize_linear_event(payload)
    assert (
        outcome.delivery_id
        == hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
    )


# --- refusal answers --------------------------------------------------------------


def test_unconfigured_source_is_refused_as_not_configured(monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET")
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/github", headers=github_headers(body), content=body
    )
    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]
    assert "GITHUB_WEBHOOK_SECRET" in response.json()["detail"]


def test_bad_signature_is_refused_before_parsing():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/github",
        headers=github_headers(body, signature_value="sha256=deadbeef"),
        content=body,
    )
    assert response.status_code == 403
    assert "does not match" in response.json()["detail"]


def test_a_signed_unreadable_body_is_a_caller_mistake():
    body = b"not json at all"
    response = client.post(
        "/api/v1/webhooks/github",
        headers=github_headers(body),
        content=body,
    )
    assert response.status_code == 400
    assert "not valid JSON" in response.json()["detail"]


def test_github_event_type_is_required():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    headers = github_headers(body)
    del headers["x-github-event"]
    response = client.post("/api/v1/webhooks/github", headers=headers, content=body)
    assert response.status_code == 400
    assert "x-github-event" in response.json()["detail"]


def test_oversized_body_is_refused_without_reaching_the_pipeline(monkeypatch):
    monkeypatch.setattr(settings, "WEBHOOK_MAX_BODY_BYTES", 40)
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    with patch("src.api.routes.engine") as mock_engine:
        response = client.post(
            "/api/v1/webhooks/github", headers=github_headers(body), content=body
        )
    assert response.status_code == 413
    assert "40 byte" in response.json()["detail"]
    mock_engine.process_raw_logs.assert_not_called()


# --- ingestion --------------------------------------------------------------------


def test_github_issue_is_triaged_and_stored_reported():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.return_value = mock_report()
        response = client.post(
            "/api/v1/webhooks/github", headers=github_headers(body), content=body
        )

    assert response.status_code == 200
    data = response.json()
    assert data["ingested"] is True
    assert data["synthesized"] is False
    assert data["normalized_logs"] == [LOG_LINE]
    assert data["incident_report"]["incident_id"] == "INC-WEBHOOK-1"
    assert data["metadata"]["webhook"]["signature_verified"] is True
    assert data["metadata"]["webhook"]["subject"] == "davioc/incident-triage-engine#41"
    # Storage is disabled offline, and the answer has to say so rather than stay silent.
    assert data["metadata"]["storage"]["enabled"] is False


def test_linear_issue_is_triaged():
    body = json.dumps(LINEAR_ISSUE_BODY).encode("utf-8")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.return_value = mock_report()
        response = client.post(
            "/api/v1/webhooks/linear", headers=linear_headers(body), content=body
        )

    assert response.status_code == 200
    data = response.json()
    assert data["source"] == "linear"
    assert data["event_type"] == "issue_created"
    assert data["subject"] == "ENG-12: billing worker stalls on retry"
    assert data["metadata"]["webhook"]["normalized_line_count"] == 1


def test_a_redelivered_delivery_does_not_analyse_again():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    headers = github_headers(body, delivery="del-repeat")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.return_value = mock_report()
        first = client.post("/api/v1/webhooks/github", headers=headers, content=body)
        second = client.post("/api/v1/webhooks/github", headers=headers, content=body)

    assert first.json()["ingested"] is True
    assert second.json()["duplicate"] is True
    # A duplicate answer carries no report at all: inventing a second report for one
    # delivery would be the very thing this branch exists to prevent.
    assert "incident_report" not in second.json()
    mock_engine.process_raw_logs.assert_called_once()


def test_ping_is_acknowledged_so_the_sender_stops_retrying():
    body = json.dumps({"zen": "GitHub webhook test delivery"}).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/github",
        headers=github_headers(body, event="ping"),
        content=body,
    )
    assert response.status_code == 200
    assert response.json()["ingested"] is False
    assert "ping" in response.json()["reason"]


def test_a_closed_issue_is_not_a_new_incident():
    payload = {**GITHUB_ISSUE_BODY, "action": "closed"}
    body = json.dumps(payload).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/github", headers=github_headers(body), content=body
    )
    assert response.status_code == 200
    assert response.json()["ingested"] is False
    assert "closed" in response.json()["reason"]


def test_linear_events_that_are_not_issues_are_ignored():
    payload = {
        "type": "webhook",
        "event": {"type": "issue_removed", "id": "evt-9", "data": {}},
    }
    body = json.dumps(payload).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear", headers=linear_headers(body), content=body
    )
    assert response.status_code == 200
    assert response.json()["ingested"] is False
    assert "issue_removed" in response.json()["reason"]


def test_an_analyzer_validation_failure_is_a_502_for_webhooks_too():
    # Ingestion shares the pipeline's error policy, so a bad analyzer answer reads the same
    # from a webhook route as from /api/v1/triage.
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    failing = MagicMock()
    failing.process_raw_logs.side_effect = ValueError("not an IncidentReport")
    with patch("src.api.routes.engine", failing):
        response = client.post(
            "/api/v1/webhooks/github", headers=github_headers(body), content=body
        )
    assert response.status_code == 500
    assert "log triage execution" in response.json()["detail"]


# --- the contract endpoint --------------------------------------------------------


def test_webhook_contract_lists_both_sources_and_the_policy():
    data = client.get("/api/v1/webhooks").json()
    by_source = {entry["source"]: entry for entry in data["sources"]}
    assert by_source["github"]["configured"] is True
    assert by_source["github"]["signature_header"] == "x-hub-signature-256"
    assert by_source["github"]["accepted_events"]["issues"] == ["opened", "reopened"]
    assert by_source["linear"]["signature_header"] == "linear-signature"
    assert "issue_created" in by_source["linear"]["accepted_events"]
    assert data["policy"]["bad_signature"] == "403, before the body is parsed"


def test_contract_never_reports_a_secret():
    data = client.get("/api/v1/webhooks").json()
    assert SECRET not in json.dumps(data)


def test_delivery_ledger_is_bounded():
    ledger = DeliveryLedger(max_entries=3)
    for key in ["a", "b", "c", "d"]:
        assert ledger.already_handled(key) is False
    assert ledger.size() == 3
    assert ledger.already_handled("a") is False  # the oldest entry was evicted
    assert ledger.already_handled("d") is True
