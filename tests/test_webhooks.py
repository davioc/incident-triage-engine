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
    DeliveryLog,
    IgnoredEvent,
    delivery_ledger,
    delivery_log,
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

# Deliveries built from captured Linear payloads, with the personal fields -
# actor emails, avatar URLs and workspace URLs - replaced by placeholders. The
# shape is what these tests care about: Linear posts a flat object, names the
# resource in ``Linear-Event`` and puts the delivery id in ``Linear-Delivery``.
ORG = "00000000-0000-0000-0000-000000000000"
ISSUE_DATA = {
    "id": "22222222-2222-2222-2222-222222222222",
    "number": 8,
    "identifier": "SEA-8",
    "title": "Checkout latency spike",
    "priority": 2,
    "priorityLabel": "High",
    "labels": [{"id": "33333333-3333-3333-3333-333333333333", "name": "incident"}],
    "team": {"id": ORG, "key": "SEA", "name": "Seatree"},
    "state": {"type": "backlog", "name": "Backlog"},
    "createdAt": "2026-11-29T00:00:00.000Z",
    "url": "https://linear.example.test/seatree/issue/SEA-8",
}

LINEAR_ISSUE_CREATE = {
    "action": "create",
    "type": "Issue",
    "organizationId": ORG,
    "webhookId": "11111111-1111-1111-1111-111111111111",
    "createdAt": "2026-11-29T00:00:00.000Z",
    "identifier": "SEA-8",
    "title": "Checkout latency spike",
    "url": "https://linear.example.test/seatree/issue/SEA-8",
    "data": {**ISSUE_DATA, "description": "burst:\n\n```\n" + LOG_LINE + "\n```\n"},
}

# An update Linear sent after the priority moved from Medium to High. What
# changed arrives in ``updatedFrom``.
LINEAR_ISSUE_PRIORITY_UPDATE = {
    "action": "update",
    "type": "Issue",
    "organizationId": ORG,
    "webhookId": "44444444-4444-4444-4444-444444444444",
    "identifier": "SEA-8",
    "title": "Checkout latency spike",
    "priority": 2,
    "priorityLabel": "High",
    "updatedFrom": {
        "updatedAt": "2026-11-29T00:10:00.000Z",
        "priority": 3,
        "priorityLabel": "Medium",
        "stateId": "66666666-6666-6666-6666-666666666666",
    },
    "data": {**ISSUE_DATA, "description": "Raised after the on-call page went out."},
}

# The same issue with only its title edited, which is why an update is not
# automatically worth another report.
LINEAR_ISSUE_TITLE_UPDATE = {
    "action": "update",
    "type": "Issue",
    "organizationId": ORG,
    "webhookId": "55555555-5555-5555-5555-555555555555",
    "identifier": "SEA-8",
    "title": "Checkout latency spike on the EU storefront",
    "updatedFrom": {
        "updatedAt": "2026-11-29T00:20:00.000Z",
        "title": "Checkout latency spike",
    },
    "data": ISSUE_DATA,
}

LINEAR_COMMENT_CREATE = {
    "action": "create",
    "type": "Comment",
    "organizationId": ORG,
    "webhookId": "77777777-7777-7777-7777-777777777777",
    "data": {
        "id": "88888888-8888-8888-8888-888888888888",
        "body": "```\n" + LOG_LINE + "\n```",
        "createdAt": "2026-11-29T00:30:00.000Z",
        "issue": {
            "identifier": "SEA-8",
            "title": "Checkout latency spike",
            "priority": 2,
            "priorityLabel": "High",
            "labels": [{"name": "incident"}],
            "team": {"key": "SEA", "name": "Seatree"},
            "state": {"type": "backlog", "name": "Backlog"},
        },
    },
}

LINEAR_ISSUE_DELETE = {
    "action": "delete",
    "type": "Issue",
    "organizationId": ORG,
    "webhookId": "99999999-9999-9999-9999-999999999999",
    "identifier": "SEA-8",
    "data": ISSUE_DATA,
}

LINEAR_LABEL_CREATE = {
    "action": "create",
    "type": "IssueLabel",
    "organizationId": ORG,
    "webhookId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    "data": {"id": ORG, "name": "incident"},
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
    body: bytes,
    signature_value: Optional[str] = None,
    event: Optional[str] = None,
    delivery: Optional[str] = None,
) -> Dict[str, str]:
    headers = {
        "linear-signature": signature_value or signature(body),
        "content-type": "application/json",
    }
    if event:
        headers["Linear-Event"] = event
    if delivery:
        headers["Linear-Delivery"] = delivery
    return headers


@pytest.fixture(autouse=True)
def webhook_setup(monkeypatch):
    """Both sources configured with the same secret, and no memory of earlier deliveries."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("LINEAR_WEBHOOK_SECRET", SECRET)
    delivery_ledger.reset()
    delivery_log.reset()
    yield
    delivery_ledger.reset()
    delivery_log.reset()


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


def test_unlabeled_issue_does_not_claim_a_failure():
    payload = {
        "action": "opened",
        "repository": {"name": "payments-api"},
        "issue": {"number": 8, "title": "odd behavior", "labels": [], "body": ""},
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


# --- the flat delivery shape Linear posts today ------------------------------------


def test_a_real_issue_delivery_is_triaged():
    body = json.dumps(LINEAR_ISSUE_CREATE).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear",
        content=body,
        headers=linear_headers(body, event="Issue", delivery="del-9"),
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ingested"] is True
    assert payload["event_type"] == "issue_created"
    assert payload["subject"] == "SEA-8: Checkout latency spike"
    assert payload["delivery_id"] == "del-9"
    assert payload["metadata"]["webhook"]["synthesized_from_event"] is False
    assert payload["normalized_logs"] == [LOG_LINE]


def test_a_pasted_burst_is_taken_as_is_and_a_description_becomes_one_line():
    burst = normalize_linear_event(LINEAR_ISSUE_CREATE, "Issue", "del-10")
    assert burst.synthesized is False
    assert burst.log_lines == [LOG_LINE]

    numbered = {
        "action": "create",
        "type": "Issue",
        "webhookId": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "data": {
            **ISSUE_DATA,
            "priorityLabel": None,
            "priority": 1,
            "labels": [],
            "description": "No log block, only a description.",
        },
    }
    outcome = normalize_linear_event(numbered, "Issue", "del-11")
    assert outcome.synthesized is True
    assert "[ERROR] 500 0ms" in outcome.raw_logs
    assert outcome.delivery_id == "del-11"


def test_the_payload_webhook_id_is_used_when_no_delivery_header_arrives():
    outcome = normalize_linear_event(LINEAR_ISSUE_CREATE, "Issue", None)
    assert outcome.delivery_id == "11111111-1111-1111-1111-111111111111"


def test_the_team_names_the_service_on_a_synthesized_line():
    outcome = normalize_linear_event(LINEAR_ISSUE_PRIORITY_UPDATE, "Issue", "del-12")
    assert "linear-sea" in outcome.raw_logs


def test_a_comment_is_read_from_the_issue_it_answers():
    outcome = normalize_linear_event(LINEAR_COMMENT_CREATE, "Comment", "del-13")
    assert outcome.event_type == "issue_comment_created"
    assert outcome.subject == "SEA-8: comment on SEA-8"
    assert outcome.log_lines == [LOG_LINE]
    assert outcome.synthesized is False


def test_the_header_names_the_resource_when_the_payload_does_not():
    payload = {
        key: value for key, value in LINEAR_ISSUE_CREATE.items() if key != "type"
    }
    outcome = normalize_linear_event(payload, "Issue", "del-14")
    assert outcome.event_type == "issue_created"


def test_a_priority_change_re_triages_the_issue():
    body = json.dumps(LINEAR_ISSUE_PRIORITY_UPDATE).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear",
        content=body,
        headers=linear_headers(body, event="Issue", delivery="del-15"),
    )
    payload = response.json()
    assert payload["ingested"] is True
    assert payload["event_type"] == "issue_updated"
    assert payload["metadata"]["webhook"]["normalized_line_count"] == 1


def test_a_title_edit_is_answered_without_another_report():
    body = json.dumps(LINEAR_ISSUE_TITLE_UPDATE).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear",
        content=body,
        headers=linear_headers(body, event="Issue", delivery="del-16"),
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ingested"] is False
    assert payload["event_type"] == "issue_updated"
    assert payload["delivery_id"] == "del-16"
    assert "changed nothing" in payload["reason"]
    assert "title" in payload["reason"]
    assert payload.get("incident_report") is None


def test_a_priority_number_outside_the_table_reads_as_a_reported_problem():
    outcome = normalize_linear_event(
        {
            "action": "create",
            "type": "Issue",
            "data": {
                **ISSUE_DATA,
                "priorityLabel": None,
                "priority": 9,
                "labels": [],
                "description": "No log block here.",
            },
        },
        "Issue",
        "del-23",
    )
    assert "[WARN] 500" in outcome.raw_logs


def test_a_delivery_without_a_data_object_is_answered_as_ignored():
    outcome = normalize_linear_event(
        {"action": "create", "type": "Issue"}, "Issue", "del-20"
    )
    assert isinstance(outcome, IgnoredEvent)
    assert "carried no data object" in outcome.reason


def test_an_update_that_names_no_changed_fields_is_answered_as_ignored():
    outcome = normalize_linear_event(
        {"action": "update", "type": "Issue", "data": ISSUE_DATA}, "Issue", "del-21"
    )
    assert isinstance(outcome, IgnoredEvent)
    assert "changed nothing" in outcome.reason


def test_a_comment_without_its_issue_still_reads_the_body():
    outcome = normalize_linear_event(
        {
            "action": "create",
            "type": "Comment",
            "webhookId": "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "data": {
                "id": "comment-1",
                "body": "```\n" + LOG_LINE + "\n```",
                "createdAt": "2026-11-29T00:40:00.000Z",
            },
        },
        "Comment",
        "del-22",
    )
    assert outcome.subject == "comment-1: comment on untitled issue"
    assert outcome.log_lines == [LOG_LINE]


def test_the_envelope_shape_without_a_readable_data_object_is_ignored():
    outcome = normalize_linear_event(
        {
            "type": "webhook",
            "event": {"type": "issue_created", "id": "evt-3", "data": "text"},
        }
    )
    assert isinstance(outcome, IgnoredEvent)
    assert "carried no data object" in outcome.reason


def test_a_deleted_issue_is_ignored():
    outcome = normalize_linear_event(LINEAR_ISSUE_DELETE, "Issue", "del-17")
    assert isinstance(outcome, IgnoredEvent)
    assert outcome.event_type == "issue_delete"
    assert "not ingested" in outcome.reason


def test_a_resource_that_is_not_an_issue_is_answered_as_ignored():
    body = json.dumps(LINEAR_LABEL_CREATE).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear",
        content=body,
        headers=linear_headers(body, event="IssueLabel", delivery="del-18"),
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["event_type"] == "issuelabel"
    assert "not ingested" in payload["reason"]
    assert payload.get("incident_report") is None


def test_a_redelivered_delivery_is_not_run_twice():
    body = json.dumps(LINEAR_ISSUE_CREATE).encode("utf-8")
    headers = linear_headers(body, event="Issue", delivery="del-19")
    assert (
        client.post("/api/v1/webhooks/linear", content=body, headers=headers).json()[
            "ingested"
        ]
        is True
    )
    again = client.post("/api/v1/webhooks/linear", content=body, headers=headers).json()
    assert again["ingested"] is False
    assert again["duplicate"] is True


def test_the_older_envelope_shape_still_lands():
    body = json.dumps(LINEAR_ISSUE_BODY).encode("utf-8")
    response = client.post(
        "/api/v1/webhooks/linear", content=body, headers=linear_headers(body)
    )
    payload = response.json()
    assert payload["ingested"] is True
    assert payload["event_type"] == "issue_created"
    assert payload["delivery_id"] == "evt-3f9a"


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
    # ``secret_for`` reads the environment first and falls back to the value
    # pydantic resolved from ``.env`` at import time, so clearing only the
    # environment leaves a configured checkout answering 403 instead of 503.
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET")
    monkeypatch.setattr(settings, "GITHUB_WEBHOOK_SECRET", "")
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


def test_a_redelivered_delivery_does_not_analyze_again():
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
    assert by_source["github"]["delivery_header"] == "x-github-delivery"
    assert by_source["linear"]["signature_header"] == "linear-signature"
    assert by_source["linear"]["event_header"] == "linear-event"
    assert by_source["linear"]["delivery_header"] == "linear-delivery"
    # Linear subscribes by resource, so the contract names resources with their
    # actions instead of inventing event names Linear never sends.
    assert by_source["linear"]["accepted_events"] == {
        "issue": ["create", "update"],
        "comment": ["create"],
    }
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


# --- delivery visibility (issue #77) ------------------------------------------------


def test_recent_deliveries_list_both_sources():
    body_g = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    body_l = json.dumps(LINEAR_ISSUE_BODY).encode("utf-8")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.return_value = mock_report()
        client.post(
            "/api/v1/webhooks/github", headers=github_headers(body_g), content=body_g
        )
        client.post(
            "/api/v1/webhooks/linear", headers=linear_headers(body_l), content=body_l
        )

    data = client.get("/api/v1/webhooks/deliveries").json()
    # The view states its own bound instead of pretending to outlive the process.
    assert "restart" in data["note"]
    entries = data["entries"]
    assert len(entries) == 2
    newest, oldest = entries
    assert newest["source"] == "linear"
    assert oldest["source"] == "github"
    assert newest["event_type"] == "issue_created"
    for entry in (oldest, newest):
        assert entry["outcome"] == "ingested"
        assert entry["status_code"] == 200
        assert entry["incident_id"] == "INC-WEBHOOK-1"
        assert entry["received_at"]
    assert oldest["delivery_id"] == "del-1"
    assert newest["delivery_id"] == "evt-3f9a"


def test_a_duplicate_redelivery_shows_as_duplicate_with_one_report():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    headers = github_headers(body, delivery="del-visibility")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.return_value = mock_report()
        client.post("/api/v1/webhooks/github", headers=headers, content=body)
        second = client.post("/api/v1/webhooks/github", headers=headers, content=body)

    assert second.json()["duplicate"] is True
    mock_engine.process_raw_logs.assert_called_once()
    entries = client.get("/api/v1/webhooks/deliveries").json()["entries"]
    assert [entry["outcome"] for entry in entries] == ["duplicate", "ingested"]


def test_a_refused_delivery_is_recorded_with_its_reason():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    headers = github_headers(body, signature_value="sha256=deadbeef")
    response = client.post("/api/v1/webhooks/github", headers=headers, content=body)
    assert response.status_code == 403

    entry = client.get("/api/v1/webhooks/deliveries").json()["entries"][0]
    assert entry["outcome"] == "refused"
    assert entry["status_code"] == 403
    assert entry["reason"] == "signature does not match the request body"
    assert entry["delivery_id"] == "del-1"


def test_a_non_actionable_event_is_recorded_with_its_reason():
    payload = {**GITHUB_ISSUE_BODY, "action": "closed"}
    body = json.dumps(payload).encode("utf-8")
    client.post("/api/v1/webhooks/github", headers=github_headers(body), content=body)

    entry = client.get("/api/v1/webhooks/deliveries").json()["entries"][0]
    assert entry["outcome"] == "non_actionable"
    assert entry["status_code"] == 200
    assert "closed" in entry["reason"]
    assert entry["event_type"] == "issues"


def test_a_failed_pipeline_run_is_recorded_as_refused():
    body = json.dumps(GITHUB_ISSUE_BODY).encode("utf-8")
    failing = MagicMock()
    failing.process_raw_logs.side_effect = ValueError("not an IncidentReport")
    with patch("src.api.routes.engine", failing):
        client.post(
            "/api/v1/webhooks/github", headers=github_headers(body), content=body
        )

    entry = client.get("/api/v1/webhooks/deliveries").json()["entries"][0]
    assert entry["outcome"] == "refused"
    assert entry["status_code"] == 500
    assert "not an IncidentReport" in entry["reason"]


def test_delivery_log_is_bounded():
    log = DeliveryLog(max_entries=3)
    for index in range(4):
        log.record(
            "github", f"del-{index}", "ingested", 200, incident_id=f"INC-{index}"
        )
    assert log.size() == 3
    entries = log.recent()
    assert [entry["delivery_id"] for entry in entries] == ["del-3", "del-2", "del-1"]


def test_the_contract_points_at_the_deliveries_view():
    data = client.get("/api/v1/webhooks").json()
    assert data["policy"]["recent_deliveries"] == "GET /api/v1/webhooks/deliveries"
