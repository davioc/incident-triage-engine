"""Hermetic tests for the AfterAction postmortem bridge (integration stitch 1).

No network: the push is exercised through a stubbed ``httpx.post``, the same
pattern the context-budget tests use. The signature tests recompute the digest the
way AfterAction verifies it, so a drift in the message format or the encoding fails
here rather than in production against the sibling service.
"""

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from src import afteraction
from src.api import app
from src.config import settings
from src.db import save_report
from src.schema import IncidentReport, LogAnomaly, SeverityLevel

client = TestClient(app)


def _bridge(monkeypatch, url="https://after.test", secret="s3cr3t"):
    """Turn the bridge on for one test; every other setting stays at its default."""
    monkeypatch.setattr(settings, "AFTERACTION_ENABLED", True)
    monkeypatch.setattr(settings, "AFTERACTION_URL", url)
    monkeypatch.setattr(settings, "AFTERACTION_INGEST_SECRET", secret)


class _FakeResponse:
    """Just enough of httpx.Response for the bridge: status, text, json."""

    def __init__(self, status_code=200, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


@pytest.fixture()
def stored_report():
    """A stored-report dict shaped like TriageReportRow.to_dict()."""
    return {
        "id": "11111111-2222-3333-4444-555555555555",
        "incident_id": "INC-2026-001",
        "title": "API Gateway High Error Rate",
        "severity": "HIGH",
        "summary": "Upstream error rate exceeded 5%.",
        "requires_escalation": True,
        "analysis_mode": "mock",
        "model": None,
        "degraded": None,
        "unparseable_lines": 0,
        "created_at": None,
        "report": {
            "incident_id": "INC-2026-001",
            "title": "API Gateway High Error Rate",
            "severity": "HIGH",
            "summary": "Upstream error rate exceeded 5%.",
            "affected_services": ["api-gateway"],
            "anomalies": [
                {
                    "timestamp": "2026-12-27T00:00:00",
                    "service_name": "api-gateway",
                    "error_code": "502",
                    "message": "Bad Gateway",
                    "raw_log_line": "2026-12-27 00:00:00 [ERROR] 502 120ms - api-gateway Bad Gateway",
                }
            ],
            "recommended_actions": ["Check upstream service health"],
            "requires_escalation": True,
        },
        "metadata": {},
        "raw_log": None,
    }


def _mock_result():
    """The engine output shape save_report accepts."""
    report = IncidentReport(
        incident_id="INC-2026-001",
        title="API Gateway High Error Rate",
        severity=SeverityLevel.HIGH,
        summary="Upstream error rate exceeded 5%.",
        affected_services=["api-gateway"],
        anomalies=[
            LogAnomaly(
                timestamp="2026-12-27T00:00:00",
                service_name="api-gateway",
                error_code="502",
                message="Bad Gateway",
                raw_log_line="2026-12-27 00:00:00 [ERROR] 502 120ms - api-gateway Bad Gateway",
            )
        ],
        recommended_actions=["Check upstream service health"],
        requires_escalation=True,
    )
    return {
        "incident_report": report.model_dump(),
        "metadata": {"analysis_mode": "mock"},
    }


# --- the contract ---------------------------------------------------------------


def test_signature_is_the_hex_digest_afteraction_verifies():
    body = b'{"documents":[]}'
    timestamp = 1766800000
    expected = hmac.new(
        b"s3cr3t", f"{timestamp}.".encode("utf-8") + body, hashlib.sha256
    ).hexdigest()
    assert afteraction.signature(body, "s3cr3t", timestamp) == expected


def test_corpus_path_names_the_incident():
    assert (
        afteraction.corpus_path({"incident_id": "INC-2026-001"})
        == "incidents/INC-2026-001.md"
    )


def test_corpus_path_falls_back_to_the_row_id_when_the_incident_id_is_blank():
    assert (
        afteraction.corpus_path({"incident_id": "", "id": "row-id"})
        == "incidents/row-id.md"
    )


def test_markdown_carries_the_report_and_its_provenance(stored_report):
    markdown = afteraction.report_markdown(stored_report)
    assert "# API Gateway High Error Rate" in markdown
    assert "INC-2026-001" in markdown
    assert "## Summary" in markdown
    assert "(502)" in markdown
    assert "1. Check upstream service health" in markdown
    assert "Engine report id: `11111111-2222-3333-4444-555555555555`" in markdown


# --- configuration ---------------------------------------------------------------


def test_bridge_is_off_by_default(monkeypatch):
    monkeypatch.setattr(settings, "AFTERACTION_ENABLED", False)
    assert afteraction.ingest_state()["enabled"] is False
    with pytest.raises(afteraction.AfteractionNotConfigured):
        afteraction.push_report({"incident_id": "X", "id": "y"})


def test_a_missing_secret_names_itself_in_the_reason(monkeypatch):
    _bridge(monkeypatch)
    monkeypatch.setattr(settings, "AFTERACTION_INGEST_SECRET", "")
    state = afteraction.ingest_state()
    assert state["enabled"] is False
    assert "AFTERACTION_INGEST_SECRET" in state["reason"]


# --- the push --------------------------------------------------------------------


def test_push_signs_the_body_and_sends_one_document(monkeypatch, stored_report):
    _bridge(monkeypatch)
    captured = {}

    def fake_post(url, content=None, headers=None, timeout=None):
        captured.update(url=url, content=content, headers=headers, timeout=timeout)
        return _FakeResponse(payload={"ingested": 1, "replaced": 0})

    monkeypatch.setattr(afteraction.httpx, "post", fake_post)

    result = afteraction.push_report(stored_report)

    assert captured["url"] == "https://after.test/api/v1/ingest"
    assert captured["headers"]["X-AfterAction-Timestamp"].isdigit()
    # The signature over the exact bytes on the wire, with the captured timestamp:
    # this is the message AfterAction recomputes from what it receives.
    assert captured["headers"]["X-AfterAction-Signature"] == afteraction.signature(
        captured["content"],
        "s3cr3t",
        int(captured["headers"]["X-AfterAction-Timestamp"]),
    )
    payload = json.loads(captured["content"])
    assert [doc["path"] for doc in payload["documents"]] == [
        "incidents/INC-2026-001.md"
    ]
    assert result["path"] == "incidents/INC-2026-001.md"
    assert result["response"] == {"ingested": 1, "replaced": 0}


def test_push_reports_a_refusal(monkeypatch, stored_report):
    _bridge(monkeypatch)
    monkeypatch.setattr(
        afteraction.httpx, "post", lambda *a, **k: _FakeResponse(401, "bad signature")
    )
    with pytest.raises(afteraction.AfteractionPushError):
        afteraction.push_report(stored_report)


def test_push_reports_an_unreachable_target(monkeypatch, stored_report):
    import httpx

    _bridge(monkeypatch)

    def unreachable(*a, **k):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(afteraction.httpx, "post", unreachable)
    with pytest.raises(afteraction.AfteractionPushError):
        afteraction.push_report(stored_report)


# --- the endpoint ----------------------------------------------------------------


def test_postmortem_endpoint_is_503_when_the_bridge_is_off(configured_storage):
    # Storage configured, bridge off: the reason must name the bridge, not storage.
    response = client.post("/api/v1/reports/anything/postmortem")
    assert response.status_code == 503
    assert "AFTERACTION_ENABLED" in response.json()["detail"]


def test_postmortem_endpoint_pushes_a_stored_report(
    configured_storage, bridge_configured, monkeypatch
):
    report_id = save_report(_mock_result())
    captured = {}

    def fake_post(url, content=None, headers=None, timeout=None):
        captured.update(content=content)
        return _FakeResponse(payload={"ingested": 1, "replaced": 0})

    monkeypatch.setattr(afteraction.httpx, "post", fake_post)

    response = client.post(f"/api/v1/reports/{report_id}/postmortem")
    assert response.status_code == 200
    body = response.json()
    assert body["pushed"] == report_id
    assert body["path"] == "incidents/INC-2026-001.md"
    assert body["ingest"] == {"ingested": 1, "replaced": 0}
    assert json.loads(captured["content"])["documents"][0]["path"] == body["path"]


def test_postmortem_endpoint_404s_an_unknown_id(configured_storage, bridge_configured):
    response = client.post("/api/v1/reports/no-such-id/postmortem")
    assert response.status_code == 404


def test_postmortem_endpoint_502s_a_refusing_target(
    configured_storage, bridge_configured, monkeypatch
):
    report_id = save_report(_mock_result())
    monkeypatch.setattr(
        afteraction.httpx, "post", lambda *a, **k: _FakeResponse(401, "bad signature")
    )
    response = client.post(f"/api/v1/reports/{report_id}/postmortem")
    assert response.status_code == 502
    assert "401" in response.json()["detail"]


@pytest.fixture()
def bridge_configured(monkeypatch):
    _bridge(monkeypatch)
