"""Per-IP admission cap: the window's unit behavior and the 429 it serves."""

import pytest
from fastapi.testclient import TestClient
from src import rate_limit
from src.api import app
from src.config import settings

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_windows():
    """Every case starts from an empty window and leaves one behind."""
    rate_limit.reset()
    yield
    rate_limit.reset()


def test_window_admits_up_to_the_cap_then_refuses(monkeypatch):
    monkeypatch.setattr(settings, "TRIAGE_RATE_LIMIT_PER_WINDOW", 3)
    admitted = [rate_limit.allow("9.9.9.9", now=10.0 + i) for i in range(3)]
    assert admitted == [True, True, True]
    assert rate_limit.allow("9.9.9.9", now=12.0) is False


def test_window_slides_when_the_oldest_hit_ages_out(monkeypatch):
    monkeypatch.setattr(settings, "TRIAGE_RATE_LIMIT_PER_WINDOW", 2)
    monkeypatch.setattr(settings, "TRIAGE_RATE_LIMIT_WINDOW_SECONDS", 10)
    assert rate_limit.allow("9.9.9.9", now=0.0) is True
    assert rate_limit.allow("9.9.9.9", now=1.0) is True
    assert rate_limit.allow("9.9.9.9", now=2.0) is False
    # The hit at 0.0 has aged out of a ten-second window, so one slot frees up.
    assert rate_limit.allow("9.9.9.9", now=10.0) is True


def test_each_ip_gets_its_own_window(monkeypatch):
    monkeypatch.setattr(settings, "TRIAGE_RATE_LIMIT_PER_WINDOW", 1)
    assert rate_limit.allow("9.9.9.9", now=0.0) is True
    assert rate_limit.allow("9.9.9.9", now=1.0) is False
    assert rate_limit.allow("8.8.8.8", now=1.0) is True


def test_served_jobs_endpoint_refuses_with_429(monkeypatch):
    monkeypatch.setattr(settings, "TRIAGE_RATE_LIMIT_PER_WINDOW", 1)
    body = {"raw_logs": "[ERROR] service=checkout-service upstream timeout"}
    assert client.post("/api/v1/triage/jobs", json=body).status_code == 202
    refused = client.post("/api/v1/triage/jobs", json=body)
    assert refused.status_code == 429
    assert "rate-limit" in refused.json()["detail"]
