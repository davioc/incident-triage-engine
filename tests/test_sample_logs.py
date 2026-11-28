"""Sample bursts the dashboard loads, and the endpoint that serves them.

The promise being pinned is narrow: every line a sample button loads has to parse.
`parse_log_line` anchors at the start of the line and does not trim leading whitespace,
so an indented fixture silently lands in `metadata.unparseable_lines` while a report
still renders — which is how issue #16 hid.
"""

import pytest
from fastapi.testclient import TestClient
from src.api import app
from src.log_parser import analyze_logs, parse_log_line
from src.sample_logs import SIZES, build_sample_logs, sample_text

client = TestClient(app)


@pytest.mark.parametrize("size", sorted(SIZES))
def test_every_sample_line_parses(size: str):
    lines = build_sample_logs(size)
    assert len(lines) == SIZES[size]
    rejected = [line for line in lines if parse_log_line(line) is None]
    assert not rejected, f"{size} sample lines the parser rejects: {rejected[:3]}"


@pytest.mark.parametrize("size", ["small", "medium", "large", "random"])
def test_sample_carries_a_failure_cluster(size: str):
    """A burst is only useful if the analyzer has something to flag."""
    analysis = analyze_logs(build_sample_logs(size))
    assert analysis["total"] == SIZES[size]
    assert analysis["error_rate"] > 0


def test_small_sample_names_a_real_failure():
    text = sample_text("small")
    assert "pool exhausted" in text
    assert "rate limiter" in text


def test_random_sample_is_reproducible():
    assert build_sample_logs("random") == build_sample_logs("random")


def test_sample_endpoint_returns_plain_text_lines():
    response = client.get("/api/v1/sample_logs?size=medium")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    lines = response.text.splitlines()
    assert len(lines) == SIZES["medium"]
    assert all(parse_log_line(line) is not None for line in lines)


def test_sample_endpoint_rejects_unknown_size():
    response = client.get("/api/v1/sample_logs?size=huge")
    assert response.status_code == 400
    body = response.json()
    assert "unknown sample size" in body["error"]
    assert sorted(SIZES) == body["sizes"]


def test_sample_endpoint_defaults_to_small():
    assert len(client.get("/api/v1/sample_logs").text.splitlines()) == SIZES["small"]
