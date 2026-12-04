"""Sample bursts the dashboard loads, and the endpoint that serves them.

The promise being pinned is narrow: every line a size chip loads has to parse.
`parse_log_line` anchors at the start of the line and does not trim leading whitespace,
so an indented fixture silently lands in `metadata.unparseable_lines` while a report
still renders — which is how issue #16 hid.
"""

import math

import pytest
from fastapi.testclient import TestClient
from src.api import app
from src.config import settings
from src.log_parser import analyze_logs, parse_log_line
from src.sample_logs import (
    MIN_SUCCESS_SHARE,
    SAMPLE_SEED,
    SIZES,
    build_sample_logs,
    sample_text,
)

client = TestClient(app)


@pytest.mark.parametrize("size", sorted(SIZES))
def test_every_sample_line_parses(size: str):
    lines = build_sample_logs(size)
    assert len(lines) == SIZES[size]
    rejected = [line for line in lines if parse_log_line(line) is None]
    assert not rejected, f"{size} sample lines the parser rejects: {rejected[:3]}"


@pytest.mark.parametrize("size", ["small", "medium", "large"])
def test_sample_carries_a_failure_cluster(size: str):
    """A burst is only useful if the analyzer has something to flag. The incident arc is
    always in the draw, so this holds whatever the random traffic produces."""
    analysis = analyze_logs(build_sample_logs(size))
    assert analysis["total"] == SIZES[size]
    assert analysis["error_rate"] > 0


@pytest.mark.parametrize("size", ["medium", "large"])
def test_sample_keeps_mostly_working_requests(size: str):
    """A burst where every line failed is not a plausible environment: the analyzer would
    report a total outage, which is not the incident the demo is meant to show. Checked on
    the pinned seed rather than a fresh draw, so the property is pinned instead of riding
    on whichever numbers that draw happened to produce."""
    statuses = [
        parse_log_line(line)["status"]
        for line in build_sample_logs(size, seed=SAMPLE_SEED)
    ]
    assert statuses.count(200) + statuses.count(201) > len(statuses) // 2


@pytest.mark.parametrize("size", ["medium", "large"])
def test_a_fresh_draw_still_leaves_majority_of_working_requests(size: str):
    """Every press draws new traffic, so no draw may come out as a total outage. The
    builder tops traffic up to a success floor after the draw, so this is a property of
    the burst rather than a bet on the weights; the exact majority above is pinned on
    the seed."""
    floors = []
    for _ in range(10):
        statuses = [parse_log_line(line)["status"] for line in build_sample_logs(size)]
        floors.append(statuses.count(200) + statuses.count(201))
    assert min(floors) > len(statuses) // 3


@pytest.mark.parametrize("size", ["medium", "large"])
def test_every_draw_meets_the_success_floor(size: str):
    """The floor is the guarantee issue #50 asked for, stated where it is enforced. It
    counts successes only, so it holds however the failures are spread."""
    floor = math.ceil(SIZES[size] * MIN_SUCCESS_SHARE)
    for _ in range(10):
        statuses = [parse_log_line(line)["status"] for line in build_sample_logs(size)]
        assert statuses.count(200) + statuses.count(201) >= floor


@pytest.mark.parametrize("size", ["medium", "large"])
def test_sample_timestamps_run_forward(size: str):
    """Lines are shuffled, so the timestamps have to be assigned after that. A burst
    reading backwards looks like a corrupted export."""
    stamps = [line.split(" ")[0] for line in build_sample_logs(size)]
    assert stamps == sorted(stamps)


def test_small_sample_names_a_real_failure():
    text = sample_text("small")
    assert "pool exhausted" in text
    assert "rate limiter" in text


def test_an_explicit_seed_reproduces_a_burst():
    assert build_sample_logs("medium", seed=SAMPLE_SEED) == build_sample_logs(
        "medium", seed=SAMPLE_SEED
    )


def test_each_request_draws_a_different_burst():
    """The endpoint takes no seed, so pressing the same chip twice must not refill the
    pane with the identical text — that is what makes re-loading a size worth doing."""
    first = client.get("/api/v1/sample_logs?size=small").text
    second = client.get("/api/v1/sample_logs?size=small").text
    assert first != second
    assert all(parse_log_line(line) for line in second.splitlines())


def test_sample_endpoint_returns_plain_text_lines():
    response = client.get("/api/v1/sample_logs?size=medium")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    lines = response.text.splitlines()
    assert len(lines) == SIZES["medium"]
    assert all(parse_log_line(line) is not None for line in lines)


def test_sample_endpoint_rejects_unknown_size():
    response = client.get("/api/v1/sample_logs?size=random")
    assert response.status_code == 400
    body = response.json()
    assert "unknown sample size" in body["error"]
    assert sorted(SIZES) == body["sizes"]


def test_sample_endpoint_defaults_to_small():
    assert len(client.get("/api/v1/sample_logs").text.splitlines()) == SIZES["small"]


@pytest.mark.parametrize("size", sorted(SIZES))
def test_a_burst_fits_the_byte_ceiling(size: str):
    """Every chip has to draw a stream the API accepts.

    Issue #65 found the largest chip drawing about 66 KB against a 32,000-byte ceiling, so
    pressing it produced a refusal and no report at all: the dashboard promised a burst the
    pipeline would not read. The ceiling is read from settings rather than written as a
    number here, so raising it moves this guarantee with it, and the check runs over fresh
    draws because line length changes with whichever incident the draw produced.
    """
    ceiling = settings.TRIAGE_MAX_LOG_BYTES
    draws = [len(sample_text(size).encode()) for _ in range(10)]
    assert max(draws) <= ceiling, f"{size} drew {max(draws)} bytes over {ceiling}"


def test_the_largest_chip_is_accepted_by_triage():
    """The acceptance an operator actually sees: the chip a first run reaches for must
    answer with a report, not with a 413 telling them to send a narrower window that the
    dashboard has no control for."""
    burst = sample_text("large")
    response = client.post("/api/v1/triage", json={"raw_logs": burst})
    assert response.status_code == 200, response.text
    assert response.json()["metadata"]["total_logs_ingested"] == SIZES["large"]
