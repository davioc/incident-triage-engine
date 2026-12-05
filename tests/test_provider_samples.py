"""Provider-shaped sample streams, the endpoint that serves them, and the chips.

The promise pinned here is the one the chips make: every shape stream the
dashboard loads is written the way `src/provider_log_shapes.py` detects its
shape — the JSON documents carry the keys the adapters probe, the access lines
match the combined format, the container lines carry the CRI tag — and every
stream stays under the byte ceiling a triage request may carry. The streams are
checked structurally rather than through the adapter, because this suite runs
before the adapters land on main; the engine-level promise (pasting one of
these produces triage rows) is pinned in `tests/test_provider_log_shapes.py`.
"""

import json
import re

import pytest
from fastapi.testclient import TestClient
from src.config import settings
from src.main import app
from src.provider_samples import PROVIDER_SHAPES, build_provider_sample

# The dashboard app mounts the same router as src.api, so one client serves both
# the sample endpoint and the page the chips live on.
client = TestClient(app)

# The two line formats, restated here so the suite does not depend on the
# adapter module to prove the samples are written the way the engine reads them.
NGINX_LINE = re.compile(
    r"^\S+ \S+ \S+ \[[^\]]+\] \"[^\"]*\" \d{3} \S+"
    r"(?: \"[^\"]*\" \"[^\"]*\")?(?: \d+(?:\.\d+)?)?$"
)
CRI_LINE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+(stdout|stderr)\s+[FP]\s+\S.*$"
)
FAILURE_WORDS = re.compile(
    r"\b(error|exception|fatal|critical|failed|timeout|unreachable)\b", re.IGNORECASE
)


@pytest.mark.parametrize("shape", PROVIDER_SHAPES)
def test_every_shape_stream_fits_the_byte_ceiling(shape: str):
    """A chip has to draw a stream the API accepts, over fresh draws."""
    ceiling = settings.TRIAGE_MAX_LOG_BYTES
    draws = [len(build_provider_sample(shape).encode()) for _ in range(10)]
    assert max(draws) <= ceiling, f"{shape} drew {max(draws)} bytes over {ceiling}"


@pytest.mark.parametrize("shape", PROVIDER_SHAPES)
def test_every_shape_stream_carries_a_failure(shape: str):
    """The sample must show the analyzer something to flag, whatever the draw.

    What "a failure" looks like differs per shape: CloudTrail records it as an
    `errorCode`, nginx as a 5xx status, and the message-carrying shapes as the
    failure words the adapters derive levels from.
    """
    stream = build_provider_sample(shape)
    if shape == "cloudtrail":
        assert '"errorCode"' in stream, "no failed call in the file"
    elif shape == "nginx":
        assert re.search(r'" 5\d\d ', stream), "no 5xx in the access lines"
    else:
        assert FAILURE_WORDS.search(stream), f"{shape} sample has no failure to triage"


def test_cloudwatch_sample_is_an_event_batch():
    doc = json.loads(build_provider_sample("cloudwatch"))
    events = doc["events"]
    assert events, "the batch is empty"
    for event in events:
        assert isinstance(event["timestamp"], int)
        assert isinstance(event["message"], str) and event["message"]


def test_cloudtrail_sample_is_a_delivery_document():
    doc = json.loads(build_provider_sample("cloudtrail"))
    records = doc["Records"]
    assert records
    assert any(
        "errorCode" in record for record in records
    ), "no failed call in the file"
    for record in records:
        assert "eventTime" in record and "eventName" in record


def test_gcp_sample_is_an_entry_list():
    entries = json.loads(build_provider_sample("gcp_logging"))
    assert entries
    for entry in entries:
        assert entry["severity"] in {"INFO", "NOTICE", "WARNING", "ERROR"}
        assert entry["textPayload"]
    assert any("httpRequest" in entry for entry in entries), "no HTTP entry in the list"


def test_nginx_sample_lines_match_the_combined_format():
    lines = build_provider_sample("nginx").splitlines()
    assert lines
    unformatted = [line for line in lines if not NGINX_LINE.match(line)]
    assert not unformatted, f"lines nginx would not have written: {unformatted[:3]}"


def test_kubernetes_sample_lines_carry_the_cri_tag():
    lines = build_provider_sample("kubernetes").splitlines()
    assert lines
    untaged = [line for line in lines if not CRI_LINE.match(line)]
    assert not untaged, f"lines a collector would not have written: {untaged[:3]}"


def test_a_seed_reproduces_one_stream_and_a_fresh_draw_differs():
    first = build_provider_sample("nginx", seed=7)
    assert first == build_provider_sample("nginx", seed=7)
    assert first != build_provider_sample("nginx", seed=8)
    assert build_provider_sample("cloudwatch") != build_provider_sample("cloudwatch")


def test_an_unknown_shape_is_refused_by_name():
    with pytest.raises(ValueError) as raised:
        build_provider_sample("datadog")
    assert "unknown sample shape" in str(raised.value)


# --- Endpoint ---------------------------------------------------------------


@pytest.mark.parametrize("shape", PROVIDER_SHAPES)
def test_shape_endpoint_serves_plain_text(shape: str):
    response = client.get(f"/api/v1/sample_logs?shape={shape}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.text.strip()


def test_shape_endpoint_refuses_an_unknown_shape():
    response = client.get("/api/v1/sample_logs?shape=datadog")
    assert response.status_code == 400
    body = response.json()
    assert "unknown sample shape" in body["error"]
    assert sorted(PROVIDER_SHAPES) == body["shapes"]


def test_size_requests_still_carry_no_shape_argument():
    """The size chips keep working exactly as before: no shape parameter, native
    lines, and the 400 body still names the sizes."""
    response = client.get("/api/v1/sample_logs?size=small")
    assert response.status_code == 200
    assert response.text.splitlines()
    refused = client.get("/api/v1/sample_logs?size=random")
    assert refused.status_code == 400
    assert refused.json()["sizes"] == ["large", "medium", "small"]


# --- Dashboard ---------------------------------------------------------------


def test_dashboard_offers_a_chip_per_shape():
    html = client.get("/").text
    chips = re.findall(r'data-shape="([a-z_]+)"', html)
    assert sorted(chips) == sorted(PROVIDER_SHAPES)
    assert "function loadProviderSample" in html
    assert "/api/v1/sample_logs?shape=" in html


def test_the_caption_names_shapes_before_the_chips():
    html = client.get("/").text
    caption = "pick a size or a provider shape"
    assert caption in html
    assert html.index(caption) < html.index('data-shape="cloudwatch"')
