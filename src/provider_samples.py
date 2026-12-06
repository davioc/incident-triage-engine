"""Provider-shaped sample streams for the dashboard chips (issue #71).

The size chips serve native bursts; these generators serve the same incident —
a connection pool saturating behind checkout, Envoy failing the upstream, the
gateway shedding traffic — written in each provider shape the engine adapts:
a CloudWatch event batch, a CloudTrail delivery document, a Cloud Logging
entry list, nginx combined access lines, and Kubernetes CRI container lines.

The streams stay far under `Settings.TRIAGE_MAX_LOG_BYTES` (a provider shape is
a paste of a real delivery unit, not a firehose), and every one of them is
written so `src/provider_log_shapes.py` detects and adapts it: JSON documents
carry the keys the adapters probe, the access lines match the combined format,
and the container lines carry the `stdout F` tag. A sample that the engine could
not triage would defeat the point of the chip.
"""

import json
import random
from datetime import datetime, timedelta
from typing import Optional

from src.sample_logs import BASE_TIME

# The shapes the dashboard offers as chips, in the order the chips appear.
PROVIDER_SHAPES = ("cloudwatch", "cloudtrail", "gcp_logging", "nginx", "kubernetes")

# The same cast the native bursts use, so a shape chip and a size chip describe
# the same fault. Messages keep the failure words the adapters derive levels
# from ("timeout", "unreachable", "failed"), because the message-only shapes
# carry no severity field of their own.
CHECKOUT = "checkout-service:8080"
POOL_MESSAGE = "pgbouncer: server pool exhausted (max_pool_size=20) pool=checkout"
UPSTREAM_MESSAGE = (
    "envoy upstream connect error or disconnect/reset before headers"
    f" (UF) host={CHECKOUT}"
)
TIMEOUT_MESSAGE = (
    "upstream timeout after 2 retries host=checkout-service:8080 attempt=2"
)
RATE_LIMIT_MESSAGE = "gateway rate limiter triggered user_id=89231 path=/checkout"
HEALTH_MESSAGE = "GET /api/v1/health operational"

# The incident arc for the message-only shapes, in the order a stack logs it:
# the pool saturates first, the failures follow, and health recovers last.
MESSAGE_ARC = [
    POOL_MESSAGE,
    UPSTREAM_MESSAGE,
    RATE_LIMIT_MESSAGE,
    TIMEOUT_MESSAGE,
    HEALTH_MESSAGE,
]

# Agent strings keep two-part versions on purpose: the version-literal guard in
# tests/test_version.py refuses three-part numbers in src, and a sample needs a
# plausible agent, not a full one.
USER_AGENTS = ["curl/8.4", "kube-probe/1.30", "okhttp/4.12"]
PATHS = ["/checkout", "/pay", "/orders", "/api/v1/health"]
REMOTE_HOSTS = ["10.0.0.7", "10.0.0.8", "10.0.1.19", "172.16.4.2"]


def _moment(offset_ms: int) -> datetime:
    return BASE_TIME + timedelta(milliseconds=offset_ms)


def _iso_z(offset_ms: int) -> str:
    """An ISO 8601 stamp in UTC, the format the JSON shapes carry."""
    return _moment(offset_ms).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch_ms(offset_ms: int) -> int:
    return int(_moment(offset_ms).timestamp() * 1000)


def _cri_stamp(offset_ms: int) -> str:
    """A containerd stamp: ISO 8601 with nanoseconds, as CRI writes it."""
    moment = _moment(offset_ms)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{moment.microsecond:06d}000" + "Z"


def _nginx_stamp(offset_ms: int) -> str:
    """The `%d/%b/%Y:%H:%M:%S %z` stamp the combined format uses."""
    return _moment(offset_ms).strftime("%d/%b/%Y:%H:%M:%S +0000")


def _draw_statuses(rng: random.Random, count: int) -> list[int]:
    """Statuses around an incident: mostly successes, a share of failures."""
    pool = [200, 200, 200, 201, 200, 429, 500, 502, 503, 200]
    return [rng.choice(pool) for _ in range(count)]


def _cloudwatch(rng: random.Random, count: int) -> str:
    """A `{"events": [...]}` batch, as GetLogEvents or a subscription returns."""
    events = []
    offset = 0
    for index in range(count):
        # The arc cycles in order rather than draws at random: a chip has to
        # promise a failure, and four random picks from an arc whose failure
        # words sit on two of five messages land failure-free one time in eight.
        message = (
            MESSAGE_ARC[index % len(MESSAGE_ARC)]
            if index % 3 == 0
            else f"{rng.choice(PATHS)} answered {rng.choice([200, 201, 429])}"
        )
        events.append(
            {
                "id": f"evt-{index:04d}-{rng.randint(1000, 9999)}",
                "timestamp": _epoch_ms(offset),
                "message": message,
                "ingestionTime": _epoch_ms(offset) + rng.randint(50, 900),
            }
        )
        offset += rng.randint(400, 4000)
    return json.dumps({"events": events}, indent=None)


def _cloudtrail(rng: random.Random, count: int) -> str:
    """A delivery file's `{"Records": [...]}` document, decompressed for pasting."""
    calls = ["GetObject", "PutObject", "ListObjectsV2", "HeadBucket", "DeleteObject"]
    failures = [
        ("AccessDenied", "User is not authorized to perform this action"),
        ("ThrottlingException", "Rate exceeded while processing requests"),
        ("NoSuchBucket", "The specified bucket does not exist"),
    ]
    records = []
    offset = 0
    for index in range(count):
        event = {
            "eventTime": _iso_z(offset),
            "eventSource": "s3.amazonaws.com",
            "eventName": rng.choice(calls),
            "awsRegion": "us-east-1",
            "requestID": f"{rng.randint(10**9, 10**10 - 1):010x}-req-{index}",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:role/checkout"},
        }
        if index % 4 == 3:
            code, message = rng.choice(failures)
            event["errorCode"] = code
            event["errorMessage"] = message
        records.append(event)
        offset += rng.randint(700, 6000)
    return json.dumps({"Records": records})


def _gcp(rng: random.Random, count: int) -> str:
    """A Cloud Logging entry list, as a paste of one page of entries."""
    entries = []
    offset = 0
    for index in range(count):
        entry = {
            "insertId": f"{rng.randint(10**5, 10**6 - 1):06x}log",
            "severity": rng.choice(["INFO", "INFO", "NOTICE", "WARNING", "ERROR"]),
            "timestamp": _iso_z(offset),
            "logName": "projects/incident-demo/logs/checkout-service",
        }
        if index % 3 == 0:
            entry["httpRequest"] = {
                "requestUrl": rng.choice(PATHS),
                "status": rng.choice([200, 429, 503]),
            }
        entry["textPayload"] = (
            MESSAGE_ARC[index % len(MESSAGE_ARC)]
            if index % 3 == 0
            else f"{rng.choice(PATHS)} handled"
        )
        entries.append(entry)
        offset += rng.randint(300, 3500)
    return json.dumps(entries)


def _nginx(rng: random.Random, count: int) -> str:
    """Combined-format access lines, some carrying a trailing request time."""
    lines = []
    offset = 0
    statuses = _draw_statuses(rng, count)
    # A 5xx is promised, not drawn: the chip must always show a failure the
    # analyzer can flag, and a draw of fourteen lines can land below one 5xx.
    statuses[3] = 503
    for status in statuses:
        # A 5xx is slow enough to carry a request time; a success is not.
        trailing = f" {rng.uniform(0.5, 6.0):.3f}" if status >= 500 else ""
        lines.append(
            f"{rng.choice(REMOTE_HOSTS)} - - [{_nginx_stamp(offset)}] "
            f'"{rng.choice(["GET", "POST"])} {rng.choice(PATHS)} HTTP/1.1" '
            f"{status} {rng.randint(0, 4096)} "
            f'"{"https://example.com/checkout" if rng.random() < 0.5 else "-"}" '
            f'"{rng.choice(USER_AGENTS)}"{trailing}'
        )
        offset += rng.randint(150, 2500)
    return "\n".join(lines)


def _kubernetes(rng: random.Random, count: int) -> str:
    """CRI container lines, as `crictl logs` or a log collector writes them."""
    lines = []
    offset = 0
    for index in range(count):
        message = (
            MESSAGE_ARC[index % len(MESSAGE_ARC)]
            if index % 3 == 0
            else f"{rng.choice(PATHS)} handled in {rng.randint(4, 240)}ms"
        )
        stream = "stderr" if index == count - 1 else "stdout"
        lines.append(f"{_cri_stamp(offset)} {stream} F {message}")
        offset += rng.randint(200, 3000)
    return "\n".join(lines)


BUILDERS = {
    "cloudwatch": _cloudwatch,
    "cloudtrail": _cloudtrail,
    "gcp_logging": _gcp,
    "nginx": _nginx,
    "kubernetes": _kubernetes,
}

# How each dashboard size scales a shape's natural record count, so the size
# pre-selector reads the same in a provider shape as in the native bursts:
# less traffic or more around the same failure arc.
SIZE_FACTORS = {"small": 0.5, "medium": 1.0, "large": 2.0}

# How many records each shape draws: enough that the failure arc appears with
# ordinary traffic around it, few enough that the whole stream pastes in one go.
COUNTS = {
    "cloudwatch": 12,
    "cloudtrail": 10,
    "gcp_logging": 12,
    "nginx": 14,
    "kubernetes": 12,
}


def build_provider_sample(
    shape: str, seed: Optional[int] = None, size: Optional[str] = None
) -> str:
    """A sample stream in one provider shape, ready for a textarea.

    The stream tells the same incident the native bursts tell — the pool
    saturates, the upstream fails, health recovers — written in the shape the
    engine's adapter detects. `seed` reproduces one stream; omitted, every
    request draws a different one. `size` scales the record count by the same
    factor the native bursts use; omitted, the shape draws its natural count.
    Raises `ValueError` for an unknown shape or size so the caller can answer
    400 naming what is accepted.
    """
    if shape not in BUILDERS:
        raise ValueError(
            f"unknown sample shape '{shape}', expected one of {sorted(BUILDERS)}"
        )
    if size is not None and size not in SIZE_FACTORS:
        raise ValueError(
            f"unknown sample size '{size}', expected one of {sorted(SIZE_FACTORS)}"
        )
    count = COUNTS[shape]
    if size is not None:
        count = max(4, round(count * SIZE_FACTORS[size]))
    rng = random.Random(seed)
    return BUILDERS[shape](rng, count)
