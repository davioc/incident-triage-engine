"""Sample log bursts served to the dashboard, written in shapes the parser accepts.

A burst is a plausible cloud incident: a connection pool saturating, Envoy failing the
upstream, the gateway shedding traffic, the request timing out, and one line showing
health recovered. Ordinary traffic is drawn around that arc, so pressing a size writes a
different incident each time rather than the same text again. The arc is always present,
which is what guarantees the analyzer has a failure cluster to flag whatever the draw
produces.

Sizes stay fixed so a burst is comparable between runs, and the draw is fresh per
request; `seed` makes one burst repeatable when a test needs it.

Everything here is written in the two shapes `src/log_parser.py` accepts. A line in any
other shape would arrive counted in `metadata.unparseable_lines`, which is exactly what
the built-in sample must not do.
"""

import random
from datetime import datetime, timedelta, timezone
from typing import Optional

# Tests that need the same burst twice pass a seed; the endpoint passes none, so a
# request draws from OS entropy.
SAMPLE_SEED = 20261128
BASE_TIME = datetime(2026, 11, 28, 9, 12, 0, tzinfo=timezone.utc)

SMALL_COUNT = 5
MEDIUM_COUNT = 60
LARGE_COUNT = 600

SIZES = {
    "small": SMALL_COUNT,
    "medium": MEDIUM_COUNT,
    "large": LARGE_COUNT,
}

# The two failures a saturated cloud stack logs most often, spelled once so the arc and
# the traffic around it describe the same fault. `{...}` placeholders are filled per
# line, which is what keeps a 600-line burst from being one repeated string.
POOL_MESSAGE = (
    "pgbouncer: server pool exhausted (max_pool_size=20)"
    " pool={pool} host={pool_host}"
)
UPSTREAM_MESSAGE = (
    "envoy upstream connect error or disconnect/reset"
    " before headers (UF) host={service}"
)
UPSTREAM_RESET_MESSAGE = "envoy upstream reset before headers (UR) host={service}"

# One incident, in the order a cloud stack would log it. The pool is the first thing to
# saturate; the 503 and the timeout follow it, and the gateway sheds traffic while it
# waits. `small` is exactly these five lines; larger bursts spread them through traffic.
ARC = [
    ("ERROR", 500, POOL_MESSAGE),
    ("ERROR", 503, UPSTREAM_MESSAGE),
    ("WARN", 429, "gateway rate limiter triggered user_id={user} path=/checkout"),
    ("ERROR", 504, "upstream timeout after 2 retries host={service} attempt=2"),
    ("INFO", 200, "GET /api/v1/health operational"),
]

POOLS = ["checkout", "auth", "reporting"]
POOL_HOSTS = ["db-primary:5432", "db-replica-1:5432", "db-replica-2:5432"]
SERVICES = ["checkout-service:8080", "auth-gateway:9000", "api-gateway:8443"]
NODES = ["ip-10-0-4-12", "ip-10-0-7-31", "ip-10-0-9-8"]
USERS = [89231, 41007, 20455, 77312]

# What a live environment produces beside an incident: the same kinds of failures,
# spread unevenly, with a majority of successful requests so the error rate is not 100%.
# Statuses and latencies are drawn together so a 5xx is slow and a 200 is not.
TRAFFIC_STATUSES = [200, 201, 429, 500, 502, 503, 504]
TRAFFIC_WEIGHTS = [7, 4, 2, 2, 1, 2, 1]
TRAFFIC_MESSAGES = {
    200: ["GET /api/v1/health operational", "POST /checkout accepted"],
    201: ["POST /orders created host=orders-service:8081"],
    429: [
        "gateway rate limiter triggered user_id={user} path=/checkout",
        "edge proxy shedding load node={node}",
    ],
    500: [
        POOL_MESSAGE,
        "redis cluster unreachable host={node}:6379",
    ],
    502: [UPSTREAM_RESET_MESSAGE],
    503: [
        UPSTREAM_MESSAGE,
        "pod restart: liveness probe failed container=checkout pod=checkout-7f4b-2k1x",
    ],
    504: ["upstream timeout after 2 retries host={service} attempt=2"],
}


def _stamp(offset_ms: int) -> str:
    """An ISO 8601 timestamp with milliseconds, advancing from BASE_TIME."""
    moment = BASE_TIME + timedelta(milliseconds=offset_ms)
    return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}.{moment.microsecond // 1000:03d}Z"


def _line(
    offset_ms: int, level: str, status_code: int, latency_ms: int, message: str
) -> str:
    return (
        f"{_stamp(offset_ms)} [{level}] status={status_code} latency={latency_ms}ms"
        f' msg="{message}"'
    )


def _level_for(status_code: int) -> str:
    """A 4xx is logged as WARN, a 5xx as ERROR, anything else as INFO."""
    if status_code >= 500:
        return "ERROR"
    if status_code >= 400:
        return "WARN"
    return "INFO"


def _fill(rng: random.Random, template: str) -> str:
    """Fill the placeholders in a message with pools, hosts and ids drawn from `rng`."""
    return template.format(
        pool=rng.choice(POOLS),
        pool_host=rng.choice(POOL_HOSTS),
        service=rng.choice(SERVICES),
        node=rng.choice(NODES),
        user=rng.choice(USERS),
    )


def _latency(rng: random.Random, status_code: int) -> int:
    """A 5xx costs seconds, a 4xx is cheap, a success is fast."""
    if status_code >= 500:
        return rng.randint(600, 6000)
    if status_code == 429:
        return rng.randint(8, 40)
    return rng.randint(15, 180)


def build_sample_logs(size: str, seed: Optional[int] = None) -> list[str]:
    """Return a burst of `count` log lines for the named size.

    `small` is the five-line incident; `medium` and `large` spread that arc through
    ordinary traffic. The lines are shuffled, then timestamps are assigned in ascending
    order, so the incident reads as it would arrive: interleaved with traffic instead of
    grouped at the top. `seed` reproduces one burst; omitted, every request draws a
    different one. Raises `ValueError` for an unknown size so the caller can answer 400.
    """
    if size not in SIZES:
        raise ValueError(
            f"unknown sample size '{size}', expected one of {sorted(SIZES)}"
        )
    count = SIZES[size]
    rng = random.Random(seed)

    lines = [
        (status_code, _fill(rng, template), level)
        for level, status_code, template in ARC[:count]
    ]
    for _ in range(count - len(lines)):
        status_code = rng.choices(TRAFFIC_STATUSES, weights=TRAFFIC_WEIGHTS)[0]
        template = rng.choice(TRAFFIC_MESSAGES[status_code])
        lines.append((status_code, _fill(rng, template), _level_for(status_code)))

    rng.shuffle(lines)

    offset = 0
    burst: list[str] = []
    for status_code, message, level in lines:
        burst.append(
            _line(offset, level, status_code, _latency(rng, status_code), message)
        )
        offset += rng.randint(5, 120)
    return burst


def sample_text(size: str, seed: Optional[int] = None) -> str:
    """The burst as one newline-separated string, ready for a textarea."""
    return "\n".join(build_sample_logs(size, seed))
