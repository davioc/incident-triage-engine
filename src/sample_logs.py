"""Sample log bursts served to the dashboard, written in shapes the parser accepts.

The burst is a plausible cloud incident rather than five generic errors: a connection
pool saturating, Envoy failing the upstream, the gateway shedding traffic, the request
timing out, and one line showing health recovered. Sizes are fixed so the demo is
reproducible, and `random` mixes services, statuses and latency from a fixed seed, so a
test can assert on it without a fresh shuffle.

Everything here is written in the two shapes `src/log_parser.py` accepts. A line in any
other shape would arrive counted in `metadata.unparseable_lines`, which is exactly what
the built-in sample must not do.
"""

import random
from datetime import datetime, timedelta, timezone

SAMPLE_SEED = 20261128
BASE_TIME = datetime(2026, 11, 28, 9, 12, 0, tzinfo=timezone.utc)

SMALL_COUNT = 5
MEDIUM_COUNT = 60
LARGE_COUNT = 600
RANDOM_COUNT = 200

SIZES = {
    "small": SMALL_COUNT,
    "medium": MEDIUM_COUNT,
    "large": LARGE_COUNT,
    "random": RANDOM_COUNT,
}

# The two failures a saturated cloud stack logs most often, spelled once so the fixed
# incident and the randomly drawn one describe the same fault. `{...}` placeholders are
# filled per line, which is what keeps a 600-line burst from being one repeated string.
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
# waits. `host` and `user` rotate so a larger burst is not the same line repeated.
INCIDENT = [
    ("ERROR", 500, 1204, POOL_MESSAGE),
    ("ERROR", 503, 1311, UPSTREAM_MESSAGE),
    ("WARN", 429, 15, "gateway rate limiter triggered user_id={user} path=/checkout"),
    ("ERROR", 504, 5001, "upstream timeout after 2 retries host={service} attempt=2"),
    ("INFO", 200, 42, "GET /api/v1/health operational"),
]

POOLS = ["checkout", "auth", "reporting"]
POOL_HOSTS = ["db-primary:5432", "db-replica-1:5432", "db-replica-2:5432"]
SERVICES = ["checkout-service:8080", "auth-gateway:9000", "api-gateway:8443"]
USERS = [89231, 41007, 20455, 77312]

# What a randomly generated environment produces: the same kinds of failures, spread
# unevenly over services, with a minority of successful requests so the error rate is
# not 100%. Statuses and latencies are drawn together so a 5xx is slow and a 200 is not.
RANDOM_STATUSES = [200, 201, 429, 500, 502, 503, 504]
RANDOM_WEIGHTS = [3, 2, 2, 3, 1, 3, 2]
RANDOM_MESSAGES = {
    200: ["GET /api/v1/health operational", "POST /checkout accepted"],
    201: ["POST /orders created host=orders-service:8081"],
    429: [
        "gateway rate limiter triggered user_id={user} path=/checkout",
        "edge proxy shedding load node=ip-10-0-4-12",
    ],
    500: [
        POOL_MESSAGE,
        "redis cluster unreachable host=10.0.4.12:6379",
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


def _incident_lines(count: int) -> list[str]:
    """Repeat the incident until `count` lines are produced, jittering the latency.

    The jitter is arithmetic, not random, so a medium burst is byte-for-byte the same
    every time it is served and the dashboard demo stays reproducible.
    """
    lines: list[str] = []
    cycle = 0
    while len(lines) < count:
        pool = POOLS[cycle % len(POOLS)]
        pool_host = POOL_HOSTS[cycle % len(POOL_HOSTS)]
        service = SERVICES[cycle % len(SERVICES)]
        user = USERS[cycle % len(USERS)]
        for index, (level, status_code, latency, template) in enumerate(INCIDENT):
            offset = len(lines) * 85 + index
            jitter = (len(lines) % 7) * 13
            lines.append(
                _line(
                    offset,
                    level,
                    status_code,
                    latency + jitter,
                    template.format(
                        pool=pool, pool_host=pool_host, service=service, user=user
                    ),
                )
            )
        cycle += 1
    return lines[:count]


def _random_lines(count: int, seed: int = SAMPLE_SEED) -> list[str]:
    """Mix statuses, services and latencies from a fixed seed, unevenly spaced."""
    rng = random.Random(seed)
    lines: list[str] = []
    offset = 0
    for _ in range(count):
        status_code = rng.choices(RANDOM_STATUSES, weights=RANDOM_WEIGHTS)[0]
        if status_code >= 500:
            latency = rng.randint(600, 6000)
        elif status_code == 429:
            latency = rng.randint(8, 40)
        else:
            latency = rng.randint(15, 180)
        template = rng.choice(RANDOM_MESSAGES[status_code])
        message = template.format(
            pool=rng.choice(POOLS),
            pool_host=rng.choice(POOL_HOSTS),
            service=rng.choice(SERVICES),
            user=rng.choice(USERS),
        )
        lines.append(
            _line(offset, _level_for(status_code), status_code, latency, message)
        )
        offset += rng.randint(5, 120)
    return lines


def _level_for(status_code: int) -> str:
    """A 4xx is logged as WARN, a 5xx as ERROR, anything else as INFO."""
    if status_code >= 500:
        return "ERROR"
    if status_code >= 400:
        return "WARN"
    return "INFO"


def build_sample_logs(size: str) -> list[str]:
    """Return a burst of `count` log lines for the named size.

    `small` is the five-line incident, `medium` and `large` repeat it with rotating
    hosts and jittered latency, and `random` draws an unevenly spaced mix of statuses.
    Raises `ValueError` for an unknown size so the caller can answer 400.
    """
    if size not in SIZES:
        raise ValueError(
            f"unknown sample size '{size}', expected one of {sorted(SIZES)}"
        )
    count = SIZES[size]
    if size == "random":
        return _random_lines(count)
    return _incident_lines(count)


def sample_text(size: str) -> str:
    """The burst as one newline-separated string, ready for a textarea."""
    return "\n".join(build_sample_logs(size))
