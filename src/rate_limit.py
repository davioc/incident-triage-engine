"""Per-IP sliding-window admission control for the public triage endpoint.

The public demo instance is open by design: mock mode means no key burns and no
provider cost, so the only abuse surface is one browser tab queueing unlimited
background jobs. This module keeps a per-IP sliding window of admitted requests
and refuses the excess with 429 before a job exists.

The window lives in process memory, which is honest for a single free-tier
instance; a multi-replica deployment would move it to a shared store. The
tracked-IP map is capped so a long-lived process cannot grow without bound: a
dropped IP simply starts a fresh window, which is a safe direction to fail in.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from src.config import settings

# Cap on remembered IPs so a long-lived process cannot grow without bound. The
# oldest-seen entries are dropped first when the cap is exceeded.
_MAX_TRACKED_IPS = 4096

_window: dict[str, deque] = defaultdict(deque)


def allow(client_ip: str, now: float | None = None) -> bool:
    """Admit one request from ``client_ip``, or refuse it when the window is full.

    ``now`` is injectable so tests can slide the window without sleeping.
    """
    now = time.monotonic() if now is None else now
    window = float(settings.TRIAGE_RATE_LIMIT_WINDOW_SECONDS)
    limit = int(settings.TRIAGE_RATE_LIMIT_PER_WINDOW)
    hits = _window[client_ip]
    while hits and now - hits[0] >= window:
        hits.popleft()
    if len(hits) >= limit:
        return False
    hits.append(now)
    while len(_window) > _MAX_TRACKED_IPS:
        _window.pop(next(iter(_window)), None)
    return True


def reset() -> None:
    """Forget every window; tests and warm restarts start from empty."""
    _window.clear()
