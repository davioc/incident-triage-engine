"""
Log-line helpers: service attribution and pipeline anomaly rows.

These live apart from the engine so the reduction pre-pass can reuse the same
attribution and row-building logic without importing the engine module back.
"""

from typing import Any, Dict

from src.schema import LogAnomaly

# Keys that name a system component. Parameter keys such as `attempt`, `path` and
# `max_pool_size` describe a request rather than a service, so they are not a
# valid attribution and would put a parameter name where a service belongs.
SERVICE_KEYS = ("host", "container", "pod", "service", "svc", "upstream")
UNATTRIBUTED_SERVICE = "unattributed"


def service_from_message(message: str) -> str:
    """The component a log line names, read from the keys that carry a host.

    Returns `UNATTRIBUTED_SERVICE` rather than guessing: a line that names no
    component says so instead of inventing one out of a parameter token.
    """
    for part in message.split():
        key, separator, value = part.partition("=")
        if not separator:
            continue
        candidate = value.strip().strip("\"'")
        if key.lower() in SERVICE_KEYS and candidate:
            return candidate.split(":")[0]
    return UNATTRIBUTED_SERVICE


def anomaly_from_entry(entry: Dict[str, Any], line: str) -> LogAnomaly:
    """A pipeline row for one filtered log line: the line is quoted, not paraphrased."""
    status = entry.get("status", 0)
    return LogAnomaly(
        timestamp=entry.get("timestamp", "unknown"),
        service_name=service_from_message(entry.get("message", "")),
        error_code=str(status) if status >= 400 else entry.get("level", "ERR"),
        message=entry.get("message", "")[:200],
        raw_log_line=line,
    )
