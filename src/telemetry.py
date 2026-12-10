"""
Structured logging and request tracing for the running service.

Every record the engine writes becomes one JSON object on stdout: a UTC timestamp, the
level, the logger name, the message, and whatever the caller passed as ``extra``. A log
viewer can then filter by level, by logger, or by the request id that a response echoed
in ``X-Request-ID``.

The server is not rewritten: uvicorn keeps its own access lines in its own format, so a
container's log carries two dialects. Local runs can ask for the plain form with
``TRIAGE_LOG_FORMAT=text``.
"""

import json
import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import FastAPI, Request

LOGGER_NAMESPACE = "incident-triage-engine"
REQUEST_ID_HEADER = "X-Request-ID"
TEXT_FORMAT = "text"

# A header from a proxy or a tracker may be long or full of junk; an id is kept usable
# by cutting it short and dropping characters that would break a log line or a header.
_REQUEST_ID_MAX_CHARS = 64

# Keys logging puts on every record itself, so they are never treated as caller extras.
_RECORD_KEYS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "process",
        "processName",
        "taskName",
        "message",
        "asctime",
    }
)


def request_id() -> str:
    """A fresh id for a request this process received on its own."""
    return uuid.uuid4().hex


def _usable_request_id(value: Optional[str]) -> Optional[str]:
    """A caller's id, cut short and stripped of what a header cannot carry."""
    if not value:
        return None
    cleaned = "".join(
        char
        for char in value[:_REQUEST_ID_MAX_CHARS]
        if char.isalnum() or char in "-_."
    )
    return cleaned or None


def elapsed_ms(started: float) -> float:
    """Milliseconds since a ``time.perf_counter()`` reading."""
    return round((time.perf_counter() - started) * 1000.0, 1)


class JsonLineFormatter(logging.Formatter):
    """One JSON object per record: fixed fields plus whatever ``extra`` carried."""

    def formatTime(self, record, datefmt=None) -> str:  # type: ignore[no-untyped-def]
        """The moment in UTC to the millisecond, sortable across machines."""
        moment = datetime.fromtimestamp(record.created, tz=timezone.utc)
        return moment.isoformat(timespec="milliseconds")

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "time": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key in _RECORD_KEYS or key.startswith("_"):
                continue
            payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        # A value a JSON encoder cannot reach (a datetime, a custom object) is written
        # as text rather than dropping the whole record.
        return json.dumps(payload, default=str)


class TextLineFormatter(logging.Formatter):
    """The readable form for a person watching a terminal."""

    def __init__(self) -> None:
        super().__init__(fmt="%(levelname)s %(name)s: %(message)s")


def configure_logging(
    log_format: str = "json", log_level: str = "INFO"
) -> logging.Handler:
    """
    Send the engine's own records as one line per event, in a chosen format.

    The handler sits on the ``incident-triage-engine`` namespace and propagation is off,
    so another process's logging configuration -- uvicorn's, or a migration's -- cannot
    replace the format or send the same record twice. Everything outside that namespace
    keeps whatever its own logger does.
    """
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        TextLineFormatter() if log_format == TEXT_FORMAT else JsonLineFormatter()
    )
    logger = logging.getLogger(LOGGER_NAMESPACE)
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(log_level)
    return handler


def attach_request_logging(app: FastAPI) -> None:
    """
    Log one line per HTTP request and echo a request id on the way out.

    The line is written for a failure too, because a slow 500 is the request an operator
    most needs to find. A caller that supplied ``X-Request-ID`` keeps its own, so an id
    from a tracker or a proxy still matches the log line. Each line also records the
    socket peer and the ``X-Forwarded-For`` header as received, so the proxy chain in
    front of the container can be read from the logs instead of inferred.
    """

    @app.middleware("http")
    async def log_request(request: Request, call_next):  # type: ignore[no-untyped-def]
        rid = _usable_request_id(request.headers.get(REQUEST_ID_HEADER)) or request_id()
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            logging.getLogger(f"{LOGGER_NAMESPACE}.api").exception(
                "request failed",
                extra={
                    "event": "request",
                    "request_id": rid,
                    "method": request.method,
                    "path": request.url.path,
                    "socket_ip": request.client.host if request.client else None,
                    "x_forwarded_for": request.headers.get("x-forwarded-for"),
                    "duration_ms": elapsed_ms(started),
                },
            )
            raise
        response.headers[REQUEST_ID_HEADER] = rid
        logging.getLogger(f"{LOGGER_NAMESPACE}.api").info(
            "request",
            extra={
                "event": "request",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "socket_ip": request.client.host if request.client else None,
                "x_forwarded_for": request.headers.get("x-forwarded-for"),
                "duration_ms": elapsed_ms(started),
            },
        )
        return response
