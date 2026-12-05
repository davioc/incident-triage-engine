"""Provider log shapes mapped onto the parsed-entry shape.

`parse_log_line` understands only this project's own line format, so a CloudWatch
batch, a CloudTrail delivery file, a Cloud Logging entry list, an nginx access
line or a Kubernetes container line all arrived counted in
`metadata.unparseable_lines` and never became a triage row (issue #71). One
adapter per provider shape maps its fields onto the same `LogEntry` shape the
native parser produces; fields a shape carries that do not map are counted and
named in `unmapped_fields` rather than dropped silently.

The shapes the engine accepts, and what each maps:

- `cloudwatch` — CloudWatch Logs events, as a `{"events": [...]}` document, a JSON
  array of events, or one JSON event per line. Maps `timestamp` (epoch milliseconds
  or an ISO string) and `message`; the shape carries no severity, so `level` is
  derived from the message and `status` stays 0.
- `cloudtrail` — a delivery file's `{"Records": [...]}` document, or a bare array
  of records. Delivery files are gzipped in S3; the adapter accepts the decompressed
  JSON a paste can carry, or gzip bytes handed to `adapt_provider_text` directly.
  Maps `eventTime`, `eventName`, `errorCode` and `errorMessage`; a record carrying
  `errorCode` is an ERROR, anything else is INFO.
- `gcp_logging` — Cloud Logging entries, as a JSON array or one entry per line.
  Maps `severity` (WARNING becomes WARN, NOTICE and DEFAULT become INFO),
  `timestamp`, `httpRequest.status` and the `textPayload`/`message` text.
- `nginx` — combined-format access lines, with or without a trailing request time.
  Maps the status, the request line and the request time; `level` follows the
  status the same way the sample bursts do (5xx ERROR, 4xx WARN, else INFO).
- `kubernetes` — CRI container lines (`<timestamp> stdout F <message>`). Maps the
  timestamp and the message; the shape carries no severity, so `level` is derived
  from the message.

Every delivery unit these shapes describe exceeds the endpoint budget (a CloudWatch
batch is 1 MB, a CloudTrail event 256 KB, a Cloud Logging entry 256 KiB), so adapted
entries travel the same chunked reduction passes as native lines: the engine filters,
budgets and chunks them without knowing or caring which shape they came from.
"""

import gzip
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Optional, TypedDict, Union

from src.log_parser import LogEntry

# The gzip magic bytes every S3 CloudTrail delivery file starts with.
GZIP_MAGIC = b"\x1f\x8b"

# A message-only shape has no severity field, so its level is read from the message.
# The words are the ones a failing stack actually prints; a match makes the line an
# ERROR, and the derivation is the adapter's stated rule, not a guess per line.
ERROR_WORDS = re.compile(
    r"\b(error|errors|exception|fatal|critical|panic|failed|fails|failure|"
    r"timeout|timed out|unreachable|refused|denied|traceback)\b",
    re.IGNORECASE,
)

# nginx combined format, with the trailing request time (`$request_time`) optional.
NGINX_PATTERN = re.compile(
    r"^(?P<remote>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<stamp>[^\]]+)\] "
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
    r"(?: (?P<request_time>\d+(?:\.\d+)?))?$"
)

# A containerd/CRI container line: timestamp, stream, tag, message.
CRI_PATTERN = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<stream>stdout|stderr)\s+(?P<tag>[FP])\s+(?P<message>.*)$"
)

# Keys that mark a JSON object or array element as a Cloud Logging entry.
GCP_MARKER_KEYS = frozenset(
    {
        "severity",
        "logName",
        "httpRequest",
        "textPayload",
        "jsonPayload",
        "protoPayload",
        "insertId",
    }
)

# GCP severities beyond DEFAULT..EMERGENCY mapped onto the levels the engine filters
# on. ALERT and EMERGENCY outrank CRITICAL and fold into it: the engine has no level
# above it, and pretending a finer scale exists would be a lie the report tells.
GCP_SEVERITY_LEVELS = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "DEFAULT": "INFO",
    "NOTICE": "INFO",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "CRITICAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERGENCY": "CRITICAL",
}

UNKNOWN_TIMESTAMP = "unknown"


class ProviderAdaptation(TypedDict):
    """What one adaptation produced.

    `shape` names the provider format, `entries` are parsed-entry shaped, and the
    accounting is explicit: `unmapped_fields` counts each field a record carried
    that the parsed entry has no room for, and `missed_lines` counts records the
    shape could not yield an entry from. Nothing is dropped silently.
    """

    shape: str
    entries: list[LogEntry]
    unmapped_fields: dict[str, int]
    missed_lines: int


def _decoded(text: Union[str, bytes]) -> Optional[str]:
    """The text to adapt: gzip bytes are decompressed, anything else decoded.

    A delivery file straight from S3 is gzip; a paste is already text. Bytes that are
    not gzip decode with replacement rather than raising, so a half-pasted binary
    arrives as unparseable lines the caller counts instead of an exception.
    """
    if isinstance(text, bytes):
        if text.startswith(GZIP_MAGIC):
            try:
                text = gzip.decompress(text)
            except OSError:
                return None
        try:
            return text.decode("utf-8")
        except UnicodeDecodeError:
            return text.decode("utf-8", errors="replace")
    return text


def _epoch_ms_stamp(value: Any) -> str:
    """A CloudWatch timestamp: epoch milliseconds, an ISO string, or unknown."""
    if isinstance(value, (int, float)):
        moment = datetime.fromtimestamp(value / 1000, tz=timezone.utc)
        return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return UNKNOWN_TIMESTAMP


def _nginx_stamp(raw: str) -> str:
    """An nginx `[10/Oct/2026:13:55:36 -0700]` stamp as ISO 8601 in UTC.

    A stamp the clock cannot read is kept as it arrived: losing the line would lose
    the failure, and the string still says what time the provider thought it was.
    """
    try:
        moment = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return raw
    return (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _level_from_message(message: str) -> str:
    """The level a message-only shape carries: ERROR on failure words, else INFO."""
    return "ERROR" if ERROR_WORDS.search(message) else "INFO"


def _level_for_status(status: int) -> str:
    """The rule the sample bursts use: 5xx is ERROR, 4xx is WARN, else INFO."""
    if status >= 500:
        return "ERROR"
    if status >= 400:
        return "WARN"
    return "INFO"


def _entry(timestamp: str, level: str, status: int, latency_ms: float, message: str):
    return {
        "timestamp": timestamp,
        "level": level,
        "status": status,
        "latency_ms": latency_ms,
        "message": message,
    }


def _adapt_cloudwatch(records: list) -> ProviderAdaptation:
    """Map CloudWatch events: `timestamp` and `message` are the whole payload."""
    entries: list[LogEntry] = []
    unmapped: Counter = Counter()
    missed = 0
    for record in records:
        if not isinstance(record, dict):
            missed += 1
            continue
        message = record.get("message")
        if not isinstance(message, str) or not message.strip():
            missed += 1
            continue
        for key in record:
            if key not in ("timestamp", "message"):
                unmapped[key] += 1
        entries.append(
            _entry(
                _epoch_ms_stamp(record.get("timestamp")),
                _level_from_message(message),
                0,
                0.0,
                message.strip(),
            )
        )
    return {
        "shape": "cloudwatch",
        "entries": entries,
        "unmapped_fields": dict(unmapped),
        "missed_lines": missed,
    }


def _adapt_cloudtrail(records: list) -> ProviderAdaptation:
    """Map CloudTrail records: an `errorCode` makes the call an ERROR line."""
    entries: list[LogEntry] = []
    unmapped: Counter = Counter()
    missed = 0
    for record in records:
        if not isinstance(record, dict):
            missed += 1
            continue
        event_name = record.get("eventName")
        error_code = record.get("errorCode")
        if not event_name and not error_code:
            missed += 1
            continue
        parts = [str(event_name) if event_name else "unknown call"]
        if error_code:
            parts.append(f"errorCode={error_code}")
            error_message = record.get("errorMessage")
            if error_message:
                parts.append(f"errorMessage={error_message}")
        for key in record:
            if key not in ("eventTime", "eventName", "errorCode", "errorMessage"):
                unmapped[key] += 1
        entries.append(
            _entry(
                str(record.get("eventTime") or UNKNOWN_TIMESTAMP),
                "ERROR" if error_code else "INFO",
                0,
                0.0,
                " ".join(parts),
            )
        )
    return {
        "shape": "cloudtrail",
        "entries": entries,
        "unmapped_fields": dict(unmapped),
        "missed_lines": missed,
    }


def _adapt_gcp(entries_in: list) -> ProviderAdaptation:
    """Map Cloud Logging entries: severity, timestamp, HTTP status and payload."""
    entries: list[LogEntry] = []
    unmapped: Counter = Counter()
    missed = 0
    for record in entries_in:
        if not isinstance(record, dict):
            missed += 1
            continue
        payload = record.get("textPayload")
        if not isinstance(payload, str) or not payload.strip():
            payload = record.get("message")
        if not isinstance(payload, str) or not payload.strip():
            # An audit entry whose payload is a nested proto has no text to triage;
            # it is counted as missed rather than flattened into a dict repr.
            missed += 1
            continue
        severity = str(record.get("severity") or "").upper()
        level = GCP_SEVERITY_LEVELS.get(severity, severity or "INFO")
        status = 0
        request = record.get("httpRequest")
        if isinstance(request, dict):
            raw_status = request.get("status")
            if isinstance(raw_status, int) and raw_status > 0:
                status = raw_status
        for key in record:
            if key in ("severity", "timestamp", "textPayload", "message"):
                continue
            status_only_request = (
                key == "httpRequest"
                and isinstance(request, dict)
                and set(request) <= {"status"}
            )
            if status_only_request:
                continue
            unmapped[key] += 1
        entries.append(
            _entry(
                str(record.get("timestamp") or UNKNOWN_TIMESTAMP),
                level,
                status,
                0.0,
                payload.strip(),
            )
        )
    return {
        "shape": "gcp_logging",
        "entries": entries,
        "unmapped_fields": dict(unmapped),
        "missed_lines": missed,
    }


def _adapt_nginx(lines: list) -> ProviderAdaptation:
    """Map nginx combined lines: status, request line and request time."""
    entries: list[LogEntry] = []
    unmapped: Counter = Counter()
    missed = 0
    for line in lines:
        match = NGINX_PATTERN.match(line)
        if not match:
            missed += 1
            continue
        status = int(match["status"])
        request_time = match["request_time"]
        latency_ms = float(request_time) * 1000 if request_time else 0.0
        request = match["request"]
        parts = request.split()
        if len(parts) >= 2:
            message = f"{parts[0]} {parts[1]}"
        else:
            message = request
        # Fields the combined format carries that the parsed entry has no room for.
        unmapped["remote"] += 1
        unmapped["ident"] += 1
        unmapped["user"] += 1
        unmapped["bytes"] += 1
        if match["referer"] is not None:
            unmapped["referer"] += 1
        if match["agent"] is not None:
            unmapped["agent"] += 1
        entries.append(
            _entry(
                _nginx_stamp(match["stamp"]),
                _level_for_status(status),
                status,
                latency_ms,
                message,
            )
        )
    return {
        "shape": "nginx",
        "entries": entries,
        "unmapped_fields": dict(unmapped),
        "missed_lines": missed,
    }


def _adapt_kubernetes(lines: list) -> ProviderAdaptation:
    """Map CRI container lines: timestamp and message, level from the message."""
    entries: list[LogEntry] = []
    unmapped: Counter = Counter()
    missed = 0
    for line in lines:
        match = CRI_PATTERN.match(line)
        if not match:
            missed += 1
            continue
        message = match["message"].strip()
        if not message:
            missed += 1
            continue
        # The stream and the tag say where the line came from, not what happened;
        # they are counted as unmapped rather than folded into the message.
        unmapped["stream"] += 1
        unmapped["tag"] += 1
        entries.append(
            _entry(
                match["stamp"],
                _level_from_message(message),
                0,
                0.0,
                message,
            )
        )
    return {
        "shape": "kubernetes",
        "entries": entries,
        "unmapped_fields": dict(unmapped),
        "missed_lines": missed,
    }


class _NotJSON:
    """The sentinel `_try_json` returns when the text is not one JSON document."""


NOT_JSON = _NotJSON()


def _shape_from_json(obj: Any) -> Optional[str]:
    """The shape a parsed JSON document or line looks like, from its keys."""
    if isinstance(obj, dict):
        if isinstance(obj.get("Records"), list):
            return "cloudtrail"
        if isinstance(obj.get("events"), list):
            return "cloudwatch"
        if GCP_MARKER_KEYS & obj.keys():
            return "gcp_logging"
        if "timestamp" in obj and "message" in obj:
            return "cloudwatch"
        return None
    if isinstance(obj, list):
        if not obj:
            return None
        first = obj[0]
        if not isinstance(first, dict):
            return None
        if GCP_MARKER_KEYS & first.keys():
            return "gcp_logging"
        if "timestamp" in first and "message" in first:
            return "cloudwatch"
        if "eventTime" in first or "eventName" in first:
            return "cloudtrail"
        return None
    return None


def _try_json(text: str) -> Any:
    """Parse the whole text as one JSON document, or return `NOT_JSON`."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return NOT_JSON


def _first_content_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def detect_provider_shape(text: Union[str, bytes]) -> Optional[str]:
    """The provider shape `text` is written in, or `None` for the native format.

    Detection reads the first content line: a JSON document (whole text or one
    line) is probed by its keys, then the two line formats. A stream that matches
    no shape is the native format's to handle, which is what keeps the unparseable
    count honest instead of guessing.
    """
    data = _decoded(text)
    if not data or not data.strip():
        return None

    whole = _try_json(data)
    if whole is not NOT_JSON:
        shape = _shape_from_json(whole)
        if shape:
            return shape

    first = _first_content_line(data)
    if first.startswith("{") or first.startswith("["):
        line_doc = _try_json(first)
        if line_doc is not NOT_JSON:
            shape = _shape_from_json(line_doc)
            if shape:
                return shape

    if NGINX_PATTERN.match(first):
        return "nginx"
    if CRI_PATTERN.match(first):
        return "kubernetes"
    return None


def _json_records(data: str, shape: str) -> tuple[list, int]:
    """The record list of a JSON shape, and how many lines could not be parsed.

    Whole-document shapes parse once; JSONL shapes parse per line, and a line that
    does not parse is counted as missed rather than ending the adaptation.
    """
    whole = _try_json(data)
    if whole is not NOT_JSON:
        if isinstance(whole, dict):
            if shape == "cloudtrail":
                return list(whole.get("Records") or []), 0
            if shape == "cloudwatch":
                return list(whole.get("events") or []), 0
            return [whole], 0
        if isinstance(whole, list):
            return whole, 0
    records: list = []
    missed = 0
    for line in data.splitlines():
        if not line.strip():
            continue
        parsed = _try_json(line)
        if parsed is NOT_JSON or not isinstance(parsed, (dict, list)):
            missed += 1
            continue
        if isinstance(parsed, list):
            records.extend(parsed)
        else:
            records.append(parsed)
    return records, missed


def adapt_provider_text(text: Union[str, bytes]) -> Optional[ProviderAdaptation]:
    """Adapt a whole stream in a provider shape, or return `None` if native.

    `None` means the text is not written in any provider shape this module knows;
    the caller then parses it the native way and counts what does not parse. An
    adaptation always accounts for its input: every record either becomes an entry
    or is counted in `missed_lines`, and every field that did not map is named in
    `unmapped_fields`.
    """
    shape = detect_provider_shape(text)
    if shape is None:
        return None

    if shape in ("nginx", "kubernetes"):
        data = _decoded(text) or ""
        lines = [line for line in data.splitlines() if line.strip()]
        if shape == "nginx":
            return _adapt_nginx(lines)
        return _adapt_kubernetes(lines)

    data = _decoded(text) or ""
    records, json_missed = _json_records(data, shape)
    if shape == "cloudtrail":
        adaptation = _adapt_cloudtrail(records)
    elif shape == "gcp_logging":
        adaptation = _adapt_gcp(records)
    else:
        adaptation = _adapt_cloudwatch(records)
    adaptation["missed_lines"] += json_missed
    return adaptation
