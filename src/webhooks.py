"""
Webhook ingestion for incident sources outside this service (Week 8).

An adapter owns one source: its signature scheme, the events worth triaging, and
how its payload becomes log lines. Nothing here reaches into the pipeline -
normalization ends as text that ``parse_log_line`` accepts, and the route hands
that to ``engine.process_raw_logs`` exactly as the dashboard and the API do.

GitHub is the repository's own host, so its webhook needs no account that can
lapse through inactivity. Linear is the tracker most teams moved to after Jira's
free workspace closed. A third source (Plane, PagerDuty, Jira) is one adapter
plus one route against the same contract, not a second pipeline.
"""

import hashlib
import hmac
import json
import logging
import os
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from src.config import settings
from src.log_parser import parse_log_line

logger = logging.getLogger("incident-triage-engine.webhooks")

# Headers as the senders spell them; HTTP headers are case-insensitive.
GITHUB_SIGNATURE_HEADER = "x-hub-signature-256"
GITHUB_EVENT_HEADER = "x-github-event"
GITHUB_DELIVERY_HEADER = "x-github-delivery"
LINEAR_SIGNATURE_HEADER = "linear-signature"

# GitHub prefixes its digest with the algorithm; Linear sends the bare hex
# digest of the same HMAC over the raw body. The prefix is part of GitHub's
# contract, so a header without it is a malformed signature, not a strippable
# one: it is reported rather than accepted.
GITHUB_SIGNATURE_PREFIX = "sha256="

SOURCES = ("github", "linear")

# Events worth triaging, per source. Anything else is acknowledged with 200:
# a sender treats a 4xx as a failed delivery and retries it, so rejecting a
# ping would turn one ping into a dozen requests.
ACTIONABLE_GITHUB_EVENTS: Dict[str, set] = {
    "issues": {"opened", "reopened"},
    "issue_comment": {"created"},
}
ACTIONABLE_LINEAR_EVENTS = {
    "issue_created",
    "issue_updated",
    "issue_comment_created",
}

# How a label or priority reads as telemetry. A webhook event is not a log
# line, so the adapter has to guess a level and a status; the guess is stated
# here rather than buried in the code, and an unknown label invents nothing.
LABEL_SHAPES = {
    "critical": ("ERROR", 500),
    "sev-1": ("ERROR", 500),
    "p0": ("ERROR", 500),
    "urgent": ("ERROR", 500),
    "bug": ("ERROR", 502),
    "incident": ("ERROR", 502),
    "sev-2": ("ERROR", 502),
    "p1": ("ERROR", 502),
    "high": ("ERROR", 502),
    "medium": ("WARN", 500),
    "normal": ("WARN", 500),
    "low": ("INFO", 200),
    "documentation": ("INFO", 200),
    "question": ("INFO", 200),
}
LINEAR_PRIORITY_SHAPES = {
    "urgent": ("ERROR", 500),
    "high": ("ERROR", 502),
    "medium": ("WARN", 500),
    "low": ("INFO", 200),
    "none": ("INFO", 200),
}
# An unlabelled issue still reads as a reported problem, at the quietest error
# shape: WARN with a 4xx, a signal without claiming a failure nobody described.
DEFAULT_SHAPE = ("WARN", 500)

# Code fences are where people paste the burst they saw, so fenced lines win
# over prose that happens to look like a line.
CODE_FENCE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)


def max_body_bytes() -> int:
    """
    The configured ceiling, read per request so a container can set it unrebuilt.

    A body larger than this is not an incident report; it is a mistake or an
    attack. Refusing it before parsing keeps a 10 MB POST from reaching the
    analyzer.
    """
    return int(settings.WEBHOOK_MAX_BODY_BYTES)


class WebhookRejected(ValueError):
    """
    A body that arrived correctly signed but carries nothing the adapter can read.

    Signature and shape are different questions: a valid signature over
    unreadable JSON is a caller mistake (400), while a bad signature is an
    unverified request (403). Separate exceptions keep those answers honest.
    """


@dataclass
class NormalizedEvent:
    """What an adapter produced: enough to run the pipeline and to say why it did."""

    source: str
    event_type: str
    subject: str
    delivery_id: Optional[str]
    log_lines: List[str] = field(default_factory=list)
    synthesized: bool = False

    @property
    def raw_logs(self) -> str:
        """The text the pipeline receives, in the order the payload had its lines."""
        return "\n".join(self.log_lines)


@dataclass
class IgnoredEvent:
    """
    A signed event that carries nothing to analyse.

    The delivery id is still reported: a sender redelivers an ignored event too,
    and the answer should name the delivery it is answering for.
    """

    event_type: str
    reason: str
    delivery_id: Optional[str] = None


# An adapter either produced something to run, or explained why it produced nothing.
NormalizedOutcome = Union[NormalizedEvent, IgnoredEvent]


def verify_signature(
    secret: str,
    body: bytes,
    header_value: Optional[str],
    *,
    prefix: str = "",
) -> Tuple[bool, Optional[str]]:
    """
    Compare the HMAC-SHA256 digest of the raw body against the signature header.

    Returns ``(ok, reason)``. The digest is over the bytes exactly as received,
    so a body rewritten by a proxy between sender and handler fails instead of
    parsing happily. ``hmac.compare_digest`` answers a wrong digest and a
    truncated one the same way.
    """
    if header_value is None or not header_value.strip():
        return False, "no signature header on the request"

    value = header_value.strip()
    if prefix:
        if not value.startswith(prefix):
            return False, f"signature header is missing the '{prefix}' prefix"
        value = value[len(prefix) :]

    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(value.lower(), expected):
        return False, "signature does not match the request body"

    return True, None


def secret_for(source: str) -> str:
    """
    The signing secret for a source, read per request.

    An environment variable wins over the configured value, so a container can
    add a secret without a rebuild and a test can supply one without editing
    ``.env``. An empty value means the source is not configured, which the route
    answers 503 rather than 403: nothing arriving can be verified, and
    "not configured" is not "you signed it wrong".
    """
    env_name = f"{source.upper()}_WEBHOOK_SECRET"
    return os.getenv(env_name) or getattr(settings, env_name, "")


def signature_header_for(source: str) -> str:
    return GITHUB_SIGNATURE_HEADER if source == "github" else LINEAR_SIGNATURE_HEADER


def parse_body(body: bytes) -> Dict[str, Any]:
    """Decode a verified body into the payload object, naming what was wrong."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WebhookRejected(f"body is not utf-8 text: {exc}") from exc

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WebhookRejected(f"body is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise WebhookRejected(f"body JSON is a {type(payload).__name__}, not an object")

    return payload


def extract_log_lines(text: Optional[str]) -> List[str]:
    """
    Lines the parser already accepts, code fences first, then bare lines.

    Duplication is removed in place: a fenced block is also part of the body, so
    the same line would appear twice and the context would carry one anomaly
    twice.
    """
    candidates: List[str] = []
    for block in CODE_FENCE.findall(text or ""):
        candidates.extend(block.splitlines())
    candidates.extend((text or "").splitlines())

    seen: set = set()
    lines: List[str] = []
    for line in candidates:
        stripped = line.strip()
        if not stripped or stripped in seen:
            continue
        if parse_log_line(stripped) is not None:
            seen.add(stripped)
            lines.append(stripped)
    return lines


def _stamp(value: Optional[str]) -> str:
    """A timestamp the log pattern accepts, else now when the event has none."""
    if value:
        head = str(value).strip().replace(" ", "T")[:19]
        if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", head):
            return head.replace("T", " ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _shape_from(labels: List[Any], priority: Optional[str]) -> Tuple[str, int]:
    """The first recognised label wins; priority is the fallback otherwise."""
    names = []
    for label in labels:
        if isinstance(label, dict):
            names.append(str(label.get("name", "")).lower())
        elif isinstance(label, str):
            names.append(label.lower())

    for name in names:
        shape = LABEL_SHAPES.get(name)
        if shape:
            return shape

    if priority:
        shape = LINEAR_PRIORITY_SHAPES.get(str(priority).lower())
        if shape:
            return shape

    return DEFAULT_SHAPE


def _first_line(text: str, limit: int = 200) -> str:
    """A snippet of the description: one line, truncated rather than wrapped."""
    for line in text.splitlines():
        stripped = line.strip().removeprefix("#").strip()
        if stripped:
            return stripped[:limit]
    return ""


def synthesize_log_line(
    service: str,
    title: str,
    detail: str,
    timestamp: Optional[str],
    shape: Tuple[str, int],
) -> str:
    """
    One line in the shape ``parse_log_line`` accepts, built from the event.

    The latency is 0 because a tracker event carries no timing information.
    Claiming a latency the sender never sent is the kind of invented detail that
    makes a report impossible to act on.
    """
    level, status = shape
    message = f"{service} {title}".strip()
    if detail:
        message = f"{message} - {_first_line(detail)}"
    return f"{_stamp(timestamp)} [{level}] {status} 0ms - {message}"


def normalize_github_event(
    event_type: str,
    payload: Dict[str, Any],
    delivery_id: Optional[str] = None,
) -> NormalizedOutcome:
    """
    Turn a GitHub issue or comment event into log lines.

    The delivery id comes from the ``x-github-delivery`` header, not the
    payload: GitHub puts it on the request, and it is what a redelivery repeats,
    which is the thing worth remembering.
    """
    actions = ACTIONABLE_GITHUB_EVENTS.get(event_type)
    if actions is None:
        return IgnoredEvent(
            event_type,
            f"event type '{event_type}' is not ingested",
            delivery_id=delivery_id,
        )

    action = str(payload.get("action", ""))
    if action not in actions:
        return IgnoredEvent(
            event_type,
            f"action '{action}' is not ingested for '{event_type}' events",
            delivery_id=delivery_id,
        )

    issue = payload.get("issue") or {}
    if not isinstance(issue, dict):
        return IgnoredEvent(
            event_type, "payload carried no issue object", delivery_id=delivery_id
        )

    repository = payload.get("repository") or {}
    service = str(
        repository.get("full_name") or repository.get("name") or "github-issue"
    )

    body = issue.get("body") or ""
    if event_type == "issue_comment":
        comment = payload.get("comment") or {}
        body = comment.get("body") or ""
        timestamp = comment.get("created_at")
        title = f"comment on issue {issue.get('number', 'unknown')}"
    else:
        timestamp = issue.get("created_at")
        title = str(issue.get("title") or "untitled issue")

    shape = _shape_from(issue.get("labels") or [], None)
    lines = extract_log_lines(body)
    synthesized = False
    if not lines:
        lines = [synthesize_log_line(service, title, body, timestamp, shape)]
        synthesized = True

    # Without the delivery header nothing else identifies the delivery, so the
    # body digest stands in: the same bytes twice is the same event as far as
    # this knows.
    delivery_id = (
        delivery_id
        or hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
    )

    return NormalizedEvent(
        source="github",
        event_type=f"{event_type}:{action}",
        subject=f"{service}#{issue.get('number', '?')}",
        delivery_id=delivery_id,
        log_lines=lines,
        synthesized=synthesized,
    )


def normalize_linear_event(payload: Dict[str, Any]) -> NormalizedOutcome:
    """
    Turn a Linear webhook envelope into log lines.

    Linear posts ``{"type": "webhook", "event": {"type", "id", "data"}}``. The
    event id is the deduplication key; Linear sends no delivery header, so an
    event without an id falls back to the digest of its body.
    """
    event = payload.get("event")
    if not isinstance(event, dict):
        return IgnoredEvent("unknown", "payload carried no event object")

    event_id = event.get("id")
    event_type = str(event.get("type") or "unknown")
    if event_type not in ACTIONABLE_LINEAR_EVENTS:
        return IgnoredEvent(
            event_type,
            f"event type '{event_type}' is not ingested",
            delivery_id=event_id,
        )

    data = event.get("data") or {}
    if not isinstance(data, dict):
        return IgnoredEvent(
            event_type, "event carried no data object", delivery_id=event_id
        )

    title = str(data.get("title") or "untitled issue")
    description = data.get("description") or ""
    if event_type == "issue_comment_created":
        comment = data.get("comment") or {}
        description = comment.get("body") if isinstance(comment, dict) else str(comment)
        title = f"comment on {title}"

    shape = _shape_from(data.get("labels") or [], data.get("priority"))
    lines = extract_log_lines(description)
    synthesized = False
    if not lines:
        lines = [
            synthesize_log_line(
                "linear-issue", title, description, data.get("created_at"), shape
            )
        ]
        synthesized = True

    fallback = hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return NormalizedEvent(
        source="linear",
        event_type=event_type,
        subject=f"{data.get('identifier') or data.get('id') or '?'}: {title}",
        delivery_id=event_id or fallback,
        log_lines=lines,
        synthesized=synthesized,
    )


class DeliveryLedger:
    """
    Delivery ids already handled, bounded so a long-lived server does not grow.

    Redelivery is normal: GitHub retries a delivery it considers failed, and a
    retried event that re-analyses would store a second report for one incident.
    The ledger answers the second delivery with 200 without calling the analyzer.
    """

    def __init__(self, max_entries: int = 200):
        self.max_entries = max_entries
        self._seen: "OrderedDict[str, bool]" = OrderedDict()

    def already_handled(self, key: str) -> bool:
        if key in self._seen:
            self._seen.move_to_end(key)
            return True
        self._seen[key] = True
        while len(self._seen) > self.max_entries:
            self._seen.popitem(last=False)
        return False

    def reset(self) -> None:
        self._seen.clear()

    def size(self) -> int:
        return len(self._seen)


delivery_ledger = DeliveryLedger(max_entries=settings.WEBHOOK_DELIVERY_MEMORY)


def ingestion_state() -> List[Dict[str, Any]]:
    """What each source accepts, and whether it can be verified right now."""
    return [
        {
            "source": "github",
            "configured": bool(secret_for("github")),
            "signature_header": GITHUB_SIGNATURE_HEADER,
            "signature_scheme": "HMAC-SHA256 over the raw body, sha256= prefix",
            "event_header": GITHUB_EVENT_HEADER,
            "accepted_events": {
                event: sorted(actions)
                for event, actions in ACTIONABLE_GITHUB_EVENTS.items()
            },
        },
        {
            "source": "linear",
            "configured": bool(secret_for("linear")),
            "signature_header": LINEAR_SIGNATURE_HEADER,
            "signature_scheme": "HMAC-SHA256 over the raw body, bare hex digest",
            "event_header": None,
            "accepted_events": sorted(ACTIONABLE_LINEAR_EVENTS),
        },
    ]
