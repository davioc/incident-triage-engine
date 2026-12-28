"""
Outbound postmortem bridge to AfterAction (integration epic, stitch 1).

AfterAction's ``POST /api/v1/ingest`` accepts signed machine-to-machine documents:
HMAC-SHA256 of ``{timestamp}.{body}`` in ``X-AfterAction-Signature``, Unix-seconds
``X-AfterAction-Timestamp`` inside its replay window, corpus-relative ``.md`` paths,
and idempotent replace on re-ingest. This module owns that contract on the engine
side: signing, rendering a stored report as markdown, and the push itself.

Nothing runs unless ``AFTERACTION_*`` is configured; the endpoint that drives this
answers 503 otherwise, mirroring the webhook-secret pattern, so an unconfigured
deployment never pushes to an unverified target. The bridge is explicit rather than
automatic on purpose: a postmortem landing in another service's corpus is a
deliberate act, not a side effect of triaging.
"""

import hashlib
import hmac
import json
import logging
import re
import time
from typing import Any, Dict, Optional

import httpx

from src.config import settings

logger = logging.getLogger("incident-triage-engine.afteraction")

# AfterAction's ingest contract, as of its v1.4.0. Cross-repo: any change to the
# signature, headers, caps or path rules there mirrors here (global memory,
# kind:contract, and both sibling workspaces' notes/integration-epic.md).
INGEST_PATH = "/api/v1/ingest"
ASK_PATH = "/api/v1/ask"
SIGNATURE_HEADER = "X-AfterAction-Signature"
TIMESTAMP_HEADER = "X-AfterAction-Timestamp"

# Postmortems live under one corpus directory, named after the incident, so a
# re-push replaces the same document (AfterAction's ingest is idempotent on path)
# and a second incident never overwrites the first.
CORPUS_PREFIX = "incidents"
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


class AfteractionNotConfigured(RuntimeError):
    """The bridge has no target or no secret; the caller must not push."""


class AfteractionPushError(RuntimeError):
    """The target was reachable and refused the push, or was unreachable."""


def ingest_state() -> Dict[str, Any]:
    """What the bridge is configured as, with the secret excluded.

    Enabled is the operator's intent; a URL or a secret alone is not enough. Any
    missing piece names itself in ``reason`` so a 503 reads as a configuration
    gap, not a failure.
    """
    if not settings.AFTERACTION_ENABLED:
        return {
            "enabled": False,
            "reason": "AFTERACTION_ENABLED is not set; the postmortem bridge is off",
        }
    url = settings.AFTERACTION_URL.strip()
    if not url:
        return {
            "enabled": False,
            "reason": "AFTERACTION_URL is not set; the postmortem bridge has no target",
        }
    if not settings.AFTERACTION_INGEST_SECRET:
        return {
            "enabled": False,
            "reason": "AFTERACTION_INGEST_SECRET is not set; "
            "AfterAction would reject unsigned pushes",
        }
    return {"enabled": True, "url": url, "path": INGEST_PATH}


def signature(body: bytes, secret: str, timestamp: int) -> str:
    """The lowercase hex HMAC-SHA256 of ``{timestamp}.{body}`` AfterAction verifies."""
    mac = hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.".encode("utf-8") + body,
        hashlib.sha256,
    )
    return mac.hexdigest()


def corpus_path(stored: Dict[str, Any]) -> str:
    """The corpus-relative ``.md`` path a stored report occupies on re-push.

    The incident id is the stable name: two triage runs of the same incident
    replace one document instead of littering the corpus. Characters AfterAction
    would not treat as a plain path segment become dashes, and an id that
    sanitizes to nothing falls back to the stored row id.
    """
    stem = ""
    for candidate in (stored.get("incident_id"), stored.get("id")):
        stem = _UNSAFE_CHARS.sub("-", str(candidate or "").strip())
        if stem:
            break
    if not stem:
        stem = "report"
    return f"{CORPUS_PREFIX}/{stem}.md"


def report_markdown(stored: Dict[str, Any]) -> str:
    """Render a stored report as the markdown postmortem the corpus receives.

    The report's own fields are the content; provenance (mode, model, degraded
    reason, engine version) rides along because a postmortem that cannot say who
    wrote it is not a postmortem. The raw log stays behind: the corpus is for
    conclusions, not evidence dumps.
    """
    report = stored.get("report") or {}
    escalation = "yes" if stored.get("requires_escalation") else "no"
    lines = [
        f"# {stored.get('title') or 'Untitled incident'}",
        "",
        f"- Incident: `{stored.get('incident_id')}`",
        f"- Severity: {stored.get('severity')}",
        f"- Escalation required: {escalation}",
    ]

    created = stored.get("created_at")
    if created is not None:
        stamp = created.isoformat() if hasattr(created, "isoformat") else str(created)
        lines.append(f"- Triaged: {stamp}")
    lines.append(
        f"- Analysis: {stored.get('analysis_mode') or 'unknown'} "
        f"({stored.get('model') or 'n/a'})"
    )
    if stored.get("degraded"):
        lines.append(f"- Degraded: {stored['degraded']}")
    lines.append("")

    lines += ["## Summary", "", stored.get("summary") or "_No summary stored._", ""]

    services = report.get("affected_services") or []
    if services:
        lines += ["## Affected services", ""]
        lines += [f"- {service}" for service in services]
        lines.append("")

    anomalies = report.get("anomalies") or []
    if anomalies:
        lines += ["## Anomalies", ""]
        for anomaly in anomalies:
            code = f" ({anomaly['error_code']})" if anomaly.get("error_code") else ""
            lines.append(
                f"- {anomaly.get('timestamp', '?')} "
                f"{anomaly.get('service_name', '?')}{code}: "
                f"{anomaly.get('message', '')}"
            )
        lines.append("")

    actions = report.get("recommended_actions") or []
    if actions:
        lines += ["## Recommended actions", ""]
        lines += [f"{n}. {action}" for n, action in enumerate(actions, 1)]
        lines.append("")

    lines += [
        "## Provenance",
        "",
        f"- Engine report id: `{stored.get('id')}`",
        f"- Unparseable log lines: {stored.get('unparseable_lines', 0)}",
        f"- Engine version: {settings.VERSION}",
        "",
    ]
    return "\n".join(lines)


def push_report(stored: Dict[str, Any]) -> Dict[str, Any]:
    """Push one stored report to AfterAction's ingest; return what came back.

    One document per call: the ingest caps batches, and the bridge's job is a
    single postmortem, not a migration. Transport failures and refusals become
    ``AfteractionPushError`` so the endpoint can answer 502 without importing
    httpx's exception hierarchy into the route layer.
    """
    state = ingest_state()
    if not state["enabled"]:
        raise AfteractionNotConfigured(state["reason"])

    path = corpus_path(stored)
    document = {"path": path, "markdown": report_markdown(stored)}
    body = json.dumps({"documents": [document]}, separators=(",", ":")).encode("utf-8")

    timestamp = int(time.time())
    headers = {
        SIGNATURE_HEADER: signature(
            body, settings.AFTERACTION_INGEST_SECRET, timestamp
        ),
        TIMESTAMP_HEADER: str(timestamp),
        "Content-Type": "application/json",
    }

    url = state["url"].rstrip("/") + INGEST_PATH
    try:
        response = httpx.post(
            url, content=body, headers=headers, timeout=settings.AFTERACTION_TIMEOUT
        )
    except httpx.HTTPError as exc:
        raise AfteractionPushError(f"AfterAction ingest unreachable: {exc}") from exc

    if response.status_code >= 400:
        raise AfteractionPushError(
            f"AfterAction ingest refused the push ({response.status_code}): "
            f"{response.text[:200]}"
        )

    logger.info("Pushed postmortem %s to AfterAction", path)
    return {"path": path, "response": response.json()}


def ask_context(question: str) -> Optional[str]:
    """The bridge's read side: ask AfterAction what its corpus already knows.

    ``POST /api/v1/ask`` is read-only and unauthenticated, so the gate is the
    operator's intent rather than the push secret: ``AFTERACTION_ENABLED`` with a
    URL. Anything that goes wrong (off, unreachable, refused, empty answer)
    becomes ``None`` with a logged warning: grounding an analysis on a corpus
    that is not there must weaken the context, never the triage itself.
    """
    if not settings.AFTERACTION_ENABLED:
        return None
    url = settings.AFTERACTION_URL.strip()
    if not url or not question.strip():
        return None
    try:
        response = httpx.post(
            url.rstrip("/") + ASK_PATH,
            json={"question": question},
            timeout=settings.AFTERACTION_TIMEOUT,
        )
        response.raise_for_status()
        answer = str(response.json().get("answer") or "").strip()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("AfterAction /ask unavailable (%s); triaging without it.", exc)
        return None
    if not answer:
        logger.info("AfterAction /ask returned no answer; triaging without it.")
        return None
    logger.info("Pulled AfterAction /ask context to ground the analysis.")
    return answer
