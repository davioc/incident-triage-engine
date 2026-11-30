"""
Webhook routes: the HTTP side of Week 8 ingestion.

The verification order is the whole point of these routes, so it is stated once
here and followed by both sources:

1. Is the source configured? If not, 503 naming it. Nothing arriving can be
   verified, and an endpoint that accepts unverifiable events is not a webhook.
2. Is the body inside the size ceiling? 413 if not, before any parsing.
3. Does the signature match the raw bytes? 403 if not, before any parsing.
4. Is the payload readable? 400 naming what was unreadable.
5. Is this event worth triaging? 200 with a reason if not, because a sender
   retries a 4xx and would turn one ping into a dozen requests.
6. Have we already handled this delivery id? 200 with ``duplicate`` and no
   analyzer call.
"""

import logging
from typing import Any, Dict, List, Union

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from src.api.routes import record_results, run_pipeline
from src.webhooks import (
    GITHUB_EVENT_HEADER,
    GITHUB_SIGNATURE_PREFIX,
    IgnoredEvent,
    LINEAR_DELIVERY_HEADER,
    LINEAR_EVENT_HEADER,
    delivery_ledger,
    ingestion_state,
    max_body_bytes,
    normalize_github_event,
    normalize_linear_event,
    parse_body,
    secret_for,
    signature_header_for,
    verify_signature,
    WebhookRejected,
)

logger = logging.getLogger("incident-triage-engine.webhooks.api")

router = APIRouter()

# The signature scheme differs, but only in the header name and whether the digest is
# prefixed; the HMAC itself is the same, so one table describes both.
SIGNATURE_PREFIXES = {"github": GITHUB_SIGNATURE_PREFIX, "linear": ""}


class WebhookIngestResponse(BaseModel):
    """A triaged webhook event: the report plus what the event was turned into."""

    source: str
    event_type: str
    subject: str
    delivery_id: str
    ingested: bool = True
    duplicate: bool = False
    reason: str = ""
    normalized_logs: List[str] = []
    synthesized: bool = False
    incident_report: Dict[str, Any] = {}
    notification_payload: Dict[str, Any] = {}
    metadata: Dict[str, Any] = {}


@router.get(
    "/api/v1/webhooks",
    summary="Which webhook sources are accepted, and whether each can be verified",
    responses={
        200: {"description": "Accepted events, signature header and secret presence"}
    },
)
async def webhook_sources() -> Dict[str, Any]:
    """
    The ingestion contract, readable without a signing secret.

    A sender configuring a webhook needs to know which events this service
    triages and which header it signs, and an operator needs to know whether a
    secret is set at all. Secrets are never returned; ``configured`` is the
    boolean that answers that question.
    """
    return {
        "sources": ingestion_state(),
        "policy": {
            "signature": "HMAC-SHA256 over the raw body, compared before parsing",
            "unconfigured_source": "503, naming the secret that is missing",
            "bad_signature": "403, before the body is parsed",
            "oversized_body": f"413 above {max_body_bytes()} bytes",
            "non_actionable_event": "200 with a reason, so the sender stops retrying",
            "redelivery": "200 with duplicate=true and no analyzer call",
            "delivery_memory": delivery_ledger.max_entries,
        },
    }


def _refuse(source: str, code: int, detail: str) -> HTTPException:
    """One place where a refused event is shaped, so both sources answer alike."""
    logger.warning("Rejected %s webhook: %s", source, detail)
    return HTTPException(status_code=code, detail=detail)


async def ingest_event(
    request: Request, source: str
) -> Union[JSONResponse, HTTPException]:
    """Verify, normalize and run one event from either source."""
    secret = secret_for(source)
    if not secret:
        raise _refuse(
            source,
            status.HTTP_503_SERVICE_UNAVAILABLE,
            (
                f"{source} webhook ingestion is not configured: "
                f"{source.upper()}_WEBHOOK_SECRET is unset, so no event from this "
                f"source can be verified."
            ),
        )

    body = await request.body()
    if len(body) > max_body_bytes():
        raise _refuse(
            source,
            status.HTTP_413_CONTENT_TOO_LARGE,
            (
                f"Request body is {len(body)} bytes, above the "
                f"{max_body_bytes()} byte ceiling for webhook events."
            ),
        )

    verified, reason = verify_signature(
        secret,
        body,
        request.headers.get(signature_header_for(source)),
        prefix=SIGNATURE_PREFIXES[source],
    )
    if not verified:
        raise _refuse(source, status.HTTP_403_FORBIDDEN, reason or "signature failed")

    try:
        payload = parse_body(body)
    except WebhookRejected as exc:
        raise _refuse(source, status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    event_type = request.headers.get(GITHUB_EVENT_HEADER) or ""
    if source == "github":
        if not event_type:
            raise _refuse(
                source,
                status.HTTP_400_BAD_REQUEST,
                (
                    "No x-github-event header on the request. GitHub names the "
                    "event type there; without it there is nothing to act on."
                ),
            )
        outcome = normalize_github_event(
            event_type, payload, request.headers.get("x-github-delivery")
        )
    else:
        # Linear names the resource in a header as well as in the payload, and
        # puts the delivery id there rather than in the body, so both headers are
        # read. GitHub already reads its equivalents above.
        outcome = normalize_linear_event(
            payload,
            request.headers.get(LINEAR_EVENT_HEADER),
            request.headers.get(LINEAR_DELIVERY_HEADER),
        )

    delivery_id = outcome.delivery_id or ""

    if isinstance(outcome, IgnoredEvent):
        logger.info(
            "Ignored %s event '%s': %s", source, outcome.event_type, outcome.reason
        )
        return JSONResponse(
            content={
                "source": source,
                "event_type": outcome.event_type,
                "ingested": False,
                "duplicate": False,
                "reason": outcome.reason,
                "delivery_id": delivery_id,
            }
        )

    ledger_key = f"{source}:{delivery_id}"
    if delivery_ledger.already_handled(ledger_key):
        logger.info(
            "Redelivered %s event '%s' (%s) already handled",
            source,
            outcome.event_type,
            delivery_id,
        )
        return JSONResponse(
            content={
                "source": source,
                "event_type": outcome.event_type,
                "subject": outcome.subject,
                "delivery_id": delivery_id,
                "ingested": False,
                "duplicate": True,
                "reason": "this delivery id was already triaged; the report that "
                "run produced is stored under it",
            }
        )

    results = run_pipeline(outcome.raw_logs)
    metadata = record_results(results, outcome.raw_logs, f"Webhook[{source}]")
    metadata["webhook"] = {
        "source": source,
        "event_type": outcome.event_type,
        "subject": outcome.subject,
        "delivery_id": delivery_id,
        "signature_verified": True,
        "synthesized_from_event": outcome.synthesized,
        "normalized_line_count": len(outcome.log_lines),
    }

    logger.info(
        "Triaged %s event '%s' (%s): %d normalized lines, %s",
        source,
        outcome.event_type,
        outcome.subject,
        len(outcome.log_lines),
        results["incident_report"].get("incident_id"),
    )

    return JSONResponse(
        content={
            "source": source,
            "event_type": outcome.event_type,
            "subject": outcome.subject,
            "delivery_id": delivery_id,
            "ingested": True,
            "duplicate": False,
            "reason": "",
            "normalized_logs": outcome.log_lines,
            "synthesized": outcome.synthesized,
            "incident_report": results["incident_report"],
            "notification_payload": results["notification_payload"],
            "metadata": metadata,
        }
    )


@router.post(
    "/api/v1/webhooks/github",
    summary="Accept a signed GitHub event and triage the issue it describes",
    response_model=WebhookIngestResponse,
    responses={
        200: {"description": "Triaged report, or ingested=false for an ignored event"},
        400: {"description": "Signed, but the payload is not readable JSON"},
        403: {"description": "Signature missing, malformed, or not matching the body"},
        413: {"description": "Body above the webhook size ceiling"},
        502: {"description": "Analyzer output failed IncidentReport schema validation"},
        503: {"description": "GITHUB_WEBHOOK_SECRET is unset"},
    },
)
async def github_webhook(request: Request) -> Union[JSONResponse, HTTPException]:
    """A GitHub webhook delivery, verified by ``x-hub-signature-256`` before parsing."""
    return await ingest_event(request, "github")


@router.post(
    "/api/v1/webhooks/linear",
    summary="Accept a signed Linear event and triage the issue it describes",
    response_model=WebhookIngestResponse,
    responses={
        200: {"description": "Triaged report, or ingested=false for an ignored event"},
        400: {"description": "Signed, but the payload is not readable JSON"},
        403: {"description": "Signature missing, malformed, or not matching the body"},
        413: {"description": "Body above the webhook size ceiling"},
        502: {"description": "Analyzer output failed IncidentReport schema validation"},
        503: {"description": "LINEAR_WEBHOOK_SECRET is unset"},
    },
)
async def linear_webhook(request: Request) -> Union[JSONResponse, HTTPException]:
    """A Linear webhook delivery, verified by ``linear-signature`` before parsing."""
    return await ingest_event(request, "linear")
