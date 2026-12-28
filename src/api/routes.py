"""
HTTP layer for the triage service: the canonical /api/v1 contract plus HTMX
fragment rendering for the dashboard. Both app objects (src/api/__init__.py for the
API, src/main.py for the dashboard) mount this router, so there is exactly one
implementation of each endpoint.
"""

import html
import logging
import os
import socket
import time
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Callable, Dict, List, Optional, Union
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from src import afteraction
from src import github_issues
from src.cancellation import CancelToken, TriageCancelled
from src.config import settings
from src.context_budget import (
    CHARS_PER_TOKEN,
    SOURCE_ASSUMED_DEFAULT,
    SOURCE_HOST_ALLOCATION,
    SOURCE_NOT_APPLICABLE,
    SOURCE_OVERRIDE,
    ContextWindow,
)
from src.db import (
    clear_reports,
    delete_report,
    get_report,
    list_reports,
    report_counts,
    save_report,
    storage_enabled,
    storage_state,
)
from src.engine import IncidentTriageEngine
from src.job_registry import registry
from src.llm_client import StructuredLogAnalyzer
from src.provider_samples import PROVIDER_SHAPES, build_provider_sample
from src import rate_limit
from src.sample_logs import SIZES, sample_text
from src.schema import IncidentReport, SeverityLevel
from src.telemetry import elapsed_ms
from src.webhooks import ingestion_state

logger = logging.getLogger("incident-triage-engine.api")

router = APIRouter()

# Runbook retrieval is enabled for the served app; tests and the CLI leave it off.
engine = IncidentTriageEngine(use_runbooks=True)


class TriageRequest(BaseModel):
    """Payload sent by the web client or a webhook containing raw telemetry logs."""

    raw_logs: str = Field(
        ...,
        min_length=10,
        description=(
            "Raw string stream containing telemetry log lines. A stream larger than "
            "TRIAGE_MAX_LOG_BYTES is refused rather than clipped, because a report drawn "
            "from the head of a truncated stream would read like one over the whole thing."
        ),
        json_schema_extra={
            "examples": [
                "2026-09-04 18:00:01 [ERROR] 500 5200ms - auth-service DB connection timeout"
            ]
        },
    )
    max_context_lines: Optional[int] = Field(
        default=None,
        ge=5,
        le=500,
        description=(
            "Ceiling on lines this request may send. It is not the number sent: the "
            "prompt gets however many lines fit the context the answering endpoint has, "
            "and omitting it uses TRIAGE_MAX_CONTEXT_LINES. Raising it above the room the "
            "endpoint holds makes the request fail, and the report says so."
        ),
    )


class TriageResponse(BaseModel):
    """Unified response containing the incident report, alert payload and metrics."""

    incident_report: IncidentReport
    notification_payload: Dict[str, Any]
    metadata: Dict[str, Any]


class TriageJobAccepted(BaseModel):
    """The answer to a job POST: where to poll, and who will answer."""

    job_id: str
    status: str
    stage: str
    backend: str
    poll_url: str
    report_url: str


class TriageJobStage(BaseModel):
    """One entry of a job's stage history: the stage reached and when."""

    stage: str
    at: float


class TriageJobStatus(BaseModel):
    """The state of one triage job, read by polling the poll_url."""

    job_id: str
    status: str
    stage: str
    backend: str
    origin: str
    created_at: float
    finished_at: Optional[float] = None
    elapsed_ms: int
    stage_history: List[TriageJobStage]
    error: Optional[Dict[str, Any]] = None
    result: Optional[Dict[str, Any]] = None
    cancel_requested: bool = False


class ReportSummary(BaseModel):
    """Listing entry: enough to identify a stored report without its payload."""

    id: str
    incident_id: str
    title: str
    severity: str
    requires_escalation: bool
    analysis_mode: Optional[str] = None
    model: Optional[str] = None
    degraded: Optional[str] = None
    created_at: datetime


class ReportListResponse(BaseModel):
    reports: List[ReportSummary]
    storage: Dict[str, Any]


class StoredReport(BaseModel):
    """A report read back from storage, with the provenance it was stored with."""

    id: str
    incident_id: str
    title: str
    severity: str
    summary: str
    requires_escalation: bool
    analysis_mode: Optional[str] = None
    model: Optional[str] = None
    degraded: Optional[str] = None
    unparseable_lines: int = 0
    created_at: datetime
    report: Dict[str, Any]
    metadata: Dict[str, Any]
    raw_log: Optional[str] = None


def persist_report(results: Dict[str, Any], raw_logs: str) -> Dict[str, Any]:
    """
    Store the triage result, and report what storage did.

    A storage failure never changes the analysis: the report is returned with the
    failure named in metadata.storage instead of the request turning into a 500.
    """
    if not storage_enabled():
        return {"enabled": False, "stored": False, "reason": storage_state()["reason"]}

    try:
        report_id = save_report(results, raw_log=raw_logs)
    except (SQLAlchemyError, RuntimeError) as exc:
        logger.warning("Report storage failed: %s", exc)
        return {"enabled": True, "stored": False, "error": str(exc)}

    return {"enabled": True, "stored": True, "report_id": report_id}


def require_storage() -> Dict[str, Any]:
    """
    Fail loudly when a reports endpoint is called with storage disabled. "Not
    configured" must not be mistaken for "no such report".
    """
    if not storage_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=storage_state()["reason"],
        )
    return storage_state()


def require_afteraction() -> Dict[str, Any]:
    """
    Fail loudly when the postmortem bridge is called unconfigured, mirroring
    require_storage: "off" must not read as "pushed".
    """
    state = afteraction.ingest_state()
    if not state["enabled"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=state["reason"],
        )
    return state


def checked_query(value: Optional[str], message: str) -> None:
    """Reject a filter that cannot match anything instead of silently returning []."""
    if value is not None and value not in {s.value for s in SeverityLevel}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)


# --- Runtime analysis-backend switching -------------------------------------------
# The dashboard offers these three choices; a curl/CI caller may pass any model name
# Ollama has pulled. Env vars still set the *default*, but a switch lives only in this
# process, so testing a model never requires editing or restarting with a new .env.
ANALYSIS_MODES = ("mock", "ollama", "openai")

# Labels name the capability, not a model SKU: the engine ships no models, and a
# pinned name like "llama 3.2" goes stale the moment the default moves. The active
# model still shows as a hint in the row and on the Serving button (mode_label).
MENU_LABELS = {
    "ollama": "Local model (Ollama)",
    "openai": "Hosted model (OpenAI-compatible)",
    "mock": "Mock (no model, default)",
}

# Short, because this runs on every switch and a dead endpoint should not stall the menu.
MODEL_PROBE_TIMEOUT = 3.0


def ollama_model_warning(analyzer: Any) -> Optional[str]:
    """
    Ask the Ollama endpoint which models it has, so a switch to a model that is not there
    says so on the button instead of producing a degraded report later. A missing model is
    a configuration mistake ('this Ollama does not have it'), which reads very differently
    from an outage; the two look identical in a degraded summary otherwise.
    """
    if getattr(analyzer, "mode", None) != "ollama":
        return None
    model = getattr(analyzer, "model", None)
    if not model:
        return None

    try:
        available = [
            m.id for m in analyzer.client.models.list(timeout=MODEL_PROBE_TIMEOUT)
        ]
    except (
        Exception
    ) as exc:  # noqa: BLE001 - any transport failure is a warning, not a 500
        return (
            f"Could not read the model list from {getattr(analyzer, 'base_url', None)} "
            f"({type(exc).__name__}: {exc}). The switch is still in effect."
        )

    # Ollama resolves a bare name to '<name>:latest', so either spelling is usable.
    if model in available or f"{model}:latest" in available:
        return None

    listed = ", ".join(sorted(available)) if available else "no models pulled on it"
    return (
        f"Model '{model}' is not on {getattr(analyzer, 'base_url', None)}. "
        f"It has: {listed}. Run 'ollama pull {model}' on that host, or point "
        f"OLLAMA_BASE_URL at an Ollama that has it."
    )


def mode_options() -> List[Dict[str, Optional[str]]]:
    """Menu entries, resolved from the environment at request time."""
    return [
        {
            "mode": "ollama",
            "label": MENU_LABELS["ollama"],
            "model": os.getenv("OLLAMA_MODEL", "llama3.2"),
        },
        {
            "mode": "openai",
            "label": MENU_LABELS["openai"],
            "model": os.getenv("OPENAI_MODEL", "gpt-4o"),
        },
        {"mode": "mock", "label": MENU_LABELS["mock"], "model": None},
    ]


def current_mode_state() -> Dict[str, Any]:
    """
    Describe the analyzer the shared engine would use right now. A mode that cannot be
    built (openai without a key) is reported with a warning instead of raising, so the
    menu still renders and names the reason.
    """
    requested = os.getenv("TRIAGE_MODE", "mock").lower()
    try:
        analyzer = engine._get_analyzer()
    except ValueError as exc:
        return {
            "mode": requested,
            "model": None,
            "base_url": None,
            "api_key_present": bool(os.getenv("OPENAI_API_KEY")),
            "warning": str(exc),
        }
    return {
        "mode": getattr(analyzer, "mode", requested),
        "model": getattr(analyzer, "model", None),
        "base_url": getattr(analyzer, "base_url", None),
        "api_key_present": bool(os.getenv("OPENAI_API_KEY")),
        "warning": _model_warning_for(
            getattr(analyzer, "mode", requested), getattr(analyzer, "model", None)
        ),
    }


# The probe runs on a switch, not on every page load: a GET would pay the timeout on each
# dashboard render. The result is kept so the warning survives a reload until the next switch.
_warning_state: Dict[str, Any] = {"key": None, "text": None}


def _model_warning_for(mode: str, model: Optional[str]) -> Optional[str]:
    """The stored warning, but only while that same backend and model are still active."""
    if _warning_state["text"] and _warning_state["key"] == (mode, model):
        return _warning_state["text"]
    return None


# The window probe rides along with the backend, not with every page load: the paste
# estimate line fetches its endpoint once per load and the cached window answers every
# load until the backend changes, so a reload never pays the probe timeout. The switch
# clears the key, the same way it refreshes the stored warning.
_window_state: Dict[str, Any] = {"key": None, "window": None}


def _current_window() -> ContextWindow:
    """The window the active analyzer would size against right now, cached per backend.

    A backend that cannot be built (openai without a key) still answers: the estimate
    line needs a number to talk about, and the assumed default with the failure as its
    detail is the honest one.
    """
    try:
        analyzer = engine._get_analyzer()
    except ValueError as exc:
        return ContextWindow(
            tokens=settings.TRIAGE_ASSUMED_CONTEXT_TOKENS,
            source=SOURCE_ASSUMED_DEFAULT,
            detail=str(exc),
        )
    key = (getattr(analyzer, "mode", None), getattr(analyzer, "model", None))
    if _window_state["key"] == key:
        return _window_state["window"]
    window = analyzer.context_window()
    _window_state["key"] = key
    _window_state["window"] = window
    return window


def mode_label(state: Dict[str, Any]) -> str:
    """Short label shown on the Serving button, naming the model where one applies."""
    mode = state["mode"]
    model = state.get("model")
    if mode == "mock":
        return "Mock mode"
    return f"{model or MENU_LABELS.get(mode, mode)}"


@router.get(
    "/api/v1/mode",
    summary="Report the active analysis backend",
    # The Union[HTMLResponse, JSONResponse] annotation is for typing only; FastAPI must
    # not try to build a response model out of it.
    response_model=None,
    responses={200: {"description": "JSON mode state, or the HTMX menu fragment"}},
)
async def get_analysis_mode(request: Request) -> Union[HTMLResponse, JSONResponse]:
    """Read the active backend. HTMX requests get the menu fragment to render in place."""
    if request.headers.get("HX-Request") == "true":
        return HTMLResponse(content=render_mode_html(current_mode_state()))
    return JSONResponse(content=current_mode_state())


@router.post(
    "/api/v1/mode",
    summary="Switch the analysis backend for this process",
    response_model=None,
    responses={
        200: {"description": "JSON mode state, or the HTMX menu fragment"},
        400: {"description": "Unknown mode, or a backend that cannot be built"},
    },
)
async def set_analysis_mode(
    request: Request,
    mode: str = Query(..., description="mock, ollama or openai"),
    model: Optional[str] = Query(
        None, description="Model name for ollama/openai; env default when omitted."
    ),
) -> Union[HTMLResponse, JSONResponse]:
    """
    Rebuild the analyzer and attach it to the shared engine. Nothing is written to
    .env: the switch lasts for the lifetime of the server process.
    """
    normalized = mode.lower()
    if normalized not in ANALYSIS_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown mode '{mode}'. Expected one of: {', '.join(ANALYSIS_MODES)}.",
        )

    try:
        analyzer = StructuredLogAnalyzer(mode=normalized, model=model)
    except ValueError as exc:
        # e.g. openai mode without OPENAI_API_KEY. Keep the previous analyzer running.
        logger.warning("Analysis mode switch rejected: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    engine.analyzer = analyzer
    state = current_mode_state()
    # The switch succeeded either way; this only tells the operator whether the next
    # request will actually reach a model. The window follows the backend, so the
    # estimate line's cached window is retired here and resolved fresh on its next read.
    _window_state["key"] = None
    warning = ollama_model_warning(analyzer)
    _warning_state["key"] = (state["mode"], state["model"])
    _warning_state["text"] = warning
    state["warning"] = warning
    logger.info("Analysis backend switched to %s (%s)", state["mode"], state["model"])
    if warning:
        logger.warning("Model check after switch: %s", warning)

    if request.headers.get("HX-Request") == "true":
        return HTMLResponse(content=render_mode_html(state))
    return JSONResponse(content=state)


@router.get(
    "/api/v1/context-window",
    summary="Report the context window the active backend sizes against",
    response_model=None,
    responses={
        200: {
            "description": "The window: tokens, how it was learned, and the byte limit"
        }
    },
)
async def get_context_window() -> JSONResponse:
    """The window behind the paste estimate line, plus the ingest byte limit.

    The byte limit travels with the window because both are the two numbers that decide
    what the pipeline can read: the window bounds what one request carries, the limit
    bounds what a stream may be at all. The client must not carry a copy of either.
    """
    window = _current_window()
    return JSONResponse(
        content={
            "tokens": window.tokens,
            "source": window.source,
            "detail": window.detail,
            "byte_limit": settings.TRIAGE_MAX_LOG_BYTES,
        }
    )


def _storage_facts() -> Dict[str, Any]:
    """Storage facts, or a named failure when the configuration cannot be read.

    ``storage_state`` normally answers with a dict; a database URL that cannot be
    parsed raises, which is not the same fact as storage being disabled. A failed read
    is reported as unreadable so the status dot goes slate rather than amber.
    """
    try:
        return storage_state()
    except (SQLAlchemyError, ValueError) as exc:
        logger.warning("Storage state could not be read: %s", exc)
        return {
            "enabled": False,
            "readable": False,
            "reason": f"storage state could not be read: {exc}",
        }


def health_payload(host: str = "") -> Dict[str, Any]:
    """
    The facts the health endpoint reports, which both served pages also render.

    Kept in one builder so the JSON contract, the dashboard dot and the ``/health``
    page cannot disagree. ``status`` names the service, not the deployment: storage
    disabled still answers requests, so it stays ``healthy`` here and reads as amber
    on the dot, which is about the whole deployment.
    """
    storage = _storage_facts()
    return {
        "status": "healthy" if storage.get("readable", True) else "unknown",
        "service": "incident-triage-engine",
        "version": settings.VERSION,
        "storage": storage,
        "server": {
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            # The address the client addressed this request to, echoed back so a
            # request sent to `localhost:8000` shows which address it landed on.
            "address": host,
        },
    }


def status_dot_class(payload: Optional[Dict[str, Any]]) -> str:
    """Classes for the header's status dot, derived from the health facts.

    Disabled storage is degraded even though the service answers, because a
    deployment that silently forgets its reports is not a healthy one. An unreadable
    payload is slate and never pulses: the dot is reporting a fact, and an unknown
    fact should not look alive.
    """
    if not payload or payload.get("status") == "unknown":
        return DOT_UNKNOWN_CLASSES
    if payload.get("status") != "healthy":
        return DOT_DEGRADED_CLASSES
    if not (payload.get("storage") or {}).get("enabled"):
        return DOT_DEGRADED_CLASSES
    return DOT_HEALTHY_CLASSES


def _configured_note(flag: Optional[bool]) -> str:
    """A webhook secret is either configured or it is not; the page says which."""
    return "configured" if flag else "not configured"


def _readiness_line(payload: Dict[str, Any]) -> tuple[str, str]:
    """The readiness state and its reason, as the health page words them.

    An unmeasured check is shown as *not checked here* rather than as ready: the page
    does not ask an external host on every load, and an answer that did not ask cannot
    claim it verified.
    """
    checks = payload["checks"]
    if payload["ready"] is None:
        state = "not checked here"
    elif payload["ready"]:
        state = "ready"
    else:
        state = "not ready"
    unmet = [check["reason"] for check in checks.values() if check["ready"] is not True]
    reason = "; ".join(unmet) or "; ".join(check["reason"] for check in checks.values())
    return state, _esc(reason)


def page_context(host: str = "") -> Dict[str, str]:
    """
    Placeholder values substituted into the served pages.

    The dashboard needs the badge and the dot; the ``/health`` page also names the
    mode, the storage reason, the process that answered, whether each webhook source
    can be verified and what the readiness endpoint would say. Everything comes from
    the same payload the JSON endpoints return, so a page never carries a copy of a
    fact the server already knows.
    """
    payload = health_payload(host)
    storage = payload["storage"]
    sources = {entry["source"]: entry["configured"] for entry in ingestion_state()}
    reason = storage.get("reason") or (
        f"storage is on {storage.get('backend')} table {storage.get('table')}"
    )
    ready_state, ready_reason = _readiness_line(
        readiness_payload(host, probe_backend=False)
    )
    return {
        "VERSION": settings.VERSION,
        "STATUS_DOT_CLASS": status_dot_class(payload),
        "NAV_ACTIVE_CSS": NAV_ACTIVE_CSS,
        "MODE": current_mode_state()["mode"],
        "STORAGE_STATE": "enabled" if storage.get("enabled") else "disabled",
        "STORAGE_REASON": _esc(reason),
        "READY_STATE": ready_state,
        "READY_REASON": ready_reason,
        "HOSTNAME": _esc(payload["server"]["hostname"]),
        "PID": str(payload["server"]["pid"]),
        "ADDRESS": _esc(payload["server"]["address"] or "unknown"),
        "GITHUB_SECRET": _configured_note(sources.get("github")),
        "LINEAR_SECRET": _configured_note(sources.get("linear")),
        # The per-run ceiling field names the server default in its placeholder, so a
        # blank field still says what it defaults to without a copy on the client.
        "MAX_CONTEXT_LINES": str(settings.TRIAGE_MAX_CONTEXT_LINES),
    }


@router.get("/api/v1/health", status_code=status.HTTP_200_OK)
async def health_check(request: Request) -> Dict[str, Any]:
    """
    Health check endpoint for monitoring API and service availability. Reports the
    storage configuration too, so an operator can tell disabled storage apart from a
    database that is configured but unreachable.

    It also names the process that answered. A dev machine can hold port 8000 twice —
    the Compose relay and a host `uvicorn` — and the two read different configuration,
    so a bare status alone leaves "which server replied?" unanswered. The hostname is
    the container name inside the stack and the machine name otherwise, and the pid is
    unique per process, so the pair identifies the server without exposing credentials.
    """
    return health_payload(request.headers.get("host", ""))


def _backend_readiness(probe_backend: bool = True) -> Dict[str, Any]:
    """
    Whether the analysis backend this process is configured for can answer right now.

    ``mock`` needs nothing, so it is always ready. ``openai`` is ready when the process
    has a key, because building the analyzer without one is the failure that deployment
    would hit. ``ollama`` is ready only when that host has the model named, which is a
    question to the host -- so ``probe_backend=False`` reports availability as unmeasured
    rather than guessing, and only ``GET /api/v1/ready`` asks it. A served page that
    asked on every load would pay the probe timeout each time.
    """
    state = current_mode_state()
    mode = state["mode"]
    model = state.get("model")
    if state.get("warning"):
        return {
            "mode": mode,
            "model": model,
            "ready": False,
            "reason": state["warning"],
        }

    if mode == "mock":
        return {
            "mode": mode,
            "model": None,
            "ready": True,
            "reason": "the offline analyzer answers with no model and no key",
        }
    if mode == "openai":
        return {
            "mode": mode,
            "model": model,
            "ready": True,
            "reason": "an OpenAI key is configured for this process",
        }

    if not probe_backend:
        return {
            "mode": mode,
            "model": model,
            "ready": None,
            "reason": (
                f"whether {state.get('base_url')} has '{model}' is a question to that "
                "host, which this page does not ask; GET /api/v1/ready does"
            ),
        }

    warning = ollama_model_warning(engine._get_analyzer())
    if warning:
        return {"mode": mode, "model": model, "ready": False, "reason": warning}
    return {
        "mode": mode,
        "model": model,
        "ready": True,
        "reason": f"'{model}' is on {state.get('base_url')}",
    }


def _storage_readiness(storage: Dict[str, Any]) -> Dict[str, Any]:
    """
    Whether report storage can be used, stated as readiness rather than as a fact.

    Disabled storage is a working deployment -- triage still answers -- so it does not
    fail the probe; it names what is missing instead. A database that is configured but
    could not be read does fail, because that deployment promises reports it cannot keep.
    """
    if not storage.get("readable", True):
        return {
            "enabled": False,
            "ready": False,
            "reason": storage.get("reason") or "storage could not be read",
        }
    if not storage.get("enabled"):
        return {
            "enabled": False,
            "ready": True,
            "reason": storage.get("reason") or "report storage is disabled",
        }
    return {
        "enabled": True,
        "ready": True,
        "reason": f"storage is on {storage.get('backend')} table {storage.get('table')}",
    }


def readiness_payload(host: str = "", probe_backend: bool = True) -> Dict[str, Any]:
    """
    The readiness answer: what this deployment can serve now, one check per dependency.

    ``ready`` is true when every check passes and false when a dependency the process was
    configured for is failing. ``probe_backend`` is off for served pages, which must not
    ask an external host on every load; an unmeasured check makes the whole answer
    ``None`` rather than a confident yes. The process identity is included so a readiness
    answer names the server that gave it, exactly as health does.
    """
    storage = _storage_readiness(_storage_facts())
    backend = _backend_readiness(probe_backend)
    ready: Optional[bool]
    if storage["ready"] is False or backend["ready"] is False:
        ready = False
    elif backend["ready"] is None:
        ready = None
    else:
        ready = True
    return {
        "ready": ready,
        "service": "incident-triage-engine",
        "version": settings.VERSION,
        "checks": {"storage": storage, "backend": backend},
        "server": health_payload(host)["server"],
    }


@router.get(
    "/api/v1/ready",
    summary="Report whether this deployment can serve work right now",
    response_model=None,
    responses={
        200: {
            "description": "Every dependency this process was configured for answers"
        },
        503: {
            "description": "A configured dependency is failing; the checks say which"
        },
    },
)
async def readiness_check(request: Request) -> JSONResponse:
    """
    Readiness gate: 200 when the deployment can serve, 503 when a configured dependency
    is failing. Health stays 200 whatever the facts are, so this endpoint exists to give
    an orchestrator one answer it can act on.

    Storage disabled is ready, because triage works without it and the payload says why.
    Ollama readiness asks that host for its models, bounded by ``MODEL_PROBE_TIMEOUT``,
    so a model nobody pulled reads as a configuration mistake rather than an outage.
    """
    payload = readiness_payload(request.headers.get("host", ""))
    code = (
        status.HTTP_200_OK if payload["ready"] else status.HTTP_503_SERVICE_UNAVAILABLE
    )
    return JSONResponse(content=payload, status_code=code)


@router.get(
    "/api/v1/sample_logs",
    status_code=status.HTTP_200_OK,
    response_model=None,
)
async def sample_logs(
    size: Optional[str] = Query(
        None,
        description="small, medium or large; small without a shape, medium with one",
    ),
    shape: Optional[str] = Query(
        None, description="cloudwatch, cloudtrail, gcp_logging, nginx or kubernetes"
    ),
) -> Union[PlainTextResponse, JSONResponse]:
    """
    Serve a sample log stream for the dashboard as plain text.

    With a `shape`, the body is that provider's stream — a CloudWatch event
    batch, a CloudTrail delivery document, a Cloud Logging entry list, nginx
    access lines or Kubernetes container lines — drawn by
    `src/provider_samples.py` so a shape chip fills the pane with something the
    engine adapts rather than counts as unparseable. Without one, the lines come
    from `src/sample_logs.py`, which writes them in the shapes `parse_log_line`
    accepts, so pressing a size never reports its own input as unparseable. A
    `size` alongside a `shape` scales that provider's record count, which is
    what lets the dashboard's size pre-selector pair with any shape; without a
    size the shape draws its natural count. Each request draws a fresh stream,
    which is what makes re-pressing a chip useful: the pane refills with a
    different incident rather than the same text. Plain text is deliberate: the
    dashboard drops the body straight into the textarea, and the request is not
    a triage, so nothing is stored or analyzed. An unknown size or shape answers
    400 naming what is accepted rather than returning an empty stream, which
    would look like the sample had nothing in it.
    """
    try:
        if shape is not None:
            return PlainTextResponse(
                build_provider_sample(shape, size=size or "medium")
            )
        return PlainTextResponse(sample_text(size or "small"))
    except ValueError as error:
        logger.warning("Rejected sample request: %s", error)
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": str(error),
                "sizes": sorted(SIZES),
                "shapes": sorted(PROVIDER_SHAPES),
            },
        )


def refuse_oversized_stream(raw_logs: str) -> None:
    """Refuse a stream over the byte limit before any analysis, or pass silently.

    The limit is the same one webhooks enforce, so every origin is held to it and
    none is quietly handed a report built on a clipped stream. Job creation calls
    this before a job exists, so an oversized stream is refused at once rather
    than as a failure a poller has to discover.
    """
    size = len(raw_logs.encode("utf-8"))
    byte_limit = settings.TRIAGE_MAX_LOG_BYTES
    if size > byte_limit:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Log stream is {size:,} bytes, over the TRIAGE_MAX_LOG_BYTES limit of "
                f"{byte_limit:,} bytes (about {byte_limit // CHARS_PER_TOKEN:,} tokens at "
                f"{CHARS_PER_TOKEN} characters per token). Send a narrower window of "
                "lines; the pipeline does not analyze a clipped stream."
            ),
        )


def run_pipeline(
    raw_logs: str,
    max_context_lines: Optional[int] = None,
    progress: Optional[Callable[[str], None]] = None,
    cancel_token: Optional[CancelToken] = None,
) -> Dict[str, Any]:
    """
    Run the pipeline (ADR 0001 stages 1-4) and turn its failures into HTTP answers.

    The dashboard, a plain API caller and a webhook event all use this, so the two failure
    modes are answered the same way for every origin: an analyzer result that does not
    validate against ``IncidentReport`` is a provider fault (502), and anything else is a
    server fault (500) naming the reason. Ingestion is not a second pipeline, which is why the
    error policy sits here once rather than beside each route.

    An oversized stream is refused here too, before any analysis: the byte limit is the
    same one webhooks already enforce, so every origin is held to it and none is quietly
    handed a report built on a clipped stream. ``max_context_lines`` is a ceiling on lines,
    never a guarantee - the prompt receives whatever fits the endpoint's context.

    ``metadata.duration_ms`` measures the pipeline itself, not the HTTP exchange, so the
    number a caller reads means how long the analysis took rather than how long the socket
    was open. The request line logged by the middleware carries the wall time around the
    handler, and the two numbers together show where the wait actually sits.
    """
    started = time.perf_counter()
    refuse_oversized_stream(raw_logs)
    try:
        results = engine.process_raw_logs(
            raw_logs,
            max_context_lines=max_context_lines,
            progress=progress,
            cancel_token=cancel_token,
        )
    except TriageCancelled:
        # A stopped run is not a server fault: the exception travels on to the job
        # runner, which ends the record as cancelled rather than failed.
        raise
    except ValidationError as exc:
        # The analyzer returned something that is not an IncidentReport. Surface it as a
        # provider failure instead of silently substituting a heuristic report.
        logger.warning("Analyzer output failed schema validation: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Analyzer output failed schema validation: {exc.errors()}",
        ) from exc
    except Exception as exc:
        logger.exception("Triage execution failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occurred during log triage execution: {exc}",
        ) from exc
    results["metadata"]["duration_ms"] = elapsed_ms(started)
    return results


def record_results(
    results: Dict[str, Any], raw_logs: str, origin: str
) -> Dict[str, Any]:
    """Store the report, report what storage did, and log the run once, per origin.

    The run is logged as fields rather than as a sentence, so a viewer can ask for
    degraded runs or for runs that never reached storage without reading prose.
    """
    metadata = results["metadata"]
    metadata["storage"] = persist_report(results, raw_logs)
    # The loop's first handoff: an escalation files a GitHub issue when the
    # operator opted in. Off, unescalated, or refused all record as metadata,
    # never as a failed triage.
    metadata["github_issue"] = github_issues.maybe_raise_issue(
        results["incident_report"], metadata["storage"]
    )
    logger.debug(
        "triage recorded",
        extra={
            "event": "triage",
            "origin": origin,
            "incident_id": results["incident_report"].get("incident_id"),
            "logs_ingested": metadata.get("total_logs_ingested"),
            "error_logs_analyzed": metadata.get("error_logs_analyzed"),
            "unparseable_lines": metadata.get("unparseable_lines"),
            "degraded": metadata.get("degraded"),
            "stored": metadata["storage"].get("stored"),
            "duration_ms": metadata.get("duration_ms"),
        },
    )
    return metadata


def forwarded_client_ip(request: Request) -> str:
    """The caller address without trusting a client-supplied XFF prefix.

    On the public Render path, Cloudflare and Render's load balancer append
    two proxy hops after the caller. The caller is therefore third from the
    right. A client can prepend arbitrary entries, but cannot move those
    appended hops. Short, empty, or invalid chains fall back to the socket
    address rather than guessing which entry is the caller.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        entries = [entry.strip() for entry in forwarded.split(",")]
        if len(entries) >= 3 and all(entries):
            try:
                return str(ip_address(entries[-3]))
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"


def admit_request(request: Request) -> None:
    """Refuse an over-cap caller with 429 before any work happens.

    The public instance is open by design (see docs/deploy.md), so the per-IP
    admission cap is the thing that keeps one tab from queueing unlimited jobs.
    The check sits ahead of payload validation: a refused caller should not even
    spend parse time, and a refused caller never creates a job.
    """
    client_ip = forwarded_client_ip(request)
    if not rate_limit.allow(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Too many triage requests from this address; "
                "wait for the rate-limit window to clear."
            ),
        )


@router.post(
    "/api/v1/triage",
    summary="Ingest raw logs and generate a structured triage report",
    response_model=TriageResponse,
    responses={
        200: {
            "description": "JSON TriageResponse, or an HTML fragment for HTMX requests"
        },
        429: {"description": "Per-IP rate-limit window is full"},
        502: {"description": "Analyzer output failed IncidentReport schema validation"},
    },
)
async def triage_logs(
    request: Request,
    payload: TriageRequest,
) -> Union[HTMLResponse, JSONResponse]:
    """
    Parse and compress the incoming log stream, retrieve matching runbooks, request a
    schema-validated IncidentReport from the analyzer, and return either JSON (API and
    webhooks) or an HTMX HTML fragment (dashboard requests).
    """
    admit_request(request)
    if not payload.raw_logs.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="raw_logs string cannot be empty or whitespace only.",
        )

    results = run_pipeline(payload.raw_logs, payload.max_context_lines)
    record_results(results, payload.raw_logs, "Triage")

    if request.headers.get("HX-Request") == "true":
        return HTMLResponse(content=render_triage_html(results))

    return JSONResponse(content=results)


def job_status_view(job: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON a poller reads: job state shaped for the status response.

    ``elapsed_ms`` is computed against the server clock at read time while the job
    runs and against ``finished_at`` once it has, so the number a dashboard shows
    means how long the run has taken, not how long the poller has waited.
    """
    now = time.time()
    finished = job["finished_at"]
    end = finished if finished is not None else now
    return {
        "job_id": job["id"],
        "status": job["status"],
        "stage": job["stage"],
        "backend": job["backend"],
        "origin": job["origin"],
        "created_at": job["created_at"],
        "finished_at": finished,
        "elapsed_ms": int((end - job["created_at"]) * 1000),
        "stage_history": list(job["stage_history"]),
        "error": job["error"],
        "result": job["result"] if job["status"] == "done" else None,
        "cancel_requested": job.get("cancel_requested", False),
    }


def run_triage_job(
    job_id: str, raw_logs: str, max_context_lines: Optional[int]
) -> None:
    """
    Execute one triage job off the request path and report each stage as it is
    crossed (issue #75).

    Every outcome ends in a terminal status: a job never stays "running" after the
    pipeline returns or raises, so a poller is never left waiting on a job that
    quietly died. The synchronous endpoint keeps its own error policy; this runner
    carries the same two answers (413 from the byte check, 502/500 from the
    pipeline) into the job record instead of an HTTP response.
    """

    def note(stage: str) -> None:
        registry.set_stage(job_id, stage)

    try:
        results = run_pipeline(
            raw_logs,
            max_context_lines=max_context_lines,
            progress=note,
            cancel_token=registry.token_for(job_id),
        )
        record_results(results, raw_logs, "Triage job")
    except TriageCancelled:
        registry.mark_cancelled(job_id)
        return
    except HTTPException as exc:
        registry.fail(job_id, detail=exc.detail, status_code=exc.status_code)
        return
    except Exception as exc:
        logger.exception("Triage job failed outside the pipeline's error policy")
        registry.fail(
            job_id,
            detail=f"An error occurred during log triage execution: {exc}",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
        return
    registry.complete(job_id, results)


@router.post(
    "/api/v1/triage/jobs",
    summary="Start a triage run as a background job",
    response_model=TriageJobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"description": "raw_logs is empty or whitespace only"},
        413: {"description": "Log stream is over the TRIAGE_MAX_LOG_BYTES limit"},
        429: {"description": "Per-IP rate-limit window is full"},
    },
)
async def create_triage_job(
    request: Request,
    payload: TriageRequest,
    background: BackgroundTasks,
) -> TriageJobAccepted:
    """
    Accept a log stream, start the pipeline in the background, and answer with a
    job id at once (issue #75). The synchronous POST /api/v1/triage stays for
    callers that want the report in one exchange; this endpoint is the one the
    dashboard uses, because a stage bar and a stop button need something to point
    at while the model works.

    The empty-payload and byte checks happen here, before the job exists, so a
    rejected stream costs no job and a poller never waits on a run that was never
    accepted. The backend named on the job is the one answering at creation time,
    so the record stays honest if the mode is switched mid-run.
    """
    admit_request(request)
    if not payload.raw_logs.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="raw_logs string cannot be empty or whitespace only.",
        )
    refuse_oversized_stream(payload.raw_logs)
    backend = mode_label(current_mode_state())
    job = registry.create(backend=backend, origin="jobs")
    background.add_task(
        run_triage_job, job["id"], payload.raw_logs, payload.max_context_lines
    )
    return TriageJobAccepted(
        job_id=job["id"],
        status="running",
        stage="received",
        backend=backend,
        poll_url=f"/api/v1/triage/jobs/{job['id']}",
        report_url=f"/api/v1/triage/jobs/{job['id']}/report",
    )


@router.get(
    "/api/v1/triage/jobs/{job_id}",
    summary="Read a triage job's stage and status",
    response_model=TriageJobStatus,
    responses={404: {"description": "No triage job with this id"}},
)
async def get_triage_job(job_id: str) -> Dict[str, Any]:
    """
    Report where a job is: the current stage, the whole stage history with
    timestamps, the backend answering, and — once finished — the result or the
    error. This is the endpoint a poller hits between the job POST and the report
    fetch, so it never blocks on the pipeline.
    """
    job = registry.get(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"No triage job with id {job_id}. Jobs live in the memory of the "
                "serving process; a restart forgets them."
            ),
        )
    return job_status_view(job)


@router.post(
    "/api/v1/triage/jobs/{job_id}/cancel",
    summary="Stop a running triage job",
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        404: {"description": "No triage job with this id"},
        409: {"description": "The job is not running, so there is nothing to stop"},
    },
)
async def cancel_triage_job(job_id: str) -> Dict[str, Any]:
    """
    Ask a running job to stop (issue #75). The run ends itself at the next stage
    boundary — or mid-call, if the analyzer's connection can be aborted — and the
    job settles as "cancelled", never "failed": nothing erred, the operator chose
    to stop. This endpoint answers as soon as the request is recorded; the stop
    itself is asynchronous, so a status poll shows the run unwinding.
    """
    job = registry.get(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"No triage job with id {job_id}. Jobs live in the memory of the "
                "serving process; a restart forgets them."
            ),
        )
    if not registry.cancel(job_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Job {job_id} is {job['status']}; only a running job can be stopped."
            ),
        )
    return {"job_id": job_id, "status": job["status"], "cancel_requested": True}


@router.get(
    "/api/v1/triage/jobs/{job_id}/report",
    summary="Fetch a finished job's report as an HTML fragment",
    response_model=None,
    responses={
        404: {"description": "No triage job with this id"},
        409: {"description": "The job has not produced a report yet"},
    },
)
async def get_triage_job_report(job_id: str) -> Union[HTMLResponse, JSONResponse]:
    """
    Return the same fragment the synchronous endpoint would have rendered, for a
    job that is done. A job that is still running, was cancelled, or that failed
    answers 409 with the reason rather than an empty or half report, so the
    dashboard can say what happened instead of swapping in nothing.
    """
    job = registry.get(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"No triage job with id {job_id}. Jobs live in the memory of the "
                "serving process; a restart forgets them."
            ),
        )
    if job["status"] == "running":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Job is still running; poll the status endpoint until it finishes.",
        )
    if job["status"] == "cancelled":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Job was stopped by the operator at stage '{job['stage']}'. "
                "A cancelled run produces no report."
            ),
        )
    if job["status"] == "failed":
        detail = (job["error"] or {}).get("detail", "The job failed without detail.")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Job failed: {detail}",
        )
    return HTMLResponse(content=render_triage_html(job["result"]))


@router.get(
    "/api/v1/reports",
    summary="List stored triage reports, newest first",
    response_model=ReportListResponse,
    responses={
        400: {"description": "severity is not one of the IncidentReport levels"},
        503: {"description": "Report storage is disabled (DATABASE_URL unset)"},
    },
)
async def list_stored_reports(
    limit: int = Query(
        50, ge=1, le=200, description="Maximum reports to return in short form."
    ),
    severity: Optional[str] = Query(
        None, description="Filter by severity level, e.g. CRITICAL."
    ),
) -> Dict[str, Any]:
    """Short listing of stored reports; full payloads come from the report endpoint."""
    storage = require_storage()
    checked_query(
        severity,
        f"Unknown severity '{severity}'. Expected one of: "
        f"{', '.join(s.value for s in SeverityLevel)}.",
    )

    try:
        reports = list_reports(limit=limit, severity=severity)
    except SQLAlchemyError as exc:
        logger.warning("Report listing failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    return {"reports": reports, "storage": storage}


@router.get(
    "/api/v1/reports/summary",
    summary="Storage status for the dashboard: counts plus the newest stored reports",
    response_model=None,
    responses={
        200: {"description": "JSON summary, or the dashboard notice fragment"},
        503: {"description": "Report storage is configured but unreachable"},
    },
)
async def reports_summary(
    request: Request,
    limit: int = Query(
        20,
        ge=1,
        le=20,
        description=(
            "How many recent reports to include beside the counts. The dashboard shows "
            "about ten of them and scrolls the rest."
        ),
    ),
) -> Union[HTMLResponse, JSONResponse]:
    """The state the dashboard chip needs: whether anything is being kept, how many
    rows exist, and how many of them came out of a degraded analysis.

    Unlike ``/api/v1/reports``, this answers 200 when storage is disabled and names the
    reason. Its job is to report a state, not to list rows that do not exist; the listing
    endpoint keeps returning 503 so "not configured" stays distinguishable from "empty".
    The default carries more rows than the notice shows: the list is capped in height, so
    a scroll reveals the older ones without the notice growing past its own block.
    """
    state = storage_state()

    if not state["enabled"]:
        payload = {
            "enabled": False,
            "total": 0,
            "degraded": 0,
            "reports": [],
            "storage": state,
        }
        if request.headers.get("HX-Request") == "true":
            return HTMLResponse(content=render_storage_status_html(payload))
        return JSONResponse(content=payload)

    try:
        counts = report_counts()
        # ``JSONResponse`` serializes with ``json.dumps``, which has no datetime
        # encoder; the timestamp is turned into the display form here so JSON and the
        # fragment carry the same string.
        recent = [
            {**row, "created_at": _stamp(row.get("created_at"))}
            for row in list_reports(limit=limit)
        ]
    except SQLAlchemyError as exc:
        logger.warning("Report summary failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    payload = {
        "enabled": True,
        "total": counts["total"],
        "degraded": counts["degraded"],
        "reports": recent,
        "storage": state,
    }

    if request.headers.get("HX-Request") == "true":
        return HTMLResponse(content=render_storage_status_html(payload))

    return JSONResponse(content=payload)


@router.get(
    "/api/v1/reports/{report_id}",
    summary="Read one stored triage report",
    response_model=StoredReport,
    responses={
        404: {"description": "No report stored under this id"},
        503: {"description": "Report storage is disabled (DATABASE_URL unset)"},
    },
)
async def get_stored_report(report_id: str) -> Dict[str, Any]:
    """The stored report plus the mode, model and degraded reason it was produced with."""
    require_storage()

    try:
        stored = get_report(report_id)
    except SQLAlchemyError as exc:
        logger.warning("Report read failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No triage report stored with id '{report_id}'.",
        )

    return stored


@router.delete(
    "/api/v1/reports/{report_id}",
    summary="Delete a stored triage report",
    responses={
        404: {"description": "No report stored under this id"},
        503: {"description": "Report storage is disabled (DATABASE_URL unset)"},
    },
)
async def delete_stored_report(report_id: str) -> Dict[str, Any]:
    """Remove a stored report. Deletion is idempotent only in the sense that a second
    delete reports 404 rather than pretending the row still existed."""
    require_storage()

    try:
        removed = delete_report(report_id)
    except SQLAlchemyError as exc:
        logger.warning("Report delete failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No triage report stored with id '{report_id}'.",
        )

    return {"deleted": report_id, "storage": storage_state()}


@router.post(
    "/api/v1/reports/{report_id}/postmortem",
    summary="Push a stored report to AfterAction as a postmortem document",
    responses={
        404: {"description": "No report stored under this id"},
        502: {
            "description": "AfterAction's ingest refused the push or was unreachable"
        },
        503: {
            "description": "Report storage or the AfterAction bridge is not configured"
        },
    },
)
async def push_stored_report_postmortem(report_id: str) -> Dict[str, Any]:
    """The explicit trigger for the ingest bridge: nothing lands in AfterAction by
    accident, a push is a deliberate call. Storage and the bridge must both be
    configured; an unknown id is 404, a refused or unreachable ingest is 502.
    """
    require_storage()
    require_afteraction()

    try:
        stored = get_report(report_id)
    except SQLAlchemyError as exc:
        logger.warning("Report read failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No triage report stored with id '{report_id}'.",
        )

    try:
        result = afteraction.push_report(stored)
    except afteraction.AfteractionPushError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    return {"pushed": report_id, "path": result["path"], "ingest": result["response"]}


@router.delete(
    "/api/v1/reports",
    summary="Delete every stored triage report",
    response_model=None,
    responses={
        503: {"description": "Report storage is not configured or unreachable"},
    },
)
async def clear_stored_reports() -> Dict[str, Any]:
    """The quick-clear behind the dashboard's "Clear stored" button.

    Bulk and destructive, so the two-click confirmation lives in the page; the
    endpoint itself stays direct, because a script or a curl session is the
    caller that knows whether it meant it. Storage disabled answers 503 like
    every other reports endpoint, so "nothing configured" never reads as "cleared".
    """
    storage = require_storage()
    try:
        deleted = clear_reports()
    except SQLAlchemyError as exc:
        logger.warning("Report clear failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Report storage is unreachable: {exc}",
        ) from exc

    return {"deleted": deleted, "storage": storage}


def _esc(value: Any) -> str:
    """Escape report strings before they are interpolated into HTML."""
    return html.escape(str(value), quote=True)


def render_mode_html(state: Dict[str, Any]) -> str:
    """
    The Serving control: a button naming the active backend, with a menu that opens
    upward from the bottom action row. Menu entries post to /api/v1/mode and swap this
    same fragment in place, so the label and the 'current' marker follow the switch.
    """
    current = state["mode"]
    rows: List[str] = []
    for opt in mode_options():
        hint = ""
        if opt["mode"] == "ollama":
            hint = f'<span class="ml-auto text-[10px] {TEXT_META_CLASSES} font-mono">{_esc(opt["model"])}</span>'
        elif opt["mode"] == "openai":
            if not state["api_key_present"]:
                hint = (
                    '<span class="ml-auto text-[10px] text-rose-600'
                    ' dark:text-rose-400">no API key</span>'
                )
            elif opt["model"]:
                hint = f'<span class="ml-auto text-[10px] {TEXT_META_CLASSES} font-mono">{_esc(opt["model"])}</span>'

        row_class = (
            "flex items-center w-full text-left px-3 py-2 rounded-md text-xs "
            "font-medium transition-colors"
        )
        if opt["mode"] == current:
            rows.append(
                f'<div class="{row_class} bg-indigo-500/15 text-indigo-700'
                f' dark:text-indigo-300">'
                '<span class="w-2 h-2 rounded-full bg-indigo-500'
                ' dark:bg-indigo-400 mr-2 shrink-0"></span>'
                f'{_esc(opt["label"])}{hint}</div>'
            )
        else:
            query = f"?mode={quote(opt['mode'])}"
            if opt["mode"] == "ollama" and opt["model"]:
                query += f"&model={quote(str(opt['model']))}"
            rows.append(
                f'<button type="button" hx-post="/api/v1/mode{query}" '
                f'hx-target="#mode-control" hx-swap="outerHTML" '
                f'class="{row_class} text-slate-700 hover:bg-slate-900/5'
                f" hover:text-slate-900 dark:text-slate-200 dark:hover:bg-white/10"
                f' dark:hover:text-white">'
                f'{_esc(opt["label"])}{hint}</button>'
            )

    warning = ""
    if state.get("warning"):
        warning = (
            '<p class="text-[10px] text-rose-600 dark:text-rose-300 px-2 pt-1 break-all">'
            f"{_esc(state['warning'])}</p>"
        )

    detail = state.get("base_url") or (
        "local heuristics" if current == "mock" else "api.openai.com"
    )

    return f"""
    <div id="mode-control" class="relative shrink-0">
        <button type="button" onclick="toggleModeMenu()" aria-haspopup="true"
            class="{CONTROL_SIZE_CLASSES} whitespace-nowrap space-x-2
            transition-colors {GHOST_CLASSES}">
            <span>Serving</span>
            <span class="text-indigo-600 dark:text-indigo-300 font-semibold">{_esc(mode_label(state))}</span>
            <svg class="w-3 h-3 {TEXT_META_CLASSES}" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 15l7-7 7 7"></path>
            </svg>
        </button>
        <div id="mode-menu" class="hidden absolute bottom-full left-0 mb-2 w-60
            bg-white/90 dark:bg-slate-950/80 backdrop-blur {GLASS_BORDER_CLASSES}
            rounded-lg shadow-xl p-2 space-y-1 z-20">
            <p class="text-[10px] uppercase tracking-wider {TEXT_EYEBROW_CLASSES} px-2">Analysis backend</p>
            {''.join(rows)}
            {warning}
            <!-- Where requests go, in the same 10px mono footnote as the info lines on
                 the dashboard: quiet detail a reader can find without hunting for it. -->
            <p class="text-[10px] {TEXT_META_CLASSES} font-mono px-2 pt-1 border-t {GLASS_RULE_CLASSES}">{_esc(detail)}</p>
        </div>
    </div>
    """


SEVERITY_CHIP_CLASSES = {
    "CRITICAL": "text-rose-400 border-rose-500/30 bg-rose-500/10",
    "HIGH": "text-amber-400 border-amber-500/30 bg-amber-500/10",
    "MEDIUM": "text-yellow-400 border-yellow-500/30 bg-yellow-500/10",
    "LOW": "text-emerald-400 border-emerald-500/30 bg-emerald-500/10",
    "INFO": "text-slate-400 border-slate-700 bg-slate-900",
}

# Glass is one material used by every surface: the header, the input column, the output
# column, the report card and the stored-report notice. Five tokens carry it, spelled the
# same here and in ``src/web/index.html``: a fill of ``bg-white/25`` in light, where a
# heavier fill reads as a card rather than a surface, and ``bg-white/10`` in dark; a
# saturated backdrop so the blur behind a light panel picks up color instead of grey; a
# diagonal sheen; a bright edge in light and a quiet one in dark; and a drop shadow
# tinted with the accent rather than a grey smudge. Severity chips keep their classes
# untouched under any surface treatment.
GLASS_FILL_CLASSES = "bg-white/25 dark:bg-white/10"
GLASS_SATURATE_CLASSES = "backdrop-saturate-150"
GLASS_SHEEN_CLASSES = (
    "bg-linear-to-br from-white/50 to-transparent"
    " dark:from-white/10 dark:to-transparent"
)
GLASS_BORDER_CLASSES = "border border-white/80 dark:border-white/15"
# A hairline inside a glass panel is the border token without the border width. The edge
# of a panel goes bright, but a separator inside it stays slate: a white hairline on a
# near-white fill separates nothing.
GLASS_RULE_CLASSES = "border-slate-900/10 dark:border-white/15"
GLASS_ROW_CLASSES = "bg-slate-900/5 dark:bg-white/5"

# A panel that sits *on* a glass panel needs a fill darker than the one it is standing on,
# not the glass fill again. Two layers of ``bg-white/10`` stack into a box lighter than
# anything around it, and the small mono lines inside it lose their contrast. The inset
# fill sinks the way an input does, and keeps the slate hairline instead of the bright
# panel edge, because its job is to read as recessed rather than as a raised card.
GLASS_INSET_CLASSES = (
    "bg-slate-900/5 dark:bg-slate-950/60"
    " border border-slate-900/10 dark:border-white/15"
)

# The recent list inside the notice is a preview, so it is capped rather than allowed to
# grow downward: a row is about 24px tall, so ``max-h-60`` shows ten of them and the rest
# arrives by scrolling. `.glass-scroll` restates the scrollbar in the page's own tokens,
# the same utility the log pane and the report area already carry.
STORAGE_LIST_CLASSES = "max-h-60 overflow-y-auto glass-scroll"

GLASS_SHADOW_CLASSES = (
    "inset-shadow-sm inset-shadow-white/90"
    " shadow-[0_8px_32px_0_rgba(31,38,135,0.12)]"
    " dark:inset-shadow-sm dark:inset-shadow-white/25"
    " dark:shadow-[0_12px_32px_-12px_rgba(2,6,23,0.75)]"
)

GLASS_PANEL_CLASSES = (
    f"{GLASS_FILL_CLASSES} {GLASS_SATURATE_CLASSES} backdrop-blur-sm"
    f" {GLASS_SHEEN_CLASSES} {GLASS_BORDER_CLASSES} {GLASS_SHADOW_CLASSES}"
)

# Buttons on the action row share one box so they scale together: the backend label
# wraps on a narrow pane, and without a pinned height *Serving* grows while the other
# two stay put. Padding is kept so a wrapped label still gets room, and the height is
# what the reader sees.
CONTROL_SIZE_CLASSES = (
    "h-11 px-4 py-2.5 text-sm rounded-lg flex items-center justify-center"
)

# Controls sit on the glass rather than beside it. The primary action stays a saturated
# fill, because a translucent button next to translucent panels leaves nothing to press;
# everything secondary is a ghost with the hairline border, and an input sinks rather
# than lifts so it reads as something to type into. These spellings are shared with
# ``src/web/index.html``, the same way the glass tokens are.
CTA_CLASSES = (
    "bg-indigo-600 hover:bg-indigo-500 text-white shadow-lg shadow-indigo-500/25"
    " inset-shadow-xs inset-shadow-white/30"
)
GHOST_CLASSES = (
    "bg-slate-900/5 hover:bg-slate-900/10 dark:bg-white/10 dark:hover:bg-white/15"
    " border border-slate-900/10 dark:border-white/15"
    " text-slate-900 dark:text-white"
)
INPUT_CLASSES = (
    "bg-white/80 dark:bg-slate-950/60 border border-slate-900/15 dark:border-white/15"
    " focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20"
)

# Text follows one scale: an indigo eyebrow above a section, a header that fades from the
# top edge so it reads as glass rather than ink, solid subheaders that anchor blocks, and
# softer body copy so the bright headers stand out. Color is spelled for both themes;
# size and weight are set where the class is applied, so a token never fights the font
# size of the line it sits on.
TEXT_EYEBROW_CLASSES = (
    "text-xs font-semibold uppercase tracking-wider"
    " text-indigo-600 dark:text-indigo-400"
)
TEXT_GRADIENT_CLASSES = (
    "bg-linear-to-b from-slate-900 to-slate-600"
    " dark:from-white dark:to-white/70 bg-clip-text text-transparent"
    " font-heading font-bold tracking-tight"
)
TEXT_TITLE_CLASSES = "font-heading font-semibold text-slate-800 dark:text-slate-100"
TEXT_BODY_CLASSES = "text-slate-600 dark:text-slate-300"
TEXT_LABEL_CLASSES = "text-slate-600 dark:text-slate-300"
TEXT_META_CLASSES = "text-slate-500 dark:text-slate-400"
# The meta voice laid on an inset fill. ``GLASS_INSET_CLASSES`` is darker than the
# glass panel it stands on, so in light mode the inset is the *deeper* surface and
# ``text-slate-500`` lands at 4.16:1 against it — under the floor for a 10px line.
# Darkening one step brings that line to 6.58:1 while the dark theme keeps its
# ``slate-400`` at 7.15:1.
INSET_META_CLASSES = "text-slate-600 dark:text-slate-400"
LINK_CLASSES = (
    "text-indigo-600 hover:text-indigo-700 dark:text-indigo-300"
    " dark:hover:text-indigo-200"
)
# A pill is a translucent tint over whatever surface it sits on, not an opaque sticker,
# so it ties to the indigo accents without covering the panel behind it.
BADGE_CLASSES = (
    "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300"
    " border border-indigo-500/25"
)
NEUTRAL_PILL_CLASSES = (
    "bg-slate-900/5 text-slate-700 dark:bg-white/10 dark:text-slate-200"
    " border border-slate-900/10 dark:border-white/15"
)
# The backend tag on a stored row sits on the notice's inset surface, so a mock row
# takes an outline instead of a fill: a translucent white layer inside the notice
# stacks two lifts into one box, the same reason the notice itself sinks rather
# than rises. A model row keeps the indigo tint, so mock and model reports are
# told apart by the tag's color as well as its text.
MODE_TAG_CLASSES = (
    "text-slate-500 dark:text-slate-400 border border-slate-900/15 dark:border-white/20"
)
ESCALATION_CLASSES = (
    "bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-500/25"
)

# The amber notice is a tinted panel, so it keeps its own fill and border rather than
# inheriting the neutral glass ones; the same tint works in both themes and its text
# darkens in light mode the way the rest of the surface does. It sits on a glass column,
# so the dark tint drops to `amber-500/10`: a tint laid over `dark:bg-white/10` lifts the
# panel above the surface it is standing on, and a notice is meant to recede.
AMBER_NOTE_CLASSES = "bg-amber-500/15 dark:bg-amber-500/10 border border-amber-500/25"
AMBER_LABEL_CLASSES = "text-amber-700 dark:text-amber-200"
AMBER_TEXT_CLASSES = "text-amber-700 dark:text-amber-200"
AMBER_FLAG_CLASSES = "text-amber-600 dark:text-amber-400"

# Navigation pills are controls, so they carry the badge's fill and edge plus the theme
# control's hover pair rather than inventing a second glass surface. The cluster sits
# beside the title, where a reader's eye lands first, and is spelled larger than the
# version badge and the theme control -- which stay at `text-xs` -- so the three views
# read as the loudest thing in the header instead of as two more small chips. The
# cluster lives inside the existing header: `#dashboard-grid` scrolls internally, so the
# header never scrolls away and a sticky band would stack glass on glass for no gain.
NAV_PILL_CLASSES = (
    "inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg"
    " bg-slate-900/5 hover:bg-slate-900/10 dark:bg-white/10 dark:hover:bg-white/15"
    " border border-slate-900/10 dark:border-white/15"
    " text-sm font-medium text-slate-700 dark:text-slate-200 transition-colors"
)

# The current view is stated by `aria-current="page"`, which the server sets from the
# route it served, so one rule states the active state rather than the markup carrying a
# swapped class set. Frosted rather than saturated: navigation is not the primary action,
# so the current pill deepens the tint and takes the pressed chip's indigo edge without
# becoming a button. Substituted into both templates so the pages cannot drift apart.
NAV_ACTIVE_CSS = (
    '.nav-pill[aria-current="page"] {'
    " background-color: rgb(15 23 42 / 0.10);"
    " border-color: rgb(79 70 229 / 0.35);"
    " color: rgb(30 41 59);"
    " box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.35);"
    " }"
    ' .dark .nav-pill[aria-current="page"] {'
    " background-color: rgb(255 255 255 / 0.14);"
    " border-color: rgb(255 255 255 / 0.24);"
    " color: rgb(226 232 240);"
    " }"
)

# One dot, colored from the health facts instead of hard-coded in the template: emerald
# when the deployment answers and keeps its reports, amber when something is off --
# disabled storage counts as degraded -- and slate when the facts could not be read at
# all. Pulse is reserved for healthy, so motion means live rather than decorative.
DOT_HEALTHY_CLASSES = "bg-emerald-500 animate-pulse"
DOT_DEGRADED_CLASSES = "bg-amber-500"
DOT_UNKNOWN_CLASSES = "bg-slate-400 dark:bg-slate-500"

# Method tags on the API reference page. Each is a tinted pill in the same shape as the
# severity chips, with a hue that says what the verb does: reading is sky, writing is the
# indigo the rest of the page uses for actions, and removing is rose.
API_METHOD_CLASSES = {
    "GET": "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/25",
    "POST": "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/25",
    "PUT": "bg-amber-500/15 text-amber-700 dark:text-amber-200 border-amber-500/25",
    "PATCH": "bg-amber-500/15 text-amber-700 dark:text-amber-200 border-amber-500/25",
    "DELETE": "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/25",
}

# Verbs in the order a reader scans a contract: read first, then write, then remove.
METHOD_ORDER = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}


def render_api_reference(paths: Dict[str, Any]) -> str:
    """One row per documented operation, for the glass API reference page.

    Only ``/api/v1`` is listed: the served pages are surfaces, not part of the contract,
    and listing them would put two kinds of thing in one list. The summary is whatever the
    endpoint's own docstring says, so this page cannot describe behavior the code changed.
    """
    rows: List[str] = []
    for path, operations in sorted(paths.items()):
        if not path.startswith("/api/v1"):
            continue
        for verb in sorted(
            operations, key=lambda name: METHOD_ORDER.get(name.upper(), 9)
        ):
            # The schema keys operations in lower case; a contract reads as upper case.
            method = verb.upper()
            summary = _esc(operations[verb].get("summary") or "No summary documented")
            rows.append(
                '<div class="flex items-start justify-between gap-3 py-2 text-xs">'
                '<span class="flex items-center gap-2 min-w-0">'
                f'<span class="px-1.5 py-0.5 rounded border text-[10px] font-medium '
                f'{API_METHOD_CLASSES.get(method, NEUTRAL_PILL_CLASSES)} shrink-0">'
                f"{method}</span>"
                '<span class="font-mono text-slate-800 dark:text-slate-100 truncate">'
                f"{_esc(path)}</span></span>"
                f'<span class="text-right {TEXT_META_CLASSES}">{summary}</span></div>'
            )

    return "".join(rows) or (
        f'<p class="text-xs {TEXT_META_CLASSES}">No documented operations yet.</p>'
    )


def _stamp(value: Any) -> str:
    """Short timestamp for the recent-reports list; the database stores UTC."""
    if value is None:
        return ""
    label = (
        value.strftime("%Y-%m-%d %H:%M") if hasattr(value, "strftime") else str(value)
    )
    return f"{label} UTC" if getattr(value, "tzinfo", None) else label


def _tokens(tokens: Optional[int]) -> str:
    """A token count written as a grouped number, so it reads as a size, not a code."""
    return f"{tokens:,}" if tokens else ""


def _truncation_hint(meta: Dict[str, Any]) -> str:
    """What to raise, and to how much, when lines were actually left out.

    The old hint listed every knob the product has and left the reader to guess which
    one bound this run and what number to move it to, which read as a diagnosis nobody
    had made. The budget and the ceiling are both in the metadata, so the card names
    the one that stopped this prompt and the target that would have let every error
    line through: the line ceiling when it bound, and the window - with a token target
    estimated from the real characters of the full error set - when it did. The window
    sentence names both knobs that move it, the host's own context length and this
    process's override, because the reader holding the model is not always the one
    reading this process's env. Mock mode
    has no window, so nothing bound and nothing is said. The sentence wears the same
    amber as the loss flags it explains, so the advice and the loss read as one
    warning cluster instead of a neutral footnote under an amber stat.
    """
    sent = meta.get("context_lines_sent")
    analyzed = meta.get("error_logs_analyzed") or 0
    tokens = meta.get("context_window_tokens")
    if sent is None or sent >= analyzed or not tokens:
        return ""

    budget = meta.get("context_budget_lines")
    ceiling = meta.get("context_line_ceiling")
    if budget is not None and ceiling is not None and budget >= ceiling:
        # The line ceiling stopped the prompt while the window still held room, so
        # raising the window would change nothing and the hint must not say so.
        return (
            f'<p class="text-xs {AMBER_FLAG_CLASSES}">The '
            f'<span class="font-mono">{_esc(ceiling)}</span>-line ceiling stopped the '
            f"prompt at {_esc(sent)} lines with the window still holding room; raise "
            f'<span class="font-mono">TRIAGE_MAX_CONTEXT_LINES</span> to '
            f"{_esc(analyzed)} and every error line fits.</p>"
        )

    full = meta.get("full_context_tokens_estimate")
    target = f" to at least {_esc(_tokens(full))}" if full else ""

    if meta.get("context_window_source") == SOURCE_HOST_ALLOCATION:
        # The window is a fact the host reported, so the knob that moves it lives on
        # the host: num_ctx on Ollama, or the environment the host reads where that
        # is the configured knob. Naming this process's override would send the
        # reader to a number the host never sees.
        return (
            f'<p class="text-xs {AMBER_FLAG_CLASSES}">The {_esc(_tokens(tokens))}-token '
            f"window the host reports stopped the prompt at {_esc(sent)} lines; give the "
            "model more room — raise its context length on the host (num_ctx on Ollama, "
            'or <span class="font-mono">OLLAMA_CONTEXT_LENGTH</span> where that is the '
            f"host’s knob){target} and every error line fits.</p>"
        )

    # An override and an assumed default are both numbers this process was told or
    # chose, so the setting that changes them lives here; the host's own window is
    # named too, because a reader whose model is configured on the host is the one
    # most likely to find the right knob there.
    return (
        f'<p class="text-xs {AMBER_FLAG_CLASSES}">The {_esc(_tokens(tokens))}-token '
        f"window stopped the prompt at {_esc(sent)} lines; give the model more room — "
        "raise its context length on the host (num_ctx on Ollama) or set "
        '<span class="font-mono">TRIAGE_MODEL_CONTEXT_TOKENS</span>'
        f"{target}, and every error line fits.</p>"
    )


def _read_stat(label: str, value: Any, amber: bool = False) -> str:
    """One label/value pair in the read card.

    The label takes the inset's meta voice and the value mono, so a number reads
    as a measurement rather than prose; amber marks a stat that says lines were
    lost, which is a warning and not a metric.
    """
    if amber:
        return (
            f'<span class="text-xs {AMBER_FLAG_CLASSES}">{_esc(label)}: '
            f'<span class="font-mono">{_esc(value)}</span></span>'
        )
    return (
        f'<span class="text-xs {INSET_META_CLASSES}">{_esc(label)}: '
        f'<span class="font-mono {TEXT_BODY_CLASSES}">{_esc(value)}</span></span>'
    )


def _render_read_card(meta: Dict[str, Any]) -> str:
    """What stage 1 read, what reached the model, and what the request was sized
    against, as a small card.

    Each fact gets its own label and value instead of one run-on mono sentence:
    the sent count appears only when the window actually dropped error lines, the
    widen-the-room hint follows a real truncation rather than every run, and mock
    mode says plainly that no model answered instead of describing a window the
    endpoint never had.
    """
    analyzed = meta.get("error_logs_analyzed") or 0
    sent = meta.get("context_lines_sent")
    dropped = max(analyzed - sent, 0) if sent is not None else 0

    # The ceiling flag rides on the card as a data attribute rather than as a
    # sentence: it is a state the dashboard's own script acts on, not a fact a
    # reader of the report needs. It is true only when the line ceiling was the
    # constraint that stopped the stream — lines were left behind AND everything
    # sent reached the ceiling — so a stream the model's own window clipped never
    # raises it, because raising the ceiling would not have read more lines.
    beyond = meta.get("error_lines_beyond_context") or 0
    ceiling_used = meta.get("context_line_ceiling")
    clipped_by_ceiling = (
        sent is not None
        and ceiling_used is not None
        and beyond > 0
        and sent == ceiling_used
    )

    stats = [
        _read_stat("Lines read", meta.get("total_logs_ingested")),
        _read_stat("Error lines detected", analyzed),
    ]
    if sent is not None and dropped:
        stats.append(_read_stat("Sent to model", f"{sent} of {analyzed}", amber=True))

    source = meta.get("context_window_source")
    tokens = meta.get("context_window_tokens")
    if source == SOURCE_NOT_APPLICABLE or not tokens:
        sizing = (
            f'<p class="text-xs {TEXT_BODY_CLASSES}">'
            "Mock-derived report - no model used.</p>"
        )
        hint = ""
    else:
        allocation = _tokens(tokens)
        if source == SOURCE_OVERRIDE:
            allocation += " (override)"
        elif source == SOURCE_ASSUMED_DEFAULT:
            allocation += " (assumed - host reported none)"
        sizing = _read_stat("Model’s token allocation", allocation)
        estimate = meta.get("prompt_tokens_estimate")
        if estimate:
            sizing += _read_stat("Estimated prompt", f"{_tokens(estimate)} tokens")
        hint = _truncation_hint(meta)

    extras = []
    summary_passes = meta.get("chunks_reviewed") or 0
    failed = meta.get("summary_passes_failed") or 0
    unread = meta.get("lines_unread") or 0
    unparseable = meta.get("unparseable_lines") or 0
    if summary_passes:
        extras.append(_read_stat("Summary passes reviewed", summary_passes))
    if failed:
        extras.append(_read_stat("Summary passes unread", failed, amber=True))
    if unread:
        extras.append(_read_stat("Lines left unread", unread, amber=True))
    if unparseable:
        extras.append(_read_stat("Unparseable lines", unparseable))

    rows = [
        f'<div class="flex flex-wrap gap-x-4 gap-y-1">{"".join(stats)}</div>',
        f'<div class="flex flex-wrap gap-x-4 gap-y-1">{sizing}</div>',
    ]
    if extras:
        rows.append(
            f'<div class="flex flex-wrap gap-x-4 gap-y-1">{"".join(extras)}</div>'
        )
    if hint:
        rows.append(hint)
    clipped_attr = ' data-ceiling-clipped="true"' if clipped_by_ceiling else ""
    return (
        f'<div class="rounded-lg px-3 py-2 space-y-1.5 {GLASS_INSET_CLASSES}"'
        f"{clipped_attr}>"
        f'<h4 class="text-xs {TEXT_EYEBROW_CLASSES}">Pipeline reads</h4>'
        + "".join(rows)
        + "</div>"
    )


def render_storage_status_html(payload: Dict[str, Any]) -> str:
    """The stored-report notice: a count chip plus the newest reports beside it.

    The root keeps ``id="storage-status"`` so the dashboard can refresh this fragment
    after an analysis swaps a new report in. It is an inset block
    (``GLASS_INSET_CLASSES``), not a glass panel: it is standing inside the glass output
    column, and repeating that fill would stack two layers into a box lighter than the
    column itself. The recent list scrolls in place at about ten rows, so a busy database
    cannot push the report area down. Its small meta lines take ``INSET_META_CLASSES``,
    one step darker than the page's meta voice, because the inset is the deeper surface
    in light mode.
    """
    if not payload["enabled"]:
        reason = _esc(
            payload["storage"].get("reason") or "report storage is unavailable"
        )
        # The reason is a sentence, so it takes the page's body voice. Mono is reserved
        # for metrics, timestamps and ids, and a sentence set in mono reads as a value
        # someone should copy rather than as a state to notice.
        return (
            '<div id="storage-status" class="rounded-lg px-3 py-2 mb-4 flex '
            "items-center justify-between gap-3 "
            f"{AMBER_NOTE_CLASSES}>"
            f'<span class="text-xs uppercase tracking-wider {AMBER_LABEL_CLASSES}">'
            "No report history</span>"
            f'<span class="text-xs {AMBER_TEXT_CLASSES} break-all">'
            f"Not stored: {reason}</span></div>"
        )

    degraded = int(payload["degraded"])
    degraded_note = (
        f'<span class="{AMBER_FLAG_CLASSES}">{degraded} degraded</span>'
        if degraded
        else f'<span class="{INSET_META_CLASSES}">none degraded</span>'
    )

    rows: List[str] = []
    for entry in payload["reports"]:
        severity = _esc(str(entry.get("severity", "LOW")).upper())
        chip_class = SEVERITY_CHIP_CLASSES.get(
            severity, "text-slate-400 border-slate-700 bg-slate-900"
        )
        # The backend tag sits beside the severity chip so a mock report is told
        # apart at a glance instead of by a mono whisper on the right; the model
        # name lives in the tag when the row carries one, so neither fact is
        # repeated twice on the same line.
        mode = entry.get("analysis_mode")
        model = entry.get("model")
        tag = ""
        if mode or model:
            tag_classes = BADGE_CLASSES if model else MODE_TAG_CLASSES
            tag = (
                '<span class="px-1.5 py-0.5 rounded text-[10px] font-medium '
                f'shrink-0 {tag_classes}">{_esc(model or str(mode).upper())}'
                "</span>"
            )
        origin_parts = []
        if entry.get("degraded"):
            origin_parts.append(f'<span class="{AMBER_FLAG_CLASSES}">degraded</span>')
        if not mode and not model:
            origin_parts.append("unknown backend")
        origin_parts.append(_stamp(entry.get("created_at")))
        origin = " &middot; ".join(origin_parts)

        rows.append(
            '<div class="flex items-center justify-between gap-3 py-1 text-xs">'
            '<span class="flex items-center gap-2 min-w-0">'
            f'<span class="px-1.5 py-0.5 rounded border text-[10px] font-medium '
            f'{chip_class} shrink-0">{severity}</span>'
            + tag
            + f'<a class="{LINK_CLASSES} truncate" target="_blank" '
            f'href="/api/v1/reports/{_esc(entry.get("id", ""))}">'
            f'{_esc(entry.get("title", "Untitled report"))}</a></span>'
            f'<span class="font-mono text-[10px] {INSET_META_CLASSES} shrink-0">'
            f"{origin}</span></div>"
        )

    body = "".join(rows) or (
        f'<p class="text-xs {INSET_META_CLASSES}">Nothing stored yet. An analysis writes '
        "a row while storage is enabled.</p>"
    )

    return (
        f'<div id="storage-status" class="rounded-lg px-3 py-2 mb-4 {GLASS_INSET_CLASSES}">'
        '<div class="flex items-center justify-between gap-3 mb-2 pb-2 '
        f'border-b {GLASS_RULE_CLASSES}">'
        f'<span class="text-xs uppercase tracking-wider {TEXT_EYEBROW_CLASSES}">'
        "Stored reports</span>"
        f'<span class="flex items-center gap-2 text-xs {TEXT_BODY_CLASSES}">'
        f'<span>{int(payload["total"])} stored '
        f"&middot; {degraded_note} &middot; "
        f'<a class="{LINK_CLASSES} underline decoration-slate-400'
        ' dark:decoration-slate-600" target="_blank" '
        'href="/api/v1/reports">all</a></span>'
        # The quick-clear. Restyled to rose on hover so a destructive action is not
        # mistaken for a sort or a filter; the two-click confirm in index.html is the
        # real guard, this is only the invitation.
        '<button type="button" id="clear-stored" '
        'class="rounded border border-slate-300 px-2 py-0.5 text-xs '
        f"{INSET_META_CLASSES} transition-colors hover:border-rose-400 "
        "hover:text-rose-500 dark:border-slate-600 "
        'dark:hover:border-rose-500 dark:hover:text-rose-300">Clear stored</button>'
        "</span></div>"
        f'<div class="{STORAGE_LIST_CLASSES}">{body}</div></div>'
    )


def render_triage_html(report: Union[Dict[str, Any], IncidentReport]) -> str:
    # Metrics ride alongside the report in the results dict; keep them before unwrapping.
    meta = report.get("metadata", {}) if isinstance(report, dict) else {}

    # 1. Unwrap nested incident_report dictionary if present
    if isinstance(report, dict) and "incident_report" in report:
        report = report["incident_report"]

    # 2. Helper to safely look up values across dicts and Pydantic objects
    def get_val(obj: Any, key: str, default: Any = None) -> Any:
        if obj is None:
            return default
        if isinstance(obj, dict):
            val = obj.get(key)
        else:
            val = getattr(obj, key, None)
        return val if val is not None else default

    incident_id = _esc(get_val(report, "incident_id", "INC-Default-ID"))
    title = _esc(get_val(report, "title", "Title"))

    # Extract enum string value if severity is an Enum
    raw_sev = get_val(report, "severity", "LOW")
    severity = _esc(str(getattr(raw_sev, "value", raw_sev)).upper())

    summary = _esc(get_val(report, "summary", "No summary provided."))
    affected_services: List[str] = get_val(report, "affected_services", [])
    anomalies: List[Any] = get_val(report, "anomalies", [])
    actions: List[str] = get_val(report, "recommended_actions", [])
    requires_escalation = get_val(report, "requires_escalation", True)

    sev_class = SEVERITY_CHIP_CLASSES.get(
        severity, "text-slate-400 border-slate-700 bg-slate-900"
    )

    services_badges = (
        "".join(
            f'<span class="inline-block px-2 py-0.5 text-xs font-mono rounded '
            f'{BADGE_CLASSES} mr-1 mb-1">{_esc(svc)}</span>'
            for svc in affected_services
        )
        or f'<span class="text-xs {TEXT_META_CLASSES}">None</span>'
    )

    actions_html = (
        "".join(f"<li class='mt-1'>{_esc(act)}</li>" for act in actions)
        or "<li>No immediate actions listed.</li>"
    )

    # Render detected anomalies
    anomalies_list = []
    for a in anomalies:
        if isinstance(a, dict):
            svc = a.get("service_name", "unknown")
            code = a.get("error_code", "")
            msg = a.get("message", a.get("raw_log_line", ""))
            ts = a.get("timestamp", "")
        else:
            svc = getattr(a, "service_name", "unknown")
            code = getattr(a, "error_code", "")
            msg = getattr(a, "message", getattr(a, "raw_log_line", ""))
            ts = getattr(a, "timestamp", "")

        anomalies_list.append(f"""
            <div class="p-2 rounded {GLASS_ROW_CLASSES} border {GLASS_RULE_CLASSES} space-y-1">
                <div class="flex items-center justify-between text-xs font-mono {TEXT_LABEL_CLASSES}">
                    <span class="text-rose-600 dark:text-rose-400 font-semibold">[{_esc(svc)}]{f' Error {_esc(code)}' if code else ''}</span>
                    <span class="text-[10px] {TEXT_META_CLASSES}">{_esc(ts)}</span>
                </div>
                <p class="text-xs {TEXT_BODY_CLASSES} font-mono break-all">{_esc(msg)}</p>
            </div>
            """)

    anomalies_html = (
        "".join(anomalies_list)
        or f'<p class="text-xs {TEXT_META_CLASSES} italic">No specific anomalies flagged.</p>'
    )

    escalation_badge = (
        f'<span class="px-2 py-0.5 text-xs font-medium rounded {ESCALATION_CLASSES}">'
        "Escalation Required</span>"
        if requires_escalation
        else f'<span class="px-2 py-0.5 text-xs font-medium rounded '
        f'{NEUTRAL_PILL_CLASSES}">Standard Handling</span>'
    )

    degraded_note = ""
    # The reason lives in metadata.degraded; the report dict never carries it, so reading
    # only report["degraded_reason"] would leave a degraded analysis looking like a result.
    degraded_reason = get_val(report, "degraded_reason") or meta.get("degraded")
    if degraded_reason:
        # The one-line cause leads and the raw provider error hides in a details
        # block: a reader learns what to fix first and can still reach the dump.
        lead = meta.get("degraded_message") or degraded_reason
        if not lead.endswith((".", "!")):
            lead = f"{lead}."
        detail = ""
        if meta.get("degraded_message") and degraded_reason != lead:
            detail = (
                ' <details class="inline"><summary class="cursor-pointer underline">'
                "Provider error detail</summary> "
                f"{_esc(degraded_reason)}</details>"
            )
        degraded_note = (
            f'<p class="text-xs {AMBER_FLAG_CLASSES} mt-2">Degraded analysis: '
            f"{_esc(lead)} Treat the actions above as heuristic, not LLM-derived."
            f"{detail}</p>"
        )

    # One provenance line: which backend produced this, and whether it was saved. A
    # report that was *not* saved has to say why, so a reader never has to guess whether
    # storage is off, unreachable, or simply not part of this build.
    provenance_note = ""
    analysis_mode = meta.get("analysis_mode")
    provenance = ""
    if analysis_mode:
        model_suffix = f" · {_esc(meta['model'])}" if meta.get("model") else ""
        provenance = f"Analysis: {_esc(analysis_mode)}{model_suffix}"

    # Rows the pipeline wrote itself because the model answered without listing any
    # failure. They are the filtered log lines, so the report says who produced them.
    if meta.get("anomaly_source") == "pipeline":
        provenance += (
            f' · <span class="{AMBER_FLAG_CLASSES}">'
            f"{_esc(meta.get('anomalies_backfilled', 0))} anomaly rows came from the log "
            "lines, not the model</span>"
        )

    storage = meta.get("storage")
    if storage:
        if storage.get("stored"):
            report_id = _esc(storage.get("report_id"))
            provenance += (
                f' · Stored <a class="{LINK_CLASSES} underline decoration-slate-400'
                f" dark:decoration-slate-600"
                f' href="/api/v1/reports/{report_id}" target="_blank">{report_id}</a>'
            )
        else:
            reason = (
                storage.get("error")
                or storage.get("reason")
                or storage_state().get("reason", "report storage is unavailable")
            )
            provenance += f' · <span class="{AMBER_FLAG_CLASSES}">Not stored: {_esc(reason)}</span>'

    if provenance:
        provenance_note = (
            f'<p class="text-[10px] {TEXT_META_CLASSES} font-mono mt-1">'
            f"{provenance}</p>"
        )

    # The summary paragraph carries the answering endpoint's own sentences. The
    # reduction passes' summaries and the leftover digest ride in metadata and
    # render as their own inset block under the summary, so the stream's whole
    # account stays visible without turning the summary into a wall of cluster
    # lines.
    reduction_note = ""
    chunk_summaries = meta.get("chunk_summaries") or []
    leftover_digest = meta.get("leftover_digest") or ""
    if chunk_summaries or leftover_digest:
        parts = []
        if chunk_summaries:
            passes = "".join(
                f'<p class="text-xs {TEXT_BODY_CLASSES} mt-1">{_esc(s)}</p>'
                for s in chunk_summaries
            )
            parts.append(
                f'<div><span class="{TEXT_EYEBROW_CLASSES}">What the summary passes '
                f"said:</span>{passes}</div>"
            )
        if leftover_digest:
            digest_lines = "".join(
                f'<p class="text-[10px] {TEXT_META_CLASSES} font-mono break-all">'
                f"{_esc(line)}</p>"
                for line in leftover_digest.splitlines()
            )
            parts.append(
                f'<div><span class="{TEXT_EYEBROW_CLASSES}">Leftover digest:</span>'
                f"{digest_lines}</div>"
            )
        reduction_note = (
            f'<div class="rounded-lg px-3 py-2 space-y-2 {GLASS_INSET_CLASSES}">'
            + "".join(parts)
            + "</div>"
        )

    # What stage 1 read, how much of it reached the model, and what the request was
    # sized against, as a card: the largest chip is cut to whatever fits the context
    # the answering endpoint holds, so a report over that stream states which lines
    # it read, how many were left out, and whether the limit it used was a fact from
    # the host or an assumption this process had to make.
    read_note = ""
    if meta.get("total_logs_ingested") is not None:
        read_note = _render_read_card(meta)

    return f"""
    <div class="p-6 rounded-xl space-y-4 {GLASS_PANEL_CLASSES}">
        <div class="flex items-center justify-between border-b {GLASS_RULE_CLASSES} pb-3">
            <div class="flex items-center space-x-3">
                <span class="px-3 py-1 text-xs font-semibold rounded-full border {sev_class}">
                    {severity}
                </span>
                <h3 class="text-base {TEXT_TITLE_CLASSES}">{title}</h3>
            </div>
            <span class="text-xs font-mono {TEXT_META_CLASSES}">{incident_id}</span>
        </div>

        <p class="text-sm leading-relaxed {TEXT_BODY_CLASSES}">{summary}</p>
        {degraded_note}
        {provenance_note}
        {reduction_note}

        <div class="grid grid-cols-2 gap-4 text-xs py-2 border-y {GLASS_RULE_CLASSES}">
            <div>
                <span class="{TEXT_EYEBROW_CLASSES} block mb-1">Affected Services:</span>
                <div>{services_badges}</div>
            </div>
            <div>
                <span class="{TEXT_EYEBROW_CLASSES} block mb-1">Status:</span>
                <div>{escalation_badge}</div>
            </div>
        </div>

        <div class="space-y-2">
            <h4 class="text-xs {TEXT_EYEBROW_CLASSES}">Detected Anomalies:</h4>
            <div class="space-y-2">
                {anomalies_html}
            </div>
        </div>

        <div class="space-y-1 pt-2 border-t {GLASS_RULE_CLASSES}">
            <h4 class="text-xs {TEXT_EYEBROW_CLASSES}">Recommended Actions:</h4>
            <ul class="text-xs {TEXT_BODY_CLASSES} list-disc list-inside space-y-1">
                {actions_html}
            </ul>
        </div>

        {read_note}
    </div>
    """
