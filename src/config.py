from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict

# Root directory of the repository (2 levels up from src/config.py)
BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    PROJECT_NAME: str = "Incident Triage Engine"
    TRIAGE_MODE: str = "mock"

    # Single source of truth for the version shown by FastAPI, /api/v1/health and
    # the dashboard badge. Bump the minor number for new endpoints or UI
    # capabilities, the patch number for fixes. Screenshots are named after the
    # release they document.
    VERSION: str = "1.12.0"

    # Paths are anchored to the project root and overridable at runtime, so a container
    # can point the index at a mounted volume instead of the image's /app tree.
    # CHROMA_DB_DIR is read when the store is built, not at import time.
    RUNBOOKS_DIR: Path = BASE_DIR / "docs" / "runbooks"
    CHROMA_DB_DIR: Path = BASE_DIR / ".chroma_db"

    # Report storage is opt-in: an empty value means storage is disabled rather than
    # a half-configured database. Compose sets a postgres URL; local runs without a
    # database keep working offline. See docs/adr/0002-database-selection.md.
    DATABASE_URL: str = ""

    # The development server listens on 8001 so a host uvicorn never competes with the
    # Compose stack, which keeps 8000. The container starts uvicorn with its own
    # --port 8000, so this default only applies to local runs.
    TRIAGE_PORT: int = 8001

    # Webhook signing secrets, one per source. An empty value means that source is
    # not configured, so its endpoint answers 503 instead of accepting unsigned
    # events. Secrets are read per request, so a container can add one unrebuilt.
    GITHUB_WEBHOOK_SECRET: str = ""
    LINEAR_WEBHOOK_SECRET: str = ""

    # Outbound postmortem bridge to AfterAction (integration epic, stitch 1). Off by
    # default: ENABLED is the operator's intent, and a missing URL or secret names
    # itself in the reason a 503 carries, mirroring the webhook-secret pattern above.
    # The secret signs each ingest body; AfterAction rejects anything it cannot verify.
    AFTERACTION_ENABLED: bool = False
    AFTERACTION_URL: str = ""
    AFTERACTION_INGEST_SECRET: str = ""

    # How long a push may take. The bridge is an explicit operator call, not a hot
    # path, so a generous window beats a short one that cuts off a slow corpus.
    AFTERACTION_TIMEOUT: float = 10.0

    # Outbound escalation issues to GitHub (integration epic, loop demo, leg 1). Off
    # by default: with both set, a triage run that escalates files an issue in this
    # repo so the ticket-triage-agent's webhook has a real event to pick up. The
    # token is a personal access token with issues write on that repo only.
    GITHUB_ISSUE_REPO: str = ""
    GITHUB_ISSUE_TOKEN: str = ""
    GITHUB_ISSUE_TIMEOUT: float = 10.0

    # An inbound event body larger than this is refused before parsing. GitHub
    # issue bodies are capped far below this, so a large POST is a mistake or an
    # attack, not telemetry.
    WEBHOOK_MAX_BODY_BYTES: int = 32_000

    # How many delivery ids are remembered for reduplicate suppression. Bounded so a
    # long-lived server does not grow without limit; the oldest entry is dropped first.
    WEBHOOK_DELIVERY_MEMORY: int = 200

    # How many stored reports the database keeps, newest first. Each store prunes
    # everything older, so a process that runs for weeks bounds itself; the cap is
    # generous because the postmortem promise in the README is about recency, and
    # an operator who wants an empty store presses Clear stored instead.
    STORED_REPORT_LIMIT: int = 200

    # The pipeline's ceiling on log lines per request. It is a ceiling, not a budget:
    # how many lines actually reach the prompt is worked out from the context the
    # answering endpoint has (see src/context_budget.py) and never exceeds this.
    TRIAGE_MAX_CONTEXT_LINES: int = 50

    # A context window stated by a caller, in tokens. Unset means the engine reads or
    # assumes one instead: the allocation the Ollama host reports for the loaded model,
    # or TRIAGE_ASSUMED_CONTEXT_TOKENS when nothing is known. Setting it is how a
    # deployment says "this endpoint has N tokens" without the engine guessing.
    TRIAGE_MODEL_CONTEXT_TOKENS: Optional[int] = None

    # What an endpoint is assumed to hold when nothing else names a window. 4096 is
    # Ollama's documented default tier below 24 GiB of VRAM, the smallest reasonable
    # answer: sending fewer lines than a window can hold is safe, sending more is not.
    TRIAGE_ASSUMED_CONTEXT_TOKENS: int = 4096

    # Room left for the reply. The report is structured JSON, so log lines are given the
    # window minus this: a prompt that fills the window would crowd the report out.
    TRIAGE_REPLY_TOKEN_RESERVE: int = 1200

    # A pasted or POSTed log stream larger than this is refused with the byte limit
    # named, rather than turned into a prompt bigger than any endpoint can hold. The
    # webhook path sets its own limit from WEBHOOK_MAX_BODY_BYTES.
    TRIAGE_MAX_LOG_BYTES: int = 32_000

    # How long a probe of the answering endpoint may take. The window is read from the
    # host that serves the model, and a host that is not there must not hold up the
    # request that is about to fail anyway.
    TRIAGE_CONTEXT_PROBE_TIMEOUT: float = 3.0

    # How long a single model call may take before the connection is closed. A call
    # that exceeds it raises the SDK's timeout error, which the analyzer's failure
    # policy turns into a degraded heuristic report, so a looping or hung model
    # degrades instead of hanging the run.
    TRIAGE_INFERENCE_TIMEOUT: float = 120.0

    # Per-IP admission cap for the ingest endpoints on a public instance. The demo
    # deployment is open by design (see docs/deploy.md), so this cap is what keeps
    # one browser tab from queueing unlimited background jobs. Thirty runs a minute
    # is generous for a human and cheap for the pipeline.
    TRIAGE_RATE_LIMIT_PER_WINDOW: int = 30
    TRIAGE_RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Engine log lines are JSON objects by default, which is what a container's log
    # viewer filters on. A person watching a terminal can ask for the readable form with
    # TRIAGE_LOG_FORMAT=text; uvicorn keeps its own access lines either way.
    LOG_FORMAT: str = "json"
    LOG_LEVEL: str = "INFO"

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
