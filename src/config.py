from pathlib import Path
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
    VERSION: str = "1.4.0"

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

    # An inbound event body larger than this is refused before parsing. GitHub
    # issue bodies are capped far below this, so a large POST is a mistake or an
    # attack, not telemetry.
    WEBHOOK_MAX_BODY_BYTES: int = 32_000

    # How many delivery ids are remembered for reduplicate suppression. Bounded so a
    # long-lived server does not grow without limit; the oldest entry is dropped first.
    WEBHOOK_DELIVERY_MEMORY: int = 200

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
