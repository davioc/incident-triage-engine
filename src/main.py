"""
Dashboard application: serves src/web/index.html at / and mounts the shared
/api/v1 router (health + triage) from src/api/routes.py.
"""

import sys
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv

# Read .env from root directory and populate os.environ
load_dotenv()

# Ensures the project root is ALWAYS in Python's search path, so the imports below
# resolve whether uvicorn or a plain interpreter starts this module.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import HTMLResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402

# Standard absolute imports using 'src.'
from src.api.routes import page_context  # noqa: E402
from src.api.routes import render_api_reference  # noqa: E402
from src.api.routes import router as api_router  # noqa: E402
from src.api.webhooks import router as webhook_router  # noqa: E402
from src.config import settings  # noqa: E402
from src.telemetry import attach_request_logging, configure_logging  # noqa: E402

# Surface engine/analyzer warnings (unparseable lines, degraded analysis) as one JSON
# object per event, so a container log can be filtered by level, logger and request id.
configure_logging(settings.LOG_FORMAT, settings.LOG_LEVEL)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    # The glass reference page takes `/docs`; the interactive console moves to
    # `/swagger`. Swagger UI renders its own page and offers nowhere to go back, so the
    # pill that used to land there left readers on a page with no way home.
    docs_url="/swagger",
    redoc_url=None,
)

# 1. Register API routes from routes.py (includes /api/v1/health)
app.include_router(api_router)
# 1b. Webhook ingestion routes: the dashboard app answers the same /api/v1
# contract as the API app rather than a subset of it.
app.include_router(webhook_router)

# Every request gets one log line and an echoed request id, whether it succeeded or not.
# Attached here rather than inside the router so a page, a static asset and an API call
# are traced the same way.
attach_request_logging(app)

# 2. Path to the web frontend directory
WEB_DIR = Path(__file__).parent / "web"

# 3. Mount static files directory if there are local CSS/JSS assets
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


# 4. Serve the templates with the facts substituted
# The badge shows Settings.VERSION rather than a copy of it, so a release bump cannot
# leave the dashboard claiming an older version than /swagger reports. The same context
# colors the status dot and fills the health page, so neither page carries a copy of a
# fact the server already knows.
def render(
    page: str, host: str, extra: Optional[Dict[str, str]] = None
) -> HTMLResponse:
    """Serve one template with every placeholder replaced from `page_context`.

    `extra` carries a page's own content -- the reference rows, for instance -- which
    `page_context` does not know about because it describes facts, not markup.
    """
    html = (WEB_DIR / page).read_text(encoding="utf-8")
    context = dict(page_context(host))
    context.update(extra or {})
    for key, value in context.items():
        html = html.replace("{{" + key + "}}", value)
    return HTMLResponse(content=html)


# The OpenAPI schema is fixed once the app is built, so the reference rows are computed
# once rather than re-derived on every request that asks for the page.
_API_ROWS: Optional[str] = None


def api_reference_rows() -> str:
    """Rows for the reference page, built from this application's own schema."""
    global _API_ROWS
    if _API_ROWS is None:
        _API_ROWS = render_api_reference(app.openapi()["paths"])
    return _API_ROWS


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard(request: Request):
    """The dashboard, with the badge and the status dot filled from the facts."""
    return render("index.html", request.headers.get("host", ""))


@app.get("/health", response_class=HTMLResponse)
async def serve_health(request: Request):
    """The health facts rendered as glass, beside the JSON that reports them."""
    return render("health.html", request.headers.get("host", ""))


@app.get("/docs", response_class=HTMLResponse)
async def serve_docs(request: Request):
    """The API contract as glass, with a link to the interactive console."""
    return render(
        "docs.html", request.headers.get("host", ""), {"API_ROWS": api_reference_rows()}
    )


if __name__ == "__main__":
    import uvicorn

    # 8001 by default: the Compose stack owns 8000, and Docker relays loopback there,
    # so a dev server on the same port would answer some requests and the container
    # others. Override with TRIAGE_PORT, or pass --port when starting uvicorn directly.
    uvicorn.run(
        "src.main.app", host="127.0.0.1", port=settings.TRIAGE_PORT, reload=True
    )
