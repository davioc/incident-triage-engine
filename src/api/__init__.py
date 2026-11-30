"""
API package: exposes the FastAPI application that mounts the shared /api/v1 router.
This used to be a Flask stub, which shadowed src/api.py and made the FastAPI tests
run against the wrong app. Flask is not used anywhere in this project.
"""

from fastapi import FastAPI

from src.api.routes import engine, router
from src.api.webhooks import router as webhook_router
from src.config import settings
from src.telemetry import attach_request_logging, configure_logging

app = FastAPI(
    title="Incident Triage Engine API",
    description=(
        "Automated log parser, context compressor, runbook retrieval and LLM "
        "root-cause triage engine."
    ),
    version=settings.VERSION,
)

app.include_router(router)
# Week 8 ingestion: GitHub and Linear events enter this pipeline through a router.
app.include_router(webhook_router)
# The API app is served on its own by tests and by anything that imports this module
# instead of src.main, so it traces requests the same way the dashboard app does.
configure_logging(settings.LOG_FORMAT, settings.LOG_LEVEL)
attach_request_logging(app)

__all__ = ["app", "engine", "router", "webhook_router"]
