"""Shared fixtures for the served-page tests.

Both served pages render the same facts, so the extraction helpers that pin their
markup are shared too: two copies of a helper would drift out of step with the page
they are meant to check.
"""

import os
import re

import pytest

# The offline suite must not read a developer's `.env`. `src/main.py` calls
# `load_dotenv()` the moment a served-page test imports the app, and that mutates
# `os.environ` partway through collection, so which tests see the ambient values
# depends on import order: with `TRIAGE_MODE=mock` on the machine, the analyzer
# tests take the offline path, and with a webhook secret on the machine the
# "not configured" test fails. Clearing the keys here makes a local run match CI,
# which has no `.env` at all. Tests that need a value set it themselves.
for _key in (
    "TRIAGE_MODE",
    "OPENAI_API_KEY",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
    "GITHUB_WEBHOOK_SECRET",
    "LINEAR_WEBHOOK_SECRET",
    "DATABASE_URL",
):
    os.environ.pop(_key, None)

# The integration-epic legs read their settings from the `.env` file itself
# (Settings has env_file=), which popping os.environ cannot reach. Pinning the
# keys to off here wins over the file (environment beats .env in
# pydantic-settings, and load_dotenv does not override), so a developer's local
# bridge or issue leg can never flip a test's expectation. Tests that need a
# leg on set it themselves via monkeypatch.
for _key, _value in (
    ("AFTERACTION_ENABLED", "false"),
    ("AFTERACTION_URL", ""),
    ("AFTERACTION_INGEST_SECRET", ""),
    ("GITHUB_ISSUE_REPO", ""),
    ("GITHUB_ISSUE_TOKEN", ""),
):
    os.environ[_key] = _value

from src.config import settings  # noqa: E402
from src.db import Base, get_engine, reset_engine  # noqa: E402

MEMORY_URL = "sqlite:///:memory:"


@pytest.fixture()
def configured_storage():
    """Enabled report storage backed by SQLite, restored afterwards."""
    original = settings.DATABASE_URL
    settings.DATABASE_URL = MEMORY_URL
    reset_engine()
    Base.metadata.create_all(get_engine())
    yield MEMORY_URL
    settings.DATABASE_URL = original
    reset_engine()


@pytest.fixture()
def nav_block():
    """The nav cluster as a block, since the pills sit on their own lines inside it."""

    def extract(html: str) -> str:
        lines = html.splitlines()
        start = next(
            i for i, line in enumerate(lines) if 'id="header-nav-cluster"' in line
        )
        end = next(
            i for i, line in enumerate(lines) if i > start and line.strip() == "</nav>"
        )
        return "\n".join(lines[start : end + 1])

    return extract


@pytest.fixture()
def dot_classes():
    """The classes on the status dot alone, so a pill's own classes stay out of a
    comparison between the two pages, and an `aria-current` attribute on the pill does
    not make the dots look different."""

    def extract(html: str) -> str:
        span = next(
            line for line in html.splitlines() if "w-2 h-2 rounded-full" in line
        )
        return re.search(r'rounded-full ([^"]*)"', span).group(1)

    return extract
