"""Shared fixtures for the served-page tests.

Both served pages render the same facts, so the extraction helpers that pin their
markup are shared too: two copies of a helper would drift out of step with the page
they are meant to check.
"""

import re

import pytest

from src.config import settings
from src.db import Base, get_engine, reset_engine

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
