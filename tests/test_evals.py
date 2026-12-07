"""Offline tests for the evaluation harness (evals/run_evals.py).

The retrieval and fidelity suites touch the live ChromaDB index and the
embedding model, so these tests cover the pure parts: the expectation table's
coverage of the corpus, the row scoring against a fake store, the engine's
error filter and candidate-line layout, and the fidelity invariants against
the mock analyzer, which needs no model call.
"""

import evals.run_evals as harness
from src.config import settings
from src.llm_client import StructuredLogAnalyzer
from src.provider_samples import PROVIDER_SHAPES, build_provider_sample
from src.schema import SeverityLevel


class FakeStore:
    """A store that answers every query with one canned runbook."""

    def __init__(self, answer: str):
        self.answer = answer

    def query_runbooks(self, query_text: str, n_results: int = 1) -> list:
        return [
            {
                "content": "body",
                "metadata": {"source": f"{self.answer}.md"},
                "distance": 0.1,
            }
        ]


def test_trigger_queries_cover_every_runbook():
    stems = {path.stem for path in settings.RUNBOOKS_DIR.glob("*.md")}
    assert stems == set(harness.TRIGGER_QUERIES)


def test_retrieval_rows_mark_hits_and_misses():
    queries = {"db_connection_timeout": "pool exhausted"}
    hits = harness.retrieval_rows(
        FakeStore("db_connection_timeout"),
        queries,
        {"db_connection_timeout": "db_connection_timeout"},
        "trigger",
    )
    misses = harness.retrieval_rows(
        FakeStore("rate_limiter_triggered"),
        queries,
        {"db_connection_timeout": "db_connection_timeout"},
        "trigger",
    )
    assert hits[0]["hit"] is True
    assert misses[0]["hit"] is False
    assert misses[0]["want"] == "db_connection_timeout"


def test_observational_rows_never_hit_or_miss():
    rows = harness.retrieval_rows(
        FakeStore("anything"), {"nginx": "GET /checkout 503"}, {"nginx": None}, "shape"
    )
    assert rows[0]["hit"] is None
    assert rows[0]["top1"] == "anything"


def test_empty_store_reports_no_top_hit():
    class EmptyStore:
        def query_runbooks(self, query_text: str, n_results: int = 1) -> list:
            return []

    rows = harness.retrieval_rows(
        EmptyStore(), {"nginx": "GET /checkout 503"}, {"nginx": None}, "shape"
    )
    assert rows[0]["top1"] is None


def test_error_entries_only_errors_per_shape():
    for shape in PROVIDER_SHAPES:
        sample = build_provider_sample(shape, seed=harness.SEED)
        entries = harness.error_entries(sample)
        assert entries, f"{shape} sample produced no error entries"
        for entry in entries:
            assert (
                entry["level"] in ("ERROR", "CRITICAL", "FATAL")
                or entry.get("status", 0) >= 400
            )


def test_candidate_lines_carry_the_level_brackets():
    entries = harness.error_entries(
        build_provider_sample("cloudwatch", seed=harness.SEED)
    )
    lines = harness.candidate_lines(entries)
    assert "[ERROR]" in lines


def test_fidelity_invariants_hold_for_every_shape():
    rows = harness.fidelity_rows(StructuredLogAnalyzer(mode="mock"))
    assert [row["shape"] for row in rows] == list(PROVIDER_SHAPES)
    for row in rows:
        assert row["violations"] == [], f"{row['shape']} violated {row['violations']}"
        assert row["severity"] == SeverityLevel.HIGH.value
        assert row["anomalies"] > 0
        assert row["services"]


def test_format_report_renders_both_tables():
    rows = harness.fidelity_rows(StructuredLogAnalyzer(mode="mock"))
    retrieval = harness.retrieval_rows(
        FakeStore("db_connection_timeout"),
        {"db_connection_timeout": "pool exhausted"},
        {"db_connection_timeout": "db_connection_timeout"},
        "trigger",
    )
    report = harness.format_report(retrieval, rows)
    assert "Retrieval" in report
    assert "Fidelity" in report
    assert "hit" in report
    for shape in PROVIDER_SHAPES:
        assert shape in report
