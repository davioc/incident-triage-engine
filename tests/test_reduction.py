"""Tests for reduction passes: clustering leftover error lines and pass accounting."""

from unittest.mock import MagicMock

from src.context_budget import ContextWindow, SOURCE_NOT_APPLICABLE
from src.engine import IncidentTriageEngine
from src.reduction import (
    DIGEST_MAX_CLUSTERS,
    SUMMARY_CHUNK_LIMIT,
    build_digest,
    chunk_remaining_lines,
    cluster_error_lines,
    signature_of,
    time_bucket,
)
from src.schema import IncidentReport, SeverityLevel


def _entry(timestamp: str, message: str) -> dict:
    """A parsed-shaped entry the reduction functions read."""
    return {"timestamp": timestamp, "message": message}


def test_signature_strips_parameter_tokens():
    """Parameter tokens describe a request, so they are stripped from the shape."""
    sig = signature_of("pgbouncer server pool exhausted max_pool_size=20 pool=auth")
    assert "=" not in sig.split()


def test_signature_replaces_numbers_with_n():
    """Repeated digits collapse to N so bursts of one failure share a signature."""
    sig = signature_of("latency 900ms retry attempt 2")
    assert "N" in sig and "900" not in sig and "2" not in sig


def test_time_bucket_rounds_to_the_minute():
    """Space-separated timestamps round to the minute so a burst clusters together."""
    bucket = time_bucket("2026-11-28 09:12:01.500")
    assert bucket == "2026-11-28 09:12"


def test_time_bucket_buckets_an_iso_timestamp_to_the_minute():
    """An ISO-8601 stamp rounds to the minute like the space-separated shape, so a
    burst of one failure clusters instead of reading as one line per entry."""
    assert time_bucket("2026-11-28T09:12:00.001Z") == "2026-11-28 09:12"
    assert time_bucket("2026-11-28T09:12:59.999Z") == "2026-11-28 09:12"


def test_time_bucket_keeps_an_unreadable_stamp_as_it_is():
    """A stamp with no recognisable shape is kept whole rather than bucketed."""
    assert time_bucket("not a stamp") == "not a stamp"


def test_iso_stamped_repeats_collapse_into_one_cluster():
    """The shape a real stream carries: ISO stamps, one repeated failure, one cluster."""
    entries = [
        _entry("2026-11-28T09:12:%02d.959Z" % i, "redis cluster unreachable")
        for i in range(12)
    ]
    clusters = cluster_error_lines(entries)
    assert len(clusters) == 1
    assert clusters[0]["count"] == 12
    # The digest carries that cluster as one line, not one per entry.
    assert build_digest(clusters).count("\n") == 0


def test_clusters_group_by_signature_service_and_bucket():
    """Entries sharing shape, service and minute collapse into one cluster."""
    entries = [
        _entry("2026-11-28 09:12:00", "pool exhausted pool=auth"),
        _entry("2026-11-28 09:12:40", "pool exhausted pool=checkout"),
    ]
    clusters = cluster_error_lines(entries)
    assert len(clusters) == 1
    assert clusters[0]["count"] == 2
    assert clusters[0]["bucket"] == "2026-11-28 09:12"


def test_clusters_are_capped_at_the_digest_limit():
    """A larger stream still bounds the digest within what summary passes hold."""
    entries = [
        _entry(f"2026-11-28 09:{i}", "distinct failure shape %d" % i)
        for i in range(DIGEST_MAX_CLUSTERS + 5)
    ]
    clusters = cluster_error_lines(entries)
    assert len(clusters) == DIGEST_MAX_CLUSTERS


def test_digest_carries_one_line_per_cluster():
    """Each failure shape reads as one line naming service, count and bucket."""
    entries = [
        _entry("2026-11-28 09:12:00", "pool exhausted"),
        _entry("2026-11-28 09:12:40", "pool exhausted"),
    ]
    digest = build_digest(cluster_error_lines(entries))
    assert "checkout-service" not in digest  # unattributed, no component named
    assert "pool exhausted" in digest


def test_empty_clusters_build_an_empty_digest():
    """No clusters leave the digest empty rather than inventing a line."""
    assert build_digest([]) == ""


def test_chunks_split_leftover_within_the_budget():
    """Leftover lines are chunked by budget so each summary pass is bounded."""
    entries = [_entry(f"2026-11-28 09:0{i}", "failure %d" % i) for i in range(7)]
    chunks = chunk_remaining_lines(entries, budget=3)
    assert len(chunks) == 3
    assert len(chunks[0]) == 3 and len(chunks[-1]) == 1


def test_chunks_are_capped_at_the_summary_pass_limit():
    """A burst larger than the cap still bounds the pass count."""
    # Budget small enough that more groups exist than the cap allows.
    entries = [_entry(f"2026-11-28 09:{i}", "shape %d" % i) for i in range(30)]
    chunks = chunk_remaining_lines(entries, budget=2)
    assert len(chunks) == SUMMARY_CHUNK_LIMIT


def _report() -> IncidentReport:
    """A valid report shape the engine folds summaries and backfills rows from."""
    return IncidentReport(
        incident_id="INC-2026-110",
        title="Pool exhaustion across the checkout stack",
        severity=SeverityLevel.HIGH,
        summary="Connection pool exhaustion.",
        affected_services=["checkout-service"],
        anomalies=[],
        recommended_actions=["Raise the pgbouncer pool limit"],
        requires_escalation=True,
    )


def _small_analyzer(tokens: int) -> MagicMock:
    """An analyzer that answers with a small window, so leftover lines exist."""
    analyzer = MagicMock()
    analyzer.mode = "mock"
    analyzer.model = "offline-heuristic"
    analyzer.degraded_reason = None
    analyzer.context_window.return_value = ContextWindow(
        tokens, SOURCE_NOT_APPLICABLE, "a small window chosen for the test"
    )
    analyzer.prompt_overhead_tokens.return_value = 0
    analyzer.analyze_logs.return_value = _report()
    return analyzer


def test_reduction_accounts_for_every_error_line():
    """A stream over the budget still accounts for every error line, read directly
    or summarized: the totals add up and no line is dropped silently."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(8)
    )
    analyzer = _small_analyzer(tokens=40)
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]

    assert meta["error_logs_analyzed"] == 8
    # The window's small allowance means some lines were left to the reduction.
    assert meta["context_lines_sent"] < 8
    assert meta["lines_reviewed_total"] == (
        meta["context_lines_sent"] + meta["lines_summarized"]
    )
    assert meta["chunks_reviewed"] >= 1
    # Every error line is accounted: read directly, summarized, or unread.
    assert (
        meta["lines_summarized"] + meta["lines_unread"] + meta["context_lines_sent"]
    ) == meta["error_logs_analyzed"]


def test_a_raised_summary_pass_is_reported_as_unread():
    """A summary pass that raises is counted as failed and its lines unread, not
    folded into a confident report."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(8)
    )
    analyzer = _small_analyzer(tokens=40)
    calls = {"n": 0}

    def side_effect(text, **kwargs):
        # The first pass reads the context; every later summary pass raises.
        calls["n"] += 1
        if calls["n"] == 1:
            return _report()
        raise ValueError("summary pass raised")

    analyzer.analyze_logs.side_effect = side_effect
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]

    assert meta["summary_passes_failed"] >= 1
    # The failed pass's lines count as unread rather than summarized.
    assert meta["lines_unread"] >= (
        meta["error_logs_analyzed"]
        - (meta["context_lines_sent"] + meta["lines_summarized"])
    )


def test_a_degraded_summary_pass_is_reported_as_unread():
    """A pass that degrades after the first is counted failed and unread."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(8)
    )
    analyzer = _small_analyzer(tokens=40)
    calls = {"n": 0}

    def side_effect(text, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            analyzer.degraded_reason = None
            return _report()
        # The endpoint degrades on later passes: the reason changes, so the pass
        # is recorded as failed and its lines unread.
        analyzer.degraded_reason = "the endpoint degraded"
        return _report()

    analyzer.analyze_logs.side_effect = side_effect
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]

    assert meta["summary_passes_failed"] >= 1
    assert meta["lines_unread"] > 0


def test_iso_leftovers_digest_stays_compact():
    """An ISO-stamped stream over the budget digests to failure shapes, not to one
    line per leftover entry: the digest the report carries stays short."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(8)
    )
    analyzer = _small_analyzer(tokens=40)
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    digest = result["metadata"]["leftover_digest"]
    # One cluster for the repeated shape: a single digest line, not eight.
    assert digest.count("\n") <= 1


def test_leftover_beyond_the_chunk_cap_counts_as_unread():
    """Lines past the chunk cap are counted unread rather than dropped silently."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(40)
    )
    # A tiny window leaves a large leftover; the cap bounds what chunks read, and
    # the rest is counted as unread.
    analyzer = _small_analyzer(tokens=8)
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]

    assert meta["error_logs_analyzed"] == 40
    assert meta["lines_unread"] > meta["context_lines_sent"]


def test_provenance_says_summary_when_passes_run():
    """The report names whether its rows came from lines read directly or summary
    coverage, so a reader can tell which rows were summarized. The passes' own
    summaries and the leftover digest ride in metadata, and the summary stays the
    answering endpoint's own sentences instead of a folded wall of cluster lines."""
    raw = "\n".join(
        "2026-11-28T09:12:%02d.000Z [ERROR] status=503 latency=900ms "
        'msg="pgbouncer server pool exhausted"' % i
        for i in range(8)
    )
    analyzer = _small_analyzer(tokens=40)
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]
    summary = result["incident_report"]["summary"]

    assert meta["anomaly_provenance"] == "summary"
    # The passes and the digest are carried apart from the summary, not folded in.
    assert meta["chunk_summaries"]
    assert meta["leftover_digest"]
    assert "Summary passes reviewed" not in summary
    assert "Leftover digest" not in summary
    assert summary == _report().summary


def test_provenance_says_direct_when_nothing_folded():
    """A clean stream reads directly: no summaries, so provenance says direct."""
    raw = (
        "2026-11-28T09:12:00.000Z [INFO] status=200 latency=20ms "
        'msg="GET /health operational"'
    )
    analyzer = _small_analyzer(tokens=40)
    engine = IncidentTriageEngine(analyzer=analyzer, max_context_lines=50)

    result = engine.process_raw_logs(raw)
    meta = result["metadata"]

    assert meta["anomaly_provenance"] == "direct"
    assert meta["lines_summarized"] == 0
