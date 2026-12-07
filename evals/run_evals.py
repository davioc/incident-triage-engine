"""Offline evaluation harness for retrieval and report fidelity.

Two suites run without any model call. The retrieval suite asks the vector
store for each runbook's own trigger vocabulary and for every provider shape's
adapted error stream, and scores whether the top hit is the runbook the corpus
should return. The fidelity suite runs the mock analyzer over the engine's
candidate lines for each shape and checks the structural invariants every
report must carry, printing severity, services and anomaly counts as a
baseline a future model swap can compare against.

The harness exits non-zero when a hard expectation misses, so it can gate a
pull request later without touching the live stack. The hard expectations are
the trigger queries (each runbook's own vocabulary must retrieve itself at
rank 1) and the fidelity invariants. The shape rows are an observational
baseline: whole-document embeddings currently rank ``redis_cluster_unreachable``
top-1 for every vocabulary shape, because the network-failure wording in the
streams outvotes the pool-exhaustion lead. That is a recorded finding about
the corpus and the embedding granularity, the thing section chunking would
address, not a gate to ship in red.

Run it from the repository root as ``python -m evals.run_evals`` so the
``src`` package resolves without a path bootstrap.
"""

from pathlib import Path
from typing import Dict, List, Optional

from src.llm_client import StructuredLogAnalyzer
from src.provider_log_shapes import adapt_provider_text
from src.provider_samples import (
    POOL_MESSAGE,
    PROVIDER_SHAPES,
    RATE_LIMIT_MESSAGE,
    build_provider_sample,
)
from src.schema import SeverityLevel

# One seed on purpose: the harness measures the corpus and the pipeline, not
# the RNG. A different seed would measure a different stream each run.
SEED = 7

# One query per runbook, in the vocabulary that runbook's own trigger uses.
# A trigger query must retrieve its own runbook at rank 1 or the corpus has a
# gap worth knowing about before a model swap changes the ranking.
TRIGGER_QUERIES = {
    "db_connection_timeout": POOL_MESSAGE,
    "rate_limiter_triggered": RATE_LIMIT_MESSAGE,
    "redis_cluster_unreachable": (
        "cache-service redis cluster unreachable failover node=cache-service-3"
    ),
}

# Normative shape expectations, and what the harness observes today, recorded
# here so the gap stays visible without gating on it: cloudwatch, gcp_logging
# and kubernetes should retrieve db_connection_timeout (the pool-exhaustion
# message leads each arc) but currently observe redis_cluster_unreachable,
# whose network-failure wording outvotes it; cloudtrail and nginx carry no
# runbook vocabulary at all. Revisit both halves when retrieval gains section
# chunking or hybrid scoring.


def error_entries(text: str) -> List[dict]:
    """The entries the engine treats as errors for an adapted provider stream.

    Mirrors the engine's filter: level in the error family, or an HTTP status
    of 400 or above. A shape the adapters do not recognize yields no entries.
    """
    adaptation = adapt_provider_text(text)
    if adaptation is None:
        return []
    return [
        entry
        for entry in adaptation["entries"]
        if entry.get("level") in ("ERROR", "CRITICAL", "FATAL")
        or entry.get("status", 0) >= 400
    ]


def candidate_lines(entries: List[dict]) -> str:
    """The engine-formatted batch the analyzer actually reads.

    Same layout the engine writes in stage 1, brackets and all, so the mock
    analyzer sees the `[ERROR]` markers it keys its severity from.
    """
    return "\n".join(
        f"{entry['timestamp']} [{entry['level']}] {entry['status']} "
        f"{entry['latency_ms']}ms - {entry['message']}"
        for entry in entries
    )


def retrieval_rows(
    store,
    queries: Dict[str, str],
    expected: Dict[str, Optional[str]],
    kind: str,
) -> List[dict]:
    """Query the store once per entry and record the top hit against expectation.

    `expected[key]` of None marks an observational row: the hit prints but a
    miss does not fail the harness.
    """
    rows = []
    for key, query in queries.items():
        matches = store.query_runbooks(query, n_results=3)
        top1 = None
        if matches:
            top1 = Path(matches[0]["metadata"]["source"]).stem
        want = expected.get(key)
        hit = None if want is None else top1 == want
        rows.append({"kind": kind, "key": key, "top1": top1, "want": want, "hit": hit})
    return rows


def fidelity_rows(analyzer: StructuredLogAnalyzer) -> List[dict]:
    """Run the mock analyzer over every shape and check the report invariants.

    Every shape's arc carries failures, so each candidate batch must yield a
    HIGH severity report with anomalies and at least one named service. The
    severity, service list and anomaly count print as the baseline table.
    """
    rows = []
    for shape in PROVIDER_SHAPES:
        sample = build_provider_sample(shape, seed=SEED)
        report = analyzer.analyze_logs(candidate_lines(error_entries(sample)))
        violations = []
        if report.severity != SeverityLevel.HIGH:
            violations.append("severity")
        if not report.anomalies:
            violations.append("anomalies")
        if not report.affected_services:
            violations.append("services")
        rows.append(
            {
                "shape": shape,
                "severity": report.severity.value,
                "services": report.affected_services,
                "anomalies": len(report.anomalies),
                "violations": violations,
            }
        )
    return rows


def format_report(retrieval: List[dict], fidelity: List[dict]) -> str:
    """Render both suites as aligned tables a human can scan or paste."""
    lines = ["Retrieval", "-" * 72]
    lines.append(f"{'kind':<8} {'key':<26} {'top1':<26} {'status'}")
    for row in retrieval:
        if row["hit"] is None:
            status = "observed"
        elif row["hit"]:
            status = "hit"
        else:
            status = f"MISS want {row['want']}"
        lines.append(
            f"{row['kind']:<8} {row['key']:<26} {str(row['top1']):<26} {status}"
        )
    lines.append("")
    lines.append("Fidelity (mock analyzer baseline)")
    lines.append("-" * 72)
    lines.append(f"{'shape':<14} {'severity':<10} {'anomalies':<10} {'services'}")
    for row in fidelity:
        status = (
            "ok" if not row["violations"] else "FAIL " + ",".join(row["violations"])
        )
        services = ", ".join(row["services"])
        lines.append(
            f"{row['shape']:<14} {row['severity']:<10} "
            f"{row['anomalies']:<10} {services}  [{status}]"
        )
    return "\n".join(lines)


def main() -> int:
    """Run both suites against the live index and exit non-zero on a miss."""
    from src.vector_store import get_vector_store

    store = get_vector_store()
    store.ingest_runbooks()

    retrieval = retrieval_rows(
        store, TRIGGER_QUERIES, {key: key for key in TRIGGER_QUERIES}, "trigger"
    )
    shape_queries = {
        shape: candidate_lines(error_entries(build_provider_sample(shape, seed=SEED)))
        for shape in PROVIDER_SHAPES
    }
    shape_expected = {shape: None for shape in PROVIDER_SHAPES}
    retrieval += retrieval_rows(store, shape_queries, shape_expected, "shape")

    fidelity = fidelity_rows(StructuredLogAnalyzer(mode="mock"))
    print(format_report(retrieval, fidelity))

    misses = [row for row in retrieval if row["hit"] is False]
    failures = [row for row in fidelity if row["violations"]]
    if misses or failures:
        print(
            f"\n{len(misses)} retrieval miss(es), "
            f"{len(failures)} fidelity failure(s)."
        )
        return 1
    print("\nAll hard expectations held.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
