"""
Incident Triage Engine orchestrating log parsing, runbook retrieval, structured LLM
analysis, and alert payload formatting.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.cancellation import CancelToken, TriageCancelled
from src.config import settings
from src.context_budget import fit_lines, full_prompt_estimate
from src.log_parser import parse_log_line
from src.provider_log_shapes import adapt_provider_text
from src.llm_client import StructuredLogAnalyzer
from src.log_lines import anomaly_from_entry
from src.reduction import (
    build_digest,
    chunk_remaining_lines,
    cluster_error_lines,
)
from src.schema import IncidentReport, SeverityLevel

logger = logging.getLogger("incident-triage-engine.engine")

# Rows the pipeline can write itself when a model answers with everything filled
# except the failure list. Stage 1 already holds the filtered lines, so these carry
# the real log lines and are labeled as pipeline rows, never as model output.
ANOMALY_BACKFILL_LIMIT = 5

# Worker pool for analyzer calls that a cancel token watches. A guarded call runs
# in one of these while the caller's thread polls the token, so stopping a run
# does not wait on the model and does not kill a thread mid-call.
_ANALYZE_EXECUTOR = ThreadPoolExecutor(
    max_workers=8, thread_name_prefix="triage-analyze"
)


class IncidentTriageEngine:
    """End-to-end telemetry pipeline for log extraction, analysis, and alerting."""

    def __init__(
        self,
        analyzer: Optional[StructuredLogAnalyzer] = None,
        max_context_lines: Optional[int] = None,
        use_runbooks: bool = False,
        runbook_top_k: int = 2,
    ):
        """
        Initialize the engine with an optional pre-configured StructuredLogAnalyzer.
        If analyzer is None, lazy-initialization occurs on first run.

        max_context_lines is a ceiling on lines per request, not the number sent: how
        many actually reach the prompt is worked out from the context the answering
        endpoint has. Omitted, the ceiling is TRIAGE_MAX_CONTEXT_LINES.

        use_runbooks enables retrieval of docs/runbooks/*.md from ChromaDB so the
        analyzer can ground its recommendations in the team's own remediation docs.
        Retrieval is opt-in because it loads an embedding model on first use.
        """
        self.analyzer = analyzer
        self.max_context_lines = max_context_lines or settings.TRIAGE_MAX_CONTEXT_LINES
        self.use_runbooks = use_runbooks
        self.runbook_top_k = runbook_top_k

    def _get_analyzer(self) -> StructuredLogAnalyzer:
        """Lazy-initialize analyzer if not provided during init."""
        if self.analyzer is None:
            self.analyzer = StructuredLogAnalyzer()
        return self.analyzer

    def _retrieve_runbooks(self, query: str) -> Tuple[str, int, Optional[str]]:
        """
        Return (runbook_context, matched_count, warning). Retrieval failures are
        reported explicitly rather than silently degrading the analysis.
        """
        if not self.use_runbooks or not query.strip():
            return "", 0, None

        try:
            from src.vector_store import get_vector_store

            matches = get_vector_store().query_runbooks(
                query, n_results=self.runbook_top_k
            )
        except Exception as exc:
            logger.warning(
                "Runbook retrieval unavailable (%s); continuing without it.", exc
            )
            return "", 0, f"runbook retrieval unavailable: {exc}"

        if not matches:
            return "", 0, None

        blocks = [
            f"--- Runbook: {m['metadata'].get('title', 'untitled')} ---\n{m['content']}"
            for m in matches
        ]
        return "\n\n".join(blocks), len(matches), None

    def _retrieve_postmortems(self, query: str) -> Tuple[str, Optional[str]]:
        """
        Return (context, warning) from the AfterAction knowledge base (stitch 3).
        The read side of the bridge is optional like the runbooks and just as
        graceful: an outage or a refusal degrades to no grounding context, which
        is reported in the warning rather than weakening the analysis.
        """
        if not query.strip():
            return "", None
        try:
            from src import afteraction

            context = afteraction.ask_context(query)
        except Exception as exc:  # the bridge swallows its own failures; this is a
            # belt for any import- or monkeypatch-level surprise, same policy as
            # the runbook retrieval above.
            logger.warning(
                "AfterAction ask unavailable (%s); continuing without it.", exc
            )
            return "", f"postmortem grounding unavailable: {exc}"
        return context or "", None

    def process_raw_logs(
        self,
        raw_logs: str,
        max_context_lines: Optional[int] = None,
        progress: Optional[Callable[[str], None]] = None,
        cancel_token: Optional[CancelToken] = None,
    ) -> Dict[str, Any]:
        """
        Full triage pipeline (ADR 0001 stages 1-4; stage 5 rendering is the API layer):
        1. Extract and filter high-signal log lines (compression).
        2. Retrieve matching runbooks and generate a structured IncidentReport.
        3. Format the Slack alert payload for the report.

        max_context_lines is passed per call so concurrent requests cannot mutate
        shared engine state. It is a ceiling on lines, not the number sent: the prompt
        gets however many of them fit the context the answering endpoint holds.

        progress is an optional callback invoked with the stage name as the pipeline
        crosses each boundary (issue #75), so a background job can report where it is.
        It is never called for CLI or webhook runs, which have no progress surface.

        cancel_token is the operator's stop flag (issue #75): between stages the
        pipeline raises TriageCancelled, and a model call in flight is aborted by
        closing its connection. CLI and webhook runs pass no token.
        """
        ceiling = max_context_lines or self.max_context_lines

        def note(stage: str) -> None:
            if cancel_token is not None:
                cancel_token.check()
            if progress is not None:
                progress(stage)

        def guarded_analyze(
            log_batch: str,
            runbook_context: Optional[str] = None,
            prior_postmortems: Optional[str] = None,
        ) -> IncidentReport:
            """Run one analyzer call, watching the cancel token while it works.

            Without a token the call runs inline, as before. With one it runs in a
            worker thread while this thread polls the token: a stage boundary cannot
            interrupt a call already in flight, and closing the connection is the
            only reliable interruption of a non-streaming model call, so a token
            that fires mid-call aborts the connection and raises.
            """
            if cancel_token is not None and cancel_token.cancelled:
                raise TriageCancelled("Triage stopped by the operator.")
            analyzer = self._get_analyzer()
            if cancel_token is None:
                return analyzer.analyze_logs(
                    log_batch,
                    runbook_context=runbook_context,
                    prior_postmortems=prior_postmortems,
                )
            future = _ANALYZE_EXECUTOR.submit(
                analyzer.analyze_logs,
                log_batch,
                runbook_context=runbook_context,
                prior_postmortems=prior_postmortems,
            )
            while not future.done():
                if cancel_token.cancelled:
                    abort = getattr(analyzer, "abort_inflight", None)
                    if abort is not None:
                        abort()
                    raise TriageCancelled(
                        "Triage stopped by the operator during the model call."
                    )
                time.sleep(0.1)
            return future.result()

        # Stage 1: Filter and compress logs to isolate anomalies
        lines = [line for line in raw_logs.strip().splitlines() if line.strip()]

        # Provider log shapes (issue #71) are adapted onto the parsed-entry shape
        # before anything downstream sees them, so a CloudWatch batch, a CloudTrail
        # delivery document, a Cloud Logging entry list, nginx access lines or
        # Kubernetes container lines triage like native logs. Anything the adapters
        # do not recognize stays the native parser's to handle.
        adaptation = adapt_provider_text(raw_logs)
        if adaptation is not None:
            parsed_entries = adaptation["entries"]
            provider_shape: Optional[str] = adaptation["shape"]
            unmapped_fields: Dict[str, int] = adaptation["unmapped_fields"]
            unparseable = adaptation["missed_lines"]
            logger.info(
                "Adapted %s record(s) from %s logs onto the parsed-entry shape.",
                len(parsed_entries),
                provider_shape,
            )
        else:
            parsed_entries = [
                entry for line in lines if (entry := parse_log_line(line)) is not None
            ]
            provider_shape = None
            unmapped_fields = {}
            # Unparseable lines are counted instead of being dropped silently.
            unparseable = len(lines) - len(parsed_entries)

        note("parsed")

        if unparseable:
            # The denominator is the number of input units the shape saw: native
            # counts lines, an adaptation counts records it was handed.
            if provider_shape is None:
                units = len(lines)
            else:
                units = len(parsed_entries) + unparseable
            logger.warning(
                "%d of %d log lines did not match the %s format.",
                unparseable,
                units,
                provider_shape or "expected log",
            )

        # Extract errors based on level or HTTP status >= 400
        error_entries = [
            entry
            for entry in parsed_entries
            if entry.get("level") in ("ERROR", "CRITICAL", "FATAL")
            or entry.get("status", 0) >= 400
        ]

        # Compress to the candidates the ceiling allows, earliest failures first: a
        # reader expects the first errors in a stream to be the ones that got read.
        candidate_lines: List[str] = (
            [
                (
                    f"{e['timestamp']} [{e['level']}] {e['status']} "
                    f"{e['latency_ms']}ms - {e['message']}"
                )
                for e in error_entries[:ceiling]
            ]
            if error_entries
            else lines[:ceiling]
        )
        runbook_query = "\n".join(e["message"] for e in error_entries[:ceiling])
        note("filtered")

        # Stage 2: Runbook retrieval, then structured analysis. Retrieval searches the
        # candidates the ceiling allowed; the window decides afterwards how many of them
        # the prompt reads, because retrieved runbooks travel in the same request and
        # take room the log lines would otherwise have used.
        runbook_context, runbooks_matched, runbook_warning = self._retrieve_runbooks(
            runbook_query
        )
        note("runbooks")

        # The knowledge base rides the same query as the runbooks: one question
        # about the failures this stream shows, answered from the postmortem
        # corpus the bridge pushes into.
        postmortem_context, postmortem_warning = self._retrieve_postmortems(
            runbook_query
        )

        analyzer = self._get_analyzer()
        window = analyzer.context_window()
        overhead = analyzer.prompt_overhead_tokens(
            runbook_context, prior_postmortems=postmortem_context
        )
        budget_lines, prompt_estimate = fit_lines(
            candidate_lines,
            overhead,
            window.tokens,
            settings.TRIAGE_REPLY_TOKEN_RESERVE,
            ceiling,
        )
        # What the prompt would have carried with every error line, on the same basis
        # the planner used: the number the card names as the target when a ceiling or
        # a window stopped this run short.
        full_estimate = full_prompt_estimate(
            candidate_lines, overhead, settings.TRIAGE_REPLY_TOKEN_RESERVE
        )
        context_lines = candidate_lines[:budget_lines]
        compressed_context = "\n".join(context_lines)

        note("analyzing")
        report: IncidentReport = guarded_analyze(
            compressed_context,
            runbook_context=runbook_context,
            prior_postmortems=postmortem_context,
        )

        degraded_reason = getattr(analyzer, "degraded_reason", None)

        # Reduction passes: the error lines the first pass left out are clustered by
        # failure signature, service and time bucket, then reviewed in bounded summary
        # chunks within the budget the window computed. A burst larger than the budget
        # still accounts for every error line, and a summary pass that fails is reported
        # as unread rather than folded into a confident report.
        leftover = error_entries[len(context_lines) :]
        clusters = cluster_error_lines(leftover)
        digest = build_digest(clusters)
        chunks = chunk_remaining_lines(leftover, budget_lines)
        # Leftover beyond the chunk cap is counted as unread rather than dropped
        # silently, so the report accounts for every error line.
        chunked_leftover = sum(len(chunk) for chunk in chunks)
        unread_beyond_chunks = len(leftover) - chunked_leftover

        summary_passes = 0
        summary_passes_failed = 0
        lines_summarized = 0
        lines_unread = 0
        chunk_summaries: List[str] = []
        note("summarizing")
        for chunk in chunks:
            chunk_lines = [
                f"{e['timestamp']} [{e['level']}] {e['status']} "
                f"{e['latency_ms']}ms - {e['message']}"
                for e in chunk
            ]
            chunk_text = "\n".join(chunk_lines)
            # A summary pass that degrades or raises is recorded as unread, not
            # folded into the report. A cancelled run is not unread work: it
            # stops the pipeline instead.
            prior_degraded = getattr(analyzer, "degraded_reason", None)
            try:
                summary_report = guarded_analyze(chunk_text)
            except TriageCancelled:
                raise
            except Exception:
                summary_passes_failed += 1
                lines_unread += len(chunk)
                logger.warning(
                    "A summary pass for %d lines raised and was recorded " "as unread.",
                    len(chunk),
                )
                continue
            now_degraded = getattr(analyzer, "degraded_reason", None)
            if now_degraded != prior_degraded and now_degraded is not None:
                summary_passes_failed += 1
                lines_unread += len(chunk)
                logger.warning(
                    "A summary pass for %d lines degraded and was "
                    "recorded as unread.",
                    len(chunk),
                )
                continue
            summary_passes += 1
            lines_summarized += len(chunk)
            chunk_summaries.append(summary_report.summary)

        lines_unread += unread_beyond_chunks

        # The chunk summaries and the leftover digest ride in metadata, not folded
        # into the summary: the summary stays the answering endpoint's own
        # sentences, and the dashboard renders the passes and the digest as their
        # own block under it, so the stream's whole account stays visible without
        # turning the summary into a wall of cluster lines.

        # A local model can answer with the summary, severity and service list filled
        # and the anomaly array empty. Stage 1 already filtered the failing lines, so
        # the rows are written from them and recorded as pipeline rows: a real incident
        # never renders as "no anomalies flagged", and a reader can tell which rows the
        # model produced and which the pipeline wrote.
        anomaly_source = "model"
        anomalies_backfilled = 0
        if error_entries and not report.anomalies:
            rows = [
                anomaly_from_entry(entry, context_lines[index])
                for index, entry in enumerate(
                    error_entries[: min(ANOMALY_BACKFILL_LIMIT, len(context_lines))]
                )
            ]
            # Copied rather than mutated: the analyzer owns the object it returned, and
            # the same report can be handed to another run.
            report = report.model_copy(update={"anomalies": rows})
            anomalies_backfilled = len(rows)
            anomaly_source = "pipeline"
            logger.warning(
                "%s returned no anomalies for %d filtered error lines; %d rows were "
                "written from the log lines instead.",
                getattr(analyzer, "model", "the analyzer"),
                len(error_entries),
                anomalies_backfilled,
            )

        # Stage 3: Route and format triage response
        notification_payload = self.format_notification_payload(report, degraded_reason)

        return {
            "incident_report": report.model_dump(),
            "notification_payload": notification_payload,
            "metadata": {
                "total_logs_ingested": len(parsed_entries),
                "error_logs_analyzed": len(error_entries),
                "unparseable_lines": unparseable,
                # The provider shape the stream was adapted from, or null when the
                # stream was native. Fields a shape carried that the parsed entry
                # has no room for are counted and named, never dropped silently.
                "provider_shape": provider_shape,
                "unmapped_fields": unmapped_fields,
                # What stage 1 handed to the model, so a reader can see how much of the
                # stream the analysis actually looked at.
                "context_lines_sent": len(context_lines),
                "error_lines_beyond_context": max(
                    len(error_entries) - len(context_lines), 0
                ),
                # The two ceilings that stopped the prompt are different, so they are
                # reported apart: this one is what the window had room for, that one is
                # the line limit this request asked for.
                "context_budget_lines": budget_lines,
                "context_line_ceiling": ceiling,
                # The window is named with how it was learned. An assumed default is
                # stated as an assumption, never as a fact about the endpoint.
                "context_window_tokens": window.tokens,
                "context_window_source": window.source,
                "context_window_detail": window.detail,
                # Estimated from the real characters of what the request carried:
                # instructions, schema, runbooks and the log lines together.
                "prompt_tokens_estimate": prompt_estimate,
                # The same estimate with every error line in: the window a reader
                # would need to lose no line, named by the card when lines were
                # left out.
                "full_context_tokens_estimate": full_estimate,
                "anomaly_source": anomaly_source,
                "anomalies_backfilled": anomalies_backfilled,
                # Pass accounting for the reduction passes: how much of the stream the
                # reduction actually reviewed, so a reader can see whether the leftover
                # lines were summarized or left unread.
                "chunks_reviewed": summary_passes,
                "summary_passes_failed": summary_passes_failed,
                # What the passes said and what the leftover clusters looked like,
                # carried apart from the summary so the summary stays concise.
                "chunk_summaries": chunk_summaries,
                "leftover_digest": digest,
                "lines_reviewed_total": len(context_lines) + lines_summarized,
                "lines_summarized": lines_summarized,
                "lines_unread": lines_unread,
                # Whether the anomaly rows came from lines read directly or from
                # summary coverage, so a reader can tell which rows were summarized.
                "anomaly_provenance": (
                    "summary" if chunk_summaries or digest else "direct"
                ),
                "requires_escalation": report.requires_escalation,
                "analysis_mode": getattr(analyzer, "mode", None),
                "model": getattr(analyzer, "model", None),
                "degraded": degraded_reason,
                # The cause code and the one-line message travel with the raw reason:
                # a reader sees what to fix first, and the dump stays reachable.
                "degraded_cause": getattr(analyzer, "degraded_cause", None),
                "degraded_message": getattr(analyzer, "degraded_message", None),
                "runbooks_matched": runbooks_matched,
                "runbook_warning": runbook_warning,
                # Stitch 3: whether the AfterAction corpus grounded this run, and
                # why it did not when it did not.
                "postmortems_used": bool(postmortem_context),
                "postmortem_warning": postmortem_warning,
            },
        }

    def format_notification_payload(
        self, report: IncidentReport, degraded_reason=None
    ) -> Dict[str, Any]:
        """Format an IncidentReport as a Slack alert payload.

        Slack is the only channel implemented; PagerDuty routing is planned with the
        Week 8 webhook work and is not built here.
        """
        color_map = {
            SeverityLevel.CRITICAL: "#FF0000",
            SeverityLevel.HIGH: "#FFA500",
            SeverityLevel.MEDIUM: "#FFFF00",
            SeverityLevel.LOW: "#00FF00",
            SeverityLevel.INFO: "#808080",
        }

        actions_list = "\n".join(
            [f"• {action}" for action in report.recommended_actions]
        )

        fields = [
            {
                "title": "Incident ID",
                "value": report.incident_id,
                "short": True,
            },
            {
                "title": "Affected Services",
                "value": ", ".join(report.affected_services) or "None",
                "short": True,
            },
            {
                "title": "Recommended Actions",
                "value": actions_list or "No actions specified.",
                "short": False,
            },
        ]
        if degraded_reason:
            # The raw error rides along only when a run degraded, so a healthy
            # alert never carries it and a degraded one never hides it.
            fields.append(
                {"title": "Provider error", "value": degraded_reason, "short": False}
            )

        return {
            "channel": (
                "#alerts-critical" if report.requires_escalation else "#alerts-info"
            ),
            "attachments": [
                {
                    "color": color_map.get(report.severity, "#808080"),
                    "title": f"[{report.severity.value}] {report.title}",
                    "text": report.summary,
                    "fields": fields,
                    "escalation_triggered": report.requires_escalation,
                }
            ],
        }
