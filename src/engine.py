"""
Incident Triage Engine orchestrating log parsing, runbook retrieval, structured LLM
analysis, and alert payload formatting.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

from src.config import settings
from src.context_budget import fit_lines
from src.log_parser import parse_log_line
from src.llm_client import StructuredLogAnalyzer
from src.schema import IncidentReport, LogAnomaly, SeverityLevel

logger = logging.getLogger("incident-triage-engine.engine")

# Rows the pipeline can write itself when a model answers with everything filled
# except the failure list. Stage 1 already holds the filtered lines, so these carry
# the real log lines and are labeled as pipeline rows, never as model output.
ANOMALY_BACKFILL_LIMIT = 5
UNATTRIBUTED_SERVICE = "unattributed"

# Keys that name a system component. Parameter keys such as `attempt`, `path` and
# `max_pool_size` describe a request rather than a service, so they are not a valid
# attribution and would put a parameter name where a service name belongs.
SERVICE_KEYS = ("host", "container", "pod", "service", "svc", "upstream")


def service_from_message(message: str) -> str:
    """The component a log line names, read from the keys that carry a host.

    Returns `UNATTRIBUTED_SERVICE` rather than guessing: a line that names no component
    says so instead of inventing one out of a parameter token.
    """
    for part in message.split():
        key, separator, value = part.partition("=")
        if not separator:
            continue
        candidate = value.strip().strip("\"'")
        if key.lower() in SERVICE_KEYS and candidate:
            return candidate.split(":")[0]
    return UNATTRIBUTED_SERVICE


def anomaly_from_entry(entry: Dict[str, Any], line: str) -> LogAnomaly:
    """A pipeline row for one filtered log line: the line is quoted, not paraphrased."""
    status = entry.get("status", 0)
    return LogAnomaly(
        timestamp=entry.get("timestamp", "unknown"),
        service_name=service_from_message(entry.get("message", "")),
        error_code=str(status) if status >= 400 else entry.get("level", "ERR"),
        message=entry.get("message", "")[:200],
        raw_log_line=line,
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

    def process_raw_logs(
        self, raw_logs: str, max_context_lines: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Full triage pipeline (ADR 0001 stages 1-4; stage 5 rendering is the API layer):
        1. Extract and filter high-signal log lines (compression).
        2. Retrieve matching runbooks and generate a structured IncidentReport.
        3. Format the Slack alert payload for the report.

        max_context_lines is passed per call so concurrent requests cannot mutate
        shared engine state. It is a ceiling on lines, not the number sent: the prompt
        gets however many of them fit the context the answering endpoint holds.
        """
        ceiling = max_context_lines or self.max_context_lines

        # Stage 1: Filter and compress logs to isolate anomalies
        lines = [line for line in raw_logs.strip().splitlines() if line.strip()]
        parsed_entries = [
            entry for line in lines if (entry := parse_log_line(line)) is not None
        ]

        # Unparseable lines are counted instead of being dropped silently.
        unparseable = len(lines) - len(parsed_entries)
        if unparseable:
            logger.warning(
                "%d of %d log lines did not match the expected log format.",
                unparseable,
                len(lines),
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

        # Stage 2: Runbook retrieval, then structured analysis. Retrieval searches the
        # candidates the ceiling allowed; the window decides afterwards how many of them
        # the prompt reads, because retrieved runbooks travel in the same request and
        # take room the log lines would otherwise have used.
        runbook_context, runbooks_matched, runbook_warning = self._retrieve_runbooks(
            runbook_query
        )

        analyzer = self._get_analyzer()
        window = analyzer.context_window()
        budget_lines, prompt_estimate = fit_lines(
            candidate_lines,
            analyzer.prompt_overhead_tokens(runbook_context),
            window.tokens,
            settings.TRIAGE_REPLY_TOKEN_RESERVE,
            ceiling,
        )
        context_lines = candidate_lines[:budget_lines]
        compressed_context = "\n".join(context_lines)

        report: IncidentReport = analyzer.analyze_logs(
            compressed_context, runbook_context=runbook_context
        )

        degraded_reason = getattr(analyzer, "degraded_reason", None)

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
        notification_payload = self.format_notification_payload(report)

        return {
            "incident_report": report.model_dump(),
            "notification_payload": notification_payload,
            "metadata": {
                "total_logs_ingested": len(parsed_entries),
                "error_logs_analyzed": len(error_entries),
                "unparseable_lines": unparseable,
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
                "anomaly_source": anomaly_source,
                "anomalies_backfilled": anomalies_backfilled,
                "requires_escalation": report.requires_escalation,
                "analysis_mode": getattr(analyzer, "mode", None),
                "model": getattr(analyzer, "model", None),
                "degraded": degraded_reason,
                "runbooks_matched": runbooks_matched,
                "runbook_warning": runbook_warning,
            },
        }

    def format_notification_payload(self, report: IncidentReport) -> Dict[str, Any]:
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

        return {
            "channel": (
                "#alerts-critical" if report.requires_escalation else "#alerts-info"
            ),
            "attachments": [
                {
                    "color": color_map.get(report.severity, "#808080"),
                    "title": f"[{report.severity.value}] {report.title}",
                    "text": report.summary,
                    "fields": [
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
                    ],
                    "escalation_triggered": report.requires_escalation,
                }
            ],
        }
