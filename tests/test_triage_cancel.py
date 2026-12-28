"""
Tests for stopping a triage run (issue #75): the cancel token the pipeline checks
between stages, the guarded analyzer call that watches it mid-call, the registry
records a cancellation as its own terminal status, the cancel endpoint, and the
inference timeout that keeps a looping model from hanging a run.
"""

import json
import threading
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from src.api import app
from src.cancellation import CancelToken, TriageCancelled
from src.config import settings
from src.context_budget import ContextWindow, SOURCE_NOT_APPLICABLE
from src.engine import IncidentTriageEngine
from src.job_registry import JobRegistry, registry
from src.llm_client import StructuredLogAnalyzer
from src.schema import IncidentReport, SeverityLevel

client = TestClient(app)

SAMPLE_LOGS = (
    "2026-09-04 18:00:01 [ERROR] 502 120ms - gateway Bad Gateway\n"
    "2026-09-04 18:00:02 [ERROR] 503 90ms - gateway upstream unavailable\n"
)


def _report() -> IncidentReport:
    return IncidentReport(
        incident_id="INC-2026-CANCEL",
        title="Gateway error burst",
        severity=SeverityLevel.HIGH,
        summary="The gateway answered 502 and 503 under load.",
        affected_services=["gateway"],
        anomalies=[],
        recommended_actions=["Check upstream health"],
        requires_escalation=True,
    )


def _offline_analyzer() -> MagicMock:
    """A stand-in analyzer that answers with no model, so the cancellation tests
    run offline and the stages they exercise are the pipeline's, not a provider's."""
    analyzer = MagicMock()
    analyzer.mode = "mock"
    analyzer.model = "offline-heuristic"
    analyzer.degraded_reason = None
    analyzer.context_window.return_value = ContextWindow(
        None, SOURCE_NOT_APPLICABLE, "the offline analyzer answers with no model"
    )
    analyzer.prompt_overhead_tokens.return_value = 0
    analyzer.analyze_logs.return_value = _report()
    return analyzer


# --- cancel token ---


def test_token_starts_clear_and_check_passes():
    token = CancelToken()
    assert token.cancelled is False
    token.check()  # must not raise


def test_cancelled_token_flips_the_property_and_check_raises():
    token = CancelToken()
    token.cancel()
    assert token.cancelled is True
    with pytest.raises(TriageCancelled):
        token.check()


# --- registry cancellation ---


def test_registry_cancel_flips_the_flag_and_the_token():
    reg = JobRegistry()
    job = reg.create("Mock mode")
    assert reg.cancel(job["id"]) is True
    assert reg.get(job["id"])["cancel_requested"] is True
    assert reg.token_for(job["id"]).cancelled is True


def test_registry_cancel_of_unknown_or_finished_job_returns_false():
    reg = JobRegistry()
    assert reg.cancel("no-such-job") is False
    job = reg.create("Mock mode")
    reg.complete(job["id"], {"ok": True})
    assert reg.cancel(job["id"]) is False


def test_registry_mark_cancelled_ends_the_run_without_an_error():
    reg = JobRegistry()
    job = reg.create("Mock mode")
    reg.set_stage(job["id"], "analyzing")
    reg.mark_cancelled(job["id"])
    stored = reg.get(job["id"])
    assert stored["status"] == "cancelled"
    assert stored["stage"] == "cancelled"
    assert stored["finished_at"] is not None
    assert stored["error"] is None
    assert stored["result"] is None


def test_registry_get_hides_the_cancel_token():
    # The token is control, not status: a poller reading the record must not see
    # the object the cancel endpoint raises on.
    reg = JobRegistry()
    job = reg.create("Mock mode")
    assert "token" not in reg.get(job["id"])


# --- engine cancellation ---


def test_engine_refuses_to_start_a_cancelled_run():
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    token = CancelToken()
    token.cancel()
    with pytest.raises(TriageCancelled):
        engine.process_raw_logs(SAMPLE_LOGS, cancel_token=token)


def test_engine_stops_between_stages_when_the_token_is_cancelled():
    # The run is asked to stop after the first stage; it must end at the next
    # boundary rather than finish the whole pipeline.
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    token = CancelToken()
    stages_seen = []

    def progress(stage: str) -> None:
        stages_seen.append(stage)
        if stage == "parsed":
            token.cancel()

    with pytest.raises(TriageCancelled):
        engine.process_raw_logs(SAMPLE_LOGS, progress=progress, cancel_token=token)
    assert stages_seen == ["parsed"]


def test_engine_aborts_a_model_call_when_the_token_fires_mid_call():
    # The only reliable interruption of a non-streaming call is closing the
    # connection, so a token that fires while the analyzer works must abort the
    # call and raise, not wait for the report to land.
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    analyzer = engine.analyzer
    entered = threading.Event()
    release = threading.Event()

    def blocking_analyze(log_batch, runbook_context=None, prior_postmortems=None):
        entered.set()
        release.wait(timeout=10)
        return _report()

    analyzer.analyze_logs.side_effect = blocking_analyze
    token = CancelToken()
    outcome = {}

    def run() -> None:
        try:
            engine.process_raw_logs(SAMPLE_LOGS, cancel_token=token)
            outcome["result"] = "completed"
        except TriageCancelled as exc:
            outcome["error"] = exc
        finally:
            release.set()

    thread = threading.Thread(target=run)
    thread.start()
    assert entered.wait(timeout=10)
    token.cancel()
    thread.join(timeout=15)
    assert isinstance(outcome.get("error"), TriageCancelled)
    analyzer.abort_inflight.assert_called_once()


def test_engine_runs_inline_without_a_token():
    # The CLI and webhook paths pass no token; the pipeline must not require one.
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    results = engine.process_raw_logs(SAMPLE_LOGS)
    assert results["incident_report"]["incident_id"] == "INC-2026-CANCEL"


# --- analyzer backend: timeout and abort ---


def test_analyzer_passes_the_inference_timeout_to_the_backend():
    # A call that runs past the limit raises the SDK's timeout error, which the
    # failure policy turns into a degraded heuristic report.
    analyzer = StructuredLogAnalyzer(mode="ollama")
    analyzer.client = MagicMock()
    response = MagicMock()
    message = response.choices[0].message
    message.tool_calls = None
    message.content = json.dumps(_report().model_dump(mode="json"))
    analyzer.client.chat.completions.create.return_value = response
    analyzer.analyze_logs(SAMPLE_LOGS)
    kwargs = analyzer.client.chat.completions.create.call_args.kwargs
    assert kwargs["timeout"] == settings.TRIAGE_INFERENCE_TIMEOUT
    assert settings.TRIAGE_INFERENCE_TIMEOUT > 0


def test_inference_timeout_default_is_a_bound():
    # The bound is a ceiling on one call, not a licence to wait forever.
    assert 0 < settings.TRIAGE_INFERENCE_TIMEOUT <= 600


def test_abort_inflight_closes_the_client_and_rebuilds_it():
    analyzer = StructuredLogAnalyzer(mode="ollama")
    old_client = MagicMock()
    analyzer.client = old_client
    analyzer.abort_inflight()
    old_client.close.assert_called_once()
    assert analyzer.client is not old_client


def test_abort_inflight_survives_a_connection_that_is_already_gone():
    analyzer = StructuredLogAnalyzer(mode="ollama")
    old_client = MagicMock()
    old_client.close.side_effect = RuntimeError("connection already closed")
    analyzer.client = old_client
    analyzer.abort_inflight()
    assert analyzer.client is not old_client


def test_abort_inflight_is_a_no_op_in_mock_mode():
    analyzer = StructuredLogAnalyzer(mode="mock")
    analyzer.abort_inflight()
    assert not hasattr(analyzer, "client")


# --- job endpoints ---


def test_cancel_endpoint_stops_a_running_job():
    job = registry.create("Mock mode")
    token = registry.token_for(job["id"])
    response = client.post(f"/api/v1/triage/jobs/{job['id']}/cancel")
    assert response.status_code == 202
    assert response.json()["cancel_requested"] is True
    assert token.cancelled is True
    body = client.get(f"/api/v1/triage/jobs/{job['id']}").json()
    assert body["cancel_requested"] is True


def test_cancel_endpoint_answers_404_for_an_unknown_job():
    response = client.post("/api/v1/triage/jobs/no-such-job/cancel")
    assert response.status_code == 404


def test_cancel_endpoint_conflicts_when_the_job_is_over():
    job = registry.create("Mock mode")
    registry.complete(job["id"], {"ok": True})
    response = client.post(f"/api/v1/triage/jobs/{job['id']}/cancel")
    assert response.status_code == 409
    assert "running" in response.json()["detail"]


def test_report_endpoint_conflicts_for_a_cancelled_job():
    job = registry.create("Mock mode")
    registry.mark_cancelled(job["id"])
    response = client.get(f"/api/v1/triage/jobs/{job['id']}/report")
    assert response.status_code == 409
    assert "stopped" in response.json()["detail"]


def test_run_triage_job_ends_a_cancelled_run_as_cancelled_not_failed():
    # A cancelled run is not a failure: nothing erred, the operator stopped it.
    # The record must say so, and carry no error and no result.
    from src.api.routes import run_triage_job

    job = registry.create("Mock mode")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.side_effect = TriageCancelled()
        run_triage_job(job["id"], SAMPLE_LOGS, None)
    body = client.get(f"/api/v1/triage/jobs/{job['id']}").json()
    assert body["status"] == "cancelled"
    assert body["error"] is None
    assert body["result"] is None


def test_a_cancelled_run_reaches_the_pipeline_as_its_token():
    # The runner must hand the engine the same token the cancel endpoint raises
    # on, or stopping a job would ask the registry and change nothing.
    from src.api.routes import run_triage_job

    job = registry.create("Mock mode")
    token = registry.token_for(job["id"])
    seen = {}

    def fake_pipeline(
        raw_logs, max_context_lines=None, progress=None, cancel_token=None
    ):
        seen["token"] = cancel_token
        raise TriageCancelled()

    with patch("src.api.routes.run_pipeline", side_effect=fake_pipeline):
        run_triage_job(job["id"], SAMPLE_LOGS, None)
    assert seen["token"] is token
    assert token.cancelled is False  # the raise came from the fake, not a stop
