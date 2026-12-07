"""
Tests for triage background jobs (issue #75): the registry that tracks them, the
engine's progress hook, the job endpoints, and the error policy a failed run
carries into its record.
"""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from src.api import app
from src.context_budget import ContextWindow, SOURCE_NOT_APPLICABLE
from src.engine import IncidentTriageEngine
from src.job_registry import JobRegistry, registry
from src.schema import IncidentReport, SeverityLevel

client = TestClient(app)

SAMPLE_LOGS = (
    "2026-09-04 18:00:01 [ERROR] 502 120ms - gateway Bad Gateway\n"
    "2026-09-04 18:00:02 [ERROR] 503 90ms - gateway upstream unavailable\n"
)


def _report() -> IncidentReport:
    return IncidentReport(
        incident_id="INC-2026-JOB",
        title="Gateway error burst",
        severity=SeverityLevel.HIGH,
        summary="The gateway answered 502 and 503 under load.",
        affected_services=["gateway"],
        anomalies=[],
        recommended_actions=["Check upstream health"],
        requires_escalation=True,
    )


def _offline_analyzer() -> MagicMock:
    """A stand-in analyzer that answers with no model, so the progress test runs
    offline and the stages it reports are the pipeline's, not a provider's."""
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


# --- registry unit tests ---


def test_registry_create_records_backend_and_first_stage():
    reg = JobRegistry()
    job = reg.create("Mock mode")
    assert job["status"] == "running"
    assert job["stage"] == "received"
    assert job["backend"] == "Mock mode"
    assert job["stage_history"][0]["stage"] == "received"


def test_registry_records_each_stage_in_order():
    reg = JobRegistry()
    job = reg.create("Mock mode")
    for stage in ("parsed", "filtered", "analyzing"):
        reg.set_stage(job["id"], stage)
    reg.complete(job["id"], {"ok": True})
    stages = [entry["stage"] for entry in job["stage_history"]]
    assert stages == ["received", "parsed", "filtered", "analyzing", "done"]
    assert reg.get(job["id"])["status"] == "done"
    assert reg.get(job["id"])["result"] == {"ok": True}


def test_registry_ignores_a_stage_reported_after_completion():
    # A stage report arriving after the job finished is a race, not a status: it
    # must not rewrite the record a poller is reading.
    reg = JobRegistry()
    job = reg.create("Mock mode")
    reg.complete(job["id"], {"ok": True})
    reg.set_stage(job["id"], "analyzing")
    assert job["stage"] == "done"
    assert [entry["stage"] for entry in job["stage_history"]] == ["received", "done"]


def test_registry_fail_records_the_error_a_caller_would_have_seen():
    reg = JobRegistry()
    job = reg.create("Mock mode")
    reg.fail(job["id"], "Analyzer output failed schema validation", 502)
    stored = reg.get(job["id"])
    assert stored["status"] == "failed"
    assert stored["error"]["status_code"] == 502
    assert "schema validation" in stored["error"]["detail"]
    assert stored["finished_at"] is not None


def test_registry_get_unknown_returns_none():
    assert JobRegistry().get("no-such-job") is None


def test_registry_evicts_oldest_finished_but_never_running():
    reg = JobRegistry(max_jobs=3)
    jobs = [reg.create("Mock mode") for _ in range(3)]
    for job in jobs:
        reg.complete(job["id"], {"ok": True})
    newest = reg.create("Mock mode")
    assert reg.get(jobs[0]["id"]) is None
    assert reg.get(newest["id"]) is not None

    running_only = JobRegistry(max_jobs=2)
    first = running_only.create("Mock mode")
    second = running_only.create("Mock mode")
    running_only.create("Mock mode")
    assert running_only.get(first["id"]) is not None
    assert running_only.get(second["id"]) is not None


# --- engine progress hook ---


def test_engine_reports_each_stage_through_the_progress_callback():
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    stages = []
    engine.process_raw_logs(SAMPLE_LOGS, progress=stages.append)
    assert stages == ["parsed", "filtered", "runbooks", "analyzing", "summarizing"]


def test_engine_runs_without_a_progress_callback():
    # The CLI and webhook paths pass no callback; the pipeline must not require one.
    engine = IncidentTriageEngine(analyzer=_offline_analyzer())
    results = engine.process_raw_logs(SAMPLE_LOGS)
    assert results["incident_report"]["incident_id"] == "INC-2026-JOB"


# --- job endpoints ---


def test_job_post_answers_immediately_with_a_job_id():
    response = client.post("/api/v1/triage/jobs", json={"raw_logs": SAMPLE_LOGS})
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "running"
    assert body["stage"] == "received"
    assert body["backend"] == "Mock mode"
    assert body["poll_url"] == f"/api/v1/triage/jobs/{body['job_id']}"
    assert body["report_url"] == f"/api/v1/triage/jobs/{body['job_id']}/report"


def test_completed_job_reports_every_stage_and_its_result():
    # TestClient runs background tasks before the POST returns, so the job is
    # finished by the time the status is read.
    job_id = client.post("/api/v1/triage/jobs", json={"raw_logs": SAMPLE_LOGS}).json()[
        "job_id"
    ]
    body = client.get(f"/api/v1/triage/jobs/{job_id}").json()
    assert body["status"] == "done"
    assert body["stage"] == "done"
    assert [entry["stage"] for entry in body["stage_history"]] == [
        "received",
        "parsed",
        "filtered",
        "runbooks",
        "analyzing",
        "summarizing",
        "done",
    ]
    assert body["finished_at"] is not None
    assert body["elapsed_ms"] >= 0
    # The API path runs the real mock analyzer, which mints its own incident id,
    # so the check is that a report came back at all.
    assert body["result"]["incident_report"]["incident_id"].startswith("INC-")


def test_job_post_refuses_an_empty_stream():
    # Ten-plus spaces clear the model's min_length and reach the endpoint's own
    # refusal, matching the synchronous endpoint's 400 for whitespace-only input.
    response = client.post("/api/v1/triage/jobs", json={"raw_logs": "            "})
    assert response.status_code == 400


def test_job_post_refuses_an_oversized_stream():
    from src.config import settings

    oversized = "x" * (settings.TRIAGE_MAX_LOG_BYTES + 1)
    response = client.post("/api/v1/triage/jobs", json={"raw_logs": oversized})
    assert response.status_code == 413


def test_unknown_job_ids_answer_404():
    assert client.get("/api/v1/triage/jobs/no-such-job").status_code == 404
    assert client.get("/api/v1/triage/jobs/no-such-job/report").status_code == 404


def test_report_endpoint_serves_the_fragment_of_a_done_job():
    job_id = client.post("/api/v1/triage/jobs", json={"raw_logs": SAMPLE_LOGS}).json()[
        "job_id"
    ]
    incident_id = client.get(f"/api/v1/triage/jobs/{job_id}").json()["result"][
        "incident_report"
    ]["incident_id"]
    response = client.get(f"/api/v1/triage/jobs/{job_id}/report")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert incident_id in response.text


def test_report_fragment_flags_when_the_ceiling_stopped_the_stream():
    """The dashboard's ceiling pill lights amber only when the line ceiling was the
    constraint that left error lines unread, so the fragment carries that state as a
    data attribute: present when lines were left behind and everything sent reached the
    ceiling, absent when the stream fit inside what the run read."""
    burst = "\n".join(
        f"2026-09-04 18:00:{i:02d} [ERROR] 502 100ms - gateway error burst {i}"
        for i in range(12)
    )
    clipped_job = client.post(
        "/api/v1/triage/jobs", json={"raw_logs": burst, "max_context_lines": 5}
    ).json()["job_id"]
    clipped = client.get(f"/api/v1/triage/jobs/{clipped_job}/report").text
    assert 'data-ceiling-clipped="true"' in clipped

    fits_job = client.post("/api/v1/triage/jobs", json={"raw_logs": burst}).json()[
        "job_id"
    ]
    fits = client.get(f"/api/v1/triage/jobs/{fits_job}/report").text
    assert "data-ceiling-clipped" not in fits


def test_report_endpoint_conflicts_while_a_job_is_running():
    job = registry.create("Mock mode")
    response = client.get(f"/api/v1/triage/jobs/{job['id']}/report")
    assert response.status_code == 409
    assert "still running" in response.json()["detail"]


def test_report_endpoint_conflicts_with_the_error_of_a_failed_job():
    job = registry.create("Mock mode")
    registry.fail(job["id"], "Analyzer output failed schema validation", 502)
    response = client.get(f"/api/v1/triage/jobs/{job['id']}/report")
    assert response.status_code == 409
    assert "schema validation" in response.json()["detail"]


def test_failed_job_carries_its_error_into_the_status():
    # run_triage_job is the runner the background task calls; driving it directly
    # keeps the failure path deterministic instead of waiting on a thread. A
    # pipeline that raises must leave a failed job, never one stuck on "running".
    from unittest.mock import patch

    from src.api.routes import run_triage_job

    job = registry.create("Mock mode")
    with patch("src.api.routes.engine") as mock_engine:
        mock_engine.process_raw_logs.side_effect = ValueError("analyzer exploded")
        run_triage_job(job["id"], SAMPLE_LOGS, None)
    body = client.get(f"/api/v1/triage/jobs/{job['id']}").json()
    assert body["status"] == "failed"
    assert body["error"]["status_code"] == 500
    assert "analyzer exploded" in body["error"]["detail"]
