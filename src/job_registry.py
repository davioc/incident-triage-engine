"""In-memory registry of triage jobs (issue #75).

A triage run is a background job: the POST answers with a job id immediately and
the pipeline reports the stage it is on, so the dashboard can show progress and a
caller can poll instead of holding a socket open for the length of a model call.

The registry is deliberately small. Jobs are status, not storage: the report
itself is persisted by the ordinary record path, and a restart forgets running
jobs without losing anything that was already stored. Entries leave once the cap
is passed so a long-lived process does not grow without bound, and a job is
always tracked under one lock so the thread running the pipeline and the event
loop answering polls never see a half-written status.
"""

import logging
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

from src.cancellation import CancelToken

logger = logging.getLogger(__name__)

# The stages a job moves through, in order. "received" is set when the job is
# created; the engine reports the middle ones through its progress callback;
# "done" is set when the pipeline returns. A stage that never runs (a stream with
# no leftover lines to summarize) simply does not appear in the history.
TRIAGE_STAGES: List[str] = [
    "received",
    "parsed",
    "filtered",
    "runbooks",
    "analyzing",
    "summarizing",
    "done",
]

# How many jobs the registry tracks at once. Finished jobs leave first, oldest
# inserted first; a registry that is entirely full of running jobs keeps them
# rather than dropping status a poller may still be reading.
MAX_TRACKED_JOBS = 100


class JobRegistry:
    """Thread-safe, process-local record of triage jobs and their stages."""

    def __init__(self, max_jobs: int = MAX_TRACKED_JOBS) -> None:
        self._max_jobs = max_jobs
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}

    def create(self, backend: str, origin: str = "jobs") -> Dict[str, Any]:
        """Register a new running job and return its record.

        ``backend`` names the analyzer the run will use, captured at creation so
        the stage bar can say who is answering even after a mode switch mid-run.
        """
        now = time.time()
        job: Dict[str, Any] = {
            "id": uuid.uuid4().hex,
            "status": "running",
            "stage": "received",
            "stage_history": [{"stage": "received", "at": now}],
            "backend": backend,
            "origin": origin,
            "created_at": now,
            "finished_at": None,
            "result": None,
            "error": None,
            "cancel_requested": False,
            # The stop flag the runner watches. Control, not status: get() strips
            # it so a poller never reads the object the cancel endpoint raises on.
            "token": CancelToken(),
        }
        with self._lock:
            self._jobs[job["id"]] = job
            self._evict_finished()
        logger.debug(
            "triage job created",
            extra={"event": "triage_job", "job_id": job["id"], "backend": backend},
        )
        return job

    def set_stage(self, job_id: str, stage: str) -> None:
        """Record the stage a running job has reached.

        Unknown jobs and jobs that already finished are ignored: a stage report
        arriving after completion is a race, not a status, and must not rewrite
        the record a poller is reading.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running" or job["stage"] == stage:
                return
            job["stage"] = stage
            job["stage_history"].append({"stage": stage, "at": time.time()})

    def complete(self, job_id: str, result: Dict[str, Any]) -> None:
        """Mark a job done and attach the pipeline result it produced."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running":
                return
            now = time.time()
            job["status"] = "done"
            job["stage"] = "done"
            job["stage_history"].append({"stage": "done", "at": now})
            job["finished_at"] = now
            job["result"] = result

    def fail(self, job_id: str, detail: str, status_code: int = 500) -> None:
        """Mark a job failed, carrying the error the caller would have seen."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running":
                return
            job["status"] = "failed"
            job["finished_at"] = time.time()
            job["error"] = {"detail": str(detail), "status_code": status_code}
        logger.warning(
            "triage job failed",
            extra={"event": "triage_job", "job_id": job_id, "status_code": status_code},
        )

    def cancel(self, job_id: str) -> bool:
        """Ask a running job to stop; the run ends itself at the next check.

        Returns False for an unknown or already-finished job: stopping a run that
        is over is a no-op, and the endpoint answers 409 rather than pretending.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running":
                return False
            job["cancel_requested"] = True
            token = job.get("token")
            if token is not None:
                token.cancel()
        logger.info(
            "triage job cancel requested",
            extra={"event": "triage_job", "job_id": job_id, "stage": job["stage"]},
        )
        return True

    def token_for(self, job_id: str) -> Optional[CancelToken]:
        """The stop flag the runner must watch, or None for an unknown job."""
        with self._lock:
            job = self._jobs.get(job_id)
            return job.get("token") if job is not None else None

    def mark_cancelled(self, job_id: str) -> None:
        """End a job as stopped by the operator. Distinct from failed: nothing
        erred, the run was asked to stop and did, so the dashboard says Stopped
        rather than naming an error. The stage stays where the run stopped."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] != "running":
                return
            job["status"] = "cancelled"
            job["stage"] = "cancelled"
            job["finished_at"] = time.time()
        logger.info(
            "triage job cancelled",
            extra={"event": "triage_job", "job_id": job_id},
        )

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        """Return a shallow copy of the job record, or None if unknown."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            view = dict(job)
            view.pop("token", None)
            return view

    def clear(self) -> None:
        """Forget every job. Used by tests; the API never clears the registry."""
        with self._lock:
            self._jobs.clear()

    def _evict_finished(self) -> None:
        """Drop the oldest finished jobs while the cap is passed. Called locked."""
        while len(self._jobs) > self._max_jobs:
            finished = [
                job_id
                for job_id, job in self._jobs.items()
                if job["status"] != "running"
            ]
            if not finished:
                return
            del self._jobs[finished[0]]


registry = JobRegistry()
