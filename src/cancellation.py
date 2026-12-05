"""Cooperative cancellation for a triage run (issue #75).

A run is stopped by a flag, not a thread kill: the engine checks the token between
stages and the guarded analyzer call watches it while the model works. The only
reliable interruption of a non-streaming model call is closing the HTTP connection,
which is what the analyzer's abort_inflight does when the token fires mid-call.
"""

import threading


class TriageCancelled(Exception):
    """Raised when a run is stopped by the operator. Not a failure: the job record
    ends in the cancelled status instead of the failed one."""


class CancelToken:
    """A flag a run checks between stages and a guard watches during a model call.

    The token is created with the job and handed to the runner, so the cancel
    endpoint and the pipeline share one object without the registry importing the
    engine.
    """

    def __init__(self) -> None:
        self._event = threading.Event()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def cancel(self) -> None:
        self._event.set()

    def check(self) -> None:
        """Raise if the run has been stopped. Called between pipeline stages, where
        the work is between two units and stopping costs nothing."""
        if self._event.is_set():
            raise TriageCancelled("Triage stopped by the operator.")
