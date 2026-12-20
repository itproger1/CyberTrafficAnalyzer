"""Non-blocking GUI shutdown adapter owned by Bootstrap."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar

from PySide6.QtCore import QObject, Qt, Signal, Slot

from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.pipeline.session_pipeline import CapturePipeline
from cybertraffic_analyzer.infrastructure.logging.logger import shutdown_logging
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryExecutor,
    QueryShutdownOutcome,
    QueryShutdownStatus,
)


class ShutdownState(StrEnum):
    """Observable lifecycle state for application shutdown."""

    RUNNING = "running"
    QUERY_DRAINING = "query_draining"
    PIPELINE_STOPPING = "pipeline_stopping"
    INFRASTRUCTURE_CLOSING = "infrastructure_closing"
    COMPLETED = "completed"
    INCOMPLETE_TIMEOUT = "incomplete_timeout"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class BackgroundShutdownResult:
    """Immutable result of background query and capture drains."""

    query_completed: bool
    pipeline_report: ShutdownReport | None
    error: str | None = None
    query_outcome: QueryShutdownOutcome | None = None
    failure_state: ShutdownState | None = None


@dataclass(frozen=True, slots=True)
class ShutdownResult:
    """Immutable final result published on the owner thread."""

    state: ShutdownState
    query_outcome: QueryShutdownOutcome | None
    pipeline_report: ShutdownReport | None
    database_closed: bool
    logging_closed: bool
    error: str | None = None


class ShutdownCoordinator(QObject):
    """Run blocking drains away from Qt and finalize infrastructure on its owner thread."""

    state_changed = Signal(object, str)
    background_finished = Signal(object)
    finished = Signal(object)

    _ALLOWED_TRANSITIONS: ClassVar[dict[ShutdownState, frozenset[ShutdownState]]] = {
        ShutdownState.RUNNING: frozenset({ShutdownState.QUERY_DRAINING}),
        ShutdownState.QUERY_DRAINING: frozenset(
            {
                ShutdownState.PIPELINE_STOPPING,
                ShutdownState.INCOMPLETE_TIMEOUT,
                ShutdownState.FAILED,
            }
        ),
        ShutdownState.PIPELINE_STOPPING: frozenset(
            {
                ShutdownState.INFRASTRUCTURE_CLOSING,
                ShutdownState.INCOMPLETE_TIMEOUT,
                ShutdownState.FAILED,
            }
        ),
        ShutdownState.INFRASTRUCTURE_CLOSING: frozenset(
            {ShutdownState.COMPLETED, ShutdownState.FAILED}
        ),
        ShutdownState.COMPLETED: frozenset(),
        ShutdownState.INCOMPLETE_TIMEOUT: frozenset({ShutdownState.QUERY_DRAINING}),
        ShutdownState.FAILED: frozenset({ShutdownState.QUERY_DRAINING}),
    }

    def __init__(
        self,
        query_executor: QueryExecutor,
        pipeline_provider: Callable[[], CapturePipeline | None],
        database: Database,
        close_admission: Callable[[], None],
        *,
        query_timeout_s: float = 1.0,
        parent: QObject | None = None,
    ) -> None:
        """Bind existing resources without taking ownership of workers or connections."""
        super().__init__(parent)
        self._query_executor = query_executor
        self._pipeline_provider = pipeline_provider
        self._database = database
        self._close_admission = close_admission
        self._query_timeout_s = query_timeout_s
        self._state = ShutdownState.RUNNING
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._owner_thread_id = threading.get_ident()
        self._retry_allowed = False
        self._result: ShutdownResult | None = None
        self.background_finished.connect(self._finalize, Qt.ConnectionType.QueuedConnection)

    def shutdown_status(self) -> ShutdownState:
        """Return the latest state under the coordinator lock."""
        with self._lock:
            return self._state

    def result(self) -> ShutdownResult | None:
        """Return the immutable result once owner-thread finalization completed."""
        with self._lock:
            return self._result

    def request_shutdown(self) -> bool:
        """Close admission once and launch the sole background drain coordinator."""
        if threading.get_ident() != self._owner_thread_id:
            return False
        with self._lock:
            retrying = self._state in {ShutdownState.INCOMPLETE_TIMEOUT, ShutdownState.FAILED}
            if self._state is not ShutdownState.RUNNING and not (retrying and self._retry_allowed):
                return False
            if self._thread is not None and self._thread.is_alive():
                return False
            self._retry_allowed = False
            self._transition_locked(ShutdownState.QUERY_DRAINING)
            self._close_admission()
            self._query_executor.close_admission()
            self._thread = threading.Thread(
                target=self.execute_background_shutdown,
                name="m13-shutdown-coordinator",
                daemon=True,
            )
            self._thread.start()
        self.state_changed.emit(ShutdownState.QUERY_DRAINING, "Waiting for read queries to finish")
        return True

    def execute_background_shutdown(self) -> None:
        """Drain queries, then stop capture, without Qt or infrastructure cleanup calls."""
        try:
            query_result = self._query_executor.shutdown(self._query_timeout_s)
            if query_result.status is not QueryShutdownStatus.COMPLETED:
                detail = (
                    "QueryExecutor drain timed out"
                    if query_result.status is QueryShutdownStatus.INCOMPLETE_TIMEOUT
                    else "QueryExecutor shutdown failed"
                )
                self.background_finished.emit(
                    BackgroundShutdownResult(
                        False,
                        None,
                        detail,
                        query_result,
                        ShutdownState.INCOMPLETE_TIMEOUT
                        if query_result.status is QueryShutdownStatus.INCOMPLETE_TIMEOUT
                        else ShutdownState.FAILED,
                    )
                )
                return
            with self._lock:
                self._transition_locked(ShutdownState.PIPELINE_STOPPING)
            self.state_changed.emit(self._state, "Stopping capture pipeline")
            pipeline = self._pipeline_provider()
            report = pipeline.shutdown() if pipeline is not None else None
            if pipeline is not None and (report is None or pipeline.is_running()):
                self.background_finished.emit(
                    BackgroundShutdownResult(
                        True,
                        report,
                        "Capture pipeline is still running",
                        query_result,
                        ShutdownState.INCOMPLETE_TIMEOUT,
                    )
                )
                return
            if report is not None and report.status is ShutdownStatus.INCOMPLETE_TIMEOUT:
                self.background_finished.emit(
                    BackgroundShutdownResult(
                        True,
                        report,
                        report.detail or "Pipeline timed out",
                        query_result,
                        ShutdownState.INCOMPLETE_TIMEOUT,
                    )
                )
                return
            if report is not None and report.status not in {
                ShutdownStatus.COMPLETED,
                ShutdownStatus.CANCELLED,
            }:
                self.background_finished.emit(
                    BackgroundShutdownResult(
                        True,
                        report,
                        report.detail or "Pipeline failed",
                        query_result,
                        ShutdownState.FAILED,
                    )
                )
                return
            self.background_finished.emit(
                BackgroundShutdownResult(True, report, None, query_result)
            )
        except Exception as error:
            self.background_finished.emit(
                BackgroundShutdownResult(
                    False,
                    None,
                    str(error) or type(error).__name__,
                    None,
                    ShutdownState.FAILED,
                )
            )

    @Slot(object)
    def _finalize(self, result: BackgroundShutdownResult) -> None:
        """Close Database and logging only on the Qt owner thread after confirmed drains."""
        if result.error is not None:
            state = result.failure_state or ShutdownState.FAILED
            final = ShutdownResult(
                state,
                result.query_outcome,
                result.pipeline_report,
                False,
                False,
                result.error,
            )
            self._publish_final(final, retry_allowed=True)
            return
        with self._lock:
            self._transition_locked(ShutdownState.INFRASTRUCTURE_CLOSING)
        self.state_changed.emit(
            ShutdownState.INFRASTRUCTURE_CLOSING,
            "Closing application resources",
        )
        try:
            self._database.close()
            shutdown_logging()
        except Exception as error:
            final = ShutdownResult(
                ShutdownState.FAILED,
                result.query_outcome,
                result.pipeline_report,
                False,
                False,
                str(error) or type(error).__name__,
            )
            self._publish_final(final, retry_allowed=False)
            return
        final = ShutdownResult(
            ShutdownState.COMPLETED,
            result.query_outcome,
            result.pipeline_report,
            True,
            True,
        )
        self._publish_final(final, retry_allowed=False)

    def _publish_final(self, result: ShutdownResult, *, retry_allowed: bool) -> None:
        """Publish state/result from the owner thread exactly once per attempt."""
        with self._lock:
            self._transition_locked(result.state)
            self._result = result
            self._retry_allowed = retry_allowed
            self._thread = None
        detail = result.error or (
            "Shutdown complete" if result.state is ShutdownState.COMPLETED else "Shutdown failed"
        )
        self.state_changed.emit(result.state, detail)
        self.finished.emit(result)

    def _transition_locked(self, target: ShutdownState) -> None:
        """Apply one state transition while the coordinator lock is held."""
        if target is self._state:
            return
        if target not in self._ALLOWED_TRANSITIONS[self._state]:
            raise RuntimeError(f"Недопустимый переход shutdown: {self._state} → {target}")
        self._state = target
