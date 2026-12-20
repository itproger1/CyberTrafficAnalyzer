"""Controlled tests for the Bootstrap shutdown coordinator."""

from __future__ import annotations

import threading
from collections.abc import Callable

import pytest
from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.bootstrap import shutdown_coordinator as coordinator_module
from cybertraffic_analyzer.bootstrap.shutdown_coordinator import ShutdownCoordinator, ShutdownState
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryShutdownOutcome,
    QueryShutdownStatus,
)
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SectionDescriptor,
    SectionRegistry,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow


class _QueryExecutor:
    def __init__(self, outcome: QueryShutdownOutcome) -> None:
        self.outcome = outcome
        self.admission_open = True
        self.calls: list[str] = []
        self.release: threading.Event | None = None
        self.started: threading.Event | None = None

    def close_admission(self) -> int:
        self.calls.append("close_admission")
        self.admission_open = False
        return 0

    def shutdown(self, timeout_s: float) -> QueryShutdownOutcome:
        self.calls.append("query_shutdown")
        if self.started is not None:
            self.started.set()
        if self.release is not None and not self.release.wait(timeout_s):
            return QueryShutdownOutcome(QueryShutdownStatus.INCOMPLETE_TIMEOUT, 0, 1)
        return self.outcome


class _Pipeline:
    def __init__(self, report: ShutdownReport, calls: list[str]) -> None:
        self.report = report
        self.calls = calls

    def shutdown(self) -> ShutdownReport:
        self.calls.append("pipeline_shutdown")
        return self.report

    def is_running(self) -> bool:
        return False


class _Database:
    def __init__(self, calls: list[str]) -> None:
        self.calls = calls
        self.is_open = True

    def close(self) -> None:
        self.calls.append("database_close")
        self.is_open = False


@pytest.fixture(scope="module")
def app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _run_until(app: QApplication, predicate: Callable[[], bool]) -> bool:
    loop = QEventLoop()
    timer = QTimer()
    timer.setInterval(1)
    timer.timeout.connect(lambda: loop.quit() if predicate() else None)
    timer.start()
    QTimer.singleShot(2_000, loop.quit)
    loop.exec()
    timer.stop()
    return predicate()


def test_shutdown_orders_queries_pipeline_database_and_logging(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 2, 0))
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]
    owner_thread = threading.get_ident()
    state_threads: list[int] = []
    coordinator.state_changed.connect(
        lambda _state, _detail: state_threads.append(threading.get_ident())
    )

    assert coordinator.request_shutdown()
    assert not coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.COMPLETED)

    assert query.calls[0] == "close_admission"
    assert calls == ["pipeline_shutdown", "database_close", "logging_close"]
    assert set(state_threads) == {owner_thread}
    assert coordinator.shutdown_status() is ShutdownState.COMPLETED


def test_shutdown_publishes_typed_result_and_ordered_state_machine(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 1, 0))
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]
    states: list[ShutdownState] = []
    finished: list[tuple[int, object]] = []
    owner_thread = threading.get_ident()
    coordinator.state_changed.connect(lambda state, _detail: states.append(state))
    coordinator.finished.connect(lambda result: finished.append((threading.get_ident(), result)))

    assert coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.COMPLETED)

    assert states == [
        ShutdownState.QUERY_DRAINING,
        ShutdownState.PIPELINE_STOPPING,
        ShutdownState.INFRASTRUCTURE_CLOSING,
        ShutdownState.COMPLETED,
    ]
    assert len(finished) == 1
    assert finished[0][0] == owner_thread
    result = coordinator.result()
    assert result is finished[0][1]
    assert result is not None
    assert result.state is ShutdownState.COMPLETED
    assert result.query_outcome is not None
    assert result.database_closed
    assert result.logging_closed


@pytest.mark.parametrize(
    ("outcome", "expected_state", "pipeline_runs"),
    [
        (
            QueryShutdownOutcome(QueryShutdownStatus.INCOMPLETE_TIMEOUT, 0, 1),
            ShutdownState.INCOMPLETE_TIMEOUT,
            False,
        ),
        (
            QueryShutdownOutcome(QueryShutdownStatus.FAILED, 0, 0),
            ShutdownState.FAILED,
            False,
        ),
    ],
)
def test_query_failure_keeps_pipeline_and_database_open(
    monkeypatch, app, outcome, expected_state, pipeline_runs
) -> None:
    calls: list[str] = []
    query = _QueryExecutor(outcome)
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]

    assert coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is expected_state)

    assert ("pipeline_shutdown" in calls) is pipeline_runs
    assert database.is_open
    assert "database_close" not in calls


def test_pipeline_timeout_does_not_close_database_or_logging(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]

    assert coordinator.request_shutdown()
    assert _run_until(
        app, lambda: coordinator.shutdown_status() is ShutdownState.INCOMPLETE_TIMEOUT
    )

    assert calls == ["pipeline_shutdown"]
    assert database.is_open


def test_pipeline_failure_keeps_database_open(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.FAILED, detail="worker failed"), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]

    assert coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.FAILED)
    assert database.is_open
    assert "database_close" not in calls


def test_pipeline_timeout_can_be_retried_without_a_second_coordinator(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))

    class _RetryPipeline(_Pipeline):
        attempts = 0

        def shutdown(self) -> ShutdownReport:
            self.attempts += 1
            self.calls.append("pipeline_shutdown")
            if self.attempts == 1:
                return ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT)
            return ShutdownReport(ShutdownStatus.COMPLETED)

    pipeline = _RetryPipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]

    assert coordinator.request_shutdown()
    assert _run_until(
        app, lambda: coordinator.shutdown_status() is ShutdownState.INCOMPLETE_TIMEOUT
    )
    assert coordinator.request_shutdown()
    assert not coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.COMPLETED)

    assert pipeline.attempts == 2
    assert calls == [
        "pipeline_shutdown",
        "pipeline_shutdown",
        "database_close",
        "logging_close",
    ]
    assert coordinator.result() is not None
    assert coordinator.result().state is ShutdownState.COMPLETED


def test_active_capture_is_stopped_before_infrastructure_cleanup(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))

    class _ActivePipeline(_Pipeline):
        running = True

        def shutdown(self) -> ShutdownReport:
            assert self.running
            self.calls.append("pipeline_shutdown")
            self.running = False
            return self.report

        def is_running(self) -> bool:
            return self.running

    pipeline = _ActivePipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]

    assert coordinator.request_shutdown()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.COMPLETED)
    assert not pipeline.running
    assert calls == ["pipeline_shutdown", "database_close", "logging_close"]


def test_shell_stays_responsive_during_query_drain(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))
    query.release = threading.Event()
    query.started = threading.Event()
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.COMPLETED), calls)
    database = _Database(calls)
    owner_thread = threading.get_ident()
    state_threads: list[int] = []
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]
    coordinator.state_changed.connect(
        lambda _state, _detail: state_threads.append(threading.get_ident())
    )
    registry = SectionRegistry(
        (SectionDescriptor("00", "Home", "00", lambda parent: QWidget(parent)),)
    )
    window = ShellWindow(registry, "CTA", 900, 600, shutdown_coordinator=coordinator)
    ticks = 0
    timer = QTimer()

    def heartbeat() -> None:
        nonlocal ticks
        ticks += 1
        if ticks == 3:
            query.release.set()

    timer.timeout.connect(heartbeat)
    timer.start(5)
    window.show()
    window.close()
    assert window.isVisible()
    assert _run_until(app, lambda: coordinator.shutdown_status() is ShutdownState.COMPLETED)
    timer.stop()
    assert query.started is not None and query.started.is_set()
    assert ticks >= 3
    assert set(state_threads) == {owner_thread}
    assert not window.isVisible()
    assert calls == ["pipeline_shutdown", "database_close", "logging_close"]


def test_shell_stays_open_and_reports_pipeline_timeout(monkeypatch, app) -> None:
    calls: list[str] = []
    query = _QueryExecutor(QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, 0, 0))
    pipeline = _Pipeline(ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT), calls)
    database = _Database(calls)
    monkeypatch.setattr(
        coordinator_module, "shutdown_logging", lambda: calls.append("logging_close")
    )
    coordinator = ShutdownCoordinator(query, lambda: pipeline, database, lambda: None)  # type: ignore[arg-type]
    registry = SectionRegistry(
        (SectionDescriptor("00", "Home", "00", lambda parent: QWidget(parent)),)
    )
    window = ShellWindow(registry, "CTA", 900, 600, shutdown_coordinator=coordinator)
    window.show()
    window.close()

    assert _run_until(
        app, lambda: coordinator.shutdown_status() is ShutdownState.INCOMPLETE_TIMEOUT
    )
    assert window.isVisible()
    status = window.findChild(QLabel, "ShutdownStatus")
    assert status is not None
    assert "incomplete_timeout" in status.text()
    assert database.is_open
