"""Targeted M13 Step 3 controller and lifecycle-boundary tests."""

from pathlib import Path
from threading import Event
from typing import cast

from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapFormat,
    PcapImportSnapshot,
    PcapImportState,
    PcapPreparation,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.ports import PcapImportLifecyclePort
from cybertraffic_analyzer.application.use_cases.query_flows import QueryFlowsUseCase
from cybertraffic_analyzer.application.use_cases.query_protocol_totals import (
    QueryProtocolTotalsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_events import (
    QuerySecurityEventsUseCase,
)
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.controllers.capture_controller import (
    CaptureController,
    CaptureOutcome,
)


class _Lifecycle(PcapImportLifecyclePort):
    """Deterministic fake at the Application boundary."""

    def __init__(self) -> None:
        self.started = Event()
        self.release_start = Event()
        self.snapshot = PcapImportSnapshot(PcapImportState.IDLE)

    def prepare(self, path: Path | str) -> PcapPreparation:
        return PcapPreparation(str(path), PcapFormat.PCAP, "PCAP, test", 12, "a" * 64)

    def start(self, path: Path | str) -> SessionStartResult:
        del path
        self.started.set()
        self.release_start.wait(1)
        self.snapshot = PcapImportSnapshot(
            PcapImportState.RUNNING,
            path="capture.pcap",
            session_id="s1",
        )
        return SessionStartResult()

    def stop(self) -> ShutdownReport:
        self.snapshot = PcapImportSnapshot(
            PcapImportState.COMPLETED,
            path="capture.pcap",
            session_id="s1",
            persistence_confirmed=True,
        )
        return ShutdownReport(ShutdownStatus.COMPLETED)

    def status(self) -> PcapImportSnapshot:
        return self.snapshot


class _UseCase:
    """Small query-use-case fake recording typed requests."""

    def __init__(self, value: object) -> None:
        self.value = value
        self.calls: list[object] = []

    def execute(self, query: object) -> object:
        self.calls.append(query)
        return self.value


def _controller(
    lifecycle: PcapImportLifecyclePort,
    executor: QueryExecutor,
) -> CaptureController:
    """Build a controller with immutable fake query results."""
    return CaptureController(
        lifecycle,
        cast(QueryFlowsUseCase, _UseCase((1,))),
        cast(QueryProtocolTotalsUseCase, _UseCase((1, 2))),
        cast(QuerySecurityEventsUseCase, _UseCase((1, 2, 3))),
        executor,
    )


def test_prepare_start_stop_are_typed_and_start_is_not_parallel() -> None:
    """Duplicate start is rejected while the first import operation is active."""
    lifecycle = _Lifecycle()
    executor = QueryExecutor()
    controller = _controller(lifecycle, executor)
    try:
        prepared = controller.prepare("capture.pcap").future.result(timeout=1)
        first = controller.start("capture.pcap")
        assert lifecycle.started.wait(1)
        second = controller.start("capture.pcap").future.result(timeout=1)
        lifecycle.release_start.set()
        started = first.future.result(timeout=1)
        stopped = controller.stop().future.result(timeout=1)
    finally:
        lifecycle.release_start.set()
        executor.shutdown(1)

    assert isinstance(prepared, CaptureOutcome)
    assert prepared.ok is True
    assert second.ok is False
    assert "уже выполняется" in second.error_message
    assert started.ok is True
    assert stopped.value is not None
    assert stopped.value.status is ShutdownStatus.COMPLETED


def test_results_are_queryable_only_after_persistence_confirmation() -> None:
    """Flows/protocols/events use typed read queries after lifecycle completion."""
    lifecycle = _Lifecycle()
    lifecycle.snapshot = PcapImportSnapshot(
        PcapImportState.COMPLETED,
        path="capture.pcap",
        session_id="s1",
        persistence_confirmed=True,
    )
    executor = QueryExecutor()
    controller = _controller(lifecycle, executor)
    try:
        result = controller.query_results("s1").future.result(timeout=1)
    finally:
        executor.shutdown(1)

    assert result.ok is True
    assert result.value is not None
    assert result.value.flows_count == 1
    assert result.value.protocols_count == 2
    assert result.value.events_count == 3


def test_results_before_persistence_are_explicitly_unavailable() -> None:
    """No query is issued while persistence has not been confirmed."""
    lifecycle = _Lifecycle()
    executor = QueryExecutor()
    controller = _controller(lifecycle, executor)
    try:
        result = controller.query_results("s1").future.result(timeout=1)
    finally:
        executor.shutdown(1)

    assert result.ok is False
    assert "persistence" in result.error_message
