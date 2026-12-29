"""Presentation boundary for the M13 Live Monitor page."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from typing import TypeVar

from PySide6.QtCore import QObject, Signal

from cybertraffic_analyzer.application.dto.network_dto import (
    LiveMonitorSnapshot,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.application.ports import LiveCaptureLifecyclePort
from cybertraffic_analyzer.application.use_cases.query_interfaces import QueryInterfacesUseCase
from cybertraffic_analyzer.application.use_cases.query_live_monitor import QueryLiveMonitorUseCase
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryExecutor,
    QuerySubmission,
    QuerySubmissionStatus,
)
from cybertraffic_analyzer.presentation.components.refresh_coordinator import RefreshCoordinator
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsController,
    DiagnosticsOutcome,
    PlatformDiagnosticsView,
)

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class LiveInterfaceCapabilities:
    """Presentation-safe capabilities row for the selected interface."""

    kind: str
    reports_driver_drops: bool
    supports_pacing: bool


@dataclass(frozen=True, slots=True)
class InterfaceRow:
    """Presentation-safe immutable interface row for Live Monitor."""

    id: str
    name: str
    description: str
    is_loopback: bool
    is_up: bool
    addresses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LiveThroughput:
    """Delta throughput calculated only from two accepted immutable snapshots."""

    frames_per_second: float | None
    bytes_per_second: float | None
    stalled: bool


class LiveMonitorController(QObject):
    """Adapt Application live-monitor and lifecycle ports to immutable UI values."""

    operation_finished = Signal(str, object)

    def __init__(
        self,
        query_live_monitor: QueryLiveMonitorUseCase,
        query_interfaces: QueryInterfacesUseCase,
        lifecycle: LiveCaptureLifecyclePort,
        executor: QueryExecutor,
        diagnostics_controller: DiagnosticsController | None = None,
        parent: QObject | None = None,
    ) -> None:
        """Store only Application boundaries and one shared bounded executor."""
        super().__init__(parent)
        self._query_live_monitor = query_live_monitor
        self._query_interfaces = query_interfaces
        self._lifecycle = lifecycle
        self._executor = executor
        self._diagnostics_controller = diagnostics_controller
        self.refresh_coordinator = RefreshCoordinator(executor, self)

    def query_live_monitor(self) -> LiveMonitorSnapshot:
        """Return one synchronous Application projection for unit callers."""
        return self._query_live_monitor.execute()

    def refresh(self) -> None:
        """Request a coalesced, non-blocking live snapshot refresh."""
        self.refresh_coordinator.request(
            "live-monitor",
            self._query_live_monitor.execute,
            empty_predicate=lambda _snapshot: False,
        )

    def query_interfaces(self) -> QuerySubmission[tuple[InterfaceRow, ...]]:
        """Enumerate interfaces off the GUI thread."""

        def operation() -> tuple[InterfaceRow, ...]:
            return tuple(
                InterfaceRow(
                    id=interface.id,
                    name=interface.name,
                    description=interface.description,
                    is_loopback=interface.is_loopback,
                    is_up=interface.is_up,
                    addresses=tuple(interface.addresses),
                )
                for interface in self._query_interfaces.execute()
            )

        return self._submit(
            "interfaces",
            operation,
        )

    def query_capabilities(self, interface_id: str) -> QuerySubmission[LiveInterfaceCapabilities]:
        """Read capabilities without opening the selected source."""

        def operation() -> LiveInterfaceCapabilities:
            if not interface_id:
                raise ValueError("Интерфейс для capabilities не выбран")
            capabilities = self._lifecycle.capabilities(interface_id)
            return LiveInterfaceCapabilities(
                kind=capabilities.kind.value,
                reports_driver_drops=capabilities.reports_driver_drops,
                supports_pacing=capabilities.supports_pacing,
            )

        return self._submit("capabilities", operation)

    def query_diagnostics(
        self,
    ) -> QuerySubmission[DiagnosticsOutcome[PlatformDiagnosticsView] | None]:
        """Run the read-only Npcap/permission probe away from the GUI thread."""
        if self._diagnostics_controller is None:
            return self._submit("diagnostics", lambda: None)
        return self._submit("diagnostics", self._diagnostics_controller.query)

    def start_capture(self, interface_id: str) -> QuerySubmission[SessionStartResult]:
        """Start capture through the lifecycle boundary without blocking Qt."""
        return self._submit("start", lambda: self._lifecycle.start(interface_id))

    def stop_capture(self) -> QuerySubmission[ShutdownReport]:
        """Stop capture through the existing bounded shutdown boundary."""
        return self._submit("stop", self._lifecycle.stop)

    def _submit(self, resource: str, operation: Callable[[], _T]) -> QuerySubmission[_T]:
        """Submit work and marshal completion back through a Qt signal."""
        submission = self._executor.submit(resource, operation)
        if submission.status is not QuerySubmissionStatus.ACCEPTED:
            self.operation_finished.emit(resource, RuntimeError("Запрос отклонён executor"))
            return submission
        submission.future.add_done_callback(
            lambda future: self._publish_operation(resource, future)
        )
        return submission

    def _publish_operation(self, resource: str, future: Future[_T]) -> None:
        """Publish a typed result or explicit exception without touching widgets."""
        if future.cancelled():
            self.operation_finished.emit(resource, RuntimeError("Запрос отменён"))
            return
        try:
            value = future.result()
        except Exception as error:
            self.operation_finished.emit(resource, error)
        else:
            self.operation_finished.emit(resource, value)

    @staticmethod
    def calculate_throughput(
        previous: LiveMonitorSnapshot | None,
        current: LiveMonitorSnapshot,
    ) -> LiveThroughput:
        """Calculate safe deltas, rejecting reset/session/stale samples."""
        if (
            previous is None
            or not previous.available
            or not current.available
            or previous.session_id != current.session_id
            or previous.stale
            or current.stale
        ):
            return LiveThroughput(None, None, stalled=False)
        elapsed_us = current.captured_at_us - previous.captured_at_us
        previous_frames = previous.counters.frames_received
        current_frames = current.counters.frames_received
        if elapsed_us <= 0 or previous_frames is None or current_frames is None:
            return LiveThroughput(None, None, stalled=False)
        frame_delta = current_frames - previous_frames
        if frame_delta < 0:
            return LiveThroughput(None, None, stalled=False)
        frame_rate = frame_delta * 1_000_000 / elapsed_us

        bytes_rate: float | None = None
        previous_bytes = previous.counters.bytes_received
        current_bytes = current.counters.bytes_received
        if previous_bytes is not None and current_bytes is not None:
            byte_delta = current_bytes - previous_bytes
            if byte_delta < 0:
                return LiveThroughput(None, None, stalled=False)
            bytes_rate = byte_delta * 1_000_000 / elapsed_us
        return LiveThroughput(frame_rate, bytes_rate, stalled=frame_delta == 0)
