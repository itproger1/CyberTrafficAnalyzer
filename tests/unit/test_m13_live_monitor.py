"""Targeted M13 Step 2 tests for projection, throughput and lifecycle boundaries."""

from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    LiveMonitorHealth,
    LiveMonitorSnapshot,
    PipelineSnapshot,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.ports import LiveCaptureLifecyclePort
from cybertraffic_analyzer.application.use_cases.query_interfaces import QueryInterfacesUseCase
from cybertraffic_analyzer.application.use_cases.query_live_monitor import QueryLiveMonitorUseCase
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureStatistics,
    NetworkInterface,
    SessionState,
    SourceCapabilities,
)
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import (
    LiveMonitorController,
)


def _snapshot(
    *,
    session_id: str = "s1",
    frames: int = 10,
    decoded: int = 8,
    writer_degraded: bool = False,
    last_error: str | None = None,
) -> PipelineSnapshot:
    """Build one valid immutable pipeline snapshot for deterministic tests."""
    return PipelineSnapshot(
        session_id=session_id,
        session_state=SessionState.OPEN,
        statistics=CaptureStatistics(
            frames_received=frames,
            frames_dropped_driver=1,
            frames_dropped_queue=2,
            decode_errors=2,
        ),
        frames_decoded=decoded,
        flows_open=3,
        flows_closed=4,
        events_written=5,
        q1_depth=6,
        q2_depth=7,
        writer_degraded=writer_degraded,
        last_error=last_error,
    )


class _SnapshotPort:
    """Deterministic status boundary fake."""

    def __init__(self, snapshot: PipelineSnapshot | None) -> None:
        self.snapshot = snapshot

    def current_snapshot(self) -> PipelineSnapshot | None:
        return self.snapshot


def test_projection_maps_immutable_source_fields_without_mutating_pipeline() -> None:
    """The projection maps every available field and leaves M10 unchanged."""
    source = _snapshot()
    before = source
    use_case = QueryLiveMonitorUseCase(_SnapshotPort(source), lambda: 100, stale_after_us=10)

    projected = use_case.execute()

    assert source == before
    assert projected.session_id == "s1"
    assert projected.captured_at_us == 100
    assert projected.counters.frames_received == 10
    assert projected.counters.frames_decoded == 8
    assert projected.counters.frames_dropped == 3
    assert projected.counters.decode_errors == 2
    assert projected.counters.flows_open == 3
    assert projected.counters.flows_closed == 4
    assert projected.counters.events_written == 5
    assert projected.counters.q1_depth == 6
    assert projected.counters.q2_depth == 7
    assert projected.counters.bytes_received is None
    assert projected.health is LiveMonitorHealth.HEALTHY
    with pytest.raises(FrozenInstanceError):
        projected.session_id = "changed"  # type: ignore[misc]


def test_projection_handles_unavailable_and_stale_pipeline() -> None:
    """No active pipeline is explicit, and an unchanged source becomes stale."""
    clock = iter((100, 105, 111, 116))
    port = _SnapshotPort(None)
    use_case = QueryLiveMonitorUseCase(port, lambda: next(clock), stale_after_us=10)

    unavailable = use_case.execute()
    assert unavailable.available is False
    assert unavailable.health is LiveMonitorHealth.UNAVAILABLE
    assert unavailable.counters.frames_received is None

    port.snapshot = _snapshot()
    first = use_case.execute()
    second = use_case.execute()
    assert first.stale is False
    assert second.stale is False

    # The third call is after the last unchanged snapshot by more than policy.
    stale = use_case.execute()
    assert stale.stale is True
    assert stale.health is LiveMonitorHealth.STALE


def test_projection_reports_writer_degraded() -> None:
    """Writer failure remains observable in the immutable health projection."""
    use_case = QueryLiveMonitorUseCase(
        _SnapshotPort(_snapshot(writer_degraded=True, last_error="disk full")),
        lambda: 100,
    )

    result = use_case.execute()

    assert result.health is LiveMonitorHealth.DEGRADED
    assert result.writer_degraded is True
    assert result.last_error == "disk full"


def _projected(
    session_id: str,
    captured_at_us: int,
    frames: int,
    *,
    stale: bool = False,
) -> LiveMonitorSnapshot:
    """Build a projection fixture for throughput tests."""
    use_case = QueryLiveMonitorUseCase(_SnapshotPort(_snapshot()), lambda: captured_at_us)
    value = use_case.execute()
    return LiveMonitorSnapshot(
        session_id=session_id,
        captured_at_us=captured_at_us,
        counters=type(value.counters)(
            frames_received=frames,
            frames_decoded=frames,
            frames_dropped=0,
            decode_errors=0,
            flows_open=0,
            flows_closed=0,
            events_written=0,
            q1_depth=0,
            q2_depth=0,
        ),
        session_state=SessionState.OPEN,
        writer_degraded=False,
        last_error=None,
        health=LiveMonitorHealth.STALE if stale else LiveMonitorHealth.HEALTHY,
        available=True,
        stale=stale,
    )


@pytest.mark.parametrize(
    ("previous", "current"),
    [
        (_projected("s1", 100, 30), _projected("s1", 200, 10)),
        (_projected("s1", 100, 10), _projected("s2", 200, 30)),
        (_projected("s1", 100, 10, stale=True), _projected("s1", 200, 30)),
    ],
)
def test_throughput_rejects_reset_session_change_and_stale_samples(
    previous: LiveMonitorSnapshot, current: LiveMonitorSnapshot
) -> None:
    """Only monotonic snapshots from one fresh session produce throughput."""
    result = LiveMonitorController.calculate_throughput(previous, current)
    assert result.frames_per_second is None


def test_throughput_and_stalled_source_are_deterministic() -> None:
    """A normal delta is deterministic and zero delta is explicitly stalled."""
    normal = LiveMonitorController.calculate_throughput(
        _projected("s1", 1_000_000, 10), _projected("s1", 2_000_000, 30)
    )
    stalled = LiveMonitorController.calculate_throughput(
        _projected("s1", 1_000_000, 30), _projected("s1", 2_000_000, 30)
    )
    assert normal.frames_per_second == 20.0
    assert normal.bytes_per_second is None
    assert stalled.frames_per_second == 0.0
    assert stalled.stalled is True


class _Lifecycle(LiveCaptureLifecyclePort):
    """Lifecycle fake used to prove controller calls stay on executor workers."""

    def capabilities(self, interface_id: str) -> SourceCapabilities:
        assert interface_id == "eth0"
        return SourceCapabilities.for_live()

    def start(self, interface_id: str) -> SessionStartResult:
        assert interface_id == "eth0"
        return SessionStartResult()

    def stop(self) -> ShutdownReport:
        return ShutdownReport(ShutdownStatus.COMPLETED)


class _FailingLifecycle(_Lifecycle):
    """Lifecycle fake for explicit start/stop/capability failures."""

    def capabilities(self, interface_id: str) -> SourceCapabilities:
        raise RuntimeError(f"capabilities unavailable: {interface_id}")

    def start(self, interface_id: str) -> SessionStartResult:
        return SessionStartResult(ok=False, reason=f"start failed: {interface_id}")

    def stop(self) -> ShutdownReport:
        return ShutdownReport(ShutdownStatus.FAILED, detail="stop failed")


def test_controller_runs_interfaces_capabilities_and_lifecycle_off_gui_call() -> None:
    """Controller submits all potentially blocking operations asynchronously."""
    interface = NetworkInterface("eth0", "Ethernet", "test", False, True, ())
    executor = QueryExecutor()
    controller = LiveMonitorController(
        QueryLiveMonitorUseCase(_SnapshotPort(None), lambda: 100),
        QueryInterfacesUseCase(lambda: (interface,)),
        _Lifecycle(),
        executor,
    )
    try:
        interfaces = controller.query_interfaces().future.result(timeout=1)
        capabilities = controller.query_capabilities("eth0").future.result(timeout=1)
        started = controller.start_capture("eth0").future.result(timeout=1)
        stopped = controller.stop_capture().future.result(timeout=1)
    finally:
        outcome = executor.shutdown(1)

    assert outcome.active_tasks == 0
    assert interfaces[0].id == "eth0"
    assert capabilities.reports_driver_drops is True
    assert started.ok is True
    assert stopped.status is ShutdownStatus.COMPLETED


def test_controller_preserves_empty_interfaces_and_lifecycle_failures() -> None:
    """Unavailable interfaces and failed commands remain explicit outcomes."""
    executor = QueryExecutor()
    controller = LiveMonitorController(
        QueryLiveMonitorUseCase(_SnapshotPort(None), lambda: 100),
        QueryInterfacesUseCase(lambda: ()),
        _FailingLifecycle(),
        executor,
    )
    try:
        interfaces = controller.query_interfaces().future.result(timeout=1)
        capabilities = controller.query_capabilities("eth0").future
        started = controller.start_capture("eth0").future.result(timeout=1)
        stopped = controller.stop_capture().future.result(timeout=1)
    finally:
        executor.shutdown(1)

    assert interfaces == ()
    with pytest.raises(RuntimeError, match="capabilities unavailable"):
        capabilities.result(timeout=1)
    assert started.ok is False
    assert started.reason == "start failed: eth0"
    assert stopped.status is ShutdownStatus.FAILED
