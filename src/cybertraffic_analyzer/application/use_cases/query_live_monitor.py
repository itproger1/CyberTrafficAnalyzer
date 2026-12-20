"""Application projection for the active live capture pipeline."""

from collections.abc import Callable
from threading import Lock

from cybertraffic_analyzer.application.dto.network_dto import (
    LiveMonitorCounters,
    LiveMonitorHealth,
    LiveMonitorSnapshot,
)
from cybertraffic_analyzer.application.ports import PipelineSnapshotQueryPort
from cybertraffic_analyzer.domain.network.entities.capture import SessionState

DEFAULT_STALE_AFTER_US = 2_000_000


class QueryLiveMonitorUseCase:
    """Project the active immutable pipeline snapshot without exposing internals."""

    def __init__(
        self,
        pipeline_snapshots: PipelineSnapshotQueryPort,
        clock: Callable[[], int],
        *,
        stale_after_us: int = DEFAULT_STALE_AFTER_US,
    ) -> None:
        """Store the status boundary, application clock and refresh-age policy."""
        if stale_after_us < 0:
            raise ValueError("Порог stale live monitor не может быть отрицательным")
        self._pipeline_snapshots = pipeline_snapshots
        self._clock = clock
        self._stale_after_us = stale_after_us
        self._lock = Lock()
        self._last_snapshot: object | None = None
        self._last_changed_at_us: int | None = None

    def execute(self) -> LiveMonitorSnapshot:
        """Return a truthful projection at the injected publication boundary."""
        captured_at_us = self._clock()
        if captured_at_us <= 0:
            raise ValueError("Application clock live monitor должен быть положительным")
        snapshot = self._pipeline_snapshots.current_snapshot()
        if snapshot is None:
            with self._lock:
                self._last_snapshot = None
                self._last_changed_at_us = None
            return LiveMonitorSnapshot(
                session_id=None,
                captured_at_us=captured_at_us,
                counters=LiveMonitorCounters.unavailable(),
                session_state=None,
                writer_degraded=None,
                last_error=None,
                health=LiveMonitorHealth.UNAVAILABLE,
                available=False,
                stale=False,
            )

        with self._lock:
            changed = snapshot != self._last_snapshot
            if changed or self._last_changed_at_us is None:
                self._last_changed_at_us = captured_at_us
            self._last_snapshot = snapshot
            age_us = captured_at_us - self._last_changed_at_us
            stale = age_us >= self._stale_after_us

        health = (
            LiveMonitorHealth.STALE
            if stale
            else LiveMonitorHealth.DEGRADED
            if (
                snapshot.writer_degraded
                or snapshot.last_error is not None
                or snapshot.session_state is SessionState.FAILED
            )
            else LiveMonitorHealth.HEALTHY
        )
        return LiveMonitorSnapshot(
            session_id=snapshot.session_id,
            captured_at_us=captured_at_us,
            counters=LiveMonitorCounters.from_pipeline(snapshot),
            session_state=snapshot.session_state,
            writer_degraded=snapshot.writer_degraded,
            last_error=snapshot.last_error,
            health=health,
            available=True,
            stale=stale,
        )
