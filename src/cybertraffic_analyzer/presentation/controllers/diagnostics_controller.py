"""Presentation adapter for immutable platform diagnostics projections."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from cybertraffic_analyzer.application.use_cases.query_platform_diagnostics import (
    QueryPlatformDiagnosticsUseCase,
)
from cybertraffic_analyzer.presentation.i18n import tr

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class DiagnosticsOutcome(Generic[_T]):
    """Immutable controller outcome for diagnostics queries."""

    ok: bool
    error_message: str
    value: _T | None = None


@dataclass(frozen=True, slots=True)
class PlatformInterfaceView:
    """Presentation-safe interface capability row."""

    id: str
    name: str
    description: str
    is_up: bool
    is_loopback: bool
    addresses: tuple[str, ...]
    reports_driver_drops: bool | None
    supports_pacing: bool | None
    capture_ready: bool | None
    warning: str | None


@dataclass(frozen=True, slots=True)
class PlatformDiagnosticsView:
    """Presentation projection with explicit unavailable states."""

    platform: str
    python_version: str | None
    driver_name: str
    driver_available: bool | None
    permissions_granted: bool | None
    permission_message: str
    interfaces: tuple[PlatformInterfaceView, ...]
    capture_ready: bool | None
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    capture_defaults: tuple[tuple[str, str], ...]


def _run(operation: Callable[[], _T]) -> DiagnosticsOutcome[_T]:
    """Convert application failures into an immutable UI outcome."""
    try:
        return DiagnosticsOutcome(ok=True, error_message="", value=operation())
    except Exception as error:
        return DiagnosticsOutcome(ok=False, error_message=str(error) or type(error).__name__)


def _state(value: bool | None) -> str:
    """Format tri-state capability values without assuming availability."""
    if value is True:
        return "available"
    if value is False:
        return "unavailable"
    return "unknown"


class DiagnosticsController:
    """Adapt the typed platform probe to read-only Settings rows."""

    def __init__(self, query_platform_diagnostics: QueryPlatformDiagnosticsUseCase) -> None:
        """Store only the Application query boundary."""
        self._query_platform_diagnostics = query_platform_diagnostics

    def query(self) -> DiagnosticsOutcome[PlatformDiagnosticsView]:
        """Return one bounded diagnostics projection."""

        def operation() -> PlatformDiagnosticsView:
            snapshot = self._query_platform_diagnostics.execute()
            defaults = snapshot.capture_defaults
            return PlatformDiagnosticsView(
                platform=snapshot.platform,
                python_version=snapshot.python_version,
                driver_name=snapshot.driver_name,
                driver_available=snapshot.driver_available,
                permissions_granted=snapshot.permissions_granted,
                permission_message=snapshot.permission_message,
                interfaces=tuple(
                    PlatformInterfaceView(
                        id=row.id,
                        name=row.name,
                        description=row.description,
                        is_up=row.is_up,
                        is_loopback=row.is_loopback,
                        addresses=row.addresses,
                        reports_driver_drops=row.reports_driver_drops,
                        supports_pacing=row.supports_pacing,
                        capture_ready=row.capture_ready,
                        warning=row.warning,
                    )
                    for row in snapshot.interfaces
                ),
                capture_ready=snapshot.capture_ready,
                warnings=snapshot.warnings,
                errors=snapshot.errors,
                capture_defaults=tuple(
                    (name, str(value))
                    for name, value in (
                        (tr("q1_maxsize"), defaults.queue_maxsize),
                        (tr("q2_maxsize"), defaults.event_queue_maxsize),
                        (tr("read_batch_frames"), defaults.read_batch_frames),
                        (tr("read_timeout_ms"), defaults.read_timeout_ms),
                        (tr("sweep_interval_ms"), defaults.sweep_interval_ms),
                        (tr("commit_interval_ms"), defaults.commit_interval_ms),
                        (tr("commit_batch_rows"), defaults.commit_batch_rows),
                        (tr("shutdown_timeout_ms"), defaults.shutdown_timeout_ms),
                    )
                ),
            )

        return _run(operation)


__all__ = [
    "DiagnosticsController",
    "DiagnosticsOutcome",
    "PlatformDiagnosticsView",
    "PlatformInterfaceView",
    "_state",
]
