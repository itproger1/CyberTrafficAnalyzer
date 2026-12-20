"""Presentation adapter for immutable SQL-backed analytics projections."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from cybertraffic_analyzer.application.dto.network_dto import AnalyticsQuery
from cybertraffic_analyzer.application.use_cases.query_analytics import QueryAnalyticsUseCase

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class AnalyticsOutcome(Generic[_T]):
    """Immutable result returned by the analytics controller."""

    ok: bool
    error_message: str
    value: _T | None = None


@dataclass(frozen=True, slots=True)
class AnalyticsSeriesView:
    """Presentation-safe analytics bucket."""

    bucket_start_us: int
    bucket_end_us: int
    flows: int
    packets: int
    bytes: int
    events: int


@dataclass(frozen=True, slots=True)
class AnalyticsProtocolSeriesView:
    """Presentation-safe protocol trend bucket."""

    bucket_start_us: int
    bucket_end_us: int
    protocol: str
    flows: int
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class AnalyticsProtocolView:
    """Presentation-safe protocol aggregate."""

    protocol: str
    flows: int
    packets: int
    bytes: int
    share: float


@dataclass(frozen=True, slots=True)
class AnalyticsSeverityView:
    """Presentation-safe severity aggregate."""

    severity: str
    events: int


@dataclass(frozen=True, slots=True)
class AnalyticsRuleView:
    """Presentation-safe rule aggregate."""

    rule_id: str
    events: int


@dataclass(frozen=True, slots=True)
class AnalyticsIncidentView:
    """Presentation-safe incident aggregate."""

    severity: str
    incidents: int


@dataclass(frozen=True, slots=True)
class AnalyticsSessionView:
    """Presentation-safe selected-session comparison row."""

    session_id: str
    flows: int
    packets: int
    bytes: int
    events: int
    incidents: int


@dataclass(frozen=True, slots=True)
class AnalyticsSessionProtocolView:
    """Presentation-safe protocol row scoped to one selected session."""

    session_id: str
    protocol: str
    flows: int
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class AnalyticsSnapshotView:
    """Immutable controller projection with enum labels formatted for the GUI."""

    series: tuple[AnalyticsSeriesView, ...]
    protocols: tuple[AnalyticsProtocolView, ...]
    severities: tuple[AnalyticsSeverityView, ...]
    rules: tuple[AnalyticsRuleView, ...]
    incidents: tuple[AnalyticsIncidentView, ...]
    sessions: tuple[AnalyticsSessionView, ...]
    protocol_series: tuple[AnalyticsProtocolSeriesView, ...] = ()
    session_protocols: tuple[AnalyticsSessionProtocolView, ...] = ()


def _run(operation: Callable[[], _T]) -> AnalyticsOutcome[_T]:
    """Convert application failures to an immutable presentation outcome."""
    try:
        return AnalyticsOutcome(ok=True, error_message="", value=operation())
    except Exception as error:
        return AnalyticsOutcome(ok=False, error_message=str(error) or type(error).__name__)


def _label(value: object) -> str:
    """Format enum-like values without exposing domain enum objects to views."""
    return str(getattr(value, "value", value))


class AnalyticsController:
    """Adapt the one analytics use case to immutable presentation rows."""

    def __init__(self, query_analytics: QueryAnalyticsUseCase) -> None:
        """Store the injected application use case only."""
        self._query_analytics = query_analytics

    def query(self, query: AnalyticsQuery) -> AnalyticsOutcome[AnalyticsSnapshotView]:
        """Return bounded analytics rows without GUI-side aggregation."""

        def operation() -> AnalyticsSnapshotView:
            snapshot = self._query_analytics.execute(query)
            return AnalyticsSnapshotView(
                series=tuple(
                    AnalyticsSeriesView(
                        point.bucket_start_us,
                        point.bucket_end_us,
                        point.flows,
                        point.packets,
                        point.bytes,
                        point.events,
                    )
                    for point in snapshot.series
                ),
                protocol_series=tuple(
                    AnalyticsProtocolSeriesView(
                        point.bucket_start_us,
                        point.bucket_end_us,
                        _label(point.protocol),
                        point.flows,
                        point.packets,
                        point.bytes,
                    )
                    for point in snapshot.protocol_series
                ),
                protocols=tuple(
                    AnalyticsProtocolView(
                        _label(row.protocol), row.flows, row.packets, row.bytes, row.share
                    )
                    for row in snapshot.protocols
                ),
                severities=tuple(
                    AnalyticsSeverityView(_label(row.severity), row.events)
                    for row in snapshot.severities
                ),
                rules=tuple(AnalyticsRuleView(row.rule_id, row.events) for row in snapshot.rules),
                incidents=tuple(
                    AnalyticsIncidentView(_label(row.severity), row.incidents)
                    for row in snapshot.incidents
                ),
                sessions=tuple(
                    AnalyticsSessionView(
                        row.session_id,
                        row.flows,
                        row.packets,
                        row.bytes,
                        row.events,
                        row.incidents,
                    )
                    for row in snapshot.sessions
                ),
                session_protocols=tuple(
                    AnalyticsSessionProtocolView(
                        row.session_id,
                        _label(row.protocol),
                        row.flows,
                        row.packets,
                        row.bytes,
                    )
                    for row in snapshot.session_protocols
                ),
            )

        return _run(operation)
