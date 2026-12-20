"""Presentation controller for network queries and dashboard snapshots."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar, cast

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    EventRecord,
    FlowDetailQuery,
    FlowQuery,
    FlowRecord,
    PipelineSnapshot,
    ProtocolSeriesPoint,
    ProtocolSeriesQuery,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.application.use_cases.query_capture_sessions import (
    QueryCaptureSessionsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_dashboard import QueryDashboardUseCase
from cybertraffic_analyzer.application.use_cases.query_flow_detail import QueryFlowDetailUseCase
from cybertraffic_analyzer.application.use_cases.query_flows import QueryFlowsUseCase
from cybertraffic_analyzer.application.use_cases.query_interfaces import QueryInterfacesUseCase
from cybertraffic_analyzer.application.use_cases.query_protocol_aggregates import (
    QueryProtocolAggregatesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_series import (
    QueryProtocolSeriesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_totals import (
    QueryProtocolTotalsUseCase,
)

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class NetworkOutcome(Generic[_T]):
    """Immutable result returned by a network controller operation."""

    ok: bool
    error_message: str
    value: _T | None = None


@dataclass(frozen=True, slots=True)
class ProtocolTotalRow:
    """Presentation-safe protocol aggregate row."""

    protocol: str
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class ProtocolAggregateRow:
    """Presentation-safe SQL aggregate row including flow count and share."""

    protocol: str
    flows: int
    packets: int
    bytes: int
    share: float


@dataclass(frozen=True, slots=True)
class ProtocolSeriesRow:
    """Presentation-safe series bucket row."""

    bucket_start_us: int
    bucket_end_us: int
    protocol: str
    flows: int
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class InterfaceRow:
    """Presentation-safe network-interface row."""

    id: str
    name: str
    description: str
    is_loopback: bool
    is_up: bool
    addresses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DashboardView:
    """Presentation projection of the application dashboard snapshot."""

    sessions_total: int
    sessions_active: int
    flows_total: int
    events_total: int
    incidents_total: int
    protocol_totals: tuple[ProtocolTotalRow, ...]
    recent_events: tuple[EventRecord, ...]
    pipeline: PipelineSnapshot | None


class _ProtocolTotalLike(Protocol):
    protocol: object
    packets: int
    bytes: int


class _InterfaceLike(Protocol):
    id: str
    name: str
    description: str
    is_loopback: bool
    is_up: bool
    addresses: tuple[str, ...]


def _error_message(error: Exception) -> str:
    """Return a non-empty user-facing error while retaining exception context."""
    return str(error) or type(error).__name__


def _run(operation: Callable[[], _T]) -> NetworkOutcome[_T]:
    """Execute an application operation at the presentation boundary."""
    try:
        return NetworkOutcome(ok=True, error_message="", value=operation())
    except Exception as error:
        return NetworkOutcome(ok=False, error_message=_error_message(error))


def _label(value: object) -> str:
    """Format enum-like values without exposing them to the view."""
    raw = getattr(value, "value", value)
    return str(raw)


class NetworkController:
    """Adapt network application use cases to immutable presentation values."""

    def __init__(
        self,
        query_capture_sessions: QueryCaptureSessionsUseCase,
        query_flows: QueryFlowsUseCase,
        query_protocol_totals: QueryProtocolTotalsUseCase,
        query_dashboard: QueryDashboardUseCase,
        query_interfaces: QueryInterfacesUseCase,
        query_flow_detail: QueryFlowDetailUseCase | None = None,
        query_protocol_aggregates: QueryProtocolAggregatesUseCase | None = None,
        query_protocol_series: QueryProtocolSeriesUseCase | None = None,
    ) -> None:
        """Store injected use cases; no infrastructure is accessed here."""
        self._query_capture_sessions = query_capture_sessions
        self._query_flows = query_flows
        self._query_protocol_totals = query_protocol_totals
        self._query_dashboard = query_dashboard
        self._query_interfaces = query_interfaces
        self._query_flow_detail = query_flow_detail
        self._query_protocol_aggregates = query_protocol_aggregates
        self._query_protocol_series = query_protocol_series

    def query_capture_sessions(
        self, query: SessionQuery
    ) -> NetworkOutcome[tuple[SessionRecord, ...]]:
        """Return session records, including an empty successful result."""
        return _run(lambda: tuple(self._query_capture_sessions.execute(query)))

    def query_flows(self, query: FlowQuery) -> NetworkOutcome[tuple[FlowRecord, ...]]:
        """Return flow records, including an empty successful result."""
        return _run(lambda: tuple(self._query_flows.execute(query)))

    def query_flow_detail(self, query: FlowDetailQuery) -> NetworkOutcome[FlowRecord | None]:
        """Return one immutable application projection without exposing ``NetworkFlow``."""
        use_case = self._query_flow_detail
        if use_case is None:
            return NetworkOutcome(False, "Детали потока недоступны в текущей композиции")
        return _run(lambda: use_case.execute(query))

    def query_protocol_totals(
        self, session_id: str
    ) -> NetworkOutcome[tuple[ProtocolTotalRow, ...]]:
        """Return formatted protocol totals without exposing domain entities."""

        def operation() -> tuple[ProtocolTotalRow, ...]:
            totals = cast(
                tuple[_ProtocolTotalLike, ...], self._query_protocol_totals.execute(session_id)
            )
            return tuple(
                ProtocolTotalRow(
                    protocol=_label(total.protocol),
                    packets=total.packets,
                    bytes=total.bytes,
                )
                for total in totals
            )

        return _run(operation)

    def query_protocol_aggregates(
        self, session_id: str
    ) -> NetworkOutcome[tuple[ProtocolAggregateRow, ...]]:
        """Return SQL-computed flow/packet/byte distribution rows."""
        use_case = self._query_protocol_aggregates
        if use_case is None:
            return NetworkOutcome(False, "Распределение протоколов недоступно")

        def operation() -> tuple[ProtocolAggregateRow, ...]:
            aggregates = use_case.execute(session_id)
            return tuple(
                ProtocolAggregateRow(
                    protocol=_label(aggregate.protocol),
                    flows=aggregate.flows,
                    packets=aggregate.packets,
                    bytes=aggregate.bytes,
                    share=aggregate.share,
                )
                for aggregate in aggregates
            )

        return _run(operation)

    def query_protocol_series(
        self, query: ProtocolSeriesQuery
    ) -> NetworkOutcome[tuple[ProtocolSeriesRow, ...]]:
        """Return bounded SQL-backed series buckets, including empty buckets."""
        use_case = self._query_protocol_series
        if use_case is None:
            return NetworkOutcome(False, "Time-series протоколов недоступна")

        def operation() -> tuple[ProtocolSeriesRow, ...]:
            points: tuple[ProtocolSeriesPoint, ...] = use_case.execute(query)
            return tuple(
                ProtocolSeriesRow(
                    bucket_start_us=point.bucket_start_us,
                    bucket_end_us=point.bucket_end_us,
                    protocol=_label(point.protocol) if point.protocol is not None else "all",
                    flows=point.flows,
                    packets=point.packets,
                    bytes=point.bytes,
                )
                for point in points
            )

        return _run(operation)

    def query_dashboard(self, query: DashboardQuery) -> NetworkOutcome[DashboardView]:
        """Return a presentation projection of the immutable dashboard snapshot."""

        def operation() -> DashboardView:
            snapshot = self._query_dashboard.execute(query)
            totals = cast(tuple[_ProtocolTotalLike, ...], snapshot.protocol_totals)
            return DashboardView(
                sessions_total=snapshot.sessions_total,
                sessions_active=snapshot.sessions_active,
                flows_total=snapshot.flows_total,
                events_total=snapshot.events_total,
                incidents_total=snapshot.incidents_total,
                protocol_totals=tuple(
                    ProtocolTotalRow(
                        protocol=_label(total.protocol),
                        packets=total.packets,
                        bytes=total.bytes,
                    )
                    for total in totals
                ),
                recent_events=tuple(snapshot.recent_events),
                pipeline=snapshot.pipeline,
            )

        return _run(operation)

    def query_interfaces(self) -> NetworkOutcome[tuple[InterfaceRow, ...]]:
        """Return formatted immutable interface rows from the injected use case."""

        def operation() -> tuple[InterfaceRow, ...]:
            interfaces = cast(tuple[_InterfaceLike, ...], self._query_interfaces.execute())
            return tuple(
                InterfaceRow(
                    id=interface.id,
                    name=interface.name,
                    description=interface.description,
                    is_loopback=interface.is_loopback,
                    is_up=interface.is_up,
                    addresses=tuple(interface.addresses),
                )
                for interface in interfaces
            )

        return _run(operation)
