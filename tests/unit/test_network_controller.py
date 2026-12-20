"""Unit tests for the M12 network presentation controller."""

from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import cast

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    DashboardSnapshot,
    FlowDetailQuery,
    FlowQuery,
    ProtocolSeriesQuery,
    SessionQuery,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    DashboardView,
    InterfaceRow,
    NetworkController,
    NetworkOutcome,
    ProtocolAggregateRow,
    ProtocolSeriesRow,
    ProtocolTotalRow,
)


class _UseCase:
    def __init__(self, value: object = (), error: Exception | None = None) -> None:
        self.value = value
        self.error = error
        self.calls: list[tuple[object, ...]] = []

    def execute(self, *args: object) -> object:
        self.calls.append(args)
        if self.error is not None:
            raise self.error
        return self.value


def _controller(**values: object) -> tuple[NetworkController, dict[str, _UseCase]]:
    uses = {
        name: _UseCase(value=values.get(name, ()))
        for name in ("sessions", "flows", "protocols", "dashboard", "interfaces")
    }
    return (
        NetworkController(
            cast(object, uses["sessions"]),
            cast(object, uses["flows"]),
            cast(object, uses["protocols"]),
            cast(object, uses["dashboard"]),
            cast(object, uses["interfaces"]),
        ),
        uses,
    )


def test_query_records_forward_queries_and_keep_empty_success() -> None:
    sessions_query = SessionQuery()
    flows_query = FlowQuery(session_id="s1")
    controller, uses = _controller(sessions=(), flows=())

    sessions = controller.query_capture_sessions(sessions_query)
    flows = controller.query_flows(flows_query)

    assert sessions == NetworkOutcome(ok=True, error_message="", value=())
    assert flows.value == ()
    assert uses["sessions"].calls == [(sessions_query,)]
    assert uses["flows"].calls == [(flows_query,)]


def test_protocols_interfaces_and_dashboard_are_presentation_projections() -> None:
    protocol = SimpleNamespace(protocol=SimpleNamespace(value="tcp"), packets=3, bytes=120)
    interface = SimpleNamespace(
        id="eth0",
        name="Ethernet",
        description="local",
        is_loopback=False,
        is_up=True,
        addresses=("192.0.2.1",),
    )
    snapshot = SimpleNamespace(
        sessions_total=2,
        sessions_active=1,
        flows_total=4,
        events_total=3,
        incidents_total=1,
        protocol_totals=(protocol,),
        recent_events=(),
        pipeline=None,
    )
    controller, uses = _controller(
        protocols=(protocol,), interfaces=(interface,), dashboard=cast(DashboardSnapshot, snapshot)
    )

    protocols = controller.query_protocol_totals("s1")
    interfaces = controller.query_interfaces()
    dashboard = controller.query_dashboard(DashboardQuery())

    assert protocols.value == (ProtocolTotalRow(protocol="tcp", packets=3, bytes=120),)
    assert interfaces.value == (
        InterfaceRow(
            id="eth0",
            name="Ethernet",
            description="local",
            is_loopback=False,
            is_up=True,
            addresses=("192.0.2.1",),
        ),
    )
    assert isinstance(dashboard.value, DashboardView)
    assert dashboard.value is not None
    assert dashboard.value.protocol_totals == protocols.value
    assert uses["protocols"].calls == [("s1",)]


def test_m13_detail_aggregate_and_series_are_typed_presentation_projections() -> None:
    """M13 additions expose immutable rows and preserve empty aggregate results."""
    flow = object()
    aggregate = SimpleNamespace(
        protocol=SimpleNamespace(value="tcp"), flows=2, packets=10, bytes=100, share=1.0
    )
    point = SimpleNamespace(
        bucket_start_us=10,
        bucket_end_us=20,
        protocol=None,
        flows=0,
        packets=0,
        bytes=0,
    )
    controller = NetworkController(
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase(flow)),
        cast(object, _UseCase((aggregate,))),
        cast(object, _UseCase((point,))),
    )

    detail = controller.query_flow_detail(FlowDetailQuery("s1", "f1"))
    totals = controller.query_protocol_aggregates("s1")
    series = controller.query_protocol_series(ProtocolSeriesQuery("s1", 0, 20, 10))

    assert detail.ok and detail.value is flow
    assert totals.value == (ProtocolAggregateRow("tcp", 2, 10, 100, 1.0),)
    assert series.value == (ProtocolSeriesRow(10, 20, "all", 0, 0, 0),)


@pytest.mark.parametrize("method", ["query_capture_sessions", "query_flows"])
def test_query_error_becomes_immutable_failed_outcome(method: str) -> None:
    controller, uses = _controller(sessions=(), flows=())
    uses["sessions" if method.endswith("sessions") else "flows"].error = RuntimeError("db down")

    result = getattr(controller, method)(
        SessionQuery() if method.endswith("sessions") else FlowQuery("s1")
    )

    assert result.ok is False
    assert result.value is None
    assert result.error_message == "db down"
    with pytest.raises(FrozenInstanceError):
        result.ok = True  # type: ignore[misc]
