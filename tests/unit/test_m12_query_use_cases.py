"""Unit tests for M12 Step 3 query use cases."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    DashboardSnapshot,
    EventQuery,
    EventRecord,
    FlowQuery,
    FlowRecord,
    IncidentQuery,
    IncidentRecord,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.application.use_cases.query_capture_sessions import (
    QueryCaptureSessionsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_dashboard import QueryDashboardUseCase
from cybertraffic_analyzer.application.use_cases.query_detection_rules import (
    QueryDetectionRulesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_flows import QueryFlowsUseCase
from cybertraffic_analyzer.application.use_cases.query_interfaces import QueryInterfacesUseCase
from cybertraffic_analyzer.application.use_cases.query_protocol_totals import (
    QueryProtocolTotalsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_events import (
    QuerySecurityEventsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_incidents import (
    QuerySecurityIncidentsUseCase,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    NetworkInterface,
    SessionState,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import ProtocolTotal
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol


class FakeSessions:
    """Fake capture-session query port recording the last request."""

    def __init__(self, result: tuple[SessionRecord, ...] = ()) -> None:
        self.result = result
        self.last_query: SessionQuery | None = None

    def sessions(self, query: SessionQuery) -> tuple[SessionRecord, ...]:
        self.last_query = query
        return self.result


class FakeFlows:
    """Fake flow query surface recording both supported operations."""

    def __init__(self) -> None:
        self.flow_result: tuple[FlowRecord, ...] = ()
        self.protocol_result: tuple[ProtocolTotal, ...] = ()
        self.last_query: FlowQuery | None = None
        self.last_session_id: str | None = None

    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        self.last_query = query
        return self.flow_result

    def protocol_totals(self, session_id: str) -> tuple[ProtocolTotal, ...]:
        self.last_session_id = session_id
        return self.protocol_result


class FakeEvents:
    """Fake security-event query port."""

    def __init__(self) -> None:
        self.result: tuple[EventRecord, ...] = ()
        self.last_query: EventQuery | None = None

    def events(self, query: EventQuery) -> tuple[EventRecord, ...]:
        self.last_query = query
        return self.result


class FakeIncidents:
    """Fake security-incident query port."""

    def __init__(self) -> None:
        self.result: tuple[IncidentRecord, ...] = ()
        self.last_query: IncidentQuery | None = None

    def incidents(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]:
        self.last_query = query
        return self.result


class FakeDashboard:
    """Fake aggregate dashboard query port."""

    def __init__(self) -> None:
        self.result = DashboardSnapshot(0, 0, 0, 0, 0, (), (), None)
        self.last_query: DashboardQuery | None = None

    def snapshot(self, query: DashboardQuery) -> DashboardSnapshot:
        self.last_query = query
        return self.result


class FakeScope:
    """One query scope containing all read surfaces used by the use cases."""

    def __init__(self) -> None:
        self.sessions = FakeSessions()
        self.flows = FakeFlows()
        self.events = FakeEvents()
        self.incidents = FakeIncidents()
        self.dashboard = FakeDashboard()


class FakeFactory:
    """Factory fake proving that each use case owns one query scope."""

    def __init__(self, scope: FakeScope) -> None:
        self.scope = scope
        self.opened = 0
        self.closed = 0

    @contextmanager
    def query_repositories(self) -> Iterator[FakeScope]:
        self.opened += 1
        try:
            yield self.scope
        finally:
            self.closed += 1


class FakeRegistry:
    """Existing-registry-shaped fake for the detection-rule query."""

    def __init__(self) -> None:
        self.calls = 0
        self.result = ()

    def load(self) -> tuple:
        self.calls += 1
        return self.result


def interface_factory() -> tuple[NetworkInterface, ...]:
    """Return one immutable interface projection."""
    return (
        NetworkInterface(
            id="eth0",
            name="Ethernet",
            description="Test interface",
            is_loopback=False,
            is_up=True,
            addresses=("10.0.0.1",),
        ),
    )


def test_repository_use_cases_forward_queries_and_close_scope() -> None:
    """Seven repository-backed use cases delegate exactly once."""
    scope = FakeScope()
    factory = FakeFactory(scope)
    session_query = SessionQuery(states=(SessionState.OPEN,), limit=1)
    flow_query = FlowQuery("session-1", limit=2)
    event_query = EventQuery(session_id="session-1", limit=3)
    incident_query = IncidentQuery(session_id="session-1", limit=4)
    dashboard_query = DashboardQuery(session_id="session-1", recent_events_limit=5)

    assert QueryCaptureSessionsUseCase(factory).execute(session_query) == ()
    assert QueryFlowsUseCase(factory).execute(flow_query) == ()
    assert QueryProtocolTotalsUseCase(factory).execute("session-1") == ()
    assert QuerySecurityEventsUseCase(factory).execute(event_query) == ()
    assert QuerySecurityIncidentsUseCase(factory).execute(incident_query) == ()
    assert QueryDashboardUseCase(factory).execute(dashboard_query).events_total == 0

    assert scope.sessions.last_query is session_query
    assert scope.flows.last_query is flow_query
    assert scope.flows.last_session_id == "session-1"
    assert scope.events.last_query is event_query
    assert scope.incidents.last_query is incident_query
    assert scope.dashboard.last_query is dashboard_query
    assert factory.opened == 6
    assert factory.closed == 6


def test_query_use_cases_return_dependency_results_and_empty_tuples() -> None:
    """Use cases preserve typed dependency results, including empty results."""
    scope = FakeScope()
    factory = FakeFactory(scope)
    sessions = (object(),)  # type: ignore[assignment]
    scope.sessions.result = sessions  # type: ignore[assignment]
    scope.flows.protocol_result = (ProtocolTotal(TransportProtocol.TCP, 1, 60),)

    assert QueryCaptureSessionsUseCase(factory).execute(SessionQuery()) == sessions
    assert QueryProtocolTotalsUseCase(factory).execute("s-1") == scope.flows.protocol_result
    assert QuerySecurityEventsUseCase(factory).execute(EventQuery()) == ()
    assert QuerySecurityIncidentsUseCase(factory).execute(IncidentQuery()) == ()


def test_detection_rule_use_case_reuses_registry_without_reconstruction() -> None:
    """Detection rules are obtained from the already-composed registry."""
    registry = FakeRegistry()
    use_case = QueryDetectionRulesUseCase(registry)  # type: ignore[arg-type]

    assert use_case.execute() == ()
    assert use_case.execute() == ()
    assert registry.calls == 2


def test_interfaces_use_case_calls_injected_factory_only() -> None:
    """Interface query has no OS access and preserves an empty result."""
    calls = 0

    def factory() -> tuple[NetworkInterface, ...]:
        nonlocal calls
        calls += 1
        return interface_factory()

    result = QueryInterfacesUseCase(factory).execute()
    assert result == interface_factory()
    assert calls == 1
    assert QueryInterfacesUseCase(lambda: ()).execute() == ()


def test_dependency_errors_are_not_hidden() -> None:
    """Persistence and platform errors cross the use-case boundary unchanged."""
    scope = FakeScope()

    class BrokenFactory(FakeFactory):
        @contextmanager
        def query_repositories(self) -> Iterator[FakeScope]:
            raise RuntimeError("query backend unavailable")
            yield scope

    with pytest.raises(RuntimeError, match="query backend unavailable"):
        QueryFlowsUseCase(BrokenFactory(scope)).execute(FlowQuery("s-1"))

    def broken_interfaces() -> tuple[NetworkInterface, ...]:
        raise RuntimeError("platform unavailable")

    with pytest.raises(RuntimeError, match="platform unavailable"):
        QueryInterfacesUseCase(broken_interfaces).execute()

    registry = FakeRegistry()

    def broken_rules() -> tuple:
        raise RuntimeError("rules unavailable")

    registry.load = broken_rules  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="rules unavailable"):
        QueryDetectionRulesUseCase(registry).execute()  # type: ignore[arg-type]


def test_use_cases_have_no_forbidden_layer_imports() -> None:
    """Application use cases remain independent from concrete adapters/frameworks."""
    root = Path("src/cybertraffic_analyzer/application/use_cases")
    forbidden = ("infrastructure", "sqlite3", "scapy", "PySide6", "bootstrap")
    for path in root.glob("query_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        imports.extend(
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        )
        assert not any(any(part in module for part in forbidden) for module in imports), path
