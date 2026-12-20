"""M12 Step 2 integration tests for read-only SQLite query scopes."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    EventQuery,
    FlowQuery,
    IncidentQuery,
    SessionQuery,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    RuleConfig,
    SecurityEvent,
    SecurityIncident,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.event_repository import (
    SqliteSecurityEventRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.flow_repository import SqliteFlowRepository
from cybertraffic_analyzer.infrastructure.persistence.incident_repository import (
    SqliteSecurityIncidentRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.persistence_factory import (
    SqlitePersistenceFactory,
)
from cybertraffic_analyzer.infrastructure.persistence.rule_repository import (
    SqliteDetectionRuleRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.session_repository import (
    SqliteSessionRepository,
)

START_US = 1_700_000_000_000_000


@dataclass
class Store:
    """Writer fixtures and the query factory for one temporary database."""

    database: Database
    writer: sqlite3.Connection
    sessions: SqliteSessionRepository
    flows: SqliteFlowRepository
    events: SqliteSecurityEventRepository
    incidents: SqliteSecurityIncidentRepository
    rules: SqliteDetectionRuleRepository
    factory: SqlitePersistenceFactory


@pytest.fixture
def store(tmp_path):
    """Create a current v2 database and seed it only through writer adapters."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    store = Store(
        database=database,
        writer=writer,
        sessions=SqliteSessionRepository(writer, database),
        flows=SqliteFlowRepository(writer, database),
        events=SqliteSecurityEventRepository(writer, database),
        incidents=SqliteSecurityIncidentRepository(writer),
        rules=SqliteDetectionRuleRepository(writer, database),
        factory=SqlitePersistenceFactory(database),
    )
    _seed(store)
    try:
        yield store
    finally:
        database.close()


def _session(
    session_id: str,
    *,
    kind: CaptureKind,
    source_ref: str,
    state: SessionState,
    started_at_us: int,
    finished_at_us: int | None = None,
) -> CaptureSession:
    """Build a valid session fixture."""
    return CaptureSession(
        id=session_id,
        kind=kind,
        source_ref=source_ref,
        state=state,
        started_at_us=started_at_us,
        finished_at_us=finished_at_us,
        statistics=CaptureStatistics(
            frames_received=10 if session_id == "s-1" else 20,
            frames_dropped_driver=1,
            frames_dropped_queue=2,
            decode_errors=1,
        ),
    )


def _flow(
    flow_id: str,
    *,
    session_id: str,
    protocol: TransportProtocol,
    state: FlowState,
    last_seen_us: int,
) -> NetworkFlow:
    """Build a valid flow fixture."""
    return NetworkFlow(
        id=flow_id,
        session_id=session_id,
        key=FlowKey(
            src_addr="10.0.0.1",
            dst_addr="10.0.0.2",
            protocol=protocol,
            src_port=1000,
            dst_port=80,
        ),
        state=state,
        first_seen_us=START_US,
        last_seen_us=last_seen_us,
        packets_up=2,
        packets_down=1,
        bytes_up=100,
        bytes_down=50,
        syn_count=1,
        synack_seen=False,
        dns_queries=0,
        initiator_addr="10.0.0.1",
        initiator_by_syn=True,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def _event(
    event_id: str,
    *,
    session_id: str,
    rule_id: str,
    severity: Severity,
    detected_at_us: int,
) -> SecurityEvent:
    """Build a valid event fixture."""
    return SecurityEvent(
        id=event_id,
        session_id=session_id,
        rule_id=rule_id,
        severity=severity,
        title="Port scan",
        detected_at_us=detected_at_us,
        evidence=(EvidenceItem(label="target", value="10.0.0.2:80"),),
        suppression_key=f"{rule_id}:10.0.0.1",
        repeat_count=1,
        status=EventStatus.NEW,
    )


def _incident() -> SecurityIncident:
    """Build the incident referenced by the seeded event."""
    return SecurityIncident(
        id="incident-1",
        session_id="s-1",
        summary="Port scan",
        opened_at_us=START_US + 150,
        updated_at_us=START_US + 300,
        event_count=2,
        max_severity=Severity.HIGH,
    )


def _seed(store: Store) -> None:
    """Populate all six query categories through existing writer adapters."""
    store.sessions.create(
        _session(
            "s-1",
            kind=CaptureKind.LIVE,
            source_ref="eth0",
            state=SessionState.OPEN,
            started_at_us=START_US,
        )
    )
    store.sessions.create(
        _session(
            "s-2",
            kind=CaptureKind.FILE,
            source_ref="sample.pcap",
            state=SessionState.CLOSED,
            started_at_us=START_US + 100,
            finished_at_us=START_US + 400,
        )
    )
    store.rules.save(RuleConfig("port_scan", True, 1_000, 5, 2_000, {"mode": "tcp"}))
    store.rules.save(RuleConfig("dns_burst", False, 2_000, 10, 3_000, {}))
    store.flows.upsert_flows(
        (
            _flow(
                "f-1",
                session_id="s-1",
                protocol=TransportProtocol.TCP,
                state=FlowState.OPEN,
                last_seen_us=START_US + 100,
            ),
            _flow(
                "f-2",
                session_id="s-1",
                protocol=TransportProtocol.UDP,
                state=FlowState.CLOSED,
                last_seen_us=START_US + 200,
            ),
            _flow(
                "f-3",
                session_id="s-2",
                protocol=TransportProtocol.TCP,
                state=FlowState.CLOSED,
                last_seen_us=START_US + 300,
            ),
        )
    )
    store.incidents.upsert(_incident())
    store.events.add_event_with_incident(
        _event(
            "e-1",
            session_id="s-1",
            rule_id="port_scan",
            severity=Severity.HIGH,
            detected_at_us=START_US + 200,
        ),
        "incident-1",
    )
    store.events.add_event(
        _event(
            "e-2",
            session_id="s-1",
            rule_id="dns_burst",
            severity=Severity.LOW,
            detected_at_us=START_US + 300,
        )
    )
    store.events.add_event(
        _event(
            "e-3",
            session_id="s-2",
            rule_id="port_scan",
            severity=Severity.MEDIUM,
            detected_at_us=START_US + 400,
        )
    )
    store.writer.commit()


def test_query_scope_reads_all_categories_and_sql_aggregates(store: Store) -> None:
    """Sessions, flows, events, rules, incidents and dashboard are queryable."""
    assert store.database.current_version == 2
    with store.factory.query_repositories() as scope:
        sessions = scope.sessions.sessions(SessionQuery())
        flows = scope.flows.flows(FlowQuery("s-1"))
        events = scope.events.events(EventQuery(session_id="s-1"))
        incidents = scope.incidents.incidents(IncidentQuery())
        rules = scope.rules.load_all()
        dashboard = scope.dashboard.snapshot(DashboardQuery(recent_events_limit=1))

    assert tuple(item.id for item in sessions) == ("s-2", "s-1")
    assert tuple(item.id for item in flows) == ("f-2", "f-1")
    assert tuple(item.id for item in events) == ("e-2", "e-1")
    assert incidents[0].max_severity is Severity.HIGH
    assert tuple(item.rule_id for item in rules) == ("dns_burst", "port_scan")
    assert dashboard.sessions_total == 2
    assert dashboard.sessions_active == 1
    assert dashboard.flows_total == 3
    assert dashboard.events_total == 3
    assert dashboard.incidents_total == 1
    assert dashboard.pipeline is None
    assert dashboard.protocol_totals[0].protocol is TransportProtocol.TCP
    assert dashboard.recent_events[0].id == "e-3"


def test_query_filters_sorting_and_limits_are_deterministic(store: Store) -> None:
    """All query filters are applied in SQL with stable tie-breakers."""
    with store.factory.query_repositories() as scope:
        sessions = scope.sessions.sessions(
            SessionQuery(states=(SessionState.CLOSED,), source_kind=CaptureKind.FILE, limit=1)
        )
        flows = scope.flows.flows(FlowQuery("s-1", states=(FlowState.CLOSED,), limit=1))
        events = scope.events.events(EventQuery(severities=(Severity.LOW,), limit=1))
        incidents = scope.incidents.incidents(IncidentQuery(severities=(Severity.HIGH,), limit=1))
        dashboard = scope.dashboard.snapshot(
            DashboardQuery(session_id="s-1", recent_events_limit=0)
        )

    assert tuple(item.id for item in sessions) == ("s-2",)
    assert tuple(item.id for item in flows) == ("f-2",)
    assert tuple(item.id for item in events) == ("e-2",)
    assert tuple(item.id for item in incidents) == ("incident-1",)
    assert dashboard.sessions_total == 1
    assert dashboard.sessions_active == 1
    assert dashboard.events_total == 2
    assert dashboard.recent_events == ()


def test_empty_database_returns_empty_projections(tmp_path) -> None:
    """An initialized but empty v2 database is a valid query source."""
    database = Database(data_dir=tmp_path)
    database.open()
    try:
        factory = SqlitePersistenceFactory(database)
        with factory.query_repositories() as scope:
            assert scope.sessions.sessions(SessionQuery()) == ()
            assert scope.incidents.incidents(IncidentQuery()) == ()
            assert scope.flows.flows(FlowQuery("missing")) == ()
            assert scope.events.events(EventQuery()) == ()
            assert scope.rules.load_all() == ()
            snapshot = scope.dashboard.snapshot(DashboardQuery())
        assert snapshot.sessions_total == 0
        assert snapshot.sessions_active == 0
        assert snapshot.flows_total == 0
        assert snapshot.events_total == 0
        assert snapshot.incidents_total == 0
        assert snapshot.protocol_totals == ()
        assert snapshot.recent_events == ()
    finally:
        database.close()


def test_query_scope_and_sqlite_connection_are_read_only(store: Store) -> None:
    """Query adapters reject writes and SQLite mode=ro rejects direct writes."""
    with store.factory.query_repositories() as scope:
        with pytest.raises(PersistenceError):
            scope.flows.upsert_flows(())
        with pytest.raises(PersistenceError):
            scope.events.acknowledge("e-1", "no")
        with pytest.raises(PersistenceError):
            scope.rules.save(RuleConfig("x", True, 1, 1, 1, {}))
        assert scope.incidents.incidents(IncidentQuery(session_id="missing")) == ()

    connection = store.database.open_read_only()
    try:
        with pytest.raises(sqlite3.Error):
            connection.execute(
                'UPDATE "CAPTURE_SESSION" SET "source_ref" = ?',
                ("blocked",),
            )
    finally:
        connection.close()


def test_scope_closes_connection_and_writer_remains_usable(store: Store) -> None:
    """Closing a query scope invalidates its adapters without affecting Writer."""
    with store.factory.query_repositories() as scope:
        retained_events = scope.events
        assert retained_events.events(EventQuery(session_id="s-1"))
    with pytest.raises(PersistenceError):
        retained_events.events(EventQuery(session_id="s-1"))

    store.events.add_event(
        _event(
            "e-4",
            session_id="s-1",
            rule_id="port_scan",
            severity=Severity.CRITICAL,
            detected_at_us=START_US + 500,
        )
    )
    store.writer.commit()
    with store.factory.query_repositories() as scope:
        assert tuple(item.id for item in scope.events.events(EventQuery(session_id="s-1"))) == (
            "e-4",
            "e-2",
            "e-1",
        )


def test_parallel_query_scopes_use_independent_read_connections(store: Store) -> None:
    """Concurrent scopes can read the same WAL-backed database independently."""

    def read_dashboard() -> tuple[int, int, int]:
        with store.factory.query_repositories() as scope:
            snapshot = scope.dashboard.snapshot(DashboardQuery(recent_events_limit=0))
        return snapshot.sessions_total, snapshot.flows_total, snapshot.events_total

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = tuple(executor.map(lambda _: read_dashboard(), range(8)))
    assert results == ((2, 3, 3),) * 8
