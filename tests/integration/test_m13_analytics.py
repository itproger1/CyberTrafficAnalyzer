"""M13 Step 6 SQL-backed Overview Analytics integration tests."""

from __future__ import annotations

import pytest

from cybertraffic_analyzer.application.dto.network_dto import AnalyticsQuery
from cybertraffic_analyzer.application.use_cases.query_analytics import QueryAnalyticsUseCase
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.flow_repository import SqliteFlowRepository
from cybertraffic_analyzer.infrastructure.persistence.persistence_factory import (
    SqlitePersistenceFactory,
)
from cybertraffic_analyzer.infrastructure.persistence.session_repository import (
    SqliteSessionRepository,
)

START_US = 1_700_000_000_000_000


def _flow(
    flow_id: str,
    session_id: str,
    protocol: TransportProtocol,
    last_seen_us: int,
) -> NetworkFlow:
    """Build a valid persisted flow fixture."""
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
        state=FlowState.CLOSED,
        first_seen_us=START_US,
        last_seen_us=last_seen_us,
        packets_up=2,
        packets_down=3,
        bytes_up=20,
        bytes_down=30,
        syn_count=0,
        synack_seen=False,
        dns_queries=0,
        initiator_addr="10.0.0.1",
        initiator_by_syn=False,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


@pytest.fixture
def analytics_store(tmp_path):
    """Create schema-v2 persistence and seed facts through writer-owned adapters."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    sessions = SqliteSessionRepository(writer, database)
    flows = SqliteFlowRepository(writer, database)
    for session_id in ("s-1", "s-2"):
        sessions.create(
            CaptureSession(
                id=session_id,
                kind=CaptureKind.LIVE,
                source_ref="test0",
                state=SessionState.OPEN,
                started_at_us=START_US,
                finished_at_us=None,
                statistics=CaptureStatistics(),
            )
        )
    flows.upsert_flows(
        (
            _flow("f-1", "s-1", TransportProtocol.TCP, START_US + 100),
            _flow("f-2", "s-1", TransportProtocol.UDP, START_US + 200),
            _flow("f-3", "s-1", TransportProtocol.TCP, START_US + 300),
            _flow("f-4", "s-2", TransportProtocol.UDP, START_US + 150),
        )
    )
    writer.executemany(
        'INSERT INTO "DETECTION_RULE" '
        '("rule_id", "enabled", "window_ms", "threshold", "cooldown_ms", "params_json") '
        "VALUES (?, 1, 1000, 1, 1000, '{}')",
        (("rule-a",), ("rule-b",)),
    )
    writer.execute(
        'INSERT INTO "SECURITY_INCIDENT" '
        '("id", "session_id", "summary", "opened_at_us", "updated_at_us", '
        '"event_count", "max_severity") VALUES (?, ?, ?, ?, ?, ?, ?)',
        ("incident-1", "s-1", "Test incident", START_US + 160, START_US + 160, 2, "high"),
    )
    writer.execute(
        'INSERT INTO "SECURITY_INCIDENT" '
        '("id", "session_id", "summary", "opened_at_us", "updated_at_us", '
        '"event_count", "max_severity") VALUES (?, ?, ?, ?, ?, ?, ?)',
        ("incident-2", "s-2", "Second incident", START_US + 350, START_US + 350, 1, "low"),
    )
    event_rows = (
        (
            "event-1",
            "s-1",
            "rule-a",
            "incident-1",
            "high",
            START_US + 150,
        ),
        (
            "event-2",
            "s-1",
            "rule-b",
            "incident-1",
            "critical",
            START_US + 250,
        ),
        (
            "event-3",
            "s-2",
            "rule-a",
            "incident-2",
            "low",
            START_US + 350,
        ),
        (
            "event-boundary",
            "s-1",
            "rule-a",
            None,
            "low",
            START_US + 401,
        ),
    )
    writer.executemany(
        'INSERT INTO "SECURITY_EVENT" '
        '("id", "session_id", "rule_id", "incident_id", "severity", "title", '
        '"evidence_json", "detected_at_us", "repeat_count", "suppressed_until_us", '
        '"suppression_key", "status", "ack_comment") '
        "VALUES (?, ?, ?, ?, ?, ?, '{}', ?, 1, NULL, ?, 'new', NULL)",
        tuple((*row[:5], "test event", row[5], row[0]) for row in event_rows),
    )
    writer.commit()
    factory = SqlitePersistenceFactory(database)
    try:
        yield factory
    finally:
        database.close()


def test_analytics_aggregates_are_bounded_half_open_and_deterministic(analytics_store) -> None:
    """One SQL snapshot contains factual buckets and all requested breakdowns."""
    query = AnalyticsQuery(
        session_ids=("s-1", "s-2"),
        start_us=START_US,
        end_us=START_US + 401,
        bucket_size_us=100,
    )
    snapshot = QueryAnalyticsUseCase(analytics_store).execute(query)

    assert [(row.bucket_start_us - START_US, row.flows, row.events) for row in snapshot.series] == [
        (100, 2, 1),
        (200, 1, 1),
        (300, 1, 1),
    ]
    assert [
        (row.protocol.value, row.flows, row.packets, row.bytes) for row in snapshot.protocols
    ] == [
        ("tcp", 2, 10, 100),
        ("udp", 2, 10, 100),
    ]
    assert [
        (row.bucket_start_us - START_US, row.protocol.value, row.flows)
        for row in snapshot.protocol_series
    ] == [
        (100, "tcp", 1),
        (100, "udp", 1),
        (200, "udp", 1),
        (300, "tcp", 1),
    ]
    assert [row.share for row in snapshot.protocols] == [pytest.approx(0.5), pytest.approx(0.5)]
    assert [(row.severity.value, row.events) for row in snapshot.severities] == [
        ("critical", 1),
        ("high", 1),
        ("low", 1),
    ]
    assert [(row.rule_id, row.events) for row in snapshot.rules] == [("rule-a", 2), ("rule-b", 1)]
    assert [(row.severity.value, row.incidents) for row in snapshot.incidents] == [
        ("high", 1),
        ("low", 1),
    ]
    assert [
        (row.session_id, row.flows, row.events, row.incidents) for row in snapshot.sessions
    ] == [
        ("s-1", 3, 2, 1),
        ("s-2", 1, 1, 1),
    ]
    assert [
        (row.session_id, row.protocol.value, row.flows) for row in snapshot.session_protocols
    ] == [("s-1", "tcp", 2), ("s-1", "udp", 1), ("s-2", "udp", 1)]


def test_analytics_empty_result_does_not_synthesize_points(analytics_store) -> None:
    """No factual rows remain empty instead of becoming zero-filled chart points."""
    snapshot = QueryAnalyticsUseCase(analytics_store).execute(
        AnalyticsQuery(
            session_ids=("missing",),
            start_us=START_US + 10_000,
            end_us=START_US + 10_500,
            bucket_size_us=100,
        )
    )
    assert snapshot.series == ()
    assert snapshot.protocols == ()
    assert snapshot.protocol_series == ()
    assert snapshot.severities == ()
    assert snapshot.rules == ()
    assert snapshot.incidents == ()
    assert snapshot.sessions == ()
    assert snapshot.session_protocols == ()


@pytest.mark.parametrize(
    "kwargs",
    (
        {"session_ids": (), "start_us": 10, "end_us": 10, "bucket_size_us": 1},
        {"session_ids": (), "start_us": 10, "end_us": 20, "bucket_size_us": 0},
        {
            "session_ids": (),
            "start_us": 10,
            "end_us": 20,
            "bucket_size_us": 1,
            "max_buckets": 5,
        },
        {"start_us": 10, "end_us": 20, "bucket_size_us": 1, "session_ids": ["s-1"]},
    ),
)
def test_analytics_query_rejects_invalid_contract(kwargs) -> None:
    """Invalid ranges, bucket caps and mutable filters fail at the DTO boundary."""
    with pytest.raises(ValueError):
        AnalyticsQuery(**kwargs)
