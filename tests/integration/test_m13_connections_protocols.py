"""M13 Step 4 read-query, aggregate and bounded-series integration tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    FlowDetailQuery,
    FlowQuery,
    FlowSort,
    ProtocolSeriesQuery,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.application.use_cases.query_flow_detail import QueryFlowDetailUseCase
from cybertraffic_analyzer.application.use_cases.query_protocol_aggregates import (
    QueryProtocolAggregatesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_series import (
    QueryProtocolSeriesUseCase,
)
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
    *,
    protocol: TransportProtocol,
    state: FlowState,
    last_seen_us: int,
    src_addr: str = "10.0.0.1",
    dst_addr: str = "10.0.0.2",
) -> NetworkFlow:
    """Build a valid persisted flow projection fixture."""
    return NetworkFlow(
        id=flow_id,
        session_id="s-1",
        key=FlowKey(
            src_addr=src_addr,
            dst_addr=dst_addr,
            protocol=protocol,
            src_port=1000,
            dst_port=80,
        ),
        state=state,
        first_seen_us=START_US,
        last_seen_us=last_seen_us,
        packets_up=2,
        packets_down=3,
        bytes_up=20,
        bytes_down=30,
        syn_count=0,
        synack_seen=False,
        dns_queries=0,
        initiator_addr=src_addr,
        initiator_by_syn=False,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


@pytest.fixture
def query_store(tmp_path):
    """Create a real schema-v2 database and seed it through writer adapters."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    sessions = SqliteSessionRepository(writer, database)
    flows = SqliteFlowRepository(writer, database)
    sessions.create(
        CaptureSession(
            id="s-1",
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
            _flow(
                "f-1",
                protocol=TransportProtocol.TCP,
                state=FlowState.OPEN,
                last_seen_us=START_US + 100,
            ),
            _flow(
                "f-2",
                protocol=TransportProtocol.UDP,
                state=FlowState.CLOSED,
                last_seen_us=START_US + 200,
                src_addr="10.0.0.3",
                dst_addr="10.0.0.4",
            ),
            _flow(
                "f-3",
                protocol=TransportProtocol.TCP,
                state=FlowState.CLOSED,
                last_seen_us=START_US + 300,
            ),
        )
    )
    writer.commit()
    factory = SqlitePersistenceFactory(database)
    try:
        yield database, writer, factory
    finally:
        database.close()


def test_connections_filters_pagination_sort_and_detail(query_store) -> None:
    """SQL applies all filters, stable id tie-breaker, page bound and detail scope."""
    _database, _writer, factory = query_store
    with factory.query_repositories() as scope:
        rows = scope.flows.flows(
            FlowQuery(
                "s-1",
                states=(FlowState.CLOSED,),
                protocols=(TransportProtocol.TCP,),
                src_endpoint="10.0.0.1",
                dst_endpoint="10.0.0.2",
                sort_by=FlowSort.FIRST_SEEN_ASC,
                limit=1,
                offset=0,
            )
        )
        assert [row.id for row in rows] == ["f-3"]
        assert len(rows) <= 1
        assert scope.flows.flows(FlowQuery("s-1", limit=1, offset=99)) == ()
        assert scope.flow_details.flow_detail(FlowDetailQuery("s-1", "missing")) is None
        assert scope.flow_details.flow_detail(FlowDetailQuery("s-1", "f-1")).id == "f-1"

        tied = scope.flows.flows(FlowQuery("s-1", sort_by=FlowSort.FIRST_SEEN_ASC))
        assert [row.id for row in tied] == ["f-1", "f-2", "f-3"]


def test_protocol_aggregates_series_boundaries_and_empty_buckets(query_store) -> None:
    """Protocol distribution and half-open series are SQL-backed and deterministic."""
    _database, _writer, factory = query_store
    aggregates = QueryProtocolAggregatesUseCase(factory).execute("s-1")
    assert [(row.protocol, row.flows, row.packets, row.bytes) for row in aggregates] == [
        (TransportProtocol.TCP, 2, 10, 100),
        (TransportProtocol.UDP, 1, 5, 50),
    ]
    assert [row.share for row in aggregates] == [pytest.approx(2 / 3), pytest.approx(1 / 3)]

    series = QueryProtocolSeriesUseCase(factory).execute(
        ProtocolSeriesQuery("s-1", START_US + 100, START_US + 401, 100)
    )
    assert [(row.bucket_start_us, row.flows) for row in series] == [
        (START_US + 100, 1),
        (START_US + 200, 1),
        (START_US + 300, 1),
        (START_US + 400, 0),
    ]
    assert (
        QueryProtocolSeriesUseCase(factory)
        .execute(
            ProtocolSeriesQuery("s-1", START_US + 100, START_US + 401, 100, TransportProtocol.TCP)
        )[1]
        .flows
        == 0
    )
    assert QueryProtocolAggregatesUseCase(factory).execute("missing") == ()
    empty_series = QueryProtocolSeriesUseCase(factory).execute(
        ProtocolSeriesQuery("missing", START_US, START_US + 200, 100)
    )
    assert [point.flows for point in empty_series] == [0, 0]


def test_protocol_series_rejects_invalid_range_and_bucket_limit() -> None:
    """Series contracts reject ambiguous ranges and unbounded bucket counts."""
    with pytest.raises(ValueError):
        ProtocolSeriesQuery("s-1", 10, 10, 1)
    with pytest.raises(ValueError):
        ProtocolSeriesQuery("s-1", 10, 20, 0)
    with pytest.raises(ValueError):
        ProtocolSeriesQuery("s-1", 0, 100, 1, max_buckets=10)


def test_malformed_flow_row_is_explicit_error_and_scopes_are_concurrent(query_store) -> None:
    """Corrupt persisted enum data is not silently dropped; RO scopes remain independent."""
    database, writer, factory = query_store
    writer.execute('UPDATE "FLOW" SET "protocol" = ? WHERE "id" = ?', ("broken", "f-1"))
    writer.commit()
    with pytest.raises(PersistenceError):
        QueryFlowDetailUseCase(factory).execute(FlowDetailQuery("s-1", "f-1"))

    writer.execute('UPDATE "FLOW" SET "protocol" = ? WHERE "id" = ?', ("tcp", "f-1"))
    writer.commit()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = tuple(
            pool.map(
                lambda _index: QueryProtocolAggregatesUseCase(factory).execute("s-1"), range(2)
            )
        )
    assert results[0] == results[1]
    database.open_read_only().close()
