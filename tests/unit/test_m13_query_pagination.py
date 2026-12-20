"""Targeted tests for M13 pagination DTOs and read query boundaries."""

import dataclasses
import sqlite3

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    EventQuery,
    FlowQuery,
    IncidentQuery,
    PageRequest,
    SessionQuery,
)
from cybertraffic_analyzer.domain.network.entities.capture import CaptureKind
from cybertraffic_analyzer.domain.security.entities.detection import Severity
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowState
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.infrastructure.persistence.query_repositories import (
    SqliteFlowQueryAdapter,
)


def test_page_request_is_frozen_slotted_and_bounded() -> None:
    request = PageRequest(offset=3, limit=25)
    assert request.offset == 3
    assert request.limit == 25
    assert "__dict__" not in dir(request)
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.offset = 4  # type: ignore[misc]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"offset": -1, "limit": 1},
        {"offset": 0, "limit": 0},
    ],
)
def test_page_request_rejects_invalid_boundaries(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        PageRequest(**kwargs)


def test_existing_query_dtos_keep_defaults_and_accept_offset() -> None:
    assert FlowQuery(session_id="s").offset == 0
    assert EventQuery().offset == 0
    assert SessionQuery().offset == 0
    assert IncidentQuery().offset == 0
    assert FlowQuery(session_id="s", limit=10, offset=20).offset == 20
    assert SessionQuery(source_kind=CaptureKind.FILE, limit=5, offset=2).limit == 5
    assert EventQuery(severities=(Severity.HIGH,), offset=4).offset == 4
    assert IncidentQuery(severities=(Severity.LOW,), offset=6).offset == 6


def test_flow_adapter_uses_stable_order_and_limit_offset() -> None:
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE FLOW (
            id TEXT PRIMARY KEY,
            session_id TEXT,
            src_addr TEXT,
            dst_addr TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT,
            first_seen_us INTEGER,
            last_seen_us INTEGER,
            packets_up INTEGER,
            packets_down INTEGER,
            bytes_up INTEGER,
            bytes_down INTEGER,
            state TEXT
        )
        """
    )
    rows = (
        ("b", "s", "10.0.0.1", "10.0.0.2", 1, 2, "tcp", 10, 20, 1, 0, 10, 0, "open"),
        ("a", "s", "10.0.0.1", "10.0.0.3", 1, 3, "tcp", 10, 20, 1, 0, 10, 0, "open"),
        ("c", "s", "10.0.0.1", "10.0.0.4", 1, 4, "tcp", 10, 19, 1, 0, 10, 0, "open"),
    )
    connection.executemany(
        "INSERT INTO FLOW VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows
    )
    adapter = SqliteFlowQueryAdapter(connection)

    page = adapter.flows(FlowQuery(session_id="s", limit=1, offset=1))

    assert tuple(record.id for record in page) == ("b",)
    assert page[0].protocol is TransportProtocol.TCP
    assert page[0].state is FlowState.OPEN
    connection.close()
