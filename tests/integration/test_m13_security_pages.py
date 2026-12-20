"""M13 Step 5 query-boundary tests for events and incident projections."""

from __future__ import annotations

import json
import sqlite3

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    EventQuery,
    EventSort,
    IncidentQuery,
    IncidentSort,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.security.entities.detection import EventStatus, Severity
from cybertraffic_analyzer.infrastructure.persistence.query_repositories import (
    SqliteSecurityEventQueryAdapter,
    SqliteSecurityIncidentQueryAdapter,
)


def _connection() -> sqlite3.Connection:
    """Create a schema-compatible in-memory security fixture."""
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE SECURITY_EVENT (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            incident_id TEXT,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            detected_at_us INTEGER NOT NULL,
            repeat_count INTEGER NOT NULL,
            suppressed_until_us INTEGER,
            status TEXT NOT NULL,
            ack_comment TEXT
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE SECURITY_INCIDENT (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            summary TEXT NOT NULL,
            opened_at_us INTEGER NOT NULL,
            updated_at_us INTEGER NOT NULL,
            event_count INTEGER NOT NULL,
            max_severity TEXT NOT NULL
        )
        """
    )
    events = [
        ("e-2", "s-1", "rule-b", "i-1", "high", "High", 200, 2, "new"),
        ("e-1", "s-1", "rule-a", "i-1", "low", "Low", 200, 1, "acknowledged"),
        ("e-3", "s-2", "rule-a", None, "critical", "Critical", 300, 1, "closed"),
    ]
    connection.executemany(
        "INSERT INTO SECURITY_EVENT VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, '')",
        [
            (
                event_id,
                session_id,
                rule_id,
                incident_id,
                severity,
                title,
                json.dumps([{"label": "source", "value": "10.0.0.1"}]),
                detected_at,
                repeat_count,
                status,
            )
            for (
                event_id,
                session_id,
                rule_id,
                incident_id,
                severity,
                title,
                detected_at,
                repeat_count,
                status,
            ) in events
        ],
    )
    connection.execute(
        "INSERT INTO SECURITY_INCIDENT VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("i-1", "s-1", "mixed severity", 100, 250, 2, "high"),
    )
    connection.commit()
    return connection


def test_event_filters_time_range_rule_incident_sort_and_bound() -> None:
    """Event filtering and pagination remain SQL-side with deterministic id tie-breaker."""
    connection = _connection()
    adapter = SqliteSecurityEventQueryAdapter(connection)
    try:
        rows = adapter.events(
            EventQuery(
                session_id="s-1",
                rule_id="rule-a",
                incident_id="i-1",
                statuses=(EventStatus.ACKNOWLEDGED,),
                severities=(Severity.LOW,),
                start_us=200,
                end_us=201,
                sort_by=EventSort.DETECTED_ASC,
                limit=1,
                offset=0,
            )
        )
        assert tuple(event.id for event in rows) == ("e-1",)
        tied = adapter.events(EventQuery(session_id="s-1", sort_by=EventSort.ID_ASC))
        assert tuple(event.id for event in tied) == ("e-1", "e-2")
        assert adapter.events(EventQuery(session_id="s-1", limit=1, offset=99)) == ()
        assert adapter.events(EventQuery(event_id="e-2", limit=1))[0].repeat_count == 2
    finally:
        connection.close()


def test_incident_filters_use_linked_event_status_and_stable_order() -> None:
    """Incident status filtering is explicitly the current status of linked events."""
    connection = _connection()
    adapter = SqliteSecurityIncidentQueryAdapter(connection)
    try:
        rows = adapter.incidents(
            IncidentQuery(
                session_id="s-1",
                severities=(Severity.HIGH,),
                statuses=(EventStatus.ACKNOWLEDGED,),
                sort_by=IncidentSort.UPDATED_ASC,
                limit=1,
            )
        )
        assert tuple(incident.id for incident in rows) == ("i-1",)
        assert adapter.incidents(IncidentQuery(session_id="missing")) == ()
    finally:
        connection.close()


def test_malformed_or_missing_evidence_is_explicit_error() -> None:
    """Invalid persisted evidence is rejected, never silently synthesized."""
    connection = _connection()
    adapter = SqliteSecurityEventQueryAdapter(connection)
    connection.execute(
        'UPDATE "SECURITY_EVENT" SET "evidence_json" = ? WHERE "id" = ?', ("[]", "e-1")
    )
    connection.commit()
    try:
        with pytest.raises(PersistenceError):
            adapter.events(EventQuery(event_id="e-1"))
    finally:
        connection.close()
