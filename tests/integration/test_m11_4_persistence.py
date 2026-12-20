"""M11.4 SQLite composite-command persistence and Writer integration tests."""

from __future__ import annotations

import sqlite3
from typing import NamedTuple

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    EventIncidentCommand,
    RepeatApplyOutcome,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    EventQuery,
    PipelineConfig,
    PipelineSnapshot,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    SnapshotSlot,
    create_command_queue,
    deliver_close,
)
from cybertraffic_analyzer.application.pipeline.writer import SQLiteWriter
from cybertraffic_analyzer.application.ports import AnalysisLogger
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
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.event_repository import (
    SqliteSecurityEventRepository,
)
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


class Store(NamedTuple):
    """Writer connection and repositories for one temporary database."""

    database: Database
    writer: sqlite3.Connection
    sessions: SqliteSessionRepository
    rules: SqliteDetectionRuleRepository
    events: SqliteSecurityEventRepository
    incidents: SqliteSecurityIncidentRepository


class _Logger(AnalysisLogger):
    """Silent logger for deterministic Writer tests."""

    def info(self, message: str, /, **fields: object) -> None:
        del message, fields

    def warning(self, message: str, /, **fields: object) -> None:
        del message, fields

    def error(self, message: str, /, **fields: object) -> None:
        del message, fields


@pytest.fixture
def store(tmp_path):
    """Open a real v2 SQLite database and all M11.4 writer repositories."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    try:
        yield Store(
            database=database,
            writer=writer,
            sessions=SqliteSessionRepository(writer, database),
            rules=SqliteDetectionRuleRepository(writer, database),
            events=SqliteSecurityEventRepository(writer, database),
            incidents=SqliteSecurityIncidentRepository(writer),
        )
    finally:
        database.close()


def _session(session_id: str = "s-1") -> CaptureSession:
    """Build a valid open capture session."""
    return CaptureSession(
        id=session_id,
        kind=CaptureKind.LIVE,
        source_ref="eth0",
        state=SessionState.OPEN,
        started_at_us=START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def _event(
    event_id: str = "event-1",
    *,
    session_id: str = "s-1",
    rule_id: str = "rule-1",
    repeat_count: int = 1,
    evidence: tuple[EvidenceItem, ...] | None = None,
    severity: Severity = Severity.HIGH,
) -> SecurityEvent:
    """Build a valid security event for persistence tests."""
    return SecurityEvent(
        id=event_id,
        session_id=session_id,
        rule_id=rule_id,
        severity=severity,
        title="Port scan",
        detected_at_us=START_US + 1,
        evidence=evidence or (EvidenceItem(label="target", value="10.0.0.2:80"),),
        suppression_key="port_scan:10.0.0.1",
        repeat_count=repeat_count,
        status=EventStatus.NEW,
    )


def _incident(
    incident_id: str = "incident-1",
    *,
    session_id: str = "s-1",
    event_count: int = 1,
    severity: Severity = Severity.HIGH,
) -> SecurityIncident:
    """Build a valid incident snapshot."""
    return SecurityIncident(
        id=incident_id,
        session_id=session_id,
        summary="Port scan",
        opened_at_us=START_US + 1,
        updated_at_us=START_US + 1,
        event_count=event_count,
        max_severity=severity,
    )


def _repeat(event_id: str = "event-1", count: int = 2) -> RepeatUpdateCommand:
    """Build an absolute repeat update."""
    return RepeatUpdateCommand(
        event_id=event_id,
        repeat_count=count,
        evidence=(EvidenceItem(label="target", value=f"10.0.0.2:{count}"),),
        severity=Severity.CRITICAL if count >= 3 else Severity.HIGH,
    )


def _seed_session(store: Store, *, rule: bool = True) -> None:
    """Create the session and optional rule parent rows."""
    store.sessions.create(_session())
    if rule:
        store.rules.save(RuleConfig("rule-1", True, 1_000, 5, 1_000, {}))
    store.writer.commit()


def _run_writer(
    store: Store,
    command: EventIncidentCommand | RepeatIncidentCommand | EventCommand | RepeatUpdateCommand,
) -> tuple[SQLiteWriter, object]:
    """Deliver one command and close a real SQLiteWriter transaction."""
    commands = create_command_queue(100)
    commands.put(command)
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    writer = SQLiteWriter(
        session_id="s-1",
        commands=commands,
        factory=SqlitePersistenceFactory(store.database),
        config=PipelineConfig(commit_interval_ms=50, commit_batch_rows=50),
        snapshots=SnapshotSlot(
            PipelineSnapshot(
                session_id="s-1",
                session_state=SessionState.OPEN,
                statistics=CaptureStatistics(),
            )
        ),
        logger=_Logger(),
        clock=lambda: START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)
    return writer, commands.accounting_snapshot()


def _row(store: Store, statement: str, parameters: tuple[object, ...]) -> tuple[object, ...] | None:
    """Read one row through a separate read-only connection."""
    connection = store.database.open_read_only()
    try:
        return connection.execute(statement, parameters).fetchone()
    finally:
        connection.close()


def test_incident_upsert_persists_full_snapshot(store: Store) -> None:
    """Incident upsert stores and replaces max severity atomically on the writer connection."""
    _seed_session(store, rule=False)
    store.incidents.upsert(_incident())
    store.writer.commit()
    store.incidents.upsert(_incident(event_count=2, severity=Severity.CRITICAL))
    store.writer.commit()

    assert _row(
        store,
        'SELECT "event_count", "max_severity" FROM "SECURITY_INCIDENT" WHERE "id" = ?',
        ("incident-1",),
    ) == (2, "critical")


def test_event_repeat_outcomes_are_absolute_and_idempotent(store: Store) -> None:
    """Repository distinguishes all four repeat outcomes and preserves one event row."""
    _seed_session(store)
    assert store.events.update_repeat(_repeat()) is RepeatApplyOutcome.EVENT_ABSENT

    incident = _incident()
    store.incidents.upsert(incident)
    store.events.add_event_with_incident(_event(), incident.id)
    store.writer.commit()
    assert store.events.update_repeat(_repeat()) is RepeatApplyOutcome.APPLIED
    store.writer.commit()
    assert store.events.update_repeat(_repeat()) is RepeatApplyOutcome.ALREADY_APPLIED
    assert store.events.update_repeat(_repeat(count=3)) is RepeatApplyOutcome.APPLIED
    store.writer.commit()
    assert store.events.update_repeat(_repeat(count=2)) is RepeatApplyOutcome.CONFLICT
    record = store.events.events(EventQuery(session_id="s-1"))[0]
    assert record.repeat_count == 3
    assert record.severity is Severity.CRITICAL


def test_writer_composite_commands_are_atomic_and_legacy_commands_remain_supported(
    store: Store,
) -> None:
    """Writer persists composite commands and still accepts both legacy commands."""
    _seed_session(store)
    event = _event()
    incident = _incident()
    writer, accounting = _run_writer(store, EventIncidentCommand(event, incident))
    assert writer.failed is False
    assert accounting.committed.events == 1
    assert _row(
        store,
        'SELECT "incident_id" FROM "SECURITY_EVENT" WHERE "id" = ?',
        (event.id,),
    ) == (incident.id,)

    _, repeat_accounting = _run_writer(
        store,
        RepeatIncidentCommand(_repeat(), _incident(event_count=2)),
    )
    assert repeat_accounting.committed.repeat_updates == 1
    assert repeat_accounting.repeat_updates_written == 1
    assert _row(
        store,
        'SELECT "repeat_count" FROM "SECURITY_EVENT" WHERE "id" = ?',
        (event.id,),
    ) == (2,)

    legacy_event = _event("event-legacy")
    _, legacy_event_accounting = _run_writer(store, EventCommand(legacy_event))
    assert legacy_event_accounting.committed.events == 1
    _, legacy_repeat_accounting = _run_writer(store, _repeat("event-legacy"))
    assert legacy_repeat_accounting.committed.repeat_updates == 1


def test_writer_rolls_back_incident_when_event_insert_fails(store: Store) -> None:
    """A failed event insert rolls back the incident from the same transaction."""
    _seed_session(store, rule=False)
    writer, accounting = _run_writer(
        store,
        EventIncidentCommand(_event(rule_id="missing-rule"), _incident()),
    )

    assert writer.failed is True
    assert accounting.not_written.commands == 1
    assert _row(
        store,
        'SELECT COUNT(*) FROM "SECURITY_INCIDENT" WHERE "id" = ?',
        ("incident-1",),
    ) == (0,)
    assert _row(
        store,
        'SELECT COUNT(*) FROM "SECURITY_EVENT" WHERE "id" = ?',
        ("event-1",),
    ) == (0,)


def test_composite_repeat_does_not_upsert_incident_on_conflict(store: Store) -> None:
    """CONFLICT is committed as a no-op and leaves the previous incident snapshot."""
    _seed_session(store)
    _run_writer(store, EventIncidentCommand(_event(), _incident()))
    _run_writer(store, RepeatIncidentCommand(_repeat(count=3), _incident(event_count=3)))

    _, accounting = _run_writer(
        store,
        RepeatIncidentCommand(_repeat(count=2), _incident(event_count=99)),
    )
    assert accounting.committed.repeat_updates == 1
    assert accounting.repeat_updates_written == 1
    assert _row(
        store,
        'SELECT "event_count" FROM "SECURITY_INCIDENT" WHERE "id" = ?',
        ("incident-1",),
    ) == (3,)
