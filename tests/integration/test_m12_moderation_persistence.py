"""Integration tests for moderation commands in the existing Writer boundary."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import NamedTuple, cast

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    EventQuery,
    PipelineConfig,
    PipelineSnapshot,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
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
    Severity,
)
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.event_repository import (
    SqliteSecurityEventRepository,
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
    """One real v2 database and its writer-owned repositories."""

    database: Database
    writer: sqlite3.Connection
    sessions: SqliteSessionRepository
    rules: SqliteDetectionRuleRepository
    events: SqliteSecurityEventRepository


class Logger(AnalysisLogger):
    """Silent logger for deterministic Writer tests."""

    def info(self, message: str, /, **fields: object) -> None:
        del message, fields

    def warning(self, message: str, /, **fields: object) -> None:
        del message, fields

    def error(self, message: str, /, **fields: object) -> None:
        del message, fields


@pytest.fixture
def store(tmp_path):
    """Open a real SQLite v2 database without creating another writer."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    try:
        yield Store(
            database,
            writer,
            SqliteSessionRepository(writer, database),
            SqliteDetectionRuleRepository(writer, database),
            SqliteSecurityEventRepository(writer, database),
        )
    finally:
        database.close()


def session() -> CaptureSession:
    """Build a valid session parent."""
    return CaptureSession(
        id="s-1",
        kind=CaptureKind.LIVE,
        source_ref="eth0",
        state=SessionState.OPEN,
        started_at_us=START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def event() -> SecurityEvent:
    """Build a valid event row."""
    return SecurityEvent(
        id="event-1",
        session_id="s-1",
        rule_id="rule-1",
        severity=Severity.HIGH,
        title="Port scan",
        detected_at_us=START_US + 1,
        evidence=(EvidenceItem(label="target", value="10.0.0.2:80"),),
        suppression_key="port_scan:10.0.0.1",
        repeat_count=1,
        status=EventStatus.NEW,
    )


def seed_event(store: Store) -> None:
    """Create the foreign-key parents and the initial event."""
    store.sessions.create(session())
    store.rules.save(RuleConfig("rule-1", True, 1_000, 5, 1_000, {}))
    store.events.add_event(event())
    store.writer.commit()


def run_writer(store: Store, command: object) -> object:
    """Deliver one command through the real bounded Q2 and Writer."""
    commands = create_command_queue(8)
    commands.put(cast(object, command))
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
        logger=Logger(),
        clock=lambda: START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)
    return commands.accounting_snapshot()


def test_acknowledge_and_close_are_fifo_idempotent_and_do_not_count_as_events(
    store: Store,
) -> None:
    """Both moderation operations use Q2 and preserve M10 accounting fields."""
    seed_event(store)
    commands = create_command_queue(8)
    commands.put(AcknowledgeEventCommand("event-1", "reviewed"))
    commands.put(CloseEventCommand("event-1"))
    commands.put(AcknowledgeEventCommand("event-1", "late acknowledgement"))
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    writer = SQLiteWriter(
        session_id="s-1",
        commands=commands,
        factory=SqlitePersistenceFactory(store.database),
        config=PipelineConfig(commit_interval_ms=50, commit_batch_rows=50),
        snapshots=SnapshotSlot(PipelineSnapshot("s-1", SessionState.OPEN, CaptureStatistics())),
        logger=Logger(),
        clock=lambda: START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)

    accounting = commands.accounting_snapshot()
    record = store.events.events(EventQuery(session_id="s-1"))[0]
    assert record.status is EventStatus.CLOSED
    assert record.ack_comment == "reviewed"
    assert accounting.committed.commands == 3
    assert accounting.committed.events == 0
    assert accounting.committed.repeat_updates == 0
    assert accounting.events_not_written == 0
    assert accounting.repeat_updates_written == 0
    assert accounting.repeat_updates_not_written == 0


def test_missing_event_is_retry_exhaustion_without_event_or_repeat_accounting(
    store: Store,
) -> None:
    """A persistence failure follows the existing rollback/retry boundary."""
    accounting = run_writer(store, CloseEventCommand("missing"))

    assert accounting.not_written.commands == 1
    assert accounting.not_written.events == 0
    assert accounting.not_written.repeat_updates == 0
    assert accounting.outcome_unknown.commands == 0


def test_moderation_retries_after_rollback(monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    """A transient repository failure retries in the existing Writer loop."""
    seed_event(store)
    original = SqliteSecurityEventRepository.acknowledge
    calls = 0

    def flaky(self: SqliteSecurityEventRepository, event_id: str, comment: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise PersistenceError("transient moderation failure")
        original(self, event_id, comment)

    monkeypatch.setattr(SqliteSecurityEventRepository, "acknowledge", flaky)
    accounting = run_writer(store, AcknowledgeEventCommand("event-1", "reviewed"))

    assert calls >= 2
    assert accounting.committed.commands == 1
    assert accounting.committed.events == 0
    assert accounting.not_written.commands == 0
    assert store.events.events(EventQuery(session_id="s-1"))[0].status is EventStatus.ACKNOWLEDGED


def test_concurrent_acknowledge_and_close_commands_preserve_terminal_state(store: Store) -> None:
    """Writer FIFO serialization keeps CLOSED terminal under concurrent enqueue."""
    seed_event(store)
    commands = create_command_queue(32)

    def enqueue(index: int) -> None:
        if index % 2:
            commands.put(CloseEventCommand("event-1"))
        else:
            commands.put(AcknowledgeEventCommand("event-1", f"review-{index}"))

    threads = [threading.Thread(target=enqueue, args=(index,)) for index in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)

    writer = SQLiteWriter(
        session_id="s-1",
        commands=commands,
        factory=SqlitePersistenceFactory(store.database),
        config=PipelineConfig(commit_interval_ms=50, commit_batch_rows=50),
        snapshots=SnapshotSlot(PipelineSnapshot("s-1", SessionState.OPEN, CaptureStatistics())),
        logger=Logger(),
        clock=lambda: START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)

    accounting = commands.accounting_snapshot()
    assert writer.failed is False
    assert accounting.committed.commands == 12
    assert accounting.committed.events == 0
    assert accounting.committed.repeat_updates == 0
    assert store.events.events(EventQuery(session_id="s-1"))[0].status is EventStatus.CLOSED


class FailingCommitEvents:
    """Minimal event repository used to exercise outcome_unknown accounting."""

    def __init__(self) -> None:
        self.acknowledged: set[str] = set()

    def acknowledge(self, event_id: str, comment: str) -> None:
        del comment
        self.acknowledged.add(event_id)


class FailingCommitRepositories:
    """Writer repository double with a commit failure after command application."""

    def __init__(self) -> None:
        self.events = FailingCommitEvents()
        self.fail_next_commit = True

    def within_size_limit(self) -> bool:
        return True

    def commit(self) -> None:
        if self.fail_next_commit:
            self.fail_next_commit = False
            raise RuntimeError("commit outcome unknown")

    def rollback(self) -> None:
        return None


class FailingCommitFactory:
    """Persistence factory exposing only the writer context used by this test."""

    def __init__(self, repositories: FailingCommitRepositories) -> None:
        self.repositories = repositories

    @contextmanager
    def writer_repositories(self) -> Iterator[FailingCommitRepositories]:
        yield self.repositories


def test_moderation_commit_failure_is_outcome_unknown_not_event_loss() -> None:
    """A commit ambiguity is retained as unknown and does not inflate event counts."""
    repositories = FailingCommitRepositories()
    factory = FailingCommitFactory(repositories)
    commands = create_command_queue(8)
    commands.put(AcknowledgeEventCommand("event-1"))
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    writer = SQLiteWriter(
        session_id="s-1",
        commands=commands,
        factory=cast(object, factory),
        config=PipelineConfig(commit_interval_ms=50, commit_batch_rows=50),
        snapshots=SnapshotSlot(PipelineSnapshot("s-1", SessionState.OPEN, CaptureStatistics())),
        logger=Logger(),
        clock=lambda: START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)

    accounting = commands.accounting_snapshot()
    assert accounting.outcome_unknown.commands == 1
    assert accounting.outcome_unknown.events == 0
    assert accounting.outcome_unknown.repeat_updates == 0
    assert accounting.not_written.commands == 0

    redelivery = create_command_queue(8)
    redelivery.put(AcknowledgeEventCommand("event-1"))
    assert deliver_close(redelivery, timeout_s=0.01, keep_going=lambda: True)
    retry_writer = SQLiteWriter(
        session_id="s-1",
        commands=redelivery,
        factory=cast(object, factory),
        config=PipelineConfig(commit_interval_ms=50, commit_batch_rows=50),
        snapshots=SnapshotSlot(PipelineSnapshot("s-1", SessionState.OPEN, CaptureStatistics())),
        logger=Logger(),
        clock=lambda: START_US + 100,
    )
    retry_writer.start()
    assert retry_writer.wait_done(5.0)
    retry_accounting = redelivery.accounting_snapshot()
    assert retry_accounting.committed.commands == 1
    assert retry_accounting.committed.events == 0
    assert retry_accounting.committed.repeat_updates == 0
    assert repositories.events.acknowledged == {"event-1"}
