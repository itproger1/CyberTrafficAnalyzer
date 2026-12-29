"""End-to-end pipeline and persistence connection ownership checks."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    FlowBatchCommand,
    PipelineConfig,
    PipelineSnapshot,
    SessionFinishCommand,
    SessionProgressCommand,
)
from cybertraffic_analyzer.application.pipeline import session_pipeline as session_pipeline_module
from cybertraffic_analyzer.application.pipeline.pipeline_errors import ShutdownStatus
from cybertraffic_analyzer.application.pipeline.queueing import (
    SnapshotSlot,
    create_command_queue,
    deliver_close,
)
from cybertraffic_analyzer.application.pipeline.session_pipeline import CapturePipeline
from cybertraffic_analyzer.application.pipeline.writer import SQLiteWriter
from cybertraffic_analyzer.application.ports import (
    PersistenceFactoryPort,
    WriterRepositoriesPort,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureKind,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.network.services.capture_service import (
    begin_close,
    complete_close,
    open_session,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowKey,
    FlowState,
    NetworkFlow,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_RST,
    NetworkPacket,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.persistence_factory import (
    SqlitePersistenceFactory,
)

_START_US = 1_700_000_000_000_000


class _Logger:
    def info(self, message: str, /, **fields: object) -> None:
        pass

    def warning(self, message: str, /, **fields: object) -> None:
        pass

    def error(self, message: str, /, **fields: object) -> None:
        pass


class _Source:
    def __init__(self) -> None:
        self._read = False
        self._closed = False

    def capabilities(self) -> SourceCapabilities:
        return SourceCapabilities.for_file()

    def open(self) -> SourceMetadata:
        return SourceMetadata(
            SourceKind.FILE,
            "capture.pcap",
            LinkLayer.ETHERNET,
            "fixture",
            "capture.pcap",
            1,
            "a" * 64,
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        if self._read:
            return BatchRead((), True)
        self._read = True
        return BatchRead((RawFrame(0, _START_US + 1, LinkLayer.ETHERNET, b"x", False),), True)

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics(frames_received=int(self._read))

    def close(self) -> None:
        self._closed = True


class _GatedSource(_Source):
    def __init__(self) -> None:
        super().__init__()
        self.read_entered = threading.Event()
        self.release_read = threading.Event()

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        self.read_entered.set()
        assert self.release_read.wait(5.0)
        return super().read_batch(max_frames, timeout_s)


class _EmptyGatedSource(_Source):
    def __init__(self) -> None:
        super().__init__()
        self.read_entered = threading.Event()
        self.release_read = threading.Event()

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        self.read_entered.set()
        assert self.release_read.wait(5.0)
        self._read = True
        return BatchRead((), True)


class _EmptySource(_Source):
    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        self._read = True
        return BatchRead((), True)


def _sample_flow(session_id: str) -> NetworkFlow:
    return NetworkFlow(
        id=f"flow-{session_id}",
        session_id=session_id,
        key=FlowKey("10.0.0.1", "10.0.0.2", TransportProtocol.TCP, 40000, 80),
        state=FlowState.OPEN,
        first_seen_us=_START_US,
        last_seen_us=_START_US + 1,
        packets_up=1,
        packets_down=0,
        bytes_up=54,
        bytes_down=0,
        syn_count=0,
        synack_seen=False,
        dns_queries=0,
        initiator_addr="10.0.0.1",
        initiator_by_syn=False,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def _sample_event(session_id: str) -> SecurityEvent:
    return SecurityEvent(
        id=f"event-{session_id}",
        session_id=session_id,
        rule_id="test-rule",
        severity=Severity.HIGH,
        title="test event",
        detected_at_us=_START_US + 1,
        evidence=(EvidenceItem(label="field", value="value"),),
        suppression_key=f"{session_id}:test-rule",
        repeat_count=1,
        status=EventStatus.NEW,
    )


class _Decoder:
    def __init__(self, session_id: str) -> None:
        self._session_id = session_id

    def decode(self, frame: RawFrame):
        return NetworkPacket(
            seq=frame.seq,
            session_id=self._session_id,
            captured_at_us=frame.captured_at_us,
            src_addr="10.0.0.1",
            dst_addr="10.0.0.2",
            protocol=TransportProtocol.TCP,
            src_port=40000,
            dst_port=80,
            flags=(FLAG_RST,),
            payload_bytes=0,
            wire_bytes=54,
            dns_query_name=None,
        )


class _RecordingFactory(SqlitePersistenceFactory):
    def __init__(self, database: Database) -> None:
        super().__init__(database)
        self.startup_thread: int | None = None
        self.writer_thread: int | None = None
        self.startup_closed_before_writer = False

    @contextmanager
    def startup_repository(self):
        self.startup_thread = threading.get_ident()
        with super().startup_repository() as repository:
            yield repository

    @contextmanager
    def writer_repositories(self):
        self.writer_thread = threading.get_ident()
        self.startup_closed_before_writer = all(
            _connection_is_closed(connection) for connection in self._database._tracked
        )
        with super().writer_repositories() as repositories:
            yield repositories


class _FakeSessionRepository:
    def create(self, session) -> None:
        del session

    def update_progress(self, session_id, stats) -> None:
        del session_id, stats

    def finish(self, session, finished_at_us) -> None:
        del session, finished_at_us

    def fail(self, session, finished_at_us, error_message) -> None:
        del session, finished_at_us, error_message

    def sweep_orphans(self, finished_at_us) -> int:
        del finished_at_us
        return 0


class _FailingCommitRepositories:
    sessions = _FakeSessionRepository()
    flows = object()
    events = object()
    rules = object()

    def __init__(self) -> None:
        self.rollbacks = 0
        self.checkpoints = 0

    def commit(self) -> None:
        raise RuntimeError("commit failed")

    def rollback(self) -> None:
        self.rollbacks += 1

    def checkpoint(self) -> bool:
        self.checkpoints += 1
        return True

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        del retention_days, retention_sessions, now_us
        return 0

    def within_size_limit(self) -> bool:
        return True


class _FailingCommitFactory:
    def __init__(self, repositories: _FailingCommitRepositories) -> None:
        self.repositories = repositories

    @contextmanager
    def startup_repository(self):
        yield self.repositories.sessions

    @contextmanager
    def writer_repositories(self):
        yield self.repositories


class _FailingProgressRepository(_FakeSessionRepository):
    def update_progress(self, session_id, stats) -> None:
        del session_id, stats
        raise RuntimeError("controlled repository apply failure")


class _RetryExhaustionRepositories(_FailingCommitRepositories):
    def __init__(self) -> None:
        super().__init__()
        self.sessions = _FailingProgressRepository()

    def commit(self) -> None:
        pass


class _FailingStartupFactory:
    @contextmanager
    def startup_repository(self):
        raise RuntimeError("startup insert failed")
        yield _FakeSessionRepository()

    @contextmanager
    def writer_repositories(self):
        raise AssertionError("writer must not start after startup failure")
        yield _FailingCommitRepositories()


class _GatedCommitRepositories:
    sessions = _FakeSessionRepository()
    events = object()
    rules = object()

    def __init__(self) -> None:
        self.pending_entered = threading.Event()
        self.release_pending = threading.Event()
        self.flow_rows = 0

    @property
    def flows(self) -> _GatedCommitRepositories:
        return self

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        self.flow_rows += len(flows)
        self.pending_entered.set()
        if not self.release_pending.wait(5.0):
            raise TimeoutError("test did not release pending batch gate")

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass

    def checkpoint(self) -> bool:
        return True

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        del retention_days, retention_sessions, now_us
        return 0

    def within_size_limit(self) -> bool:
        return True


class _GatedCommitFactory:
    def __init__(self, repositories: _GatedCommitRepositories) -> None:
        self.repositories = repositories

    @contextmanager
    def startup_repository(self):
        yield _FakeSessionRepository()

    @contextmanager
    def writer_repositories(self):
        yield self.repositories


class _SignalingLogger(_Logger):
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.retry_exhausted = threading.Event()

    def error(self, message: str, /, **fields: object) -> None:
        del fields
        self.errors.append(message)
        if "исчерпал повторы транзакции" in message:
            self.retry_exhausted.set()

    def warning(self, message: str, /, **fields: object) -> None:
        del fields
        self.warnings.append(message)


class _RollbackFailureRepositories:
    sessions = _FakeSessionRepository()
    rules = object()

    def __init__(self) -> None:
        self.apply_calls = 0
        self.rollback_calls = 0

    @property
    def flows(self) -> _RollbackFailureRepositories:
        return self

    @property
    def events(self) -> _RollbackFailureRepositories:
        return self

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        del flows
        self.apply_calls += 1
        raise RuntimeError("controlled apply failure")

    def add_event(self, event: SecurityEvent) -> None:
        del event
        raise AssertionError("event apply must not run after flow apply failed")

    def update_progress(self, session_id, stats) -> None:
        del session_id, stats

    def finish(self, session, finished_at_us) -> None:
        del session, finished_at_us

    def fail(self, session, finished_at_us, error_message) -> None:
        del session, finished_at_us, error_message

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        self.rollback_calls += 1
        raise RuntimeError("controlled rollback failure")

    def checkpoint(self) -> bool:
        return True

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        del retention_days, retention_sessions, now_us
        return 0

    def within_size_limit(self) -> bool:
        return True


class _RollbackFailureFactory:
    def __init__(self, repositories: _RollbackFailureRepositories) -> None:
        self.repositories = repositories

    @contextmanager
    def startup_repository(self):
        yield self.repositories.sessions

    @contextmanager
    def writer_repositories(self):
        yield self.repositories


class _HoldingRepositories:
    sessions = _FakeSessionRepository()
    rules = object()

    def __init__(self) -> None:
        self.flow_rows = 0
        self.events_written = 0

    @property
    def flows(self) -> _HoldingRepositories:
        return self

    @property
    def events(self) -> _HoldingRepositories:
        return self

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        self.flow_rows += len(flows)

    def add_event(self, event: SecurityEvent) -> None:
        del event
        self.events_written += 1

    def update_progress(self, session_id, stats) -> None:
        del session_id, stats

    def finish(self, session, finished_at_us) -> None:
        del session, finished_at_us

    def fail(self, session, finished_at_us, error_message) -> None:
        del session, finished_at_us, error_message

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass

    def checkpoint(self) -> bool:
        return True

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        del retention_days, retention_sessions, now_us
        return 0

    def within_size_limit(self) -> bool:
        return True


class _HoldingWriterFactory:
    def __init__(self, repositories: _HoldingRepositories) -> None:
        self.repositories = repositories
        self.writer_entered = threading.Event()
        self.release_writer = threading.Event()

    @contextmanager
    def startup_repository(self):
        yield self.repositories.sessions

    @contextmanager
    def writer_repositories(self):
        self.writer_entered.set()
        assert self.release_writer.wait(5.0)
        yield self.repositories


def _connection_is_closed(connection: sqlite3.Connection) -> bool:
    try:
        connection.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_pipeline_creates_separate_scoped_connections_and_commits_terminal(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    factory = _RecordingFactory(database)
    source = _Source()
    pipeline = CapturePipeline(
        source=source,
        decoder=_Decoder("pipeline-integration"),
        persistence=factory,
        config=PipelineConfig(
            queue_maxsize=1000,
            event_queue_maxsize=100,
            read_batch_frames=16,
            read_timeout_ms=10,
            commit_interval_ms=50,
            commit_batch_rows=50,
        ),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )
    session = open_session("pipeline-integration", CaptureKind.FILE, "capture.pcap", _START_US)

    started = pipeline.start(session)
    assert started.ok
    assert pipeline._writer is not None
    assert pipeline._writer._terminal_committed.wait(5.0)
    report = pipeline.shutdown()

    assert report.status is ShutdownStatus.COMPLETED
    assert pipeline.is_running() is False
    assert source._closed
    assert factory.startup_thread == threading.get_ident()
    assert factory.writer_thread != factory.startup_thread
    assert factory.startup_closed_before_writer
    assert pipeline.current_snapshot().statistics.decode_errors == 0
    assert pipeline.current_snapshot().frames_decoded == 1
    assert pipeline.current_snapshot().session_state.value == "closed"
    reader = database.open_read_only()
    try:
        stored = reader.execute(
            'SELECT "state", "frames_received", "decode_errors" '
            'FROM "CAPTURE_SESSION" WHERE "id" = ?',
            (session.id,),
        ).fetchone()
    finally:
        reader.close()
    assert stored == ("closed", 1, 0)
    reader = database.open_read_only()
    try:
        flow_count = reader.execute(
            'SELECT COUNT(*) FROM "FLOW" WHERE "session_id" = ?',
            (session.id,),
        ).fetchone()[0]
    finally:
        reader.close()
    assert flow_count == 1
    for connection in database._tracked:
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
    database.close()


def test_writer_context_closes_connection_when_body_raises(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    factory = SqlitePersistenceFactory(database)

    with pytest.raises(RuntimeError, match="controlled"), factory.writer_repositories():
        raise RuntimeError("controlled")

    assert len(database._tracked) == 1
    assert _connection_is_closed(database._tracked[0])
    database.close()


def test_writer_factory_retention_keeps_only_configured_terminal_sessions(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    factory = SqlitePersistenceFactory(database)
    first = open_session("retention-first", CaptureKind.FILE, "first.pcap", _START_US)
    second = open_session("retention-second", CaptureKind.FILE, "second.pcap", _START_US + 100)
    with factory.writer_repositories() as repositories:
        for session in (first, second):
            repositories.sessions.create(session)
            terminal = complete_close(begin_close(session), session.started_at_us + 10)
            repositories.sessions.finish(terminal, terminal.finished_at_us or 0)
        repositories.commit()
        removed = repositories.prune_retention(0, 1, _START_US + 200)
        repositories.commit()
    assert removed == 1
    reader = database.open_read_only()
    try:
        session_ids = tuple(
            row[0] for row in reader.execute('SELECT "id" FROM "CAPTURE_SESSION" ORDER BY "id"')
        )
    finally:
        reader.close()
    assert session_ids == ("retention-second",)
    database.close()


def test_startup_session_failure_does_not_start_pipeline_threads() -> None:
    pipeline = CapturePipeline(
        source=_Source(),
        decoder=_Decoder("startup-failure"),
        persistence=_FailingStartupFactory(),  # type: ignore[arg-type]
        config=PipelineConfig(),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )
    session = open_session("startup-failure", CaptureKind.FILE, "capture.pcap", _START_US)

    result = pipeline.start(session)

    assert result.ok is False
    assert "startup insert failed" in (result.reason or "")
    assert pipeline.is_running() is False
    assert pipeline._writer is None


def test_cancel_and_shutdown_timeout_are_reported_without_false_success(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    factory = SqlitePersistenceFactory(database)
    source = _GatedSource()
    pipeline = CapturePipeline(
        source=source,
        decoder=_Decoder("pipeline-cancel"),
        persistence=factory,
        config=PipelineConfig(
            queue_maxsize=1000,
            event_queue_maxsize=100,
            read_batch_frames=16,
            read_timeout_ms=10,
            commit_interval_ms=50,
            commit_batch_rows=50,
        ),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )
    session = open_session("pipeline-cancel", CaptureKind.FILE, "capture.pcap", _START_US)
    assert pipeline.start(session).ok
    assert source.read_entered.wait(5.0)
    pipeline.stop()
    source.release_read.set()
    report = pipeline.shutdown()
    assert report.status is ShutdownStatus.CANCELLED
    # Кадр отдан источником уже после остановки, поэтому в Q1 он не попал. В снимке
    # конвейера поля под такую потерю нет, и без счётчика читателя отмена молча
    # «съела» бы кадр: отчёт обязан назвать его явно.
    assert report.frames_not_delivered == 1
    assert pipeline._writer is not None and pipeline._writer.terminal_committed
    database.close()


def test_pipeline_timeout_is_incomplete_and_drain_can_finish_later(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    source = _GatedSource()
    pipeline = CapturePipeline(
        source=source,
        decoder=_Decoder("pipeline-timeout"),
        persistence=SqlitePersistenceFactory(database),
        config=PipelineConfig(
            queue_maxsize=1000,
            event_queue_maxsize=100,
            read_batch_frames=16,
            read_timeout_ms=10,
            commit_interval_ms=50,
            commit_batch_rows=50,
        ),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )
    session = open_session("pipeline-timeout", CaptureKind.FILE, "capture.pcap", _START_US)
    assert pipeline.start(session).ok
    assert source.read_entered.wait(5.0)
    report = pipeline.shutdown(timeout_s=0.001)
    assert report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
    assert report.detail

    source.release_read.set()
    assert pipeline._reader is not None and pipeline._reader.wait_done(5.0)
    assert pipeline._worker is not None and pipeline._worker.wait_done(5.0)
    assert pipeline._writer is not None and pipeline._writer.wait_done(5.0)
    assert pipeline.shutdown() is report
    database.close()


def test_pipeline_timeout_accounts_writer_local_pending_batch() -> None:
    repositories = _GatedCommitRepositories()
    config = PipelineConfig(
        queue_maxsize=1000,
        event_queue_maxsize=100,
        read_batch_frames=16,
        read_timeout_ms=10,
        commit_interval_ms=50,
        commit_batch_rows=50,
    )
    source = _Source()
    session = open_session("pending-timeout", CaptureKind.FILE, "capture.pcap", _START_US)
    pipeline = CapturePipeline(
        source=source,
        decoder=_Decoder(session.id),
        persistence=_GatedCommitFactory(repositories),  # type: ignore[arg-type]
        config=config,
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )

    assert pipeline.start(session).ok
    assert pipeline._worker is not None and pipeline._worker.wait_done(5.0)
    assert repositories.pending_entered.wait(5.0)
    assert repositories.flow_rows == 1

    report = pipeline.shutdown(timeout_s=0.01)

    assert report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
    assert report.flows_not_persisted == 0
    assert report.events_not_written == 0
    assert "COMMIT ещё не завершён для 1 Flow-строк" in (report.detail or "")
    repositories.release_pending.set()
    assert pipeline._writer is not None and pipeline._writer.wait_done(5.0)
    # The same rows leave the outstanding metric at the atomic ledger commit
    # transition; they are never double-counted after COMMIT succeeds.
    assert pipeline.current_snapshot().flows_not_persisted == 0
    assert pipeline.shutdown() is report
    assert report.flows_not_persisted == 0
    assert "COMMIT ещё не завершён" in (report.detail or "")


def test_rollback_failure_is_unknown_and_timeout_report_does_not_call_it_lost() -> None:
    repositories = _RollbackFailureRepositories()
    config = PipelineConfig(
        queue_maxsize=1000,
        event_queue_maxsize=100,
        read_batch_frames=16,
        read_timeout_ms=10,
        commit_interval_ms=250,
        commit_batch_rows=100,
        shutdown_timeout_ms=50,
    )
    source = _EmptyGatedSource()
    session = open_session("rollback-unknown", CaptureKind.FILE, "capture.pcap", _START_US)
    logger = _SignalingLogger()
    pipeline = CapturePipeline(
        source=source,
        decoder=_Decoder(session.id),
        persistence=_RollbackFailureFactory(repositories),  # type: ignore[arg-type]
        config=config,
        logger=logger,
        clock=lambda: _START_US + 100,
    )

    assert pipeline.start(session).ok
    assert source.read_entered.wait(5.0)
    assert pipeline._commands is not None
    pipeline._commands.put(FlowBatchCommand((_sample_flow(session.id),)))
    pipeline._commands.put(EventCommand(_sample_event(session.id)))
    assert logger.retry_exhausted.wait(5.0)

    ledger = pipeline._commands.accounting_snapshot()
    assert repositories.apply_calls == 1
    assert repositories.rollback_calls == 1
    assert ledger.outcome_unknown.flow_rows == 1
    assert ledger.outcome_unknown.events == 1
    assert ledger.not_written.flow_rows == ledger.not_written.events == 0

    report = pipeline.shutdown(timeout_s=0.01)

    assert report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
    assert report.flows_not_persisted == report.events_not_written == 0
    assert "исход записи неизвестен для 1 Flow-строк и 1 событий" in (report.detail or "")
    source.release_read.set()
    assert pipeline._reader is not None and pipeline._reader.wait_done(5.0)
    assert pipeline._worker is not None and pipeline._worker.wait_done(5.0)
    assert pipeline._writer is not None and pipeline._writer.wait_done(5.0)
    assert pipeline.shutdown() is report
    assert report.detail is not None and "исход записи неизвестен" in report.detail


def test_q2_sentinel_failure_preserves_accepted_flow_and_event_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = open_session("sentinel-failure", CaptureKind.FILE, "capture.pcap", _START_US)
    config = PipelineConfig(
        queue_maxsize=1000,
        event_queue_maxsize=100,
        read_batch_frames=16,
        read_timeout_ms=10,
        commit_interval_ms=100,
        commit_batch_rows=100,
        shutdown_timeout_ms=25,
    )
    commands = create_command_queue(config.event_queue_maxsize)
    for index in range(config.event_queue_maxsize // 2):
        commands.put(FlowBatchCommand((_sample_flow(f"{session.id}-{index}"),)))
        commands.put(EventCommand(_sample_event(f"{session.id}-{index}")))
    monkeypatch.setattr(session_pipeline_module, "create_command_queue", lambda _: commands)
    repositories = _HoldingRepositories()
    factory = _HoldingWriterFactory(repositories)
    logger = _SignalingLogger()
    pipeline = CapturePipeline(
        source=_EmptySource(),
        decoder=_Decoder(session.id),
        persistence=factory,  # type: ignore[arg-type]
        config=config,
        logger=logger,
        clock=lambda: _START_US + 100,
    )

    assert pipeline.start(session).ok
    assert factory.writer_entered.wait(5.0)
    assert pipeline._worker is not None and pipeline._worker.wait_done(5.0)
    assert any("Маркер конца не поставлен" in message for message in logger.warnings)
    assert commands.qsize() == config.event_queue_maxsize
    ledger = commands.accounting_snapshot()
    accepted_rows = config.event_queue_maxsize // 2
    assert ledger.queued.flow_rows == accepted_rows
    assert ledger.queued.events == accepted_rows
    assert ledger.not_written.flow_rows == ledger.not_written.events == 0

    report = pipeline.shutdown(timeout_s=0.01)

    assert report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
    assert report.flows_not_persisted == report.events_not_written == 0
    assert f"ожидают обработки {accepted_rows} Flow-строк и {accepted_rows} событий" in (
        report.detail or ""
    )
    factory.release_writer.set()
    assert pipeline._writer is not None
    assert deliver_close(
        commands,
        timeout_s=0.01,
        keep_going=pipeline._writer.is_running,
    )
    assert pipeline._writer.wait_done(5.0)

    ledger = commands.accounting_snapshot()
    assert ledger.committed.flow_rows == accepted_rows
    assert ledger.committed.events == accepted_rows
    assert ledger.not_written.flow_rows == ledger.not_written.events == 0
    assert pipeline.current_snapshot().events_written == accepted_rows
    assert pipeline.shutdown() is report
    assert report.detail is not None and "ожидают обработки" in report.detail


def test_writer_retries_rolls_back_and_never_confirms_failed_commit() -> None:
    session = open_session("writer-failure", CaptureKind.FILE, "capture.pcap", _START_US)
    terminal_session = complete_close(begin_close(session), _START_US + 10)
    config = PipelineConfig(commit_interval_ms=50, commit_batch_rows=50)
    commands = create_command_queue(config.event_queue_maxsize)
    commands.put(SessionFinishCommand(terminal_session, _START_US + 10))
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    repositories = _FailingCommitRepositories()
    snapshot = PipelineSnapshot(
        session_id=session.id,
        session_state=session.state,
        statistics=session.statistics,
    )
    writer = SQLiteWriter(
        session_id=session.id,
        commands=commands,
        factory=_FailingCommitFactory(repositories),
        config=config,
        snapshots=SnapshotSlot(snapshot),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )
    writer.start()
    assert writer.wait_done(5.0)
    assert writer.terminal_committed is False
    assert writer.failed is True
    assert writer.is_closed
    accounting = commands.accounting_snapshot()
    assert accounting.outcome_unknown.commands == 1
    assert accounting.not_written.commands == 0
    # A COMMIT exception has unknown outcome and is not replayed; only the
    # three best-effort terminal failure updates are retried.
    assert repositories.rollbacks == 4


def test_writer_apply_failure_retry_exhaustion_is_definitely_not_written() -> None:
    session = open_session("writer-retry-exhaustion", CaptureKind.FILE, "capture.pcap", _START_US)
    config = PipelineConfig(commit_interval_ms=50, commit_batch_rows=50)
    commands = create_command_queue(config.event_queue_maxsize)
    commands.put(SessionProgressCommand(session.statistics))
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    repositories = _RetryExhaustionRepositories()
    writer = SQLiteWriter(
        session_id=session.id,
        commands=commands,
        factory=_FailingCommitFactory(repositories),
        config=config,
        snapshots=SnapshotSlot(
            PipelineSnapshot(
                session_id=session.id,
                session_state=session.state,
                statistics=session.statistics,
            )
        ),
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )

    writer.start()
    assert writer.wait_done(5.0)

    ledger = commands.accounting_snapshot()
    assert repositories.rollbacks == 5
    assert ledger.not_written.commands == 1
    assert ledger.pending.commands == ledger.committing.commands == 0
    assert ledger.outcome_unknown.commands == 0
    assert writer.terminal_state is None


def test_writer_repository_open_failure_is_accounted_and_closes_thread() -> None:
    session = open_session("writer-open-failure", CaptureKind.FILE, "capture.pcap", _START_US)
    config = PipelineConfig()
    commands = create_command_queue(config.event_queue_maxsize)
    assert deliver_close(commands, timeout_s=0.01, keep_going=lambda: True)
    slot = SnapshotSlot(
        PipelineSnapshot(
            session_id=session.id,
            session_state=session.state,
            statistics=session.statistics,
        )
    )
    writer = SQLiteWriter(
        session_id=session.id,
        commands=commands,
        factory=_FailingStartupFactory(),  # type: ignore[arg-type]
        config=config,
        snapshots=slot,
        logger=_Logger(),
        clock=lambda: _START_US + 100,
    )

    writer.start()

    assert writer.wait_done(5.0)
    assert writer.failed
    assert writer.is_closed
    assert slot.current_snapshot().writer_degraded
    assert slot.current_snapshot().last_error


def test_writer_repositories_are_structural_port_implementation(tmp_path: Path) -> None:
    database = Database(tmp_path / "data")
    database.open()
    factory: PersistenceFactoryPort = SqlitePersistenceFactory(database)
    with factory.writer_repositories() as repositories:
        assert isinstance(repositories, WriterRepositoriesPort)
        assert repositories.sessions is not None
        assert repositories.flows is not None
        assert repositories.events is not None
        assert repositories.rules is not None
        assert callable(repositories.commit)
        assert callable(repositories.rollback)
    for connection in database._tracked:
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
    database.close()
