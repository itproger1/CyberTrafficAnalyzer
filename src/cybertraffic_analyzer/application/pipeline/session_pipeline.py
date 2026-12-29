"""Application orchestration for one packet-capture session."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable
from dataclasses import replace

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    ModerationGatewayOutcome,
)
from cybertraffic_analyzer.application.dto.network_dto import PipelineConfig, PipelineSnapshot
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    CommandAccountingSnapshot,
    CommandQueue,
    FrameQueue,
    SnapshotSlot,
    StopCause,
    StopRequest,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
)
from cybertraffic_analyzer.application.pipeline.reader import PacketReader
from cybertraffic_analyzer.application.pipeline.worker import (
    DetectionEngineFactory,
    DetectionWindowFactory,
    ProcessingWorker,
)
from cybertraffic_analyzer.application.pipeline.writer import SQLiteWriter
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    PacketDecoderPort,
    PacketSourcePort,
    PersistenceFactoryPort,
)
from cybertraffic_analyzer.domain.network.entities.capture import CaptureSession, SessionState

Clock = Callable[[], int]


class CapturePipeline:
    """Coordinates source reader, application worker, and the Q2 writer.

    The source is opened by the capture use case before ``start`` so malformed
    PCAP data fails before a session is persisted. The startup repository context
    is always closed before any of the three threads starts.
    """

    def __init__(
        self,
        *,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        persistence: PersistenceFactoryPort,
        config: PipelineConfig,
        logger: AnalysisLogger,
        clock: Clock,
        detection_engine: DetectionEngine | None = None,
        detection_engine_factory: DetectionEngineFactory | None = None,
        detection_window_factory: DetectionWindowFactory | None = None,
    ) -> None:
        """Bind source, decoder, persistence, settings, logger, and clock."""
        if detection_engine is not None and detection_engine_factory is not None:
            raise ValueError("CapturePipeline получил и Detection Engine, и его factory")
        if (
            detection_engine is not None or detection_engine_factory is not None
        ) and detection_window_factory is None:
            raise ValueError("Для Detection Engine нужен detection_window_factory")
        self._source = source
        self._decoder = decoder
        self._persistence = persistence
        self._config = config
        self._logger = logger
        self._clock = clock
        self._detection_engine = detection_engine
        self._detection_engine_factory = detection_engine_factory
        self._detection_window_factory = detection_window_factory
        self._stop = StopRequest()
        self._session: CaptureSession | None = None
        self._started = False
        self._shutdown_report: ShutdownReport | None = None
        self._reader: PacketReader | None = None
        self._worker: ProcessingWorker | None = None
        self._writer: SQLiteWriter | None = None
        self._initial_snapshot: PipelineSnapshot | None = None
        self._snapshots: SnapshotSlot | None = None
        self._frames: FrameQueue | None = None
        self._commands: CommandQueue | None = None
        self._moderation_lock = threading.Lock()
        self._moderation_closed = False

    def start(self, session: CaptureSession) -> SessionStartResult:
        """Persists the new session before creating and starting pipeline threads."""
        if self._started:
            return SessionStartResult(ok=False, reason="Конвейер уже запускался")
        self._session = session
        try:
            with self._persistence.startup_repository() as repository:
                repository.create(session)
        except Exception as exc:
            return SessionStartResult(
                ok=False,
                reason=f"Не удалось сохранить сессию захвата: {exc}",
            )

        self._frames = create_frame_queue(self._config.queue_maxsize)
        self._commands = create_command_queue(self._config.event_queue_maxsize)
        reports = create_report_queue()
        initial = PipelineSnapshot(
            session_id=session.id,
            session_state=session.state,
            statistics=session.statistics,
        )
        self._initial_snapshot = initial
        self._snapshots = SnapshotSlot(initial)
        self._writer = SQLiteWriter(
            session_id=session.id,
            commands=self._commands,
            factory=self._persistence,
            config=self._config,
            snapshots=self._snapshots,
            logger=self._logger,
            clock=self._clock,
        )
        self._worker = ProcessingWorker(
            session_id=session.id,
            session=session,
            source=self._source,
            decoder=self._decoder,
            frames=self._frames,
            commands=self._commands,
            reports=reports,
            snapshots=self._snapshots,
            config=self._config,
            logger=self._logger,
            clock=self._clock,
            stop=self._stop,
            downstream_alive=self._writer.is_running,
            detection_engine=self._detection_engine,
            detection_engine_factory=self._detection_engine_factory,
            detection_window_factory=self._detection_window_factory,
        )
        # Ownership transfers to the Worker; the pipeline retains no Engine state.
        self._detection_engine = None
        self._detection_engine_factory = None
        self._detection_window_factory = None
        self._reader = PacketReader(
            session_id=session.id,
            source=self._source,
            frames=self._frames,
            reports=reports,
            config=self._config,
            stop=self._stop,
            logger=self._logger,
            downstream_alive=lambda: bool(
                self._worker
                and self._worker.is_running()
                and self._writer
                and self._writer.is_running()
            ),
        )
        # Start the consumer chain from the tail toward the source.
        self._writer.start()
        self._worker.start()
        self._reader.start()
        self._started = True
        return SessionStartResult()

    def stop(self) -> None:
        """Requests cancellation without waiting for pipeline threads."""
        if self._started and self._shutdown_report is None:
            self._stop.request(StopCause.CANCELLED, "сессия отменена пользователем")

    def acknowledge(self, command: AcknowledgeEventCommand) -> ModerationGatewayOutcome:
        """Queue an acknowledgement through this session's existing Q2."""
        return self._submit_moderation(command)

    def close(self, command: CloseEventCommand) -> ModerationGatewayOutcome:
        """Queue an event close through this session's existing Q2."""
        return self._submit_moderation(command)

    def _submit_moderation(
        self, command: AcknowledgeEventCommand | CloseEventCommand
    ) -> ModerationGatewayOutcome:
        """Offer one moderation command atomically with shutdown admission."""
        with self._moderation_lock:
            writer = self._writer
            commands = self._commands
            if (
                self._moderation_closed
                or not self._started
                or self._shutdown_report is not None
                or commands is None
                or writer is None
                or not writer.is_running()
            ):
                return ModerationGatewayOutcome.WRITER_UNAVAILABLE
            delivery_id: int | None = None
            try:
                delivery_id = commands.begin_delivery(command)
                accepted = commands.put_moderation_offered(command, delivery_id, timeout=0.0)
            except queue.Full:
                if delivery_id is not None:
                    commands.fail_delivery(delivery_id)
                return ModerationGatewayOutcome.QUEUE_FULL
            except Exception:
                if delivery_id is not None:
                    commands.fail_delivery(delivery_id)
                return ModerationGatewayOutcome.WRITER_UNAVAILABLE
            if not accepted:
                if delivery_id is not None:
                    commands.fail_delivery(delivery_id)
                return ModerationGatewayOutcome.WRITER_UNAVAILABLE
            return ModerationGatewayOutcome.ACCEPTED

    def shutdown(self, timeout_s: float | None = None) -> ShutdownReport:
        """Drains all stages in FIFO order and reports only confirmed completion."""
        with self._moderation_lock:
            if self._shutdown_report is not None:
                return self._shutdown_report
            self._moderation_closed = True
        if (
            not self._started
            or self._reader is None
            or self._worker is None
            or self._writer is None
        ):
            report = ShutdownReport(ShutdownStatus.FAILED, detail="Конвейер не был запущен")
            self._shutdown_report = report
            return report
        assert self._frames is not None
        assert self._commands is not None
        assert self._session is not None
        if self._reader.is_running():
            self.stop()
        budget = timeout_s if timeout_s is not None else self._config.shutdown_timeout_ms / 1000
        deadline = time.monotonic() + budget
        for stage in (self._reader, self._worker, self._writer):
            if not stage.wait_done(max(0.0, deadline - time.monotonic())):
                snapshot = self.current_snapshot()
                ledger = self._commands.accounting_snapshot()
                report = ShutdownReport(
                    ShutdownStatus.INCOMPLETE_TIMEOUT,
                    frames_not_decoded=snapshot.frames_not_decoded + self._frames.qsize(),
                    frames_not_delivered=self._reader.frames_not_delivered,
                    flows_not_persisted=ledger.flows_not_persisted,
                    events_not_written=ledger.events_not_written,
                    detail=self._timeout_detail(ledger),
                )
                self._logger.warning(
                    "Остановка конвейера превысила таймаут", session=self._session.id
                )
                self._shutdown_report = report
                return report
        snapshot = self.current_snapshot()
        cause_detail = self._stop.reason()
        if self._writer.failed or not self._writer.terminal_committed:
            status = ShutdownStatus.FAILED
            detail = snapshot.last_error or "Финальный COMMIT не подтверждён writer-потоком"
            assert self._commands is not None
            ledger = self._commands.accounting_snapshot()
            if ledger.outcome_unknown.commands:
                detail = (
                    f"{detail}; исход записи неизвестен для "
                    f"{ledger.outcome_unknown.flow_rows} Flow-строк и "
                    f"{ledger.outcome_unknown.events} событий"
                )
        elif (
            self._writer.terminal_state is not None
            and self._writer.terminal_state is SessionState.FAILED
            and cause_detail is not None
            and cause_detail[0] is StopCause.CANCELLED
        ):
            status = ShutdownStatus.CANCELLED
            detail = None
        elif self._writer.terminal_state is SessionState.FAILED:
            status = ShutdownStatus.FAILED
            detail = cause_detail[1] if cause_detail is not None else snapshot.last_error
            detail = detail or "Сессия завершилась с отказом"
        else:
            status = ShutdownStatus.COMPLETED
            detail = None
        report = ShutdownReport(
            status,
            frames_not_decoded=snapshot.frames_not_decoded,
            frames_not_delivered=self._reader.frames_not_delivered,
            flows_not_persisted=snapshot.flows_not_persisted,
            events_not_written=snapshot.events_not_written,
            detail=detail,
        )
        self._shutdown_report = report
        return report

    def current_snapshot(self) -> PipelineSnapshot:
        """Return the latest complete immutable snapshot."""
        if self._snapshots is None:
            if self._initial_snapshot is None:
                raise RuntimeError("Конвейер ещё не запускался")
            return self._initial_snapshot
        snapshot = self._snapshots.current_snapshot()
        if self._commands is None:
            return snapshot
        ledger = self._commands.accounting_snapshot()
        return replace(
            snapshot,
            flows_not_persisted=ledger.flows_not_persisted,
            events_written=ledger.committed.events,
            events_not_written=ledger.events_not_written,
        )

    @staticmethod
    def _timeout_detail(ledger: CommandAccountingSnapshot) -> str:
        """Describe persistence commands omitted from definite-loss counters."""
        detail = "Таймаут drain: подтверждение завершения всех потоков не получено"
        waiting_flows = (
            ledger.offered.flow_rows + ledger.queued.flow_rows + ledger.pending.flow_rows
        )
        waiting_events = ledger.offered.events + ledger.queued.events + ledger.pending.events
        if waiting_flows or waiting_events:
            detail += f"; ожидают обработки {waiting_flows} Flow-строк и {waiting_events} событий"
        if ledger.committing.commands:
            detail += (
                "; COMMIT ещё не завершён для "
                f"{ledger.committing.flow_rows} Flow-строк и "
                f"{ledger.committing.events} событий"
            )
        if ledger.outcome_unknown.commands:
            detail += (
                "; исход записи неизвестен для "
                f"{ledger.outcome_unknown.flow_rows} Flow-строк и "
                f"{ledger.outcome_unknown.events} событий"
            )
        return detail

    def is_running(self) -> bool:
        """Return whether any of the three pipeline threads is alive."""
        return any(
            stage is not None and stage.is_running()
            for stage in (self._reader, self._worker, self._writer)
        )
