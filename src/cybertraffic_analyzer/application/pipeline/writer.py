"""Single consumer of Q2 with explicit transaction and commit accounting."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    EventIncidentCommand,
    RepeatApplyOutcome,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    FlowBatchCommand,
    PipelineConfig,
    SessionFailCommand,
    SessionFinishCommand,
    SessionProgressCommand,
    WriteCommand,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    CommandQueue,
    SnapshotSlot,
    batch_counts,
    is_close,
)
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    PersistenceFactoryPort,
    WriterRepositoriesPort,
)
from cybertraffic_analyzer.domain.network.entities.capture import SessionState

_MAX_RETRIES = 5
Clock = Callable[[], int]


class SQLiteWriter:
    """Consumes each command once from Q2 and owns its retry buffer."""

    def __init__(
        self,
        *,
        session_id: str,
        commands: CommandQueue,
        factory: PersistenceFactoryPort,
        config: PipelineConfig,
        snapshots: SnapshotSlot,
        logger: AnalysisLogger,
        clock: Clock,
    ) -> None:
        """Store immutable collaborators; the persistence context is deferred to run()."""
        self._session_id = session_id
        self._commands = commands
        self._factory = factory
        self._config = config
        self._snapshots = snapshots
        self._logger = logger
        self._clock = clock
        self._thread: threading.Thread | None = None
        self._retry_wait = threading.Event()
        self._terminal_committed = threading.Event()
        self._terminal_state: SessionState | None = None
        self._failed = False
        self._closed = False
        self._last_error: str | None = None

    @property
    def terminal_committed(self) -> bool:
        """Whether the terminal session command reached a successful commit."""
        return self._terminal_committed.is_set()

    @property
    def terminal_state(self) -> SessionState | None:
        """Return the session state represented by the committed terminal command."""
        return self._terminal_state

    @property
    def failed(self) -> bool:
        """Whether writer startup or a persistence transaction failed."""
        return self._failed

    @property
    def is_closed(self) -> bool:
        """Whether the writer thread has exited its persistence context."""
        return self._closed

    def start(self) -> None:
        """Start the writer thread exactly once."""
        if self._thread is not None:
            raise RuntimeError("SQLite writer уже запускался")
        self._thread = threading.Thread(
            target=self._run, name=f"cta-writer-{self._session_id}", daemon=True
        )
        self._thread.start()

    def is_running(self) -> bool:
        """Return whether the writer thread is currently alive."""
        return self._thread is not None and self._thread.is_alive()

    def wait_done(self, timeout_s: float | None = None) -> bool:
        """Join the writer for at most timeout_s and report its termination."""
        thread = self._thread
        if thread is None:
            return True
        thread.join(timeout_s)
        return not thread.is_alive()

    @staticmethod
    def _row_count(command: WriteCommand) -> int:
        return len(command.flows) if isinstance(command, FlowBatchCommand) else 1

    def _apply(self, command: WriteCommand, repositories: WriterRepositoriesPort) -> None:
        if isinstance(command, FlowBatchCommand):
            repositories.flows.upsert_flows(command.flows)
        elif isinstance(command, EventCommand):
            repositories.events.add_event(command.event)
        elif isinstance(command, EventIncidentCommand):
            repositories.incidents.upsert(command.incident)
            repositories.events.add_event_with_incident(command.event, command.incident.id)
        elif isinstance(command, AcknowledgeEventCommand):
            repositories.events.acknowledge(command.event_id, command.comment)
        elif isinstance(command, CloseEventCommand):
            repositories.events.close(command.event_id)
        elif isinstance(command, RepeatIncidentCommand):
            outcome = repositories.events.update_repeat(command.repeat)
            self._handle_repeat_outcome(outcome, command.repeat.event_id)
            if outcome in {
                RepeatApplyOutcome.APPLIED,
                RepeatApplyOutcome.ALREADY_APPLIED,
            }:
                repositories.incidents.upsert(command.incident)
        elif isinstance(command, RepeatUpdateCommand):
            outcome = repositories.events.update_repeat(command)
            self._handle_repeat_outcome(outcome, command.event_id)
        elif isinstance(command, SessionProgressCommand):
            repositories.sessions.update_progress(self._session_id, command.stats)
        elif isinstance(command, SessionFinishCommand):
            repositories.sessions.finish(command.session, command.finished_at_us)
        elif isinstance(command, SessionFailCommand):
            repositories.sessions.fail(
                command.session, command.finished_at_us, command.error_message
            )

    def _run(self) -> None:
        pending: list[WriteCommand] = []
        deadline = time.monotonic() + self._config.commit_interval_ms / 1000
        degraded_mode = False
        try:
            with self._factory.writer_repositories() as repositories:
                while True:
                    try:
                        item = self._commands.take_into(pending)
                    except queue.Empty:
                        remaining = deadline - time.monotonic()
                        if remaining > 0:
                            self._retry_wait.wait(min(remaining, 0.05))
                            continue
                        if pending and not self._flush(pending, repositories):
                            degraded_mode = True
                        pending.clear()
                        deadline = time.monotonic() + self._config.commit_interval_ms / 1000
                        continue
                    if is_close(item):
                        if pending and not self._flush(pending, repositories):
                            degraded_mode = True
                        pending.clear()
                        break
                    if not isinstance(
                        item,
                        (
                            FlowBatchCommand,
                            EventCommand,
                            EventIncidentCommand,
                            AcknowledgeEventCommand,
                            CloseEventCommand,
                            RepeatUpdateCommand,
                            RepeatIncidentCommand,
                            SessionProgressCommand,
                            SessionFinishCommand,
                            SessionFailCommand,
                        ),
                    ):
                        raise TypeError(f"Неизвестная команда Q2: {type(item).__name__}")
                    if degraded_mode:
                        self._commands.mark_not_written(batch_counts([item]))
                        pending.pop()
                        if isinstance(item, (SessionFinishCommand, SessionFailCommand)):
                            self._try_fail_terminal(item, repositories)
                        continue
                    rows = sum(self._row_count(command) for command in pending)
                    terminal = isinstance(item, (SessionFinishCommand, SessionFailCommand))
                    if (
                        terminal
                        or rows >= self._config.commit_batch_rows
                        or time.monotonic() >= deadline
                    ):
                        if not self._flush(pending, repositories):
                            degraded_mode = True
                            deadline = time.monotonic() + self._config.commit_interval_ms / 1000
                            pending.clear()
                            continue
                        pending.clear()
                        if terminal:
                            self._terminal_state = (
                                SessionState.CLOSED
                                if isinstance(item, SessionFinishCommand)
                                else SessionState.FAILED
                            )
                            self._terminal_committed.set()
                            if isinstance(item, (SessionFinishCommand, SessionFailCommand)):
                                self._run_retention(repositories, item.finished_at_us)
                        deadline = time.monotonic() + self._config.commit_interval_ms / 1000
                if self._terminal_committed.is_set() and not repositories.checkpoint():
                    self._logger.warning(
                        "SQLite WAL checkpoint не выполнен", session=self._session_id
                    )
        except Exception as exc:
            self._failed = True
            self._last_error = str(exc) or "Не удалось открыть writer repositories"
            self._logger.error(
                "SQLite writer завершился ошибкой",
                session=self._session_id,
                error=self._last_error,
            )
            if pending:
                counts = batch_counts(pending)
                ledger = self._commands.accounting_snapshot()
                if ledger.pending.commands >= counts.commands:
                    self._commands.mark_not_written(counts)
            self._drain_without_repositories()
        finally:
            self._closed = True
            self._publish_final()

    def _flush(self, pending: list[WriteCommand], repositories: WriterRepositoriesPort) -> bool:
        counts = batch_counts(pending)
        try:
            if not repositories.within_size_limit():
                repositories.prune_retention(
                    self._config.retention_days,
                    self._config.retention_sessions,
                    self._clock(),
                )
                repositories.commit()
                repositories.checkpoint()
                if not repositories.within_size_limit():
                    self._failed = True
                    self._last_error = (
                        "Лимит размера базы исчерпан после retention; запись приостановлена"
                    )
                    self._commands.mark_not_written(counts)
                    self._logger.warning(
                        "Запись приостановлена: превышен лимит размера базы",
                        session=self._session_id,
                    )
                    return False
        except Exception as exc:
            self._last_error = str(exc) or "Ошибка проверки лимита базы данных"
            try:
                repositories.rollback()
            except Exception as rollback_exc:
                self._last_error = f"{self._last_error}; rollback: {rollback_exc}"
            self._failed = True
            self._commands.mark_not_written(counts)
            self._logger.error(
                "Не удалось проверить размер базы перед записью",
                session=self._session_id,
                error=self._last_error,
            )
            return False
        unknown = False
        for attempt in range(_MAX_RETRIES):
            self._commands.mark_committing(counts, from_unknown=unknown)
            commit_attempted = False
            try:
                for command in pending:
                    self._apply(command, repositories)
                commit_attempted = True
                repositories.commit()
                self._commands.mark_committed(counts)
                return True
            except Exception as exc:
                if commit_attempted:
                    self._commands.mark_outcome_unknown(counts)
                    unknown = True
                try:
                    repositories.rollback()
                except Exception as rollback_exc:
                    self._last_error = f"{exc}; rollback: {rollback_exc}"
                    if not commit_attempted:
                        self._commands.mark_outcome_unknown(counts)
                        unknown = True
                else:
                    self._last_error = str(exc) or "Ошибка SQLite transaction"
                    if not commit_attempted:
                        self._commands.mark_retryable(counts)
                if attempt + 1 < _MAX_RETRIES:
                    if unknown:
                        break
                    self._retry_wait.wait(min(0.05 * (2**attempt), 2.0))
        self._failed = True
        if not unknown:
            self._commands.mark_not_written(counts)
        terminal = next(
            (
                command
                for command in reversed(pending)
                if isinstance(command, (SessionFinishCommand, SessionFailCommand))
            ),
            None,
        )
        if terminal is not None:
            self._try_fail_terminal(terminal, repositories)
        self._logger.error(
            "SQLite writer исчерпал повторы транзакции",
            session=self._session_id,
            error=self._last_error,
            retries=_MAX_RETRIES,
        )
        return False

    def _handle_repeat_outcome(self, outcome: RepeatApplyOutcome, event_id: str) -> None:
        """Log every repeat outcome without turning expected states into failures."""
        if outcome in {RepeatApplyOutcome.EVENT_ABSENT, RepeatApplyOutcome.CONFLICT}:
            self._logger.warning(
                "Повтор события не изменён",
                event_id=event_id,
                outcome=outcome.value,
            )
        else:
            self._logger.info(
                "Повтор события обработан",
                event_id=event_id,
                outcome=outcome.value,
            )

    def _run_retention(self, repositories: WriterRepositoriesPort, now_us: int) -> None:
        """Apply approved terminal-session retention after final session commit."""
        try:
            repositories.prune_retention(
                self._config.retention_days,
                self._config.retention_sessions,
                now_us,
            )
            repositories.commit()
        except Exception as exc:
            try:
                repositories.rollback()
            except Exception as rollback_exc:
                detail = f"{exc}; rollback: {rollback_exc}"
            else:
                detail = str(exc)
            self._logger.warning(
                "Retention после завершения сессии не выполнен",
                session=self._session_id,
                error=detail,
            )

    def _try_fail_terminal(
        self,
        terminal: SessionFinishCommand | SessionFailCommand,
        repositories: WriterRepositoriesPort,
    ) -> None:
        """Best-effort terminal failure marker after a terminal commit exhausts retries."""
        for attempt in range(3):
            try:
                repositories.sessions.fail(
                    terminal.session,
                    terminal.finished_at_us,
                    self._last_error or "финальный COMMIT не подтверждён",
                )
                repositories.commit()
                self._terminal_state = SessionState.FAILED
                self._terminal_committed.set()
                return
            except Exception as exc:
                try:
                    repositories.rollback()
                except Exception as rollback_exc:
                    self._last_error = f"{exc}; rollback: {rollback_exc}"
                else:
                    self._last_error = str(exc) or self._last_error
                if attempt < 2:
                    self._retry_wait.wait(0.05 * (2**attempt))

    def _drain_without_repositories(self) -> None:
        """Keep Q2 draining after repository startup fails so upstream can finish."""
        pending: list[WriteCommand] = []
        while True:
            try:
                item = self._commands.take_into(pending)
            except queue.Empty:
                continue
            if is_close(item):
                return
            if not is_close(item) and isinstance(
                item,
                (
                    FlowBatchCommand,
                    EventCommand,
                    EventIncidentCommand,
                    AcknowledgeEventCommand,
                    CloseEventCommand,
                    RepeatUpdateCommand,
                    RepeatIncidentCommand,
                    SessionProgressCommand,
                    SessionFinishCommand,
                    SessionFailCommand,
                ),
            ):
                self._commands.mark_not_written(batch_counts([item]))
                pending.pop()

    def _publish_degraded(self) -> None:
        """Expose persistence failure immediately without competing counters."""
        current = self._snapshots.current_snapshot()
        from dataclasses import replace

        self._snapshots.publish_snapshot(
            replace(
                current,
                writer_degraded=self._failed,
                last_error=self._last_error,
            )
        )

    def _publish_final(self) -> None:
        """Publish writer status without duplicating Q2 ledger accounting."""
        from dataclasses import replace

        current = self._snapshots.current_snapshot()
        self._snapshots.publish_snapshot(
            replace(
                current,
                writer_degraded=current.writer_degraded or self._failed,
                last_error=self._last_error or current.last_error,
                session_state=self._terminal_state or current.session_state,
            )
        )
