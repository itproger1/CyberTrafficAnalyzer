"""Тесты потока-читателя конвейера (план §5.3, постановка §4).

Главная проверяемая инвариантность: ни один полученный источник кадр не
исчезает молча — сумма принятых в Q1, списанных из-за полноты Q1 и не
переданных из-за остановки равна числу кадров, фактически возвращённых
источником.

Потоки создаются только там, где проверяется порядок финала и отсутствие
deadlock, и всегда через блокирующее ожидание очереди или ``Event``: ни явных
``sleep``, ни зависания на таймауте по умолчанию.
"""

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import pytest

from cybertraffic_analyzer.application.dto.network_dto import PipelineConfig
from cybertraffic_analyzer.application.pipeline.queueing import (
    FrameQueue,
    KeepGoing,
    ReportQueue,
    StopCause,
    StopRequest,
    create_frame_queue,
    create_report_queue,
    is_close,
    take_report,
)
from cybertraffic_analyzer.application.pipeline.reader import PacketReader
from cybertraffic_analyzer.domain.exceptions import CaptureError
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SourceCapabilities,
)

TINY_TIMEOUT_S = 0.01
"""Ожидание для проверок таймаута: очередь гарантированно не успеет освободиться."""

JOIN_TIMEOUT_S = 5.0
"""Предел ожидания читателя: превышение означает deadlock, а не медленный CI."""

READ_TIMEOUT_MS = 10
"""Минимально допустимый таймаут чтения: пустой батч возвращается мгновенно."""

SHUTDOWN_TIMEOUT_MS = 2_000
"""Бюджет ожидания маркера конца: заведомо больше времени проверок в тесте."""

DRIVER_DROPS = 7
"""Потери драйвера в заглушке: читатель обязан передать их в отчёте как есть."""


class FakeLogger:
    """Заглушка порта журналирования: собирает события по уровням.

    Attributes:
        events: кортежи «уровень, сообщение, поля» в порядке записи.
    """

    def __init__(self) -> None:
        """Создаёт пустой сборщик событий."""
        self.events: list[tuple[str, str, dict[str, object]]] = []

    def info(self, message: str, /, **fields: object) -> None:
        """Пишет информационное событие."""
        self._record("info", message, fields)

    def warning(self, message: str, /, **fields: object) -> None:
        """Пишет предупреждающее событие."""
        self._record("warning", message, fields)

    def error(self, message: str, /, **fields: object) -> None:
        """Пишет событие об ошибке."""
        self._record("error", message, fields)

    def _record(self, level: str, message: str, fields: dict[str, object]) -> None:
        """Добавляет событие в сборщик."""
        self.events.append((level, message, fields))

    def messages(self, level: str) -> list[str]:
        """Возвращает сообщения указанного уровня.

        Args:
            level: ``info``, ``warning`` или ``error``.

        Returns:
            Сообщения уровня в порядке записи.
        """
        return [message for event_level, message, _ in self.events if event_level == level]


class FakeSource:
    """Детерминированная заглушка порта источника кадров.

    После исчерпания сценария источник ведёт себя как реально исчерпанный:
    отдаёт пустой батч с ``eof=True``, поэтому читатель не обязан завершаться
    ровно на последнем кадре сценария.

    Attributes:
        calls: аргументы каждого вызова ``read_batch``.
        close_calls: сколько раз закрывали источник.
        frames_handed: суммарно кадров, фактически возвращённых источником.
    """

    def __init__(
        self,
        batches: Sequence[BatchRead],
        *,
        file: bool = True,
        read_error: Exception | None = None,
        fail_after: int = 0,
        close_raises: bool = False,
        on_read: Callable[[int], None] | None = None,
    ) -> None:
        """Инициализирует источник сценарием батчей.

        Args:
            batches: батчи по порядку вызова ``read_batch``.
            file: ``True`` — файловый источник, ``False`` — live.
            read_error: исключение, которое бросает ``read_batch``.
            fail_after: номер вызова, начиная с которого бросается исключение.
            close_raises: бросает ``CaptureError`` при закрытии.
            on_read: вызывается перед каждым ``read_batch`` с его номером.
        """
        self._batches = tuple(batches)
        self._capabilities = (
            SourceCapabilities.for_file() if file else SourceCapabilities.for_live()
        )
        self._read_error = read_error
        self._fail_after = fail_after
        self._close_raises = close_raises
        self._on_read = on_read
        self.calls: list[tuple[int, float]] = []
        self.close_calls = 0
        self.frames_handed = 0

    def capabilities(self) -> SourceCapabilities:
        """Возвращает объявленные возможности источника."""
        return self._capabilities

    def open(self) -> None:
        """Источник считается открытым до запуска читателя."""

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        """Отдаёт следующий батч сценария либо падает.

        Args:
            max_frames: лимит кадров в партии из конфигурации.
            timeout_s: ожидание партии в секундах.

        Returns:
            Очередной батч сценария.

        Raises:
            Exception: настроенное чтение ошибки источника.
        """
        index = len(self.calls)
        self.calls.append((max_frames, timeout_s))
        if self._on_read is not None:
            self._on_read(index)
        if self._read_error is not None and index >= self._fail_after:
            raise self._read_error
        if index >= len(self._batches):
            batch = BatchRead(frames=(), eof=True)
        else:
            batch = self._batches[index]
        self.frames_handed += len(batch.frames)
        return batch

    def statistics(self) -> CaptureStatistics:
        """Возвращает счётчики: принято столько, сколько отдано, плюс потери драйвера."""
        return CaptureStatistics(
            frames_received=self.frames_handed,
            frames_dropped_driver=DRIVER_DROPS,
        )

    def close(self) -> None:
        """Закрывает источник, считая вызовы.

        Raises:
            CaptureError: если настроено падение закрытия.
        """
        self.close_calls += 1
        if self._close_raises:
            raise CaptureError("ресурс источника не освобождён")


class Consumer(threading.Thread):
    """Поток-пожиратель кадров: освобождает Q1 так, как это сделал бы рабочий.

    Attributes:
        taken: изъятые элементы очереди.
        done: сигнал о том, что нужное число элементов изъято.
    """

    def __init__(self, frames: FrameQueue, count: int) -> None:
        """Запоминает очередь и число изымаемых элементов."""
        super().__init__(daemon=True, name="cta-test-consumer")
        self._frames = frames
        self._count = count
        self.taken: list[object] = []
        self.done = threading.Event()

    def run(self) -> None:
        """Изымает ``count`` элементов, блокируясь на каждом."""
        for _ in range(self._count):
            self.taken.append(self._frames.get(timeout=JOIN_TIMEOUT_S))
        self.done.set()


@dataclass(slots=True)
class Harness:
    """Собранный читатель вместе со всеми зависимостями для проверок."""

    reader: PacketReader
    source: FakeSource
    frames: FrameQueue
    reports: ReportQueue
    config: PipelineConfig
    stop: StopRequest
    logger: FakeLogger


def make_frame(seq: int) -> RawFrame:
    """Возвращает корректный кадр с указанным номером."""
    return RawFrame(
        seq=seq,
        captured_at_us=1_000_000 + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_batch(*seqs: int, eof: bool = False) -> BatchRead:
    """Возвращает батч с кадрами указанных номеров.

    Args:
        seqs: номера кадров батча.
        eof: признак исчерпанности источника.

    Returns:
        Батч сцены теста.
    """
    return BatchRead(frames=tuple(make_frame(seq) for seq in seqs), eof=eof)


def make_config(**overrides: object) -> PipelineConfig:
    """Возвращает конфигурацию с короткими таймаутами и переопределениями."""
    params: dict[str, object] = {
        "read_timeout_ms": READ_TIMEOUT_MS,
        "shutdown_timeout_ms": SHUTDOWN_TIMEOUT_MS,
    }
    params.update(overrides)
    return PipelineConfig(**params)


def make_harness(
    batches: Sequence[BatchRead],
    *,
    file: bool = True,
    queue_size: int = 4,
    read_error: Exception | None = None,
    fail_after: int = 0,
    close_raises: bool = False,
    on_read: Callable[[int], None] | None = None,
    downstream_alive: KeepGoing | None = None,
    config: PipelineConfig | None = None,
) -> Harness:
    """Собирает читателя с заглушками и очередями нужной глубины."""
    resolved = config or make_config()
    source = FakeSource(
        batches,
        file=file,
        read_error=read_error,
        fail_after=fail_after,
        close_raises=close_raises,
        on_read=on_read,
    )
    frames = create_frame_queue(queue_size)
    reports = create_report_queue()
    stop = StopRequest()
    logger = FakeLogger()
    reader = PacketReader(
        session_id="s-1",
        source=source,
        frames=frames,
        reports=reports,
        config=resolved,
        stop=stop,
        logger=logger,
        downstream_alive=downstream_alive,
    )
    return Harness(
        reader=reader,
        source=source,
        frames=frames,
        reports=reports,
        config=resolved,
        stop=stop,
        logger=logger,
    )


def run_to_end(harness: Harness) -> None:
    """Запускает читателя и требует его штатного завершения.

    Наступление завершения здесь — и есть проверка отсутствия deadlock: при
    зависании тест падает по таймауту соединения, а не проходит молча.

    Args:
        harness: собранный читатель с зависимостями.
    """
    harness.reader.start()
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)
    assert not harness.reader.is_running()


def report_of(harness: Harness):
    """Забирает отчёт читателя из одноразового ящика.

    Args:
        harness: собранный читатель.

    Returns:
        Опубликованный отчёт.
    """
    report = take_report(harness.reports)
    assert report is not None
    return report


def test_file_reader_hands_every_frame_to_the_queue_in_order():
    harness = make_harness([make_batch(0, 1), make_batch(2, eof=True)])
    run_to_end(harness)
    delivered = [harness.frames.get(timeout=JOIN_TIMEOUT_S) for _ in range(3)]
    assert [frame.seq for frame in delivered] == [0, 1, 2]
    assert is_close(harness.frames.get(timeout=JOIN_TIMEOUT_S))
    report = report_of(harness)
    assert (report.frames_delivered, report.frames_dropped_queue) == (3, 0)
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert report.detail is None
    assert report.frames_received == 3
    assert report.frames_dropped_driver == DRIVER_DROPS
    assert harness.source.close_calls == 1


def test_source_is_read_with_configured_batch_and_timeout():
    harness = make_harness([make_batch(0, eof=True)])
    run_to_end(harness)
    assert harness.source.calls == [(harness.config.read_batch_frames, READ_TIMEOUT_MS / 1000)]


def test_last_partial_batch_with_eof_is_delivered_without_extra_read():
    harness = make_harness([make_batch(0, 1, eof=True)])
    run_to_end(harness)
    assert report_of(harness).frames_delivered == 2
    assert len(harness.source.calls) == 1


def test_empty_batch_without_eof_is_a_timeout_not_the_end():
    harness = make_harness([make_batch(), make_batch(0), make_batch()])
    run_to_end(harness)
    report = report_of(harness)
    assert report.frames_delivered == 1
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert len(harness.source.calls) == 4


@pytest.mark.parametrize(
    ("case", "file", "queue_size", "batches", "fail_after"),
    [
        ("файл штатно", True, 4, [make_batch(0, 1), make_batch(2, eof=True)], 99),
        ("live переполнил Q1", False, 1, [make_batch(0, 1, 2)], 99),
        ("файл ждёт и всё же ждёт", True, 4, [make_batch(0), make_batch(1, 2, eof=True)], 99),
    ],
)
def test_report_accounts_every_frame_handed_by_source(case, file, queue_size, batches, fail_after):
    assert case
    harness = make_harness(batches, file=file, queue_size=queue_size, fail_after=fail_after)
    run_to_end(harness)
    report = report_of(harness)
    accounted = report.frames_delivered + report.frames_dropped_queue + report.frames_not_delivered
    assert accounted == harness.source.frames_handed
    assert harness.source.close_calls == 1


def test_live_reader_drops_are_accounted_and_not_counted_as_delivered():
    harness = make_harness([make_batch(0, 1, 2)], file=False, queue_size=1)
    run_to_end(harness)
    report = report_of(harness)
    assert report.frames_delivered == 1
    assert report.frames_dropped_queue == 2
    assert report.frames_not_delivered == 0
    assert harness.frames.qsize() == 1


def test_file_reader_waits_for_space_instead_of_dropping():
    harness = make_harness([make_batch(0, 1, eof=True)], queue_size=1)
    consumer = Consumer(harness.frames, 2)
    consumer.start()
    harness.reader.start()
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)
    assert consumer.done.wait(JOIN_TIMEOUT_S)
    report = report_of(harness)
    assert report.frames_dropped_queue == 0
    assert report.frames_delivered == 2
    assert [frame.seq for frame in consumer.taken] == [0, 1]
    assert is_close(harness.frames.get(timeout=JOIN_TIMEOUT_S))


def test_report_is_published_strictly_before_the_end_marker():
    harness = make_harness([make_batch(0), make_batch(eof=True)], queue_size=1)
    harness.reader.start()
    report = harness.reports.get(timeout=JOIN_TIMEOUT_S)
    assert harness.frames.qsize() == 1
    assert report.frames_delivered == 1
    assert harness.reader.is_running()
    assert harness.frames.get(timeout=JOIN_TIMEOUT_S) == make_frame(0)
    assert is_close(harness.frames.get(timeout=JOIN_TIMEOUT_S))
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)


def test_end_marker_is_not_forced_past_a_dead_downstream():
    harness = make_harness([make_batch(0, eof=True)], downstream_alive=lambda: False)
    run_to_end(harness)
    report = report_of(harness)
    assert report.cause is StopCause.CANCELLED
    assert harness.frames.empty()
    assert harness.logger.messages("warning") == [
        "Маркер конца не поставлен в очередь кадров — рабочий завершится по флагу отмены",
    ]
    assert harness.source.close_calls == 1


def test_cancellation_stops_the_reader_without_deadlock():
    harness: Harness

    def cancel_on_second_read(index: int) -> None:
        if index == 1:
            harness.stop.request(StopCause.CANCELLED, "отменено пользователем")

    harness = make_harness(
        [make_batch(0), make_batch(1, 2)],
        file=False,
        on_read=cancel_on_second_read,
    )
    run_to_end(harness)
    report = report_of(harness)
    assert report.cause is StopCause.CANCELLED
    assert report.detail == "отменено пользователем"
    assert (report.frames_delivered, report.frames_not_delivered) == (1, 2)
    assert harness.reader.frames_not_delivered == 2
    assert harness.source.close_calls == 1


def test_source_failure_is_reported_as_failure_not_success():
    harness = make_harness(
        [make_batch(0)],
        file=False,
        read_error=CaptureError("источник недоступен"),
        fail_after=1,
    )
    run_to_end(harness)
    report = report_of(harness)
    assert report.cause is StopCause.SOURCE_FAILED
    assert report.detail == "источник недоступен"
    assert report.frames_delivered == 1
    assert harness.logger.messages("error") == ["Источник кадров отказал"]
    assert harness.frames.get(timeout=JOIN_TIMEOUT_S) == make_frame(0)
    assert is_close(harness.frames.get(timeout=JOIN_TIMEOUT_S))
    assert harness.source.close_calls == 1


def test_unexpected_error_still_closes_source_and_publishes_report():
    harness = make_harness([make_batch(0)], read_error=RuntimeError("авария читателя"))
    run_to_end(harness)
    report = report_of(harness)
    assert report.cause is StopCause.SOURCE_FAILED
    assert report.detail == "авария читателя"
    assert harness.logger.messages("error") == ["Читатель завершился непредвиденной ошибкой"]
    assert harness.source.close_calls == 1
    assert is_close(harness.frames.get(timeout=JOIN_TIMEOUT_S))


def test_failing_close_is_logged_once_and_does_not_lose_the_report():
    harness = make_harness([make_batch(0, eof=True)], close_raises=True)
    run_to_end(harness)
    report = report_of(harness)
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert report.frames_delivered == 1
    assert harness.source.close_calls == 1
    assert harness.logger.messages("warning") == ["Источник закрылся с ошибкой"]


def test_empty_session_id_is_rejected():
    with pytest.raises(ValueError, match="не может быть пустым"):
        PacketReader(
            session_id="",
            source=FakeSource([make_batch(eof=True)]),
            frames=create_frame_queue(1),
            reports=create_report_queue(),
            config=make_config(),
            stop=StopRequest(),
            logger=FakeLogger(),
        )


def test_starting_the_same_reader_twice_is_rejected():
    harness = make_harness([make_batch(0, eof=True)])
    harness.reader.start()
    with pytest.raises(RuntimeError, match="уже запущен"):
        harness.reader.start()
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)


def test_reader_not_started_counts_as_done_and_reports_nothing():
    harness = make_harness([make_batch(0, eof=True)])
    assert not harness.reader.is_running()
    assert harness.reader.wait_done(TINY_TIMEOUT_S)
    assert take_report(harness.reports) is None
    assert harness.source.close_calls == 0
