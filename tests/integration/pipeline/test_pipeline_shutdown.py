"""Завершение конвейера: штатный финал, отмена, эскалация бюджета и мёртвый писатель.

Файл автономен: общих фикстур нет, ``conftest.py`` запрещён контрактом. Проверяются
четыре инварианта плана §13.6 и требования постановки Шага 5 §8:

1. ``frames_in_file == frames_read + frames_dropped_queue`` — ни один уже
   принятый кадр не исчезает;
2. ``frames_read == frames_decoded + frames_not_decoded + q1_depth`` — учёт
   замкнут по состояниям кадра;
3. ``frames_not_decoded == 0`` ровно тогда, когда drain Q1 прошёл без отказа
   участка записи;
4. незакоммиченный хвост списывается финальной пачкой, а не теряется.

Отдельно проверяется протокол остановки: читатель не ставит маркер конца раньше
доставки кадров, рабочий дорабатывает Q1 до финализации, а таймаут ожидания
данных не маскируется под успех и не переписывает реальную причину отмены.

Темп задают барьеры и события, а не сны: источник останавливается внутри
``read_batch`` в нужной точке, тест поднимает флаг отмены детерминированно.
"""

import queue
import threading

from cybertraffic_analyzer.application.dto.network_dto import (
    FlowBatchCommand,
    PipelineConfig,
    PipelineSnapshot,
    SessionFailCommand,
    SessionFinishCommand,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    SnapshotSlot,
    StopCause,
    StopRequest,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
    is_close,
)
from cybertraffic_analyzer.application.pipeline.reader import PacketReader
from cybertraffic_analyzer.application.pipeline.worker import ProcessingWorker
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_RST,
    NetworkPacket,
    TransportProtocol,
)

JOIN_TIMEOUT_S = 5.0
"""Максимальное ожидание завершения потока: заведомо больше штатного финала."""

READ_TIMEOUT_MS = 10
"""Короткий таймаут чтения: холостая попытка забора завершается быстро."""

SHUTDOWN_TIMEOUT_MS = 2000
"""Бюджет доставки: в штатных сценариях писатель отпускает очереди быстрее."""

ESCALATION_TIMEOUT_MS = 100
"""Малый бюджет для сценария эскалации: завершение наступает заведомо быстро."""

SESSION = "s-shutdown"
"""Идентификатор сессии во всех тестах файла."""

BASE_US = 1_000_000
"""Пакетное время первого кадра."""

START_US = 1_700_000_000_000_000
"""Момент открытия сессии, мкс UNIX (UTC)."""

CLOCK_US = START_US + 5_000
"""Значение часов, которое возвращает рабочий терминальной команде."""

Q1_SIZE = 16
"""Глубина Q1."""

Q2_SIZE = 8
"""Глубина Q2: вмещает финальный набор команд без потребителя."""

BATCH_FRAMES = 16
"""Кадров в батче источника; минимально допустимый размер партии чтения."""

TOTAL_FRAMES = 64
"""Всего кадров в ленте источника: четыре батча."""

CANCEL_DETAIL = "остановка по требованию"
"""Русские подробности отмены, которые передаёт запрос остановки."""

CANCEL_MESSAGE = "сессия отменена пользователем"
"""Терминальный текст отказа сессии при отмене (worker._CANCEL_MESSAGE)."""

DOWNSTREAM_MESSAGE = "очередь записи недоступна — данные не записаны"
"""Текст деградации при недоступной Q2 (worker._DOWNSTREAM_DETAIL)."""

NO_MARKER_WARNING = "Маркер конца не поставлен в очередь кадров"
"""Признак того, что рабочий завершился по флагу отмены, а не по маркеру Q1."""

NO_CLOSE_WARNING = "Маркер конца не поставлен в очередь команд"
"""Признак того, что мёртвому писателю не сообщали о финале."""


class FakeLogger:
    """Журнал-подделка: собирает записями с полями для проверки протокола финала."""

    def __init__(self):
        self.events = []

    def _record(self, level, message, fields):
        self.events.append((level, message, fields))

    def info(self, message, /, **fields):
        self._record("info", message, fields)

    def warning(self, message, /, **fields):
        self._record("warning", message, fields)

    def error(self, message, /, **fields):
        self._record("error", message, fields)

    def messages(self, level):
        return [message for recorded, message, _ in self.events if recorded == level]


class ScriptedSource:
    """Источник с лентой батчей и барьером по номеру вызова ``read_batch``.

    Барьер ставится перед отдачей батча с номером ``gate_at``: тест получает
    точку, в которой читатель гарантированно находится внутри ``read_batch``, и
    может поднять флаг отмены или, наоборот, отпустить чтение.
    """

    def __init__(self, batches, *, kind=SourceKind.FILE, driver_drops=0, gate_at=None):
        self._batches = tuple(batches)
        self._kind = kind
        self._driver_drops = driver_drops
        self._gate_at = gate_at
        self.gate_entered = threading.Event()
        self.gate_open = threading.Event()
        self._lock = threading.Lock()
        self._calls = 0
        self._received = 0
        self._closes = 0

    def capabilities(self):
        if self._kind is SourceKind.FILE:
            return SourceCapabilities.for_file()
        return SourceCapabilities.for_live()

    def open(self):
        return SourceMetadata(
            kind=self._kind,
            source_ref="integration.pcap",
            link_layer=LinkLayer.ETHERNET,
            description="интеграционный источник",
            file_name="integration.pcap",
            file_bytes=0,
            file_sha256="",
        )

    def read_batch(self, max_frames, timeout_s):
        with self._lock:
            self._calls += 1
            call = self._calls
        if self._gate_at is not None and call == self._gate_at:
            self.gate_entered.set()
            self.gate_open.wait(JOIN_TIMEOUT_S)
        index = call - 1
        if index >= len(self._batches):
            return BatchRead(frames=(), eof=True)
        frames = self._batches[index]
        with self._lock:
            self._received += len(frames)
        return BatchRead(frames=frames, eof=index + 1 == len(self._batches))

    def statistics(self):
        with self._lock:
            return CaptureStatistics(
                frames_received=self._received,
                frames_dropped_driver=self._driver_drops,
            )

    def close(self):
        with self._lock:
            self._closes += 1

    @property
    def frames_returned(self):
        """Кадры, фактически отданные читателю."""
        with self._lock:
            return self._received

    @property
    def close_count(self):
        with self._lock:
            return self._closes


class FakeDecoder:
    """Декодер: каждый кадр даёт пакет своего потока."""

    def decode(self, frame):
        return make_packet_of(frame)


class CollectingWriter(threading.Thread):
    """Поток-писатель: забирает команды до маркера конца и сохраняет порядок."""

    def __init__(self, commands):
        super().__init__(daemon=True, name="cta-test-writer")
        self._commands = commands
        self.items = []
        self.timed_out = False

    def run(self):
        while True:
            try:
                item = self._commands.get(timeout=JOIN_TIMEOUT_S)
            except queue.Empty:
                self.timed_out = True
                return
            self.items.append(item)
            if is_close(item):
                return

    def wait_for_close(self, timeout_s):
        """Ждёт завершения писателя и возвращает ``True``, если маркер конца принят."""
        self.join(timeout_s)
        return bool(self.items) and is_close(self.items[-1]) and not self.is_alive()


def make_frame(seq):
    return RawFrame(
        seq=seq,
        captured_at_us=BASE_US + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_packet_of(frame):
    """Пакет своего потока с ``RST``: поток закрывается тем же пакетом."""
    return NetworkPacket(
        seq=frame.seq,
        session_id=SESSION,
        captured_at_us=frame.captured_at_us,
        src_addr="10.0.0.1",
        dst_addr="10.0.0.2",
        protocol=TransportProtocol.TCP,
        src_port=40_000 + frame.seq,
        dst_port=80,
        flags=(FLAG_RST,),
        payload_bytes=0,
        wire_bytes=54,
        dns_query_name=None,
    )


def make_batches(total=TOTAL_FRAMES, size=BATCH_FRAMES):
    """Режет ленту кадров на батчи источника; последний батч — остаток."""
    return tuple(
        tuple(make_frame(seq) for seq in range(start, min(start + size, total)))
        for start in range(0, total, size)
    )


def make_frames(count, size=BATCH_FRAMES):
    """Плоская лента кадров: те же батчи источника, но без разбивки по партиям."""
    return tuple(frame for batch in make_batches(count, size) for frame in batch)


def make_config(**overrides):
    values = {
        "read_batch_frames": BATCH_FRAMES,
        "read_timeout_ms": READ_TIMEOUT_MS,
        "commit_batch_rows": 50,
        "shutdown_timeout_ms": SHUTDOWN_TIMEOUT_MS,
    }
    values.update(overrides)
    return PipelineConfig(**values)


def make_session():
    return CaptureSession(
        id=SESSION,
        kind=CaptureKind.FILE,
        source_ref="integration.pcap",
        state=SessionState.OPEN,
        started_at_us=START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def make_snapshot():
    return PipelineSnapshot(
        session_id=SESSION,
        session_state=SessionState.OPEN,
        statistics=CaptureStatistics(),
    )


class Harness:
    """Собранный конвейер без запущенных потоков."""

    def __init__(
        self,
        source,
        frames,
        commands,
        reports,
        slot,
        logger,
        config,
        stop,
        worker,
        reader,
    ):
        self.source = source
        self.frames = frames
        self.commands = commands
        self.reports = reports
        self.slot = slot
        self.logger = logger
        self.config = config
        self.stop = stop
        self.worker = worker
        self.reader = reader

    def snapshot(self):
        return self.slot.current_snapshot()


def make_harness(batches, *, config=None, gate_at=None, q1_size=Q1_SIZE, q2_size=Q2_SIZE):
    """Собирает читатель и рабочего над общими очередями, барьером и журналом."""
    config = config or make_config()
    source = ScriptedSource(batches, gate_at=gate_at)
    frames = create_frame_queue(q1_size)
    commands = create_command_queue(q2_size)
    reports = create_report_queue()
    slot = SnapshotSlot(make_snapshot())
    logger = FakeLogger()
    stop = StopRequest()
    worker = ProcessingWorker(
        session_id=SESSION,
        session=make_session(),
        source=source,
        decoder=FakeDecoder(),
        frames=frames,
        commands=commands,
        reports=reports,
        snapshots=slot,
        config=config,
        logger=logger,
        clock=lambda: CLOCK_US,
        stop=stop,
    )
    reader = PacketReader(
        session_id=SESSION,
        source=source,
        frames=frames,
        reports=reports,
        config=config,
        stop=stop,
        logger=logger,
        downstream_alive=worker.is_running,
    )
    return Harness(source, frames, commands, reports, slot, logger, config, stop, worker, reader)


def kinds(items):
    return ["close" if is_close(item) else type(item).__name__ for item in items]


def drain(target):
    """Забирает всё, что лежит в очереди, не блокируясь; порядок сохраняется."""
    items = []
    while True:
        try:
            items.append(target.get_nowait())
        except queue.Empty:
            return items


def last_fields(logger, message):
    """Поля последней журнальной записи с таким текстом."""
    matches = [fields for _, recorded, fields in logger.events if recorded == message]
    assert matches, f"нет записи журнала {message!r}"
    return matches[-1]


def has_warning(logger, fragment):
    return any(fragment in text for text in logger.messages("warning"))


def test_normal_completion_finishes_session_and_accounts_every_frame():
    """Штатный финал: финализация после всех кадров, хвост списан, учёт замкнут.

    Порядок протокола проверяется фактом: терминальная команда стоит в Q2 строго
    раньше маркера конца (FIFO), а ``worker_drained`` поднят до маркера — значит
    рабочий отдал последние пачки до того, как писатель узнал о финале.
    """
    harness = make_harness(make_batches())
    writer = CollectingWriter(harness.commands)
    writer.start()
    harness.worker.start()
    harness.reader.start()

    assert writer.wait_for_close(JOIN_TIMEOUT_S)
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)
    assert harness.worker.worker_drained.is_set()
    assert not writer.timed_out

    assert kinds(writer.items)[-2:] == ["SessionFinishCommand", "close"]
    assert isinstance(writer.items[-2], SessionFinishCommand)
    batches = [len(item.flows) for item in writer.items if isinstance(item, FlowBatchCommand)]
    assert batches[0] == 50
    assert batches[-1] < 50
    assert sum(batches) == TOTAL_FRAMES

    snapshot = harness.snapshot()
    assert snapshot.frames_read == TOTAL_FRAMES
    assert snapshot.frames_read == snapshot.frames_decoded + snapshot.frames_not_decoded
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == TOTAL_FRAMES
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    assert snapshot.writer_degraded is False
    assert snapshot.last_error is None
    assert snapshot.statistics.frames_dropped_queue == 0
    assert harness.source.frames_returned == snapshot.frames_read
    assert harness.source.close_count == 1
    assert harness.frames.qsize() == 0
    assert harness.commands.qsize() == 0

    finished = last_fields(harness.logger, "Рабочий завершён")
    assert finished["cause"] == StopCause.SOURCE_EXHAUSTED.value
    assert finished["close_delivered"] is True
    assert last_fields(harness.logger, "Читатель завершён")["cause"] == (
        StopCause.SOURCE_EXHAUSTED.value
    )


def test_cancellation_mid_file_fails_session_and_keeps_delivered_frames():
    """Отмена в середине файла: доставленное записано, недоставленное — учтено.

    Читатель стоит в барьере внутри ``read_batch``, тест поднимает отмену и
    отпускает чтение: батч не доставляется в остановленную Q1 и уходит в
    ``frames_not_delivered`` читателя, а сессия завершается отказом с русской
    причиной отмены — не молча и не как успех.
    """
    delivered_before_cancel = 2 * BATCH_FRAMES
    harness = make_harness(make_batches(), gate_at=3)
    writer = CollectingWriter(harness.commands)
    writer.start()
    harness.worker.start()
    harness.reader.start()

    assert harness.source.gate_entered.wait(JOIN_TIMEOUT_S)
    harness.stop.request(StopCause.CANCELLED)
    harness.source.gate_open.set()

    assert writer.wait_for_close(JOIN_TIMEOUT_S)
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)

    assert kinds(writer.items)[-2:] == ["SessionFailCommand", "close"]
    terminal = writer.items[-2]
    assert isinstance(terminal, SessionFailCommand)
    assert terminal.error_message == CANCEL_MESSAGE
    assert terminal.finished_at_us == CLOCK_US

    snapshot = harness.snapshot()
    assert snapshot.frames_read == delivered_before_cancel
    assert snapshot.frames_decoded == delivered_before_cancel
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == delivered_before_cancel
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    assert snapshot.writer_degraded is False
    assert snapshot.statistics.frames_received == 3 * BATCH_FRAMES

    reader_fields = last_fields(harness.logger, "Читатель завершён")
    assert reader_fields["cause"] == StopCause.CANCELLED.value
    assert reader_fields["delivered"] == delivered_before_cancel
    assert reader_fields["not_delivered"] == BATCH_FRAMES
    assert reader_fields["dropped_queue"] == 0
    # Тот же счётчик доступен не только из журнала: конвейер берёт его из читателя
    # напрямую, потому что при остановке по таймауту отчёт в ящике не прочитан.
    assert harness.reader.frames_not_delivered == BATCH_FRAMES
    assert last_fields(harness.logger, "Рабочий завершён")["cause"] == StopCause.CANCELLED.value
    assert harness.source.close_count == 1
    assert harness.frames.qsize() == 0


def test_idle_escalation_keeps_cancellation_and_finishes_without_marker():
    """Эскалация бюджета: маркера конца нет, рабочий всё равно завершает сессию.

    Источник зависает в ``read_batch`` и не отдаёт ни третьего батча, ни маркера.
    По истечении ``shutdown_timeout_ms`` рабочий обязан выйти по запросу
    остановки, сохранив реальную причину — отмену, — а не выдать успех и не
    подменить её «отказом писателя», который отменил бы терминальную команду.
    """
    escalation_config = make_config(shutdown_timeout_ms=ESCALATION_TIMEOUT_MS)
    harness = make_harness(make_batches(), config=escalation_config, gate_at=2)
    harness.worker.start()
    harness.reader.start()

    assert harness.source.gate_entered.wait(JOIN_TIMEOUT_S)
    harness.stop.request(StopCause.CANCELLED, CANCEL_DETAIL)

    assert harness.worker.wait_done(2.0)
    assert harness.worker.worker_drained.is_set()
    # Барер отпускается только после завершения рабочего: до финала снимка
    # отчёт читателя обязан отсутствовать, иначе проверялся бы не путь эскалации.
    harness.source.gate_open.set()
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)

    queued = drain(harness.commands)
    assert kinds(queued)[-2:] == ["SessionFailCommand", "close"]
    assert isinstance(queued[-2], SessionFailCommand)
    assert queued[-2].error_message == CANCEL_MESSAGE

    snapshot = harness.snapshot()
    assert snapshot.frames_read == BATCH_FRAMES
    assert snapshot.frames_decoded == BATCH_FRAMES
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == BATCH_FRAMES
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    assert snapshot.q2_depth <= Q2_SIZE
    assert snapshot.writer_degraded is False
    assert snapshot.last_error is None

    finished = last_fields(harness.logger, "Рабочий завершён")
    assert finished["cause"] == StopCause.CANCELLED.value
    assert finished["close_delivered"] is True
    assert has_warning(harness.logger, NO_MARKER_WARNING)
    assert harness.frames.qsize() == 0
    assert last_fields(harness.logger, "Читатель завершён")["cause"] == StopCause.CANCELLED.value


def test_dead_downstream_accounts_frames_and_marks_session_degraded():
    """Мёртвый писатель: кадры учтены, сессия не объявляется записанной.

    Терминальной команды при отказе участка записи нет намеренно — финализировать
    сессию, которую не записали, запрещено. Всё, что не успело уйти в Q2,
    списывается в ``flows_not_persisted``, а уже принятые кадры попадают в
    ``frames_not_decoded`` вместо исчезновения.
    """
    harness = make_harness(())
    accepted = make_frames(TOTAL_FRAMES // 4)
    for frame in accepted:
        harness.frames.put(frame, timeout=JOIN_TIMEOUT_S)
    dead = ProcessingWorker(
        session_id=SESSION,
        session=make_session(),
        source=harness.source,
        decoder=FakeDecoder(),
        frames=harness.frames,
        commands=harness.commands,
        reports=harness.reports,
        snapshots=harness.slot,
        config=harness.config,
        logger=harness.logger,
        clock=lambda: CLOCK_US,
        stop=harness.stop,
        downstream_alive=lambda: False,
    )
    dead.start()

    assert dead.wait_done(JOIN_TIMEOUT_S)
    assert dead.worker_drained.is_set()

    assert drain(harness.commands) == []
    snapshot = harness.snapshot()
    assert snapshot.frames_read == TOTAL_FRAMES // 4
    assert snapshot.frames_decoded == 0
    assert snapshot.frames_not_decoded == TOTAL_FRAMES // 4
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == 0
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    assert snapshot.q2_depth == 0
    assert snapshot.writer_degraded is True
    assert snapshot.last_error == DOWNSTREAM_MESSAGE
    assert has_warning(harness.logger, NO_CLOSE_WARNING)
    assert harness.logger.messages("error") == []
    assert harness.frames.qsize() == 0
    assert last_fields(harness.logger, "Рабочий завершён")["cause"] == (
        StopCause.DOWNSTREAM_FAILED.value
    )
