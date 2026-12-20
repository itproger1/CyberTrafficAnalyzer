"""Ошибки конвейера: отказ источника, битые кадры, отказы декодера и агрегатора.

Файл автономен: общих фикстур нет, ``conftest.py`` запрещён контрактом. Проверяются
требования постановки Шага 5 §5 и плана §5.4 пп. 1–2:

* ошибка обработки отдельного кадра — штатные рабочие данные: кадр учитывается
  в ``decode_errors`` и ``frames_not_decoded``, сессия продолжает работу и
  завершается штатно;
* дефект пакета (расхождение ключа потока, чужая сессия) — пакет пропускается с
  ``logger.error`` и не портит ни счётчики кадров, ни финал сессии;
* отказ источника — терминальный: сессия проваливается с русской причиной
  читателя, источник закрывается ровно один раз, уже доставленные кадры не
  теряются.

Каждая ветка проверяется числом в снимке, а не только журналом: замкнутость
``frames_read == frames_decoded + frames_not_decoded + q1_depth`` обязана
держаться при любом наборе ошибок (инвариант AD-6, план §13.6).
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
from cybertraffic_analyzer.application.pipeline import aggregation
from cybertraffic_analyzer.application.pipeline.queueing import (
    _CLOSE,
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
from cybertraffic_analyzer.domain.exceptions import CaptureError, DomainError, FlowMismatchError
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
"""Короткий таймаут забора: холостая попытка завершается быстро."""

SHUTDOWN_TIMEOUT_MS = 2000
"""Бюджет доставки: писатель отпускает очереди быстрее бюджета."""

SESSION = "s-errors"
"""Идентификатор сессии во всех тестах файла."""

FOREIGN_SESSION = "чужая-сессия"
"""Идентификатор сессии в пакете, который агрегатор обязан отклонить."""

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

FEED_FRAMES = 12
"""Кадры в ленте тестов рабочего: меньше глубины Q1, чтобы маркер конца встал туда же."""

FAIL_AT_CALL = 3
"""Номер вызова ``read_batch``, на котором источник отказывает."""

DECODED_BEFORE_FAILURE = 2 * BATCH_FRAMES
"""Кадры, успевшие перейти в Q1 до отказа источника: два первых батча."""

MISMATCH_SEQ = 1
"""Номер пакета, на котором подменяется ветка расхождения ключа потока."""

SOURCE_FAIL_TEXT = "источник потерял поток кадров"
"""Русский текст отказа источника; обязан дойти до терминальной команды."""

DECODE_FAIL_TEXT = "кадр повреждён"
"""Русский текст отказа декодера."""


class FakeLogger:
    """Журнал-подделка: собирает записи с полями для проверки уровня и текста."""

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
    """Источник с лентой батчей и отказом начиная с заданного вызова.

    Отказ поднимается до возврата батча, поэтому кадр отказавшей партии не
    попадает ни в один счётчик доставки: источник его просто не отдал.
    """

    def __init__(self, batches, *, kind=SourceKind.FILE, driver_drops=0, fail_at=None):
        self._batches = tuple(batches)
        self._kind = kind
        self._driver_drops = driver_drops
        self._fail_at = fail_at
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
        if self._fail_at is not None and call >= self._fail_at:
            raise CaptureError(SOURCE_FAIL_TEXT)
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
    def close_count(self):
        with self._lock:
            return self._closes


class FakeDecoder:
    """Декодер с заданными битыми кадрами, отказами и производством пакетов."""

    def __init__(self, *, broken=(), errors=None, packet_factory=None):
        self._broken = set(broken)
        self._errors = dict(errors or {})
        self._packet_factory = packet_factory or make_packet_of

    def decode(self, frame):
        error = self._errors.get(frame.seq)
        if error is not None:
            raise error
        if frame.seq in self._broken:
            return None
        return self._packet_factory(frame)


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


def make_packet_of(frame, session_id=SESSION):
    """Пакет своего потока с ``RST``: поток закрывается тем же пакетом."""
    return NetworkPacket(
        seq=frame.seq,
        session_id=session_id,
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


def make_batches(total=4 * BATCH_FRAMES, size=BATCH_FRAMES):
    """Режет ленту кадров на батчи источника; последний батч — остаток."""
    return tuple(
        tuple(make_frame(seq) for seq in range(start, min(start + size, total)))
        for start in range(0, total, size)
    )


def make_frames(first, count):
    """Плоская лента кадров с произвольного номера — для нарушений протокола."""
    return tuple(make_frame(seq) for seq in range(first, first + count))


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

    def __init__(self, source, frames, commands, reports, slot, logger, stop, worker, reader):
        self.source = source
        self.frames = frames
        self.commands = commands
        self.reports = reports
        self.slot = slot
        self.logger = logger
        self.stop = stop
        self.worker = worker
        self.reader = reader

    def snapshot(self):
        return self.slot.current_snapshot()


def make_harness(batches, *, decoder=None, fail_at=None, q1_size=Q1_SIZE, q2_size=Q2_SIZE):
    """Собирает читатель и рабочего над общими очередями, журналом и слотом снимка."""
    config = make_config()
    source = ScriptedSource(batches, fail_at=fail_at)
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
        decoder=decoder or FakeDecoder(),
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
    return Harness(source, frames, commands, reports, slot, logger, stop, worker, reader)


def feed(harness, frames):
    """Кладёт кадры и маркер конца в Q1 до запуска рабочего: темп задаёт тест."""
    for frame in frames:
        harness.frames.put(frame, timeout=JOIN_TIMEOUT_S)
    harness.frames.put(_CLOSE, timeout=JOIN_TIMEOUT_S)


def run_worker(harness):
    """Запускает писателя и рабочего на уже наполненной Q1; возвращает команды Q2."""
    writer = CollectingWriter(harness.commands)
    writer.start()
    harness.worker.start()
    assert writer.wait_for_close(JOIN_TIMEOUT_S)
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)
    return writer.items


def run_pipeline(harness):
    """Запускает весь конвейер и ждёт штатного финала; возвращает команды Q2."""
    writer = CollectingWriter(harness.commands)
    writer.start()
    harness.worker.start()
    harness.reader.start()
    assert writer.wait_for_close(JOIN_TIMEOUT_S)
    assert harness.reader.wait_done(JOIN_TIMEOUT_S)
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)
    return writer.items


def kinds(items):
    return ["close" if is_close(item) else type(item).__name__ for item in items]


def flow_rows(items):
    return sum(len(item.flows) for item in items if isinstance(item, FlowBatchCommand))


def last_fields(logger, message):
    """Поля последней журнальной записи с таким текстом."""
    matches = [fields for _, recorded, fields in logger.events if recorded == message]
    assert matches, f"нет записи журнала {message!r}"
    return matches[-1]


def assert_accounting(snapshot):
    """Проверяет замкнутость учёта кадров: ни один принятый кадр не потерян."""
    assert snapshot.frames_read == (
        snapshot.frames_decoded + snapshot.frames_not_decoded + snapshot.q1_depth
    )


def test_source_failure_fails_session_with_reader_reason_and_closes_once():
    """Отказ источника: сессия провалена с текстом читателя, источник закрыт один раз.

    Проверены обе стороны протокола: читатель закрыл источник, опубликовал отчёт
    и поставил маркер конца, а рабочий доставил все уже принятые кадры и выдал
    терминальный отказ с русской причиной источника — не с общим текстом.
    """
    harness = make_harness(make_batches(), fail_at=FAIL_AT_CALL)
    items = run_pipeline(harness)

    assert harness.source.close_count == 1
    assert harness.worker.worker_drained.is_set()
    assert kinds(items)[-2:] == ["SessionFailCommand", "close"]
    terminal = items[-2]
    assert isinstance(terminal, SessionFailCommand)
    assert terminal.error_message == SOURCE_FAIL_TEXT
    assert terminal.finished_at_us == CLOCK_US

    snapshot = harness.snapshot()
    assert snapshot.frames_read == DECODED_BEFORE_FAILURE
    assert snapshot.frames_decoded == DECODED_BEFORE_FAILURE
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == DECODED_BEFORE_FAILURE
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    # Финальный снимок публикуется до consumption терминальной команды писателем.
    assert snapshot.q2_depth <= Q2_SIZE
    assert not snapshot.writer_degraded
    assert snapshot.last_error is None
    assert snapshot.statistics.decode_errors == 0
    assert flow_rows(items) == DECODED_BEFORE_FAILURE

    assert "Источник кадров отказал" in harness.logger.messages("error")
    assert last_fields(harness.logger, "Читатель завершён")["cause"] == (
        StopCause.SOURCE_FAILED.value
    )
    assert last_fields(harness.logger, "Рабочий завершён")["cause"] == (
        StopCause.SOURCE_FAILED.value
    )


def test_undecodable_frames_are_counted_and_do_not_fail_session():
    """Битые кадры: ``decode`` вернул ``None`` — учёт, тишина в error, штатный финал.

    Ветка не пишет журнал на каждый битый кадр: иначе повреждённый файл
    затопил бы журнал. Потеря видна только числами — и обязана быть видна.
    """
    broken = (2, 5)
    harness = make_harness((), decoder=FakeDecoder(broken=broken))
    feed(harness, make_frames(0, FEED_FRAMES))
    items = run_worker(harness)

    snapshot = harness.snapshot()
    assert snapshot.frames_decoded == FEED_FRAMES - len(broken)
    assert snapshot.frames_not_decoded == len(broken)
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == FEED_FRAMES - len(broken)
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    assert snapshot.statistics.decode_errors == len(broken)
    assert_accounting(snapshot)
    assert flow_rows(items) == FEED_FRAMES - len(broken)
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    assert isinstance(items[-2], SessionFinishCommand)
    assert harness.logger.messages("error") == []
    assert harness.logger.messages("warning") == []


def test_decoder_domain_error_warns_once_and_keeps_session_alive():
    """DomainError декодера: кадр учтён, в журнале warning, сессия завершается штатно."""
    harness = make_harness((), decoder=FakeDecoder(errors={7: DomainError(DECODE_FAIL_TEXT)}))
    feed(harness, make_frames(0, FEED_FRAMES))
    items = run_worker(harness)

    snapshot = harness.snapshot()
    assert snapshot.frames_decoded == FEED_FRAMES - 1
    assert snapshot.frames_not_decoded == 1
    assert snapshot.statistics.decode_errors == 1
    assert_accounting(snapshot)
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    warnings = harness.logger.messages("warning")
    assert warnings.count("Декодер отклонил кадр") == 1
    assert harness.logger.messages("error") == []
    assert last_fields(harness.logger, "Декодер отклонил кадр")["seq"] == 7


def test_flow_mismatch_skips_packet_without_touching_frame_counters(monkeypatch):
    """Расхождение ключа пакета с потоком: пакет пропущен с error, учёт кадров цел.

    :class:`FlowMismatchError` недостижим данными — ветку проверяют подменой
    ``apply_packet``, как это делает домен при внутреннем рассогласовании
    (план §5.4 п. 2). Кадры при этом разобраны: состояние S3 наступило.
    """
    original = aggregation.apply_packet

    def spy(flow, packet):
        if packet.seq == MISMATCH_SEQ:
            raise FlowMismatchError(flow.id, packet.seq)
        return original(flow, packet)

    monkeypatch.setattr(aggregation, "apply_packet", spy)
    harness = make_harness(())
    feed(harness, make_frames(0, FEED_FRAMES))
    items = run_worker(harness)

    snapshot = harness.snapshot()
    assert snapshot.frames_decoded == FEED_FRAMES
    assert snapshot.frames_not_decoded == 0
    assert snapshot.statistics.decode_errors == 0
    assert_accounting(snapshot)
    # Поток пропущенного пакета создан, но пакет его не продвинул: счётчики
    # остались нулевыми, и закрыт он был только финализацией, а не пакетом RST.
    rows = [flow for item in items if isinstance(item, FlowBatchCommand) for flow in item.flows]
    assert len(rows) == FEED_FRAMES
    untouched = [flow for flow in rows if flow.packets_up == 0]
    assert len(untouched) == 1
    assert not untouched[0].rst_seen
    assert snapshot.flows_closed == FEED_FRAMES
    assert snapshot.flows_open == 0
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    errors = harness.logger.messages("error")
    assert errors.count("Пакет не соответствует ключу потока и пропущен") == 1
    assert (
        last_fields(harness.logger, "Пакет не соответствует ключу потока и пропущен")["seq"]
        == MISMATCH_SEQ
    )


def test_aggregator_domain_error_skips_packet_and_keeps_session_alive():
    """Агрегатор отклонил пакет (чужая сессия): error в журнале, сессия жива, финал цел."""
    harness = make_harness(
        (),
        decoder=FakeDecoder(packet_factory=lambda frame: make_packet_of(frame, FOREIGN_SESSION)),
    )
    feed(harness, make_frames(0, FEED_FRAMES))
    items = run_worker(harness)

    snapshot = harness.snapshot()
    assert snapshot.frames_decoded == FEED_FRAMES
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_open == 0
    assert snapshot.flows_closed == 0
    assert_accounting(snapshot)
    assert flow_rows(items) == 0
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    assert isinstance(items[-2], SessionFinishCommand)
    assert (
        harness.logger.messages("error").count(
            "Агрегатор отклонил пакет и пропустил его",
        )
        == FEED_FRAMES
    )


def test_frames_after_end_marker_are_counted_as_not_decoded():
    """Кадр после маркера конца — нарушение протокола: учтён, а не исчез молча.

    Читатель так сделать не может, поэтому очередь наполняет сам тест. Рабочий
    обязан остановиться на маркере и списать всё, что осталось за ним.
    """
    harness = make_harness(())
    feed(harness, make_frames(0, 3))
    for frame in make_frames(900, 2):
        harness.frames.put(frame, timeout=JOIN_TIMEOUT_S)
    items = run_worker(harness)

    snapshot = harness.snapshot()
    assert snapshot.frames_decoded == 3
    assert snapshot.frames_not_decoded == 2
    assert snapshot.flows_closed == 3
    assert snapshot.q1_depth == 0
    assert_accounting(snapshot)
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    assert harness.logger.messages("error") == []
