"""Backpressure конвейера: темп, ограниченная глубина очередей и учёт потерь.

Файл автономен: общих фикстур нет, ``conftest.py`` запрещён контрактом. Проверяются
требования постановки Шага 5 §5 и плана §13.6: память конвейера ограничена
глубиной Q1/Q2, файловый источник при переполнении замедляется и не теряет ни
одного кадра, а live-источник теряет учтённо и никогда не блокируется.

Темп задаёт сам тест: писатель отпускает по одной команде по сигналу, а
источник останавливается на барьере. Фиксированных снов нет, поэтому прогон не
зависит от загрузки машины.
"""

import queue
import threading

from cybertraffic_analyzer.application.dto.network_dto import (
    FlowBatchCommand,
    PipelineConfig,
    PipelineSnapshot,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    SnapshotSlot,
    StopCause,
    StopRequest,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
    is_close,
    take_report,
)
from cybertraffic_analyzer.application.pipeline.reader import PacketReader
from cybertraffic_analyzer.application.pipeline.worker import ProcessingWorker
from cybertraffic_analyzer.domain.exceptions import CaptureError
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
"""Короткий таймаут чтения: попытка доставки завершается быстро."""

SHUTDOWN_TIMEOUT_MS = 250
"""Бюджет постановки команд: тест отпускает очереди быстрее бюджета."""

SESSION = "s-backpressure"
"""Идентификатор сессии во всех тестах файла."""

BASE_US = 1_000_000
"""Пакетное время первого кадра."""

START_US = 1_700_000_000_000_000
"""Момент открытия сессии, мкс UNIX (UTC)."""

CLOCK_US = START_US + 5_000
"""Значение часов, которое возвращает рабочий терминальной команде."""

Q1_SIZE = 16
"""Глубина Q1: совпадает с размером батча чтения, чтобы переполнение наступало сразу."""

Q2_SIZE = 1
"""Глубина Q2: рабочему некуда складывать команды, пока писатель их не отпустил."""

BATCH_FRAMES = 16
"""Кадров в батче источника; минимально допустимый размер партии чтения."""

TOTAL_FRAMES = 96
"""Всего кадров в ленте источника: шесть батчей."""

COMMIT_ROWS = 50
"""Порог пачки потоков: минимально допустимый, даёт несколько команд на ленте."""

MAX_COMMANDS = 64
"""Предел сбора команд: зацикливание видно как падение теста, а не как зависание."""


class FakeLogger:
    """Журнал-подделка: собирает записи, чтобы проверять текст и уровень."""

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
    """Источник с заранее заданной лентой батчей, отказом и барьером по номеру вызова.

    Барьер ставится перед отдачей батча с номером ``gate_at``: тест получает
    точку, в которой читатель гарантированно внутри ``read_batch``, и может
    поднять флаг отмены детерминированно.
    """

    def __init__(
        self,
        batches,
        *,
        kind=SourceKind.FILE,
        driver_drops=0,
        fail_at=None,
        gate_at=None,
    ):
        self._batches = tuple(batches)
        self._kind = kind
        self._driver_drops = driver_drops
        self._fail_at = fail_at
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
        if self._fail_at is not None and call >= self._fail_at:
            raise CaptureError("источник потерял поток кадров")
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
    def calls(self):
        with self._lock:
            return self._calls

    @property
    def frames_returned(self):
        """Кадры, фактически отданные читателю, — без текущего ещё не отданного батча."""
        with self._lock:
            return self._received

    @property
    def close_count(self):
        with self._lock:
            return self._closes


class FakeDecoder:
    """Декодер: каждый кадр даёт пакет своего потока; битые кадры задаются явно."""

    def __init__(self, *, broken=(), errors=None):
        self._broken = set(broken)
        self._errors = dict(errors or {})
        self.calls = []

    def decode(self, frame):
        self.calls.append(frame.seq)
        error = self._errors.get(frame.seq)
        if error is not None:
            raise error
        if frame.seq in self._broken:
            return None
        return make_packet_of(frame)


class SteppingWriter(threading.Thread):
    """Поток-писатель, отпускающий ровно по одной команде по сигналу теста.

    Писатель выкладывает команду в свой ящик и ждёт разрешения взять следующую,
    поэтому опережает тест максимум на одну команду: Q2 остаётся единственной
    доступной памятью, и темп конвейера диктуется тестом.
    """

    def __init__(self, commands):
        super().__init__(daemon=True, name="cta-test-writer")
        self._commands = commands
        self._mailbox = queue.Queue()
        self._resume = threading.Event()
        self.timed_out = False

    def run(self):
        while True:
            try:
                item = self._commands.get(timeout=JOIN_TIMEOUT_S)
            except queue.Empty:
                self.timed_out = True
                return
            self._mailbox.put(item)
            if is_close(item):
                return
            if not self._resume.wait(JOIN_TIMEOUT_S):
                self.timed_out = True
                return
            self._resume.clear()

    def next_item(self):
        item = self._mailbox.get(timeout=JOIN_TIMEOUT_S)
        self._resume.set()
        return item


def make_frame(seq):
    return RawFrame(
        seq=seq,
        captured_at_us=BASE_US + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_packet_of(frame):
    """Пакет своего потока на кадр с ``RST``: поток закрывается тем же пакетом.

    Номер порта уникален по ``seq``, поэтому каждый кадр — отдельный поток, и
    число закрытых потоков обязано равняться числу разобранных кадров.
    """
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


def make_config(**overrides):
    values = {
        "read_batch_frames": BATCH_FRAMES,
        "read_timeout_ms": READ_TIMEOUT_MS,
        "commit_batch_rows": COMMIT_ROWS,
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


def make_reader(source, frames, reports, config, stop, logger, downstream_alive=None):
    values = {
        "session_id": SESSION,
        "source": source,
        "frames": frames,
        "reports": reports,
        "config": config,
        "stop": stop,
        "logger": logger,
    }
    if downstream_alive is not None:
        values["downstream_alive"] = downstream_alive
    return PacketReader(**values)


def make_worker(source, frames, commands, reports, slot, config, stop, logger, decoder):
    return ProcessingWorker(
        session_id=SESSION,
        session=make_session(),
        source=source,
        decoder=decoder,
        frames=frames,
        commands=commands,
        reports=reports,
        snapshots=slot,
        config=config,
        logger=logger,
        clock=lambda: CLOCK_US,
        stop=stop,
    )


def kinds(items):
    return ["close" if is_close(item) else type(item).__name__ for item in items]


def test_file_reader_paces_and_never_drops_when_queue_is_full():
    """Файл при полной Q1 ждёт и не теряет: ни одного ``frames_dropped_queue``.

    Потребитель — сам тест: он забирает по одному кадру. Отсюда детерминированное
    ограничение темпа: глубина Q1 никогда не превышает лимит, а источник не может
    уйти вперёд больше чем на глубину очереди плюс один батч чтения — тот самый
    батч, который читатель держит локально, пока очередь заполнена. Это и есть
    требуемые «память ограничена, темп падает».
    """
    source = ScriptedSource(make_batches())
    frames = create_frame_queue(Q1_SIZE)
    reports = create_report_queue()
    stop = StopRequest()
    logger = FakeLogger()
    reader = make_reader(source, frames, reports, make_config(), stop, logger)
    reader.start()

    received = 0
    ahead_peak = 0
    q1_peak = 0
    while received < TOTAL_FRAMES:
        assert reader.is_running()
        q1_peak = max(q1_peak, frames.qsize())
        item = frames.get(timeout=JOIN_TIMEOUT_S)
        assert not is_close(item)
        received += 1
        ahead_peak = max(ahead_peak, source.frames_returned - received)

    assert reader.wait_done(JOIN_TIMEOUT_S)
    assert q1_peak <= Q1_SIZE
    assert ahead_peak <= Q1_SIZE + BATCH_FRAMES
    assert source.calls == TOTAL_FRAMES // BATCH_FRAMES

    report = take_report(reports)
    assert report is not None
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert report.frames_delivered == TOTAL_FRAMES
    assert report.frames_dropped_queue == 0
    assert report.frames_not_delivered == 0
    assert report.frames_received == TOTAL_FRAMES
    assert source.close_count == 1


def test_live_reader_drops_are_accounted_and_never_block():
    """Live при полной Q1 списывает учтённо и завершается, не дожидаясь потребителя.

    Потребителя нет вовсе: если бы читатель для live ждал места в очереди, как
    для файла, поток завис бы навсегда. Завершение читателя за ограниченное
    время и есть проверка отсутствия deadlock (план §13.6 шаг 3).
    """
    source = ScriptedSource(make_batches(), kind=SourceKind.LIVE, driver_drops=5)
    frames = create_frame_queue(Q1_SIZE)
    reports = create_report_queue()
    stop = StopRequest()
    logger = FakeLogger()
    reader = make_reader(source, frames, reports, make_config(), stop, logger)
    reader.start()

    assert reader.wait_done(JOIN_TIMEOUT_S)

    report = take_report(reports)
    assert report is not None
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert report.frames_delivered == Q1_SIZE
    assert report.frames_dropped_queue == TOTAL_FRAMES - Q1_SIZE
    assert report.frames_not_delivered == 0
    assert report.frames_received == TOTAL_FRAMES
    assert report.frames_dropped_driver == 5
    assert report.frames_delivered + report.frames_dropped_queue == TOTAL_FRAMES
    assert frames.qsize() == Q1_SIZE
    warnings = logger.messages("warning")
    assert any("Маркер конца не поставлен в очередь кадров" in text for text in warnings)
    assert source.close_count == 1


def test_full_pipeline_with_throttled_writer_keeps_queues_bounded():
    """Медленный писатель: глубины Q1/Q2 не превышают лимиты, данные и финал целы.

    Писатель отпускает по одной команде, поэтому рабочий и читатель упираются в
    ограниченные очереди: единственная память конвейера — сами очереди. Кадров
    на ленте хватает, чтобы пачек потоков было несколько, а источник при этом
    ничего не теряет (файловая политика).
    """
    source = ScriptedSource(make_batches())
    frames = create_frame_queue(Q1_SIZE)
    commands = create_command_queue(Q2_SIZE)
    reports = create_report_queue()
    slot = SnapshotSlot(make_snapshot())
    logger = FakeLogger()
    config = make_config()
    stop = StopRequest()
    worker = make_worker(
        source, frames, commands, reports, slot, config, stop, logger, FakeDecoder()
    )
    reader = make_reader(
        source,
        frames,
        reports,
        config,
        stop,
        logger,
        downstream_alive=worker.is_running,
    )
    writer = SteppingWriter(commands)
    writer.start()
    worker.start()
    reader.start()

    seen = []
    q1_peak = 0
    q2_peak = 0
    for _ in range(MAX_COMMANDS):
        q1_peak = max(q1_peak, frames.qsize())
        q2_peak = max(q2_peak, commands.qsize())
        item = writer.next_item()
        seen.append(item)
        if is_close(item):
            break

    assert not writer.timed_out
    assert is_close(seen[-1])
    assert reader.wait_done(JOIN_TIMEOUT_S)
    assert worker.wait_done(JOIN_TIMEOUT_S)
    assert q1_peak <= Q1_SIZE
    assert q2_peak <= Q2_SIZE

    assert kinds(seen)[-2:] == ["SessionFinishCommand", "close"]
    batches = [len(item.flows) for item in seen if isinstance(item, FlowBatchCommand)]
    assert sum(batches) == TOTAL_FRAMES

    snapshot = slot.current_snapshot()
    assert snapshot.frames_read == TOTAL_FRAMES
    assert snapshot.frames_decoded == TOTAL_FRAMES
    assert snapshot.frames_not_decoded == 0
    assert snapshot.flows_not_persisted == 0
    assert snapshot.flows_closed == TOTAL_FRAMES
    assert snapshot.flows_open == 0
    assert snapshot.q1_depth == 0
    # Финальный снимок публикуется до того, как писатель заберёт терминальную
    # команду: в Q2 она ещё может лежать — важна ограниченность, а не ноль.
    assert snapshot.q2_depth <= Q2_SIZE
    assert snapshot.statistics.frames_dropped_queue == 0
    assert snapshot.statistics.decode_errors == 0
    assert source.close_count == 1
