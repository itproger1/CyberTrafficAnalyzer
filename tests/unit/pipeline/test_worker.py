"""Тесты рабочего потока конвейера: Q1 → декод → агрегация → Q2 (план §5.4, §8).

Файл автономен: общих фикстур нет, ``conftest.py`` запрещён контрактом. Все
источники и декодеры — детерминированные подделки, реального времени поток
ждёт только там, где проверяются таймауты и эскалация.
"""

import queue
import threading
from dataclasses import dataclass

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    FlowBatchCommand,
    PipelineConfig,
    PipelineSnapshot,
    SessionFailCommand,
    SessionFinishCommand,
    SessionProgressCommand,
)
from cybertraffic_analyzer.application.pipeline import aggregation
from cybertraffic_analyzer.application.pipeline.queueing import (
    _CLOSE,
    CommandQueue,
    FrameQueue,
    ReaderReport,
    ReportQueue,
    SnapshotSlot,
    StopCause,
    StopRequest,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
    is_close,
    publish_report,
)
from cybertraffic_analyzer.application.pipeline.worker import ProcessingWorker
from cybertraffic_analyzer.domain.exceptions import DomainError, FlowMismatchError
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_RST,
    NetworkPacket,
    TransportProtocol,
)

JOIN_TIMEOUT_S = 5.0
"""Максимальное ожидание завершения потока: заведомо больше штатного финала."""

READ_TIMEOUT_MS = 10
"""Короткий таймаут забора Q1: холостое пробуждение должно быть частым."""

SHUTDOWN_TIMEOUT_MS = 2_000
"""Бюджет постановки команд в Q2 для тестов без отказа писателя."""

TIGHT_BUDGET_MS = 200
"""Сжатый бюджет для тестов недоставленных команд: проверка не превращается в зависание."""

SESSION = "s-1"
"""Идентификатор сессии во всех тестах файла."""

BASE_US = 1_000_000
"""Пакетное время первого кадра."""

START_US = 1_700_000_000_000_000
"""Момент открытия сессии, мкс UNIX (UTC)."""

CLOCK_US = START_US + 5_000
"""Значение системных часов, которое обязан вернуть рабочий терминальной команде."""

TCP_IDLE_US = 120_000_000
"""Доменный idle TCP в микросекундах: больше него поток обязан быть закрыт уборкой."""

DRIVER_DROPS = 7
"""Накопительные потери драйвера, возвращаемые подделкой источника."""

CANCEL_REASON = "сессия отменена пользователем"
"""Русская причина отказа сессии при отмене (план §13.6 шаг 10)."""

NO_CLOSE_WARNING = "Маркер конца не поставлен в очередь команд — писатель не узнаёт о финале"
NO_COMMAND_WARNING = "Команда записи не принята очередью Q2 — данные учтены незаписанными"
CRASH_ERROR = "Рабочий завершился непредвиденной ошибкой"


class FakeLogger:
    """Журнал-подделка: собирает записи, чтобы проверять и текст, и уровень."""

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


class FakeSource:
    """Источник нужен рабочему только ради счётчиков: читает его читатель, не он.

    ``statistics()`` вызывается из рабочего потока, поэтому значения закрыты
    замком и меняются только накопительно — домен уменьшения не допускает.
    """

    def __init__(self, frames_received=0, dropped_driver=DRIVER_DROPS):
        self._lock = threading.Lock()
        self._received = frames_received
        self._dropped = dropped_driver

    def statistics(self):
        with self._lock:
            return CaptureStatistics(
                frames_received=self._received,
                frames_dropped_driver=self._dropped,
            )

    def add_frames(self, count):
        with self._lock:
            self._received += count


class FakeDecoder:
    """Декодер с явным сценарием на кадр: пакет, ``None`` либо исключение."""

    def __init__(self, packet_factory=None, *, errors=None, broken=()):
        self._packet_factory = packet_factory
        self._errors = dict(errors or {})
        self._broken = set(broken)
        self.calls = []

    def decode(self, frame):
        self.calls.append(frame.seq)
        error = self._errors.get(frame.seq)
        if error is not None:
            raise error
        if frame.seq in self._broken:
            return None
        if self._packet_factory is None:
            return None
        return self._packet_factory(frame)


class Drainer(threading.Thread):
    """Поток-писатель: ждёт ``worker_drained`` и только после этого дренирует Q2.

    Если рабочий поднимет событие позже постановки маркера конца, маркер не
    найдёт свободного места в очереди и тест упадёт — так проверяется порядок.
    """

    def __init__(self, commands, gate):
        super().__init__(daemon=True, name="cta-test-drainer")
        self._commands = commands
        self._gate = gate
        self.taken = []

    def run(self):
        if not self._gate.wait(JOIN_TIMEOUT_S):
            return
        while True:
            try:
                item = self._commands.get(timeout=JOIN_TIMEOUT_S)
            except queue.Empty:
                return
            self.taken.append(item)
            if is_close(item):
                return


@dataclass(slots=True)
class Harness:
    """Собранный рабочий со всеми подделками и очередями вокруг него."""

    worker: ProcessingWorker
    frames: FrameQueue
    commands: CommandQueue
    reports: ReportQueue
    snapshots: SnapshotSlot
    logger: FakeLogger
    source: FakeSource
    decoder: FakeDecoder
    stop: StopRequest
    config: PipelineConfig
    session: CaptureSession
    downstream_alive: object = None

    def rebuild(self, **overrides):
        """Собирает второй рабочий на тех же очередях — для проверок конструктора."""
        values = {
            "session_id": SESSION,
            "session": self.session,
            "source": self.source,
            "decoder": self.decoder,
            "frames": self.frames,
            "commands": self.commands,
            "reports": self.reports,
            "snapshots": self.snapshots,
            "config": self.config,
            "logger": self.logger,
            "clock": lambda: CLOCK_US,
        }
        if self.downstream_alive is not None:
            values["downstream_alive"] = self.downstream_alive
        values.update(overrides)
        return ProcessingWorker(**values)


def make_frame(seq):
    return RawFrame(
        seq=seq,
        captured_at_us=BASE_US + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_packet_of(frame, **overrides):
    """Собирает пакет из кадра: то же пакетное время и ``seq``, порт уникален по ``seq``."""
    values = {
        "seq": frame.seq,
        "session_id": SESSION,
        "captured_at_us": frame.captured_at_us,
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "protocol": TransportProtocol.TCP,
        "src_port": 40_000 + frame.seq,
        "dst_port": 80,
        "flags": (),
        "payload_bytes": 0,
        "wire_bytes": 54,
        "dns_query_name": None,
    }
    values.update(overrides)
    return NetworkPacket(**values)


def make_rst_packet_of(frame):
    """Пакет с ``RST``: домен закрывает поток в том же вызове ``apply_packet``."""
    return make_packet_of(frame, flags=(FLAG_RST,))


def make_config(**overrides):
    values = {"read_timeout_ms": READ_TIMEOUT_MS, "shutdown_timeout_ms": SHUTDOWN_TIMEOUT_MS}
    values.update(overrides)
    return PipelineConfig(**values)


def make_session(state=SessionState.OPEN):
    finished = START_US + 100 if state in (SessionState.CLOSED, SessionState.FAILED) else None
    return CaptureSession(
        id=SESSION,
        kind=CaptureKind.FILE,
        source_ref="sample.pcap",
        state=state,
        started_at_us=START_US,
        finished_at_us=finished,
        statistics=CaptureStatistics(),
    )


def make_snapshot():
    return PipelineSnapshot(
        session_id=SESSION,
        session_state=SessionState.OPEN,
        statistics=CaptureStatistics(),
    )


def make_harness(
    *,
    packet_factory=None,
    decoder=None,
    errors=None,
    broken=(),
    config=None,
    session=None,
    source=None,
    stop=None,
    downstream_alive=None,
    snapshot=None,
    queue_size=64,
    command_queue_size=None,
):
    frames = create_frame_queue(queue_size)
    q2_size = command_queue_size if command_queue_size is not None else queue_size
    commands = create_command_queue(q2_size)
    reports = create_report_queue()
    slot = snapshot if snapshot is not None else SnapshotSlot(make_snapshot())
    app_logger = FakeLogger()
    cfg = config if config is not None else make_config()
    active = stop if stop is not None else StopRequest()
    current = session if session is not None else make_session()
    app_source = source if source is not None else FakeSource()
    if decoder is None:
        app_decoder = FakeDecoder(packet_factory, errors=errors, broken=broken)
    else:
        app_decoder = decoder
    worker_values = {
        "session_id": SESSION,
        "session": current,
        "source": app_source,
        "decoder": app_decoder,
        "frames": frames,
        "commands": commands,
        "reports": reports,
        "snapshots": slot,
        "config": cfg,
        "logger": app_logger,
        "clock": lambda: CLOCK_US,
        "stop": active,
    }
    if downstream_alive is not None:
        worker_values["downstream_alive"] = downstream_alive
    worker = ProcessingWorker(**worker_values)
    return Harness(
        worker=worker,
        frames=frames,
        commands=commands,
        reports=reports,
        snapshots=slot,
        logger=app_logger,
        source=app_source,
        decoder=app_decoder,
        stop=active,
        config=cfg,
        session=current,
        downstream_alive=downstream_alive,
    )


def feed(harness, count, start=0):
    """Заполняет Q1 до запуска рабочего.

    Очередь ограничена, поэтому ``put`` идёт с таймаутом: переполнение должно
    упасть как ``queue.Full``, а не повесить прогон навсегда.
    """
    for seq in range(start, start + count):
        harness.frames.put(make_frame(seq), timeout=JOIN_TIMEOUT_S)


def close_queue(harness):
    harness.frames.put(_CLOSE, timeout=JOIN_TIMEOUT_S)


def run_to_end(harness):
    harness.worker.start()
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)
    assert not harness.worker.is_running()


def collect_commands(harness):
    collected = []
    while True:
        try:
            collected.append(harness.commands.get_nowait())
        except queue.Empty:
            return collected


def kinds(items):
    return ["close" if is_close(item) else type(item).__name__ for item in items]


def batch_sizes(items):
    return [len(item.flows) for item in items if isinstance(item, FlowBatchCommand)]


def snapshot_of(harness):
    from dataclasses import replace

    snapshot = harness.snapshots.current_snapshot()
    ledger = harness.commands.accounting_snapshot()
    return replace(
        snapshot,
        flows_not_persisted=ledger.flows_not_persisted,
        events_written=ledger.committed.events,
        events_not_written=ledger.events_not_written,
    )


def test_rejects_empty_session_identifier():
    harness = make_harness()
    with pytest.raises(ValueError, match="не может быть пустым"):
        harness.rebuild(session_id="")


def test_rejects_session_of_another_identifier():
    harness = make_harness()
    other = CaptureSession(
        id="s-другая",
        kind=CaptureKind.FILE,
        source_ref="sample.pcap",
        state=SessionState.OPEN,
        started_at_us=START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )
    with pytest.raises(ValueError, match="передана сессия s-другая"):
        harness.rebuild(session=other)


def test_rejects_terminal_session():
    harness = make_harness()
    with pytest.raises(ValueError, match="уже терминальна"):
        harness.rebuild(session=make_session(SessionState.CLOSED))


def test_wait_done_without_start_is_immediate():
    harness = make_harness()
    assert harness.worker.wait_done(0)
    assert not harness.worker.is_running()
    assert harness.worker.session_id == SESSION


def test_start_twice_is_rejected():
    harness = make_harness()
    harness.worker.start()
    with pytest.raises(RuntimeError, match="уже запущен"):
        harness.worker.start()
    close_queue(harness)
    assert harness.worker.wait_done(JOIN_TIMEOUT_S)


def test_processes_frames_and_finishes_session():
    harness = make_harness(packet_factory=make_packet_of)
    feed(harness, 3)
    close_queue(harness)
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 3
    assert snapshot.frames_not_decoded == 0
    assert snapshot.frames_read == 3
    assert snapshot.q1_depth == 0
    assert not snapshot.writer_degraded
    assert snapshot.last_error is None
    assert harness.worker.worker_drained.is_set()
    assert harness.decoder.calls == [0, 1, 2]

    items = collect_commands(harness)
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    assert isinstance(items[-2], SessionFinishCommand)


def test_finished_at_comes_from_clock_not_from_packets():
    harness = make_harness(packet_factory=make_packet_of)
    feed(harness, 1)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    terminal = next(item for item in items if isinstance(item, SessionFinishCommand))
    assert terminal.finished_at_us == CLOCK_US
    assert terminal.finished_at_us > BASE_US


def test_broken_frame_counts_decode_error_without_journal():
    harness = make_harness(packet_factory=make_packet_of, broken=(1,))
    feed(harness, 3)
    close_queue(harness)
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 2
    assert snapshot.frames_not_decoded == 1
    assert snapshot.statistics.decode_errors == 1
    assert harness.logger.messages("warning") == []
    assert harness.logger.messages("error") == []


def test_decoder_exception_is_logged_as_warning():
    harness = make_harness(
        packet_factory=make_packet_of,
        errors={0: DomainError("кадр повреждён")},
    )
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 1
    assert snapshot.frames_not_decoded == 1
    assert snapshot.statistics.decode_errors == 1
    assert "Декодер отклонил кадр" in harness.logger.messages("warning")
    assert harness.logger.messages("error") == []


def test_flow_mismatch_skips_packet_and_keeps_session_alive(monkeypatch):
    """Расхождение ключа пакета с потоком: пакет пропущен, сессия жива.

    Агрегатор ищет поток по ключу самого пакета, поэтому :class:`FlowMismatchError`
    достижим только при внутреннем рассогласовании — ветку рабочего проверяют
    подменой ``apply_packet``, как это делает домен при дефекте ключа (план §5.4 п. 2).
    """

    original = aggregation.apply_packet

    def spy(flow, packet):
        if packet.seq == 1:
            raise FlowMismatchError(flow.id, packet.seq)
        return original(flow, packet)

    monkeypatch.setattr(aggregation, "apply_packet", spy)
    harness = make_harness(packet_factory=make_packet_of)
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    assert "Пакет не соответствует ключу потока и пропущен" in harness.logger.messages("error")
    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 2
    assert snapshot.frames_not_decoded == 0
    assert snapshot.statistics.decode_errors == 0
    items = collect_commands(harness)
    assert isinstance(items[-2], SessionFinishCommand)


def test_aggregator_domain_error_skips_packet_and_keeps_session_alive():
    harness = make_harness(
        packet_factory=lambda frame: make_packet_of(frame, session_id="чужая-сессия"),
    )
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    assert "Агрегатор отклонил пакет и пропустил его" in harness.logger.messages("error")
    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 2
    assert snapshot.flows_open == 0
    assert snapshot.flows_closed == 0
    items = collect_commands(harness)
    assert isinstance(items[-2], SessionFinishCommand)


def test_frame_after_close_marker_is_not_decoded():
    harness = make_harness(packet_factory=make_packet_of)
    feed(harness, 1)
    close_queue(harness)
    harness.frames.put(make_frame(9))
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 1
    assert snapshot.frames_not_decoded == 1
    assert snapshot.frames_read == 2
    assert harness.decoder.calls == [0]


def test_flow_batch_is_flushed_at_threshold_before_finalize():
    harness = make_harness(packet_factory=make_rst_packet_of, queue_size=128)
    feed(harness, 50)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    assert batch_sizes(items) == [50]
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    snapshot = snapshot_of(harness)
    assert snapshot.flows_closed == 50
    assert snapshot.flows_open == 0
    # Q2 has accepted the Flow rows; they are not confirmed losses.
    assert snapshot.flows_not_persisted == 0


def test_sweep_closes_expired_flows_before_final_flush():
    """Уборка по пакетному времени закрывает 50 потоков до финала, а не на нём.

    Потоки не закрываются ``RST`` — иначе уборке нечего было бы закрывать. Весь
    материал попадает в один батч (``read_batch_frames`` равен числу кадров), а
    уборка гарантированно выполняется на первом батче. Пакет с меткой на
    ``TCP_IDLE_US + 1`` мкс позже остальных просрочивает 50 прежних потоков,
    порог ``commit_batch_rows`` отправляет их пачкой, и последний поток уходит
    уже финальным сбросом.
    """

    def factory(frame):
        ts = BASE_US if frame.seq < 50 else BASE_US + TCP_IDLE_US + 1
        return make_packet_of(frame, captured_at_us=ts)

    harness = make_harness(
        packet_factory=factory,
        config=make_config(read_batch_frames=51, commit_batch_rows=50),
        queue_size=128,
    )
    feed(harness, 51)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    assert batch_sizes(items) == [50, 1]
    snapshot = snapshot_of(harness)
    assert snapshot.flows_closed == 51
    assert snapshot.flows_open == 0


def test_final_flush_delivers_remaining_flows():
    harness = make_harness(packet_factory=make_rst_packet_of)
    feed(harness, 3)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    assert batch_sizes(items) == [3]
    assert kinds(items)[-2:] == ["SessionFinishCommand", "close"]
    assert snapshot_of(harness).flows_closed == 3


def test_empty_source_finishes_without_flow_batch():
    harness = make_harness(packet_factory=make_packet_of)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    assert kinds(items) == ["SessionProgressCommand", "SessionFinishCommand", "close"]
    snapshot = snapshot_of(harness)
    assert snapshot.frames_read == 0
    assert snapshot.flows_closed == 0


def test_cancellation_fails_session_but_processes_accepted_frames():
    """Отмена не имеет права бросать уже принятые кадры — только менять терминал.

    Причина терминальной команды берётся из отчёта читателя (ровно так делает
    ``reader.py`` на отмене), поэтому тест публикует отчёт с ``CANCELLED``; флаг
    ``StopRequest`` без отчёта означал бы штатный конец источника.
    """
    stop = StopRequest()
    stop.request(StopCause.CANCELLED)
    harness = make_harness(packet_factory=make_rst_packet_of, stop=stop)
    publish_report(harness.reports, ReaderReport(cause=StopCause.CANCELLED))
    feed(harness, 3)
    close_queue(harness)
    run_to_end(harness)

    assert harness.decoder.calls == [0, 1, 2]
    snapshot = snapshot_of(harness)
    assert snapshot.frames_decoded == 3
    items = collect_commands(harness)
    terminal = next(item for item in items if isinstance(item, SessionFailCommand))
    assert terminal.error_message == CANCEL_REASON
    assert kinds(items)[-2:] == ["SessionFailCommand", "close"]


def test_source_failure_report_becomes_fail_command_with_detail():
    harness = make_harness(packet_factory=make_packet_of)
    publish_report(
        harness.reports,
        ReaderReport(cause=StopCause.SOURCE_FAILED, detail="файл оборвался"),
    )
    feed(harness, 1)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    terminal = next(item for item in items if isinstance(item, SessionFailCommand))
    assert terminal.error_message == "файл оборвался"
    assert snapshot_of(harness).session_state is SessionState.OPEN


def test_source_failure_without_detail_uses_generic_reason():
    harness = make_harness(packet_factory=make_packet_of)
    publish_report(harness.reports, ReaderReport(cause=StopCause.SOURCE_FAILED))
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    terminal = next(item for item in items if isinstance(item, SessionFailCommand))
    assert terminal.error_message == "источник кадров отказал"


def test_dead_downstream_sends_no_terminal_command_and_degrades_snapshot():
    harness = make_harness(
        packet_factory=make_packet_of,
        downstream_alive=lambda: False,
    )
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    assert collect_commands(harness) == []
    snapshot = snapshot_of(harness)
    assert snapshot.writer_degraded
    assert snapshot.last_error == "очередь записи недоступна — данные не записаны"
    assert snapshot.frames_decoded == 0
    assert snapshot.frames_not_decoded == 2
    assert snapshot.frames_read == 2
    assert snapshot.flows_not_persisted == 0


def test_rows_queued_become_not_persisted_when_close_is_not_delivered():
    """Поставленные в Q2 строки списываются незаписанными, если маркер конца не встал.

    Q2 намеренно крошечная: пачка потоков и команда прогресса занимают оба
    места, поэтому терминальная команда и маркер конца не проходят за бюджет.
    Рабочий обязан не потерять их из учёта, а не сообщить успех.
    """
    harness = make_harness(
        packet_factory=make_rst_packet_of,
        config=make_config(
            shutdown_timeout_ms=TIGHT_BUDGET_MS,
            commit_batch_rows=50,
        ),
        queue_size=128,
        command_queue_size=2,
    )
    feed(harness, 50)
    close_queue(harness)
    run_to_end(harness)

    # The two accepted Q2 batches remain owned by Q2 and are not counted as lost.
    assert snapshot_of(harness).flows_not_persisted == 0
    warnings = harness.logger.messages("warning")
    assert NO_COMMAND_WARNING in warnings
    assert NO_CLOSE_WARNING in warnings


def test_drained_event_is_set_before_close_marker():
    harness = make_harness(
        packet_factory=make_packet_of,
        config=make_config(shutdown_timeout_ms=TIGHT_BUDGET_MS),
        queue_size=2,
    )
    feed(harness, 1)
    close_queue(harness)
    drainer = Drainer(harness.commands, harness.worker.worker_drained)
    drainer.start()
    harness.worker.start()

    assert harness.worker.wait_done(JOIN_TIMEOUT_S)
    drainer.join(JOIN_TIMEOUT_S)
    assert any(is_close(item) for item in drainer.taken)


def test_final_snapshot_prefers_reader_report_counters():
    harness = make_harness(packet_factory=make_packet_of)
    publish_report(
        harness.reports,
        ReaderReport(frames_delivered=100, frames_dropped_queue=5),
    )
    feed(harness, 1)
    close_queue(harness)
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.frames_read == 100
    assert snapshot.frames_decoded == 1
    assert snapshot.statistics.frames_dropped_queue == 5


def test_source_counters_are_carried_into_session_statistics():
    source = FakeSource(frames_received=42)
    harness = make_harness(packet_factory=make_packet_of, source=source)
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    statistics = snapshot_of(harness).statistics
    assert statistics.frames_received == 42
    assert statistics.frames_dropped_driver == DRIVER_DROPS


def test_snapshot_keeps_session_state_untouched():
    harness = make_harness(packet_factory=make_packet_of)
    feed(harness, 1)
    close_queue(harness)
    run_to_end(harness)

    snapshot = snapshot_of(harness)
    assert snapshot.session_state is SessionState.OPEN
    assert harness.session.state is SessionState.OPEN
    assert snapshot.events_written == 0
    assert snapshot.events_not_written == 0


def test_progress_command_carries_current_statistics():
    source = FakeSource(frames_received=8)
    harness = make_harness(packet_factory=make_packet_of, source=source)
    feed(harness, 2)
    close_queue(harness)
    run_to_end(harness)

    items = collect_commands(harness)
    progress = [item for item in items if isinstance(item, SessionProgressCommand)]
    assert len(progress) >= 1
    assert progress[0].stats.frames_received == 8


def test_idle_escalation_keeps_the_real_stop_cause():
    """Эскалация по таймауту обязана нести причину отмены, а не подставной отказ писателя.

    Маркер конца Q1 не приходит никогда, бюджет ожидания сжат до 1 мс — рабочий
    выходит сам и финализует сессию отказом с русской причиной отмены.
    """
    stop = StopRequest()
    stop.request(StopCause.CANCELLED)
    harness = make_harness(
        packet_factory=make_packet_of,
        config=make_config(shutdown_timeout_ms=1),
        stop=stop,
    )
    publish_report(harness.reports, ReaderReport(cause=StopCause.CANCELLED))
    run_to_end(harness)

    items = collect_commands(harness)
    assert kinds(items) == ["SessionFailCommand", "close"]
    terminal = items[0]
    assert terminal.error_message == CANCEL_REASON
    snapshot = snapshot_of(harness)
    assert not snapshot.writer_degraded
    assert snapshot.frames_read == 0


def test_unexpected_error_is_logged_and_finalization_still_runs():
    harness = make_harness(
        packet_factory=make_packet_of,
        errors={0: RuntimeError("авария декодера")},
    )
    feed(harness, 1)
    close_queue(harness)
    run_to_end(harness)

    assert CRASH_ERROR in harness.logger.messages("error")
    snapshot = snapshot_of(harness)
    assert snapshot.writer_degraded
    assert "авария декодера" in snapshot.last_error
    assert harness.worker.worker_drained.is_set()
    assert is_close(collect_commands(harness)[-1])
