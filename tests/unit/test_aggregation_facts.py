"""Тесты фактов агрегации и их передачи рабочим (контракт M11.3).

Проверяются обе стороны контракта: :meth:`FlowAggregatorState.apply` возвращает
:class:`AggregationFacts` значением — ``NewFlowFact`` ровно один раз на создание
потока и ``FlowUpdateFact`` ровно один раз на переход ``synack_seen`` — и
рабочий собирает факты батча, сохраняя исходный порядок пакетов, передавая их
только подключённому каналу правил-оценщиков.

Файл автономен: общих фикстур нет, ``conftest.py`` запрещён контрактом.
"""

from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    PipelineConfig,
    PipelineSnapshot,
)
from cybertraffic_analyzer.application.pipeline.aggregation import (
    AggregationFacts,
    FlowAggregatorState,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    _CLOSE,
    SnapshotSlot,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
)
from cybertraffic_analyzer.application.pipeline.worker import ProcessingWorker
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    NetworkPacket,
    TransportProtocol,
)

JOIN_TIMEOUT_S = 5.0
"""Максимальное ожидание завершения рабочего потока."""

BASE_US = 1_000_000
"""Метка первого пакета; все смещения считаются от неё."""

SESSION = "s-1"
"""Идентификатор сессии во всех тестах файла."""

START_US = 1_700_000_000_000_000
"""Момент открытия сессии, мкс UNIX (UTC)."""

CLOCK_US = START_US + 5_000
"""Значение системных часов, возвращаемое подделкой часов."""


def make_packet(
    seq=0,
    ts=BASE_US,
    src="10.0.0.1",
    dst="10.0.0.2",
    proto=TransportProtocol.TCP,
    sport=40_000,
    dport=80,
    flags=(),
    wire=54,
    dns=None,
):
    """Возвращает корректный пакет канонической пары ``10.0.0.1:40000`` ↔ ``10.0.0.2:80``."""
    return NetworkPacket(
        seq=seq,
        session_id=SESSION,
        captured_at_us=ts,
        src_addr=src,
        dst_addr=dst,
        protocol=proto,
        src_port=sport,
        dst_port=dport,
        flags=flags,
        payload_bytes=0,
        wire_bytes=wire,
        dns_query_name=dns,
    )


def reply(**overrides):
    """Пакет в обратную сторону канонической пары (up → down)."""
    params = {"src": "10.0.0.2", "dst": "10.0.0.1", "sport": 80, "dport": 40_000}
    params.update(overrides)
    return make_packet(**params)


def make_state(**kwargs):
    """Возвращает пустое состояние агрегатора сессии ``s-1``."""
    return FlowAggregatorState(SESSION, **kwargs)


def test_first_syn_packet_emits_exactly_one_new_flow_fact():
    state = make_state()
    facts = state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    assert facts.new_flow is not None
    assert facts.new_flow.flow_id == "s-1-flow-1"
    assert facts.new_flow.session_id == SESSION
    assert facts.new_flow.subject_addr == "10.0.0.1"
    assert facts.new_flow.first_is_syn is True
    assert facts.new_flow.captured_at_us == BASE_US
    assert facts.flow_update is None


def test_non_syn_first_packet_marks_first_is_syn_false():
    state = make_state()
    facts = state.apply(make_packet(seq=0))
    assert facts.new_flow is not None
    assert facts.new_flow.first_is_syn is False
    assert facts.flow_update is None


def test_udp_first_packet_marks_first_is_syn_false():
    state = make_state()
    facts = state.apply(make_packet(seq=0, proto=TransportProtocol.UDP, dport=5353))
    assert facts.new_flow is not None
    assert facts.new_flow.first_is_syn is False


def test_synack_as_first_packet_emits_both_facts_at_once():
    state = make_state()
    facts = state.apply(reply(seq=0, flags=(FLAG_SYN_ACK,)))
    assert facts.new_flow is not None
    assert facts.new_flow.first_is_syn is False
    assert facts.flow_update is not None
    assert facts.flow_update.flow_id == facts.new_flow.flow_id
    assert facts.flow_update.synack_seen is True


def test_repeated_syn_emits_no_new_flow_fact():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    facts = state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN,)))
    assert facts.new_flow is None
    assert facts.flow_update is None
    assert state.flows_total == 1


def test_synack_in_reverse_direction_updates_same_flow():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    facts = state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    assert facts.new_flow is None
    assert facts.flow_update is not None
    assert facts.flow_update.flow_id == "s-1-flow-1"
    assert state.flows_total == 1


def test_synack_transition_emits_exactly_one_flow_update():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    facts = state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    assert facts.flow_update is not None
    assert facts.flow_update.synack_seen is True
    assert facts.flow_update.captured_at_us == BASE_US + 10


def test_repeated_synack_emits_no_second_flow_update():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    facts = state.apply(reply(seq=2, ts=BASE_US + 20, flags=(FLAG_SYN_ACK,)))
    assert facts.new_flow is None
    assert facts.flow_update is None


def test_plain_packet_on_open_flow_emits_no_facts():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    facts = state.apply(make_packet(seq=2, ts=BASE_US + 20))
    assert facts.new_flow is None
    assert facts.flow_update is None


def test_close_before_synack_emits_no_flow_update():
    state = make_state()
    first = state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    closing = state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_RST,)))
    assert first.new_flow is not None
    assert closing.new_flow is None
    assert closing.flow_update is None
    assert state.flows_closed == 1


def test_reused_five_tuple_after_close_gets_new_flow_id():
    state = make_state()
    first = state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_RST,)))
    again = state.apply(make_packet(seq=2, ts=BASE_US + 20, flags=(FLAG_SYN,)))
    assert again.new_flow is not None
    assert again.new_flow.flow_id == "s-1-flow-2"
    assert again.new_flow.flow_id != first.new_flow.flow_id
    assert state.flows_total == 2


def test_close_and_finalize_contracts_are_preserved():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    state.apply(make_packet(seq=2, ts=BASE_US + 20, flags=(FLAG_FIN,)))
    state.apply(reply(seq=3, ts=BASE_US + 30, flags=(FLAG_FIN,)))
    closed = state.take_all_closed()
    assert [flow.id for flow in closed] == ["s-1-flow-1"]
    assert state.pending_closed == 0
    state.apply(make_packet(seq=4, ts=BASE_US + 40, sport=40_001, flags=(FLAG_SYN,)))
    state.finalize()
    tail = state.take_all_closed()
    assert [flow.id for flow in tail] == ["s-1-flow-2"]
    assert state.flows_open == 0


def test_aggregation_facts_is_immutable_with_slots():
    facts = AggregationFacts()
    assert facts.new_flow is None
    assert facts.flow_update is None
    assert not hasattr(facts, "__dict__")
    with pytest.raises(FrozenInstanceError):
        facts.new_flow = object()


class FakeLogger:
    """Журнал-подделка: рабочие сообщения не проверяются, но порт обязан жить."""

    def info(self, message, /, **fields):
        pass

    def warning(self, message, /, **fields):
        pass

    def error(self, message, /, **fields):
        pass


class FakeSource:
    """Источник нужен рабочему только ради счётчиков."""

    def statistics(self):
        return CaptureStatistics()


class FakeDecoder:
    """Декодер по явной таблице: кадр → пакет либо ``None``."""

    def __init__(self, packet_factory):
        self._packet_factory = packet_factory

    def decode(self, frame):
        return self._packet_factory(frame)


class Sink:
    """Канал правил-оценщиков: собирает переданные батчи в список."""

    def __init__(self):
        self.batches = []

    def __call__(self, batch):
        self.batches.append(batch)


def make_frame(seq):
    return RawFrame(
        seq=seq,
        captured_at_us=BASE_US + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_session():
    return CaptureSession(
        id=SESSION,
        kind=CaptureKind.FILE,
        source_ref="sample.pcap",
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


def run_worker_with_sink(seqs, packet_factory):
    """Прогоняет рабочий с подключённым каналом: все кадры — до запуска (один батч)."""
    frames = create_frame_queue(64)
    commands = create_command_queue(64)
    reports = create_report_queue()
    sink = Sink()
    worker = ProcessingWorker(
        session_id=SESSION,
        session=make_session(),
        source=FakeSource(),
        decoder=FakeDecoder(packet_factory),
        frames=frames,
        commands=commands,
        reports=reports,
        snapshots=SnapshotSlot(make_snapshot()),
        config=PipelineConfig(read_timeout_ms=10, shutdown_timeout_ms=2000),
        logger=FakeLogger(),
        clock=lambda: CLOCK_US,
        detection_sink=sink,
    )
    for seq in seqs:
        frames.put(make_frame(seq), timeout=JOIN_TIMEOUT_S)
    frames.put(_CLOSE, timeout=JOIN_TIMEOUT_S)
    worker.start()
    assert worker.wait_done(JOIN_TIMEOUT_S)
    return sink.batches


SCENARIO = {
    0: {"flags": (FLAG_SYN,)},
    1: {"flags": (FLAG_SYN,), "sport": 40_001},
    2: {"reply": True, "flags": (FLAG_SYN_ACK,)},
    3: {"flags": (FLAG_SYN,), "sport": 40_002},
    4: {"reply": True, "flags": (FLAG_SYN_ACK,), "dport": 40_001},
    5: {"sport": 40_002},
    6: {"proto": TransportProtocol.UDP, "sport": 41_000, "dport": 53, "dns": "example.test"},
}
"""Сценарий батча: три SYN-потока, два SYN/ACK-перехода, чистый ACK и UDP:53 с DNS."""


def scenario_packet(frame):
    spec = dict(SCENARIO[frame.seq])
    is_reply = spec.pop("reply", False)
    if is_reply:
        spec.setdefault("src", "10.0.0.2")
        spec.setdefault("dst", "10.0.0.1")
        spec.setdefault("sport", 80)
        spec.setdefault("dport", 40_000)
    return make_packet(seq=frame.seq, ts=frame.captured_at_us, **spec)


def test_worker_batch_facts_preserve_packet_order():
    batches = run_worker_with_sink(range(7), scenario_packet)
    packets = [fact for batch in batches for fact in batch.packets]
    new_flows = [fact for batch in batches for fact in batch.new_flows]
    flow_updates = [fact for batch in batches for fact in batch.flow_updates]
    assert [fact.captured_at_us for fact in packets] == [BASE_US + seq for seq in range(7)]
    assert [fact.flow_id for fact in new_flows] == [
        "s-1-flow-1",
        "s-1-flow-2",
        "s-1-flow-3",
        "s-1-flow-4",
    ]
    assert [fact.first_is_syn for fact in new_flows] == [True, True, True, False]
    assert [fact.flow_id for fact in flow_updates] == ["s-1-flow-1", "s-1-flow-2"]
    assert all(fact.synack_seen for fact in flow_updates)


def test_worker_packet_fact_maps_packet_fields_one_to_one():
    batches = run_worker_with_sink(range(7), scenario_packet)
    packets = [fact for batch in batches for fact in batch.packets]
    dns_fact = packets[6]
    assert dns_fact.src_addr == "10.0.0.1"
    assert dns_fact.dst_addr == "10.0.0.2"
    assert dns_fact.dst_port == 53
    assert dns_fact.byte_count == 54
    assert dns_fact.dns_query_name == "example.test"
    assert packets[0].dns_query_name is None


def test_worker_never_dispatches_empty_batch():
    batches = run_worker_with_sink(range(3), lambda frame: None)
    assert batches == []


def test_worker_batches_always_carry_at_least_one_fact():
    batches = run_worker_with_sink(range(7), scenario_packet)
    assert batches
    for batch in batches:
        assert batch.packets or batch.new_flows or batch.flow_updates
