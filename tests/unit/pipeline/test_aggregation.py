"""Тесты инкрементальной агрегации потоков конвейером (план §6.3).

Тесты однопоточны: ``FlowAggregatorState`` по контракту обслуживает ровно один
поток, поэтому проверяется порядок переходов и учёт, а не планирование ОС.
Отдельный тест сверяет результат агрегатора с доменным ``aggregate_flows`` —
идентичность обязательна, иначе повторный импорт того же файла дал бы другие
идентификаторы потоков (CONTRACT §13.11).
"""

import pytest

from cybertraffic_analyzer.application.pipeline.aggregation import FlowAggregatorState
from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowState
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    NetworkPacket,
    TransportProtocol,
)
from cybertraffic_analyzer.domain.traffic.services.flow_service import (
    DEFAULT_OTHER_IDLE_MS,
    DEFAULT_TCP_IDLE_MS,
    DEFAULT_UDP_IDLE_MS,
    aggregate_flows,
    finalize_flows,
)

BASE_US = 1_000_000
"""Метка первого пакета; все смещения считаются от неё."""

TCP_IDLE_US = DEFAULT_TCP_IDLE_MS * 1000
"""Таймаут TCP в микросекундах — единица измерения packet-time."""

UDP_IDLE_US = DEFAULT_UDP_IDLE_MS * 1000
"""Таймаут UDP в микросекундах."""

OTHER_IDLE_US = DEFAULT_OTHER_IDLE_MS * 1000
"""Таймаут прочих протоколов в микросекундах."""

SESSION = "s-1"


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
    session_id=SESSION,
):
    """Возвращает корректный пакет канонической пары ``10.0.0.1:40000`` ↔ ``10.0.0.2:80``."""
    return NetworkPacket(
        seq=seq,
        session_id=session_id,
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


def make_udp(**overrides):
    """Возвращает UDP-пакет той же пары адресов."""
    params = {"proto": TransportProtocol.UDP, "sport": 40_000, "dport": 5353}
    params.update(overrides)
    return make_packet(**params)


def make_other(**overrides):
    """Возвращает пакет «прочего» протокола без портов (аналог хвоста фрагмента)."""
    params = {"proto": TransportProtocol.OTHER, "sport": None, "dport": None, "wire": 42}
    params.update(overrides)
    return make_packet(**params)


def make_icmp(**overrides):
    """Возвращает ICMP-пакет без портов."""
    params = {"proto": TransportProtocol.ICMP, "sport": None, "dport": None, "wire": 42}
    params.update(overrides)
    return make_packet(**params)


def make_state(**kwargs):
    """Возвращает пустое состояние агрегатора сессии ``s-1``."""
    return FlowAggregatorState(SESSION, **kwargs)


def only_flow(state):
    """Возвращает единственный поток сессии после финализации."""
    assert state.flows_open == 1
    assert state.pending_closed == 0
    state.finalize()
    taken = state.take_all_closed()
    assert len(taken) == 1
    return taken[0]


def test_aggregator_rejects_empty_session_id():
    with pytest.raises(ValueError, match="не может быть пустым"):
        FlowAggregatorState("")


@pytest.mark.parametrize("name", ["tcp_idle_ms", "udp_idle_ms", "other_idle_ms"])
@pytest.mark.parametrize("value", [0, -1])
def test_aggregator_rejects_non_positive_idle(name, value):
    with pytest.raises(DomainError, match=name):
        make_state(**{name: value})


def test_fresh_aggregator_has_zero_counters():
    state = make_state()
    assert state.session_id == SESSION
    assert (state.flows_open, state.flows_closed, state.flows_total) == (0, 0, 0)
    assert state.pending_closed == 0
    assert state.last_packet_us == 0


def test_apply_opens_flow_and_remembers_packet_time():
    state = make_state()
    state.apply(make_packet(flags=(FLAG_SYN,)))
    assert (state.flows_open, state.flows_total, state.flows_closed) == (1, 1, 0)
    assert state.pending_closed == 0
    assert state.last_packet_us == BASE_US


def test_apply_keeps_single_flow_for_repeated_key():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    assert state.flows_total == 1
    flow = only_flow(state)
    assert flow.packets_up == 1
    assert flow.packets_down == 1
    assert flow.syn_count == 1
    assert flow.synack_seen


def test_apply_counts_directions_against_canonical_source():
    state = make_state()
    state.apply(make_packet(seq=0, wire=100))
    state.apply(reply(seq=1, ts=BASE_US + 10, wire=200))
    flow = only_flow(state)
    assert (flow.packets_up, flow.packets_down) == (1, 1)
    assert (flow.bytes_up, flow.bytes_down) == (100, 200)
    assert flow.total_bytes == 300


def test_apply_rejects_packet_of_foreign_session():
    state = make_state()
    with pytest.raises(DomainError, match="сессии"):
        state.apply(make_packet(session_id="s-2"))
    assert state.flows_total == 0


def test_apply_keeps_last_packet_us_at_maximum():
    state = make_state()
    state.apply(make_packet(seq=0, ts=BASE_US + 500))
    state.apply(make_packet(seq=1, ts=BASE_US))
    assert state.last_packet_us == BASE_US + 500


def test_late_synack_does_not_replace_initiator():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)))
    flow = only_flow(state)
    assert flow.initiator_by_syn
    assert flow.initiator_addr == "10.0.0.1"


def test_syn_from_reverse_side_adopts_reverse_as_initiator():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN_ACK,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN,)))
    flow = only_flow(state)
    assert flow.initiator_by_syn
    assert flow.initiator_addr == "10.0.0.2"


def test_touch_exactly_at_idle_keeps_flow_open():
    state = make_state()
    state.apply(make_packet(seq=0))
    state.apply(make_packet(seq=1, ts=BASE_US + TCP_IDLE_US))
    assert state.flows_total == 1
    assert state.flows_closed == 0


def test_touch_after_idle_closes_old_flow_and_opens_new():
    state = make_state()
    state.apply(make_packet(seq=0))
    state.apply(make_packet(seq=1, ts=BASE_US + TCP_IDLE_US + 1))
    assert state.flows_total == 2
    assert state.flows_open == 1
    assert state.pending_closed == 1
    (closed,) = state.take_closed(1)
    assert closed.id == f"{SESSION}-flow-1"
    assert closed.state is FlowState.CLOSED
    assert closed.last_seen_us == BASE_US


def test_udp_flow_expires_on_udp_timeout_only():
    state = make_state()
    state.apply(make_udp(seq=0))
    assert state.sweep(BASE_US + UDP_IDLE_US) == 0
    assert state.sweep(BASE_US + UDP_IDLE_US + 1) == 1
    assert state.flows_open == 0


def test_other_flow_expires_on_other_timeout():
    state = make_state()
    state.apply(make_other(seq=0))
    assert state.sweep(BASE_US + OTHER_IDLE_US) == 0
    assert state.sweep(BASE_US + OTHER_IDLE_US + 1) == 1


def test_custom_idle_timeouts_drive_both_apply_and_sweep():
    state = make_state(tcp_idle_ms=1_000)
    state.apply(make_packet(seq=0))
    assert state.sweep(BASE_US + 1_000_000) == 0
    state.apply(make_packet(seq=1, ts=BASE_US + 1_000_001))
    assert state.flows_total == 2


def test_rst_closes_flow_immediately():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(reply(seq=1, ts=BASE_US + 10, flags=(FLAG_RST,)))
    assert (state.flows_open, state.flows_closed, state.pending_closed) == (0, 1, 1)
    (closed,) = state.take_all_closed()
    assert closed.rst_seen
    assert closed.state is FlowState.CLOSED


def test_single_fin_leaves_flow_open():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_FIN,)))
    assert state.flows_open == 1
    assert state.flows_closed == 0


def test_fin_from_both_sides_closes_flow():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_SYN,)))
    state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_FIN,)))
    state.apply(reply(seq=2, ts=BASE_US + 20, flags=(FLAG_FIN,)))
    assert (state.flows_open, state.pending_closed) == (0, 1)
    (closed,) = state.take_all_closed()
    assert closed.fin_up and closed.fin_down


def test_packet_after_closed_key_opens_new_flow():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_RST,)))
    state.apply(make_packet(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN,)))
    assert state.flows_total == 2
    assert state.flows_open == 1
    assert state.flows_closed == 1


def test_portless_packets_of_both_directions_share_one_pseudo_flow():
    state = make_state()
    state.apply(make_icmp(seq=0))
    state.apply(make_icmp(seq=1, ts=BASE_US + 10, src="10.0.0.2", dst="10.0.0.1"))
    assert state.flows_total == 1
    flow = only_flow(state)
    assert (flow.key.src_port, flow.key.dst_port) == (0, 0)


def test_sweep_closes_only_expired_flows_and_returns_count():
    state = make_state()
    udp_ts = BASE_US + 10
    state.apply(make_packet(seq=0))
    state.apply(make_udp(seq=1, ts=udp_ts))
    assert state.flows_open == 2
    assert state.sweep(BASE_US + OTHER_IDLE_US) == 0
    assert state.sweep(udp_ts + UDP_IDLE_US) == 0
    assert state.sweep(udp_ts + UDP_IDLE_US + 1) == 1
    assert state.flows_open == 1
    assert state.sweep(BASE_US + TCP_IDLE_US + 1) == 1
    assert (state.flows_open, state.flows_closed) == (0, 2)


def test_sweep_on_empty_state_returns_zero_without_reading_clock():
    state = make_state()
    assert state.sweep(0) == 0


def test_sweep_rejects_non_positive_moment_for_open_flows():
    state = make_state()
    state.apply(make_packet(seq=0))
    with pytest.raises(DomainError, match="положительным"):
        state.sweep(0)
    assert state.flows_open == 1


def test_sweep_keeps_closed_flows_in_close_order():
    state = make_state()
    udp_ts = BASE_US + 10
    state.apply(make_other(seq=0))
    state.apply(make_udp(seq=1, ts=udp_ts))
    assert state.sweep(udp_ts + UDP_IDLE_US + 1) == 2
    ids = [flow.id for flow in state.take_all_closed()]
    assert ids == [f"{SESSION}-flow-1", f"{SESSION}-flow-2"]


def test_finalize_closes_every_remaining_flow():
    state = make_state()
    state.apply(make_packet(seq=0))
    state.apply(make_udp(seq=1, ts=BASE_US + 10))
    state.finalize()
    assert state.flows_open == 0
    assert state.flows_closed == 2
    assert state.pending_closed == 2
    assert all(flow.state is FlowState.CLOSED for flow in state.take_all_closed())


def test_finalize_is_idempotent_and_empty_finalize_is_noop():
    empty = make_state()
    empty.finalize()
    assert (empty.flows_total, empty.pending_closed) == (0, 0)

    state = make_state()
    state.apply(make_packet(seq=0))
    state.finalize()
    state.finalize()
    assert state.flows_closed == 1
    assert len(state.take_all_closed()) == 1


@pytest.mark.parametrize("batch", [0, -1])
def test_take_closed_rejects_non_positive_batch_size(batch):
    state = make_state()
    state.apply(make_packet(seq=0))
    state.finalize()
    with pytest.raises(ValueError, match="не меньше 1"):
        state.take_closed(batch)
    assert state.pending_closed == 1


def test_take_closed_hands_partial_batches_and_frees_buffer():
    state = make_state()
    for index in range(3):
        state.apply(make_udp(seq=index, ts=BASE_US + index, dport=5_300 + index))
    state.finalize()
    assert state.pending_closed == 3
    first = state.take_closed(2)
    assert [flow.id for flow in first] == [f"{SESSION}-flow-1", f"{SESSION}-flow-2"]
    assert state.pending_closed == 1
    second = state.take_closed(2)
    assert [flow.id for flow in second] == [f"{SESSION}-flow-3"]
    assert state.pending_closed == 0
    assert state.take_closed(1) == ()


def test_take_all_closed_empties_the_buffer_once():
    state = make_state()
    state.apply(make_packet(seq=0))
    state.finalize()
    assert len(state.take_all_closed()) == 1
    assert state.take_all_closed() == ()
    assert state.pending_closed == 0


def test_taken_flows_do_not_change_aggregator_counters():
    state = make_state()
    state.apply(make_packet(seq=0))
    state.finalize()
    taken = state.take_all_closed()
    assert taken[0].state is FlowState.CLOSED
    assert (state.flows_total, state.flows_closed, state.flows_open) == (1, 1, 0)


def test_pending_flows_wait_until_taken_and_are_not_double_counted():
    state = make_state()
    state.apply(make_packet(seq=0, flags=(FLAG_RST,)))
    assert state.pending_closed == 1
    assert state.flows_closed == 1
    state.take_closed(1)
    assert state.pending_closed == 0
    assert state.flows_closed == 1


def test_incremental_result_matches_domain_aggregation_on_same_packets():
    packets = (
        make_packet(seq=0, flags=(FLAG_SYN,)),
        reply(seq=1, ts=BASE_US + 10, flags=(FLAG_SYN_ACK,)),
        make_packet(seq=2, ts=BASE_US + 20, flags=(FLAG_FIN,)),
        reply(seq=3, ts=BASE_US + 30, flags=(FLAG_FIN,)),
        make_packet(seq=4, ts=BASE_US + 40, flags=(FLAG_SYN,)),
        make_udp(seq=5, ts=BASE_US + 50),
        make_icmp(seq=6, ts=BASE_US + 60),
        make_packet(seq=7, ts=BASE_US + TCP_IDLE_US + 100, flags=(FLAG_RST,)),
    )
    state = make_state()
    for packet in packets:
        state.apply(packet)
    state.finalize()

    incremental = sorted(state.take_all_closed(), key=lambda flow: flow.id)
    reference = sorted(finalize_flows(aggregate_flows(packets)), key=lambda flow: flow.id)
    assert incremental == reference
    assert [flow.id for flow in incremental] == [
        f"{SESSION}-flow-{number}" for number in range(1, 6)
    ]
