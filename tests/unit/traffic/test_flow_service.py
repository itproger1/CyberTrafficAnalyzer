"""Тесты сервиса агрегации потоков — apply/aggregate/sweep/finalize и статистика."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError, FlowMismatchError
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
    DEFAULT_TCP_IDLE_MS,
    DEFAULT_UDP_IDLE_MS,
    aggregate_flows,
    apply_packet,
    build_flow_statistics,
    build_protocol_statistics,
    close_flow,
    finalize_flows,
    sweep_flows,
)

TCP_IDLE_US = DEFAULT_TCP_IDLE_MS * 1000
UDP_IDLE_US = DEFAULT_UDP_IDLE_MS * 1000


def make_packet(
    seq=0,
    ts=1_000_000,
    src="10.0.0.1",
    dst="10.0.0.2",
    proto=TransportProtocol.TCP,
    sport=40_000,
    dport=80,
    flags=(),
    wire=54,
    dns=None,
    session_id="s-1",
):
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


def make_icmp_packet(seq=0, ts=1_000_000, src="10.0.0.1", dst="10.0.0.2", wire=42):
    return make_packet(
        seq=seq,
        ts=ts,
        src=src,
        dst=dst,
        proto=TransportProtocol.ICMP,
        sport=None,
        dport=None,
        wire=wire,
    )


def make_udp_packet(seq=0, ts=1_000_000, dport=5353, dns=None, wire=60):
    return make_packet(
        seq=seq,
        ts=ts,
        proto=TransportProtocol.UDP,
        sport=40_000,
        dport=dport,
        dns=dns,
        wire=wire,
    )


def reply(**overrides):
    """Пакет в обратную сторону канонической пары 10.0.0.1:40000 ↔ 10.0.0.2:80."""
    params = {
        "src": "10.0.0.2",
        "dst": "10.0.0.1",
        "sport": 80,
        "dport": 40_000,
    }
    params.update(overrides)
    return make_packet(**params)


def first_flow(*packets):
    return aggregate_flows(packets)[0]


def test_apply_packet_syn_sets_initiator_and_counters():
    flow = first_flow(make_packet(flags=(FLAG_SYN,)))
    assert flow.packets_up == 1
    assert flow.syn_count == 1
    assert flow.initiator_by_syn
    assert flow.initiator_addr == "10.0.0.1"


def test_apply_packet_counts_reverse_direction_as_down():
    flow = first_flow(make_packet(flags=(FLAG_SYN,)))
    updated = apply_packet(flow, reply(wire=60))
    assert updated.packets_up == 1
    assert updated.packets_down == 1
    assert updated.bytes_up == 54
    assert updated.bytes_down == 60


def test_apply_packet_synack_does_not_change_initiator():
    flow = first_flow(make_packet(flags=(FLAG_SYN,)))
    updated = apply_packet(flow, reply(flags=(FLAG_SYN, FLAG_SYN_ACK)))
    assert updated.synack_seen
    assert updated.initiator_addr == "10.0.0.1"
    assert updated.syn_count == 1


def test_apply_packet_counts_syn_retransmission():
    flow = first_flow(make_packet(flags=(FLAG_SYN,)))
    updated = apply_packet(flow, make_packet(seq=1, ts=2_000_000, flags=(FLAG_SYN,)))
    assert updated.syn_count == 2


def test_apply_packet_fin_closes_only_after_both_sides():
    flow = first_flow(make_packet(flags=(FLAG_FIN,)))
    assert flow.state is FlowState.OPEN
    assert flow.fin_up
    closed = apply_packet(flow, reply(seq=1, ts=2_000_000, flags=(FLAG_FIN,)))
    assert closed.state is FlowState.CLOSED
    assert closed.fin_down


def test_apply_packet_fin_from_one_side_only_keeps_open():
    flow = first_flow(make_packet(flags=(FLAG_FIN,)))
    updated = apply_packet(flow, make_packet(seq=1, ts=2_000_000, flags=(FLAG_FIN,)))
    assert updated.state is FlowState.OPEN


def test_apply_packet_rst_closes_immediately():
    flow = first_flow(make_packet())
    closed = apply_packet(flow, reply(seq=1, ts=2_000_000, flags=(FLAG_RST,)))
    assert closed.state is FlowState.CLOSED
    assert closed.rst_seen


def test_apply_packet_tracks_dns_queries_and_time_bounds():
    flow = first_flow(make_udp_packet(dport=53, dns="example.com", ts=2_000_000))
    updated = apply_packet(
        flow,
        make_udp_packet(seq=1, ts=1_000_000, dport=53, dns="test.local"),
    )
    assert updated.dns_queries == 2

    assert updated.first_seen_us == 1_000_000
    assert updated.last_seen_us == 2_000_000


def test_apply_packet_rejects_foreign_session():
    flow = first_flow(make_packet())
    with pytest.raises(FlowMismatchError) as exc_info:
        apply_packet(flow, make_packet(seq=5, session_id="s-2"))
    assert exc_info.value.flow_id == flow.id
    assert exc_info.value.packet_seq == 5


def test_apply_packet_rejects_foreign_key():
    flow = first_flow(make_packet())
    with pytest.raises(FlowMismatchError):
        apply_packet(flow, reply(dport=8080))


def test_apply_packet_rejects_closed_flow():
    flow = close_flow(first_flow(make_packet()))
    with pytest.raises(DomainError):
        apply_packet(flow, reply())


def test_apply_packet_does_not_mutate_source_flow():
    flow = first_flow(make_packet(flags=(FLAG_SYN,)))
    apply_packet(flow, reply())
    assert flow.packets_down == 0


def test_close_flow_rejects_already_closed():
    flow = close_flow(first_flow(make_packet()))
    with pytest.raises(DomainError):
        close_flow(flow)


def test_aggregate_merges_both_directions_into_one_flow():
    flows = aggregate_flows((make_packet(flags=(FLAG_SYN,)), reply()))
    assert len(flows) == 1
    assert flows[0].packets_up == 1
    assert flows[0].packets_down == 1


def test_aggregate_ids_are_deterministic_in_appearance_order():
    flows = aggregate_flows(
        (
            make_packet(dport=80),
            make_packet(seq=1, dport=443),
            make_packet(seq=2, dport=80),
        ),
    )
    ids = tuple(flow.id for flow in flows)
    assert ids == ("s-1-flow-1", "s-1-flow-2")
    assert flows[0].packets_up == 2


def test_aggregate_tcp_timeout_closes_stale_and_opens_new_flow():
    stale_ts = 1_000_000 + TCP_IDLE_US + 1
    flows = aggregate_flows((make_packet(), make_packet(seq=1, ts=stale_ts)))
    assert len(flows) == 2
    assert flows[0].state is FlowState.CLOSED
    assert flows[1].state is FlowState.OPEN


def test_aggregate_tcp_exact_idle_window_keeps_single_flow():
    flows = aggregate_flows(
        (make_packet(), make_packet(seq=1, ts=1_000_000 + TCP_IDLE_US)),
    )
    assert len(flows) == 1


def test_aggregate_udp_timeout_uses_shorter_window():
    stale_ts = 1_000_000 + UDP_IDLE_US + 1
    flows = aggregate_flows((make_udp_packet(), make_udp_packet(seq=1, ts=stale_ts)))
    assert len(flows) == 2
    fresh = aggregate_flows((make_udp_packet(), make_udp_packet(seq=1, ts=1_000_000 + UDP_IDLE_US)))
    assert len(fresh) == 1


def test_aggregate_other_protocol_uses_shortest_window():
    flows = aggregate_flows(
        (make_icmp_packet(), make_icmp_packet(seq=1, ts=1_000_000 + 10_000_001)),
    )
    assert len(flows) == 2


def test_aggregate_port_reuse_after_rst_opens_new_flow():
    flows = aggregate_flows(
        (
            make_packet(flags=(FLAG_SYN,)),
            reply(seq=1, flags=(FLAG_RST,)),
            make_packet(seq=2, ts=2_000_000, flags=(FLAG_SYN,)),
        ),
    )
    assert len(flows) == 2
    assert flows[0].state is FlowState.CLOSED
    assert flows[1].state is FlowState.OPEN
    assert flows[0].key == flows[1].key


def test_aggregate_new_packet_after_fin_close_opens_new_flow():
    flows = aggregate_flows(
        (
            make_packet(flags=(FLAG_FIN,)),
            reply(seq=1, flags=(FLAG_FIN,)),
            make_packet(seq=2, ts=2_000_000),
        ),
    )
    assert len(flows) == 2
    assert flows[1].packets_up == 1


def test_aggregate_supports_ipv6_addresses():
    flows = aggregate_flows(
        (
            make_packet(src="2001:db8::1", dst="2001:db8::2"),
            reply(src="2001:db8::2", dst="2001:db8::1"),
        ),
    )
    assert len(flows) == 1
    assert flows[0].key.src_addr == "2001:db8::1"


def test_aggregate_rejects_foreign_session_packet():
    with pytest.raises(DomainError):
        aggregate_flows((make_packet(), make_packet(seq=1, session_id="s-2")))


@pytest.mark.parametrize("field", ["tcp_idle_ms", "udp_idle_ms", "other_idle_ms"])
@pytest.mark.parametrize("bad", [0, -5])
def test_aggregate_rejects_non_positive_idle(field, bad):
    with pytest.raises(DomainError):
        aggregate_flows((), **{field: bad})


def test_aggregate_empty_packets_yields_no_flows():
    assert aggregate_flows(()) == ()


def test_sweep_closes_expired_and_keeps_active():
    flows = aggregate_flows(
        (
            make_packet(dport=80, ts=1_000_000),
            make_packet(seq=1, dport=443, ts=5_000_000),
        ),
    )
    swept = sweep_flows(flows, 1_000_000 + TCP_IDLE_US + 1)
    assert swept[0].state is FlowState.CLOSED
    assert swept[1].state is FlowState.OPEN


def test_sweep_inside_idle_window_changes_nothing():
    flows = aggregate_flows((make_packet(ts=1_000_000),))
    swept = sweep_flows(flows, 1_000_000 + TCP_IDLE_US)
    assert swept == flows


def test_sweep_rejects_non_positive_now():
    with pytest.raises(DomainError):
        sweep_flows((), 0)


@pytest.mark.parametrize("field", ["tcp_idle_ms", "udp_idle_ms", "other_idle_ms"])
def test_sweep_rejects_non_positive_idle(field):
    with pytest.raises(DomainError):
        sweep_flows((), 1_000_000, **{field: 0})


def test_finalize_closes_every_open_flow_only_once():
    flows = aggregate_flows(
        (
            make_packet(dport=80),
            make_packet(seq=1, dport=443, flags=(FLAG_RST,)),
        ),
    )
    finalized = finalize_flows(flows)
    assert all(flow.state is FlowState.CLOSED for flow in finalized)
    assert len(finalized) == 2


def test_build_flow_statistics_maps_direction_bytes_to_senders():
    flows = aggregate_flows((make_packet(wire=100), reply(wire=50)))
    stats = build_flow_statistics(flows)
    assert stats.total_flows == 1
    assert stats.open_flows == 1
    assert stats.top_talkers == (("10.0.0.1", 100), ("10.0.0.2", 50))
    assert stats.median_flow_bytes == 150


def test_build_flow_statistics_median_lower_middle_for_even_count():
    flows = aggregate_flows(
        tuple(
            make_packet(seq=index, dport=80 + index, wire=wire)
            for index, wire in enumerate((700, 100, 500, 300), start=0)
        ),
    )
    stats = build_flow_statistics(flows)
    assert stats.median_flow_bytes == 300


def test_build_flow_statistics_truncates_top_talkers_and_ties_by_address():
    flows = aggregate_flows(
        (
            make_packet(dport=80, wire=100),
            make_packet(seq=1, dst="10.0.0.3", dport=80, wire=100),
        ),
    )
    stats = build_flow_statistics(flows, top_n=1)
    assert stats.top_talkers == (("10.0.0.1", 200),)
    full = build_flow_statistics(flows)
    assert full.top_talkers[1] == ("10.0.0.2", 0)
    assert full.top_talkers[2] == ("10.0.0.3", 0)


def test_build_flow_statistics_rejects_non_positive_top_n():
    with pytest.raises(DomainError):
        build_flow_statistics((), top_n=0)


def test_build_flow_statistics_on_empty_flows():
    stats = build_flow_statistics(())
    assert stats.total_flows == 0
    assert stats.top_talkers == ()
    assert stats.median_flow_bytes == 0


def test_build_protocol_statistics_orders_by_enum_declaration():
    packets = (
        make_packet(),
        make_udp_packet(seq=1, wire=60),
        make_icmp_packet(seq=2, wire=42),
    )
    stats = build_protocol_statistics("s-1", packets)
    protocols = tuple(total.protocol for total in stats.by_protocol)
    assert protocols == (
        TransportProtocol.TCP,
        TransportProtocol.UDP,
        TransportProtocol.ICMP,
    )
    assert stats.total_packets == 3
    assert stats.total_bytes == 54 + 60 + 42


def test_build_protocol_statistics_on_empty_packets():
    stats = build_protocol_statistics("s-1", ())
    assert stats.by_protocol == ()
    assert stats.total_packets == 0
    assert stats.total_bytes == 0


def test_build_protocol_statistics_rejects_foreign_packet():
    with pytest.raises(DomainError):
        build_protocol_statistics("s-1", (make_packet(session_id="s-2"),))


def test_build_protocol_statistics_rejects_empty_session():
    with pytest.raises(DomainError):
        build_protocol_statistics("", ())
