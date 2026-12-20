"""Тесты потоков контекста Traffic — канонический ключ, счётчики, статистика."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowKey,
    FlowState,
    FlowStatistics,
    FragmentFlow,
    NetworkFlow,
    ProtocolStatistics,
    ProtocolTotal,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    NetworkPacket,
    TransportProtocol,
)


def make_packet(**overrides):
    params = {
        "seq": 0,
        "session_id": "s-1",
        "captured_at_us": 1_000_000,
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "protocol": TransportProtocol.TCP,
        "src_port": 40_000,
        "dst_port": 80,
        "flags": (),
        "payload_bytes": 0,
        "wire_bytes": 54,
        "dns_query_name": None,
    }
    params.update(overrides)
    return NetworkPacket(**params)


def make_key(**overrides):
    params = {
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "protocol": TransportProtocol.TCP,
        "src_port": 80,
        "dst_port": 40_000,
    }
    params.update(overrides)
    return FlowKey(**params)


def make_flow(**overrides):
    params = {
        "id": "s-1-flow-1",
        "session_id": "s-1",
        "key": make_key(),
        "state": FlowState.OPEN,
        "first_seen_us": 1_000_000,
        "last_seen_us": 1_000_000,
        "packets_up": 0,
        "packets_down": 0,
        "bytes_up": 0,
        "bytes_down": 0,
        "syn_count": 0,
        "synack_seen": False,
        "dns_queries": 0,
        "initiator_addr": "10.0.0.1",
        "initiator_by_syn": False,
        "fin_up": False,
        "fin_down": False,
        "rst_seen": False,
    }
    params.update(overrides)
    return NetworkFlow(**params)


def make_fragment_flow(**overrides):
    params = {
        "session_id": "s-1",
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "protocol": TransportProtocol.UDP,
        "ip_id": 7,
        "packets": 2,
        "bytes_total": 300,
        "first_seen_us": 1_000_000,
        "last_seen_us": 1_000_000,
    }
    params.update(overrides)
    return FragmentFlow(**params)


def test_flow_key_from_packet_keeps_forward_order():
    key = FlowKey.from_packet(make_packet())
    assert key.src_addr == "10.0.0.1"
    assert key.dst_addr == "10.0.0.2"


def test_flow_key_from_packet_flips_reverse_packet():
    forward = FlowKey.from_packet(make_packet())
    reverse = FlowKey.from_packet(
        make_packet(src_addr="10.0.0.2", dst_addr="10.0.0.1", src_port=80, dst_port=40_000),
    )
    assert forward == reverse


def test_flow_key_from_packet_normalizes_portless_protocols():
    key = FlowKey.from_packet(
        make_packet(protocol=TransportProtocol.ICMP, src_port=None, dst_port=None),
    )
    assert key == FlowKey(
        src_addr="10.0.0.1",
        dst_addr="10.0.0.2",
        protocol=TransportProtocol.ICMP,
        src_port=0,
        dst_port=0,
    )


def test_flow_key_rejects_non_canonical_order():
    with pytest.raises(DomainError):
        make_key(src_addr="10.0.0.2", src_port=40_000, dst_addr="10.0.0.1", dst_port=80)


def test_flow_key_rejects_invalid_addresses():
    with pytest.raises(DomainError):
        make_key(src_addr="10.0.0")


@pytest.mark.parametrize("bad_port", [-1, 65_536])
def test_flow_key_rejects_ports_out_of_range(bad_port):
    with pytest.raises(DomainError):
        make_key(dst_port=bad_port)


def test_flow_key_requires_zero_ports_for_portless_protocols():
    with pytest.raises(DomainError):
        make_key(protocol=TransportProtocol.ICMP, src_port=1, dst_port=0)
    with pytest.raises(DomainError):
        make_key(protocol=TransportProtocol.OTHER, src_port=0, dst_port=1)


def test_flow_totals_sum_directions():
    flow = make_flow(packets_up=3, packets_down=2, bytes_up=100, bytes_down=50)
    assert flow.total_packets == 5
    assert flow.total_bytes == 150


@pytest.mark.parametrize("field", ["id", "session_id", "initiator_addr"])
def test_flow_rejects_empty_identifiers(field):
    with pytest.raises(DomainError):
        make_flow(**{field: ""})


def test_flow_rejects_non_positive_first_seen():
    with pytest.raises(DomainError):
        make_flow(first_seen_us=0)


def test_flow_rejects_last_seen_before_first():
    with pytest.raises(DomainError):
        make_flow(first_seen_us=2_000_000, last_seen_us=1_000_000)


@pytest.mark.parametrize(
    "field",
    ["packets_up", "packets_down", "bytes_up", "bytes_down", "syn_count", "dns_queries"],
)
def test_flow_rejects_negative_counters(field):
    with pytest.raises(DomainError):
        make_flow(**{field: -1})


def test_flow_rejects_dns_queries_on_tcp():
    with pytest.raises(DomainError):
        make_flow(dns_queries=1)


def test_flow_allows_dns_queries_on_udp():
    udp_key = make_key(protocol=TransportProtocol.UDP, src_port=53, dst_port=40_000)
    flow = make_flow(key=udp_key, dns_queries=2, initiator_addr="10.0.0.1")
    assert flow.dns_queries == 2


@pytest.mark.parametrize("field", ["session_id", "src_addr", "dst_addr"])
def test_fragment_flow_rejects_empty_or_invalid_strings(field):
    with pytest.raises(DomainError):
        make_fragment_flow(**{field: ""})


def test_fragment_flow_accepts_missing_ip_id():
    assert make_fragment_flow(ip_id=None).ip_id is None


def test_fragment_flow_rejects_negative_ip_id():
    with pytest.raises(DomainError):
        make_fragment_flow(ip_id=-1)


def test_fragment_flow_requires_at_least_one_packet():
    with pytest.raises(DomainError):
        make_fragment_flow(packets=0)


def test_fragment_flow_rejects_negative_bytes():
    with pytest.raises(DomainError):
        make_fragment_flow(bytes_total=-1)


def test_fragment_flow_rejects_non_positive_first_seen():
    with pytest.raises(DomainError):
        make_fragment_flow(first_seen_us=0)


def test_fragment_flow_rejects_last_before_first():
    with pytest.raises(DomainError):
        make_fragment_flow(first_seen_us=2_000_000, last_seen_us=1_000_000)


def test_statistics_accepts_sorted_unique_talkers():
    stats = FlowStatistics(
        total_flows=2,
        open_flows=1,
        top_talkers=(("10.0.0.1", 300), ("10.0.0.2", 100)),
        median_flow_bytes=150,
    )
    assert stats.open_flows == 1


def test_statistics_accepts_empty_flows():
    stats = FlowStatistics(total_flows=0, open_flows=0, top_talkers=(), median_flow_bytes=0)
    assert stats.total_flows == 0


def test_statistics_rejects_open_greater_than_total():
    with pytest.raises(DomainError):
        FlowStatistics(total_flows=1, open_flows=2, top_talkers=(), median_flow_bytes=0)


@pytest.mark.parametrize(
    ("field", "value"),
    [("total_flows", -1), ("open_flows", -1), ("median_flow_bytes", -1)],
)
def test_statistics_rejects_negative_counters(field, value):
    params = {
        "total_flows": 1,
        "open_flows": 1,
        "top_talkers": (),
        "median_flow_bytes": 0,
    }
    params[field] = value
    with pytest.raises(DomainError):
        FlowStatistics(**params)


def test_statistics_rejects_unsorted_talkers():
    with pytest.raises(DomainError):
        FlowStatistics(
            total_flows=1,
            open_flows=0,
            top_talkers=(("10.0.0.1", 100), ("10.0.0.2", 300)),
            median_flow_bytes=0,
        )


def test_statistics_rejects_duplicate_talker_addresses():
    with pytest.raises(DomainError):
        FlowStatistics(
            total_flows=1,
            open_flows=0,
            top_talkers=(("10.0.0.1", 100), ("10.0.0.1", 50)),
            median_flow_bytes=0,
        )


def test_statistics_rejects_negative_talker_bytes():
    with pytest.raises(DomainError):
        FlowStatistics(
            total_flows=1,
            open_flows=0,
            top_talkers=(("10.0.0.1", -5),),
            median_flow_bytes=0,
        )


@pytest.mark.parametrize(("field", "value"), [("packets", -1), ("bytes", -1)])
def test_protocol_total_rejects_negative_values(field, value):
    params = {"protocol": TransportProtocol.TCP, "packets": 0, "bytes": 0}
    params[field] = value
    with pytest.raises(DomainError):
        ProtocolTotal(**params)


def test_protocol_statistics_accepts_matching_totals():
    stats = ProtocolStatistics(
        session_id="s-1",
        by_protocol=(ProtocolTotal(protocol=TransportProtocol.TCP, packets=2, bytes=100),),
        total_packets=2,
        total_bytes=100,
    )
    assert stats.total_bytes == 100


def test_protocol_statistics_rejects_empty_session():
    with pytest.raises(DomainError):
        ProtocolStatistics(session_id="", by_protocol=(), total_packets=0, total_bytes=0)


def test_protocol_statistics_rejects_duplicate_protocols():
    totals = (
        ProtocolTotal(protocol=TransportProtocol.TCP, packets=1, bytes=50),
        ProtocolTotal(protocol=TransportProtocol.TCP, packets=1, bytes=50),
    )
    with pytest.raises(DomainError):
        ProtocolStatistics(
            session_id="s-1",
            by_protocol=totals,
            total_packets=2,
            total_bytes=100,
        )


@pytest.mark.parametrize(("field", "value"), [("total_packets", 3), ("total_bytes", 60)])
def test_protocol_statistics_rejects_mismatched_totals(field, value):
    totals = (ProtocolTotal(protocol=TransportProtocol.TCP, packets=1, bytes=50),)
    params = {"total_packets": 1, "total_bytes": 50}
    params[field] = value
    with pytest.raises(DomainError):
        ProtocolStatistics(session_id="s-1", by_protocol=totals, **params)
