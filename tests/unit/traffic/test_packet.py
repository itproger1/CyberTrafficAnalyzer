"""Тесты нормализованного пакета контекста Traffic."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    MAX_PORT,
    MAX_TCP_SEQ,
    NetworkPacket,
    TransportProtocol,
    is_ip_text,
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
        "flags": ("syn",),
        "payload_bytes": 0,
        "wire_bytes": 54,
        "dns_query_name": None,
    }
    params.update(overrides)
    return NetworkPacket(**params)


def make_udp_packet(**overrides):
    params = {
        "protocol": TransportProtocol.UDP,
        "src_port": 40_000,
        "dst_port": 53,
        "flags": (),
    }
    params.update(overrides)
    return make_packet(**params)


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0", "255.255.255.255", "192.168.0.10", "::", "::1", "fe80::1", "2001:db8::192.168.0.1"],
)
def test_is_ip_text_accepts_valid_addresses(value):
    assert is_ip_text(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "1.2.3",
        "1.2.3.4.5",
        "256.0.0.1",
        "01.2.3.4",
        "gg::1",
        ":::1",
        "fe80::1::2",
        "2001:1.2.3.4::80",
        "::1.2.3",
    ],
)
def test_is_ip_text_rejects_invalid_addresses(value):
    assert not is_ip_text(value)


def test_packet_accepts_tcp_with_ports():
    assert make_packet().protocol is TransportProtocol.TCP


def test_packet_accepts_icmp_without_ports():
    packet = make_packet(protocol=TransportProtocol.ICMP, src_port=None, dst_port=None, flags=())
    assert packet.src_port is None


def test_packet_accepts_udp_dns_query_name():
    assert make_udp_packet(dns_query_name="example.com").dns_query_name == "example.com"


def test_packet_rejects_negative_seq():
    with pytest.raises(DomainError):
        make_packet(seq=-1)


def test_packet_rejects_empty_session():
    with pytest.raises(DomainError):
        make_packet(session_id="")


def test_packet_rejects_non_positive_timestamp():
    with pytest.raises(DomainError):
        make_packet(captured_at_us=0)


@pytest.mark.parametrize("field", ["src_addr", "dst_addr"])
def test_packet_rejects_invalid_addresses(field):
    with pytest.raises(DomainError):
        make_packet(**{field: "10.0.0"})


@pytest.mark.parametrize(
    ("protocol", "ports"),
    [(TransportProtocol.TCP, (None, 80)), (TransportProtocol.UDP, (40_000, None))],
)
def test_packet_requires_ports_for_tcp_udp(protocol, ports):
    with pytest.raises(DomainError):
        make_packet(protocol=protocol, src_port=ports[0], dst_port=ports[1])


@pytest.mark.parametrize("protocol", [TransportProtocol.ICMP, TransportProtocol.OTHER])
def test_packet_forbids_ports_for_portless_protocols(protocol):
    with pytest.raises(DomainError):
        make_packet(protocol=protocol, src_port=0, dst_port=None)


@pytest.mark.parametrize("field", ["src_port", "dst_port"])
@pytest.mark.parametrize("bad_port", [-1, MAX_PORT + 1])
def test_packet_rejects_ports_out_of_range(field, bad_port):
    with pytest.raises(DomainError):
        make_packet(**{field: bad_port})


def test_packet_rejects_negative_payload():
    with pytest.raises(DomainError):
        make_packet(payload_bytes=-1)


def test_packet_rejects_wire_smaller_than_payload():
    with pytest.raises(DomainError):
        make_packet(payload_bytes=100, wire_bytes=99)


def test_packet_rejects_empty_dns_name():
    with pytest.raises(DomainError):
        make_udp_packet(dns_query_name="")


@pytest.mark.parametrize(
    "params",
    [
        {"protocol": TransportProtocol.TCP, "dst_port": 53},
        {"protocol": TransportProtocol.UDP, "dst_port": 80},
    ],
)
def test_packet_allows_dns_name_only_for_udp_on_dns_port(params):
    with pytest.raises(DomainError):
        make_udp_packet(dns_query_name="example.com", **params)


# --- tcp_seq (M9, R4) ----------------------------------------------------------


def test_packet_tcp_seq_defaults_to_none():
    assert make_packet().tcp_seq is None


def test_packet_accepts_tcp_seq_for_tcp():
    assert make_packet(tcp_seq=12345).tcp_seq == 12345


@pytest.mark.parametrize("value", [0, MAX_TCP_SEQ])
def test_packet_accepts_tcp_seq_boundaries(value):
    assert make_packet(tcp_seq=value).tcp_seq == value


@pytest.mark.parametrize("value", [-1, MAX_TCP_SEQ + 1])
def test_packet_rejects_tcp_seq_out_of_range(value):
    with pytest.raises(DomainError):
        make_packet(tcp_seq=value)


@pytest.mark.parametrize(
    "params",
    [
        {"protocol": TransportProtocol.ICMP, "src_port": None, "dst_port": None, "flags": ()},
        {"protocol": TransportProtocol.OTHER, "src_port": None, "dst_port": None, "flags": ()},
    ],
)
def test_packet_rejects_tcp_seq_for_portless_protocols(params):
    with pytest.raises(DomainError):
        make_packet(tcp_seq=1, **params)


def test_packet_rejects_tcp_seq_for_udp():
    with pytest.raises(DomainError):
        make_udp_packet(tcp_seq=1)
