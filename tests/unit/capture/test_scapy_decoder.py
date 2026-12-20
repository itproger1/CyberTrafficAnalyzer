"""Юнит-тесты ``ScapyPacketDecoder`` (M9, план §5.6).

Кадры строятся Scapy-слоями прямо в тесте — эталон known by construction:
номера, адреса, флаги и длины задаются здесь же, а не считываются из фикстур.
"""

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import ARP, CookedLinux, Dot1Q, Ether, Loopback
from scapy.layers.ppp import PPP

from cybertraffic_analyzer.application.ports import PacketDecoderPort
from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, RawFrame
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

SESSION = "s-test"
TS = 1_700_000_000_000_000


def make_frame(data: bytes, link_layer: LinkLayer = LinkLayer.ETHERNET, seq: int = 0) -> RawFrame:
    return RawFrame(
        seq=seq,
        captured_at_us=TS + seq,
        link_layer=link_layer,
        payload=bytes(data),
        truncated=False,
    )


def decoder() -> ScapyPacketDecoder:
    return ScapyPacketDecoder(SESSION)


def eth(ip_layer, l4) -> bytes:
    return bytes(Ether() / ip_layer / l4)


# --- TCP -------------------------------------------------------------------


def test_tcp_syn_decodes_canonical_flags_and_sizes() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), TCP(sport=1234, dport=80, flags="S"))
    packet = decoder().decode(make_frame(data, seq=7))
    assert packet is not None
    assert packet.seq == 7
    assert packet.session_id == SESSION
    assert packet.captured_at_us == TS + 7
    assert packet.src_addr == "10.0.0.1"
    assert packet.dst_addr == "10.0.0.2"
    assert packet.protocol is TransportProtocol.TCP
    assert (packet.src_port, packet.dst_port) == (1234, 80)
    assert packet.flags == (FLAG_SYN,)
    assert packet.payload_bytes == 0
    assert packet.wire_bytes == len(data)
    assert packet.dns_query_name is None


def test_tcp_syn_ack_maps_to_single_syn_ack_flag() -> None:
    data = eth(IP(src="10.0.0.2", dst="10.0.0.1"), TCP(sport=80, dport=1234, flags="SA"))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.flags == (FLAG_SYN_ACK,)


def test_tcp_fin_and_rst_flags() -> None:
    fin = decoder().decode(
        make_frame(eth(IP(src="1.1.1.1", dst="2.2.2.2"), TCP(sport=1, dport=2, flags="FA")))
    )
    rst = decoder().decode(
        make_frame(eth(IP(src="1.1.1.1", dst="2.2.2.2"), TCP(sport=1, dport=2, flags="R")))
    )
    assert fin is not None and fin.flags == (FLAG_FIN,)
    assert rst is not None and rst.flags == (FLAG_RST,)


def test_tcp_pure_ack_has_no_canonical_flags() -> None:
    data = eth(IP(src="1.1.1.1", dst="2.2.2.2"), TCP(sport=1, dport=2, flags="A"))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.flags == ()


def test_tcp_payload_length_counted_after_header() -> None:
    data = eth(IP(src="1.1.1.1", dst="2.2.2.2"), TCP(sport=1, dport=2, flags="PA") / b"hello")
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.payload_bytes == 5
    assert packet.wire_bytes == len(data)


# --- UDP / DNS ---------------------------------------------------------------


def test_udp_decodes_ports_and_empty_flags() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), UDP(sport=5353, dport=4444) / (b"x" * 12))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert (packet.src_port, packet.dst_port) == (5353, 4444)
    assert packet.flags == ()
    assert packet.payload_bytes == 12


def test_dns_query_extracts_name_without_trailing_dot() -> None:
    dns = DNS(rd=1, qd=DNSQR(qname="example.com."))
    data = eth(IP(src="10.0.0.1", dst="8.8.8.8"), UDP(sport=5353, dport=53) / dns)
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert packet.dst_port == 53
    assert packet.dns_query_name == "example.com"


def test_dns_response_has_no_query_name() -> None:
    dns = DNS(qr=1, qd=DNSQR(qname="example.com"))
    data = eth(IP(src="8.8.8.8", dst="10.0.0.1"), UDP(sport=53, dport=53) / dns)
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.dns_query_name is None


def test_truncated_dns_still_yields_valid_udp_packet_without_name() -> None:
    dns = DNS(rd=1, qd=DNSQR(qname="example.com"))
    data = eth(IP(src="10.0.0.1", dst="8.8.8.8"), UDP(sport=5353, dport=53) / dns)
    packet = decoder().decode(make_frame(data[:46]))
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert packet.dst_port == 53
    assert packet.dns_query_name is None


def test_udp_port_53_without_dns_layer_has_no_name() -> None:
    data = eth(IP(src="10.0.0.1", dst="8.8.8.8"), UDP(sport=5353, dport=53) / b"garbage-payload")
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.dns_query_name is None


# --- ICMP / ICMPv6 -------------------------------------------------------------


def test_icmp_v4_has_no_ports() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), ICMP(type=8) / b"ping")
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.ICMP
    assert packet.src_port is None and packet.dst_port is None
    assert packet.payload_bytes == 4
    assert packet.flags == ()


def test_icmp_v6_echo_maps_to_icmp() -> None:
    data = bytes(
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / IPv6(src="fe80::1", dst="fe80::2")
        / ICMPv6EchoRequest()
    )
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.ICMP
    assert packet.src_addr == "fe80::1"
    assert packet.dst_addr == "fe80::2"
    assert packet.src_port is None and packet.dst_port is None


# --- IPv6 / VLAN ---------------------------------------------------------------


def test_ipv6_tcp_text_addresses() -> None:
    data = bytes(
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=9, dport=80)
    )
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.src_addr == "2001:db8::1"
    assert packet.dst_addr == "2001:db8::2"
    assert (packet.src_port, packet.dst_port) == (9, 80)


def test_vlan_tagged_frame_decodes_inner_ipv4() -> None:
    data = bytes(
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / Dot1Q(vlan=100)
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=1, dport=2)
    )
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.src_addr == "10.0.0.1"
    assert packet.wire_bytes == len(data)


# --- фрагменты (ADR-9.3) ---------------------------------------------------------


def test_ipv4_fragment_with_mf_flag_is_other_without_ports() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2", flags="MF"), TCP(sport=1, dport=2))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.OTHER
    assert packet.src_port is None and packet.dst_port is None
    assert packet.flags == ()


def test_ipv4_nonfirst_fragment_is_other() -> None:
    data = bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2", frag=100) / (b"tail" * 5))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.OTHER
    assert packet.src_port is None and packet.dst_port is None


def test_ipv6_fragment_header_is_other() -> None:
    data = bytes(
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / IPv6ExtHdrFragment()
        / (b"tail" * 4)
    )
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.protocol is TransportProtocol.OTHER
    assert packet.src_port is None and packet.dst_port is None


# --- link-layer разновидности ------------------------------------------------------


def test_linux_sll_frame_decodes() -> None:
    data = bytes(CookedLinux() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2))
    packet = decoder().decode(make_frame(data, link_layer=LinkLayer.LINUX_SLL))
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert (packet.src_port, packet.dst_port) == (1, 2)


def test_loopback_frame_decodes() -> None:
    data = bytes(Loopback() / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=1, dport=2))
    packet = decoder().decode(make_frame(data, link_layer=LinkLayer.LOOPBACK))
    assert packet is not None
    assert packet.src_addr == "127.0.0.1"
    assert packet.protocol is TransportProtocol.TCP


def test_raw_ip_v4_frame_decodes() -> None:
    data = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=7, dport=8))
    packet = decoder().decode(make_frame(data, link_layer=LinkLayer.RAW_IP))
    assert packet is not None
    assert (packet.src_port, packet.dst_port) == (7, 8)


def test_raw_ip_v6_frame_decodes() -> None:
    data = bytes(IPv6(src="::1", dst="::2") / UDP(sport=7, dport=8))
    packet = decoder().decode(make_frame(data, link_layer=LinkLayer.RAW_IP))
    assert packet is not None
    assert packet.src_addr == "::1"
    assert packet.protocol is TransportProtocol.UDP


def test_ppp_frame_decodes_inner_ip() -> None:
    data = bytes(PPP(proto=0x0021) / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
    packet = decoder().decode(make_frame(data, link_layer=LinkLayer.PPP))
    assert packet is not None
    assert packet.protocol is TransportProtocol.ICMP


# --- отказ значениям ----------------------------------------------------------------


def test_unknown_link_layer_returns_none() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), TCP(sport=1, dport=2))
    assert decoder().decode(make_frame(data, link_layer=LinkLayer.UNKNOWN)) is None


def test_non_ip_ether_frame_returns_none() -> None:
    data = bytes(Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2"))
    assert decoder().decode(make_frame(data)) is None


def test_zeroed_short_frame_returns_none() -> None:
    assert decoder().decode(make_frame(b"\x00" * 16)) is None


def test_oversized_garbage_returns_none_without_exception() -> None:
    assert decoder().decode(make_frame(b"\xff" * 4000)) is None


def test_raw_ip_with_unknown_version_returns_none() -> None:
    garbage = b"\x50\x00\x00\x00" + b"\x00" * 20
    assert decoder().decode(make_frame(garbage, LinkLayer.RAW_IP)) is None


# --- tcp_seq (M9, R4) -------------------------------------------------------------


def test_tcp_frame_propagates_sequence_number() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), TCP(sport=1, dport=2, flags="S", seq=0x11223344))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.tcp_seq == 0x11223344


def test_udp_frame_has_no_tcp_seq() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), UDP(sport=1, dport=2))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.tcp_seq is None


def test_icmp_frame_has_no_tcp_seq() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), ICMP(type=8))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.tcp_seq is None


def test_fragment_has_no_tcp_seq() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2", flags="MF"), TCP(sport=1, dport=2))
    packet = decoder().decode(make_frame(data))
    assert packet is not None
    assert packet.tcp_seq is None


# --- свойства декодера -----------------------------------------------------------------


def test_decoder_satisfies_port_protocol() -> None:
    assert isinstance(decoder(), PacketDecoderPort)


def test_empty_session_id_rejected() -> None:
    with pytest.raises(DomainError):
        ScapyPacketDecoder("")


def test_decode_is_deterministic_and_stateless() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), TCP(sport=1, dport=2, flags="S"))
    frame = make_frame(data)
    first = decoder().decode(frame)
    second = decoder().decode(frame)
    assert first is not None and first == second


def test_decode_does_not_mutate_frame() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), UDP(sport=1, dport=2) / b"payload")
    frame = make_frame(data)
    snapshot = (frame.seq, frame.captured_at_us, frame.link_layer, bytes(frame.payload))
    decoder().decode(frame)
    assert (frame.seq, frame.captured_at_us, frame.link_layer, bytes(frame.payload)) == snapshot


def test_truncated_frame_with_readable_headers_is_valid() -> None:
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), TCP(sport=1, dport=2, flags="S") / (b"x" * 50))
    # 14 (Ethernet) + 20 (IP) + 20 (TCP) = 54: заголовки читаются целиком,
    # нагрузка отрезана — кадр декодируется по факту (план §5.6).
    frame = RawFrame(
        seq=3,
        captured_at_us=TS + 3,
        link_layer=LinkLayer.ETHERNET,
        payload=data[:54],
        truncated=True,
    )
    packet = decoder().decode(frame)
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.flags == (FLAG_SYN,)
    assert packet.payload_bytes == 0
    assert packet.wire_bytes == 54
