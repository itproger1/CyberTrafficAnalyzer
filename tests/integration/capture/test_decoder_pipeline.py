"""Интеграционные тесты «файл → источник → декодер → NetworkPacket» (M9, шаг 5).

Настоящие файлы PCAP/PCAPNG собираются побайтово во временных каталогах pytest,
кадры — слоями Scapy с явными MAC (эталон known by construction). Конвейер
обрабатывается целиком: ``PcapFileSource`` → ``ScapyPacketDecoder`` →
``NetworkPacket``. Общие фикстуры запрещены (conftest), хелперы автономны.
"""

import ast
import struct
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import CookedLinux, Dot1Q, Ether
from scapy.layers.ppp import PPP

import cybertraffic_analyzer
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, SourceKind
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

SESSION = "s-integration"
BASE_SEC = 1_700_000_000
BASE_US = BASE_SEC * 1_000_000
MAC_A = "aa:bb:cc:dd:ee:ff"
MAC_B = "11:22:33:44:55:66"
# Диапазон 1000–1999 реестра LINKTYPE зарезервирован под частные/экспериментальные
# коды, поэтому 1001 гарантированно не назначен ни одному каналу — честный
# «неизвестный» LINKTYPE. (228/229 — настоящие LINKTYPE_IPV4/LINKTYPE_IPV6.)
LINKTYPE_UNASSIGNED = 1001

PCAP_US_LE = b"\xd4\xc3\xb2\xa1"


# --- побайтовыеconstruction-хелперы PCAP/PCAPNG (автономная копия, conftest запрещён) ---


def pcap_global(network: int = 1) -> bytes:
    return PCAP_US_LE + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, network)


def pcap_record(sec: int, frac: int, payload: bytes, orig_len: int | None = None) -> bytes:
    captured = len(payload)
    original = captured if orig_len is None else orig_len
    return struct.pack("<IIII", sec, frac, captured, original) + payload


def pcap_file(frames: list[bytes], network: int = 1) -> bytes:
    """PCAP с микросекундами: i-й кадр — метка BASE_US + 1000·i."""
    records = b"".join(pcap_record(BASE_SEC, 1000 * i, data) for i, data in enumerate(frames))
    return pcap_global(network) + records


def ng_opt(code: int, value: bytes, endian: str = "<") -> bytes:
    return struct.pack(endian + "HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def ng_block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    total = 8 + len(body) + 4
    return struct.pack(endian + "II", block_type, total) + body + struct.pack(endian + "I", total)


def ng_shb(endian: str = "<") -> bytes:
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    body = bom + struct.pack(endian + "HH", 1, 0) + struct.pack(endian + "q", -1)
    return ng_block(0x0A0D0D0A, body, endian)


def ng_idb(linktype: int, tsresol: int | None = None, endian: str = "<") -> bytes:
    opts = b""
    if tsresol is not None:
        opts += ng_opt(9, bytes([tsresol]), endian)
    opts += ng_opt(0, b"", endian)
    body = struct.pack(endian + "HHI", linktype, 0, 0) + opts
    return ng_block(1, body, endian)


def ng_epb(iface: int, ticks: int, payload: bytes, endian: str = "<") -> bytes:
    packet = payload + b"\x00" * (-len(payload) % 4)
    opts = ng_opt(0, b"", endian)
    body = (
        struct.pack(
            endian + "IIIII",
            iface,
            ticks >> 32,
            ticks & 0xFFFFFFFF,
            len(payload),
            len(payload),
        )
        + packet
        + opts
    )
    return ng_block(6, body, endian)


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# --- построители кадров (эталон задаётся здесь, Scapy с явными MAC) -----------------


def eth(ip_layer, l4) -> bytes:
    return bytes(Ether(src=MAC_A, dst=MAC_B) / ip_layer / l4)


def tcp_v4(
    sport: int = 1234,
    dport: int = 80,
    flags: str = "S",
    seq: int = 1000,
    body: bytes = b"",
) -> bytes:
    """Готовый Ethernet+IPv4+TCP кадр (явные MAC) длиной 54 байта без тела."""
    return bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq)
        / body
    )


def tcp_session_frames() -> list[bytes]:
    """Эталонные 10 кадров TCP-сессии FIX-01 (таблица потоков M7.1 §5.2)."""
    a, b = ("10.0.0.1", "10.0.0.2"), ("10.0.0.2", "10.0.0.1")
    return [
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="S", seq=1000)),
        eth(IP(src=b[0], dst=b[1]), TCP(sport=80, dport=1234, flags="SA", seq=5000)),
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="A", seq=1001)),
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="PA", seq=1001) / b"GET /"),
        eth(IP(src=b[0], dst=b[1]), TCP(sport=80, dport=1234, flags="A", seq=5001)),
        eth(IP(src=b[0], dst=b[1]), TCP(sport=80, dport=1234, flags="FA", seq=5001) / b"200 OK"),
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="A", seq=1006)),
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="FA", seq=1006)),
        eth(IP(src=b[0], dst=b[1]), TCP(sport=80, dport=1234, flags="A", seq=5007)),
        eth(IP(src=a[0], dst=a[1]), TCP(sport=1234, dport=80, flags="R", seq=1007)),
    ]


# --- прогон конвейера ---------------------------------------------------------------


def run_pipeline(path: Path) -> tuple:
    """Полный прогон: открыть, прочитать все батчи, декодировать каждый кадр, закрыть."""
    source = PcapFileSource(path)
    meta = source.open()
    frames = []
    while True:
        batch = source.read_batch(100, 5.0)
        frames.extend(batch.frames)
        if batch.eof:
            break
    decoder = ScapyPacketDecoder(SESSION)
    packets = [decoder.decode(frame) for frame in frames]
    stats = source.statistics()
    source.close()
    return meta, frames, packets, stats


def project(packet) -> tuple | None:
    """Полная проекция всех полей NetworkPacket для побайтового сравнения прогонов."""
    if packet is None:
        return None
    return (
        packet.seq,
        packet.session_id,
        packet.captured_at_us,
        packet.src_addr,
        packet.dst_addr,
        packet.protocol,
        packet.src_port,
        packet.dst_port,
        packet.flags,
        packet.payload_bytes,
        packet.wire_bytes,
        packet.dns_query_name,
        packet.tcp_seq,
    )


# --- §1.1–1.2: Ethernet IPv4 + TCP / UDP ------------------------------------------------


def test_ethernet_ipv4_tcp_end_to_end(tmp_path):
    data = tcp_v4()
    meta, frames, packets, stats = run_pipeline(write(tmp_path, "tcp.pcap", pcap_file([data])))
    assert meta.kind is SourceKind.FILE
    assert meta.link_layer is LinkLayer.ETHERNET
    assert stats.frames_received == 1
    frame = frames[0]
    assert (frame.seq, frame.link_layer, frame.truncated) == (0, LinkLayer.ETHERNET, False)
    assert frame.captured_at_us == BASE_US
    packet = packets[0]
    assert packet is not None
    assert packet.session_id == SESSION
    assert packet.captured_at_us == BASE_US
    assert packet.src_addr == "10.0.0.1" and packet.dst_addr == "10.0.0.2"
    assert packet.protocol is TransportProtocol.TCP
    assert (packet.src_port, packet.dst_port) == (1234, 80)
    assert packet.flags == (FLAG_SYN,)
    assert packet.tcp_seq == 1000
    assert packet.payload_bytes == 0
    assert packet.wire_bytes == len(data)


def test_ethernet_ipv4_udp_end_to_end(tmp_path):
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), UDP(sport=5353, dport=4444) / (b"x" * 12))
    _, _, packets, _ = run_pipeline(write(tmp_path, "udp.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert (packet.src_port, packet.dst_port) == (5353, 4444)
    assert packet.flags == ()
    assert packet.tcp_seq is None
    assert packet.payload_bytes == 12
    assert packet.wire_bytes == len(data)


# --- §1.3–1.4: ICMP и DNS -----------------------------------------------------------------


def test_icmp_ports_are_none_not_zero(tmp_path):
    data = eth(IP(src="10.0.0.1", dst="10.0.0.2"), ICMP(type=8) / b"ping")
    _, _, packets, _ = run_pipeline(write(tmp_path, "icmp.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.ICMP
    assert packet.src_port is None and packet.dst_port is None
    assert packet.tcp_seq is None
    assert packet.payload_bytes == 4


def test_dns_query_name_end_to_end(tmp_path):
    dns = DNS(rd=1, qd=DNSQR(qname="example.com."))
    data = eth(IP(src="10.0.0.1", dst="8.8.8.8"), UDP(sport=5353, dport=53) / dns)
    _, _, packets, _ = run_pipeline(write(tmp_path, "dns.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert packet.dst_port == 53
    assert packet.dns_query_name == "example.com"


# --- §1.5–1.7: IPv6 и VLAN -------------------------------------------------------------------


def test_ipv6_tcp_end_to_end(tmp_path):
    data = bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=9, dport=80, flags="S", seq=42)
    )
    _, _, packets, _ = run_pipeline(write(tmp_path, "v6.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.src_addr == "2001:db8::1" and packet.dst_addr == "2001:db8::2"
    assert (packet.src_port, packet.dst_port) == (9, 80)
    assert packet.tcp_seq == 42


def test_ipv6_udp_end_to_end(tmp_path):
    data = bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / UDP(sport=4000, dport=4001)
        / (b"x" * 8)
    )
    _, _, packets, _ = run_pipeline(write(tmp_path, "v6u.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert (packet.src_port, packet.dst_port) == (4000, 4001)


def test_vlan_802q_end_to_end(tmp_path):
    data = bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / Dot1Q(vlan=100)
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=1, dport=2)
    )
    _, frames, packets, _ = run_pipeline(write(tmp_path, "vlan.pcap", pcap_file([data])))
    assert frames[0].link_layer is LinkLayer.ETHERNET
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.src_addr == "10.0.0.1"
    assert packet.wire_bytes == len(data)


# --- §1.8–1.10: PPP / Linux SLL / RAW_IP -------------------------------------------------------


def test_ppp_end_to_end(tmp_path):
    data = bytes(PPP(proto=0x0021) / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
    meta, frames, packets, _ = run_pipeline(
        write(tmp_path, "ppp.pcap", pcap_file([data], network=9))
    )
    assert meta.link_layer is LinkLayer.PPP
    assert frames[0].link_layer is LinkLayer.PPP
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.ICMP


def test_linux_sll_end_to_end(tmp_path):
    data = bytes(CookedLinux() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2))
    meta, frames, packets, _ = run_pipeline(
        write(tmp_path, "sll.pcap", pcap_file([data], network=113))
    )
    assert meta.link_layer is LinkLayer.LINUX_SLL
    assert frames[0].link_layer is LinkLayer.LINUX_SLL
    packet = packets[0]
    assert packet is not None
    assert (packet.src_port, packet.dst_port) == (1, 2)


def test_raw_ip_end_to_end(tmp_path):
    data = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=7, dport=8))
    meta, frames, packets, _ = run_pipeline(
        write(tmp_path, "raw.pcap", pcap_file([data], network=101))
    )
    assert meta.link_layer is LinkLayer.RAW_IP
    assert frames[0].link_layer is LinkLayer.RAW_IP
    packet = packets[0]
    assert packet is not None
    assert (packet.src_port, packet.dst_port) == (7, 8)


# --- §1.11–1.12: фрагменты — None, а не порт 0 ---------------------------------------------------


def test_ipv4_fragments_ports_none_not_zero(tmp_path):
    mf = eth(IP(src="10.0.0.1", dst="10.0.0.2", flags="MF"), TCP(sport=1, dport=2))
    tail = bytes(
        Ether(src=MAC_A, dst=MAC_B) / IP(src="10.0.0.1", dst="10.0.0.2", frag=100) / (b"tail" * 5)
    )
    _, _, packets, _ = run_pipeline(write(tmp_path, "frag.pcap", pcap_file([mf, tail])))
    for packet in packets:
        assert packet is not None
        assert packet.protocol is TransportProtocol.OTHER
        assert packet.src_port is None and packet.dst_port is None
        assert packet.flags == ()
        assert packet.tcp_seq is None


def test_ipv6_fragment_ports_none_not_zero(tmp_path):
    data = bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / IPv6ExtHdrFragment()
        / (b"tail" * 4)
    )
    _, _, packets, _ = run_pipeline(write(tmp_path, "v6frag.pcap", pcap_file([data])))
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.OTHER
    assert packet.src_port is None and packet.dst_port is None


# --- §1.13–1.14: неизвестный LINKTYPE и битые кадры ------------------------------------


def test_unknown_linktype_frames_rejected(tmp_path):
    data = bytes(tcp_v4())
    meta, frames, packets, _ = run_pipeline(
        write(tmp_path, "unknown.pcap", pcap_file([data], network=LINKTYPE_UNASSIGNED))
    )
    assert meta.link_layer is LinkLayer.UNKNOWN
    assert frames[0].link_layer is LinkLayer.UNKNOWN
    assert packets == [None]


def test_linktype_ipv4_raw_frames_decode(tmp_path):
    """LINKTYPE 228 (голый IPv4) — доменный RAW_IP, кадры декодируются целиком."""
    data = bytes(
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S", seq=1000)
    )
    meta, frames, packets, stats = run_pipeline(
        write(tmp_path, "raw4.pcap", pcap_file([data], network=228))
    )
    assert meta.link_layer is LinkLayer.RAW_IP
    assert frames[0].link_layer is LinkLayer.RAW_IP
    assert stats.frames_received == 1
    packet = packets[0]
    assert packet is not None
    assert packet.src_addr == "10.0.0.1" and packet.dst_addr == "10.0.0.2"
    assert packet.protocol is TransportProtocol.TCP
    assert (packet.src_port, packet.dst_port) == (1234, 80)
    assert packet.flags == (FLAG_SYN,)


def test_linktype_ipv6_raw_frames_decode(tmp_path):
    """LINKTYPE 229 (голый IPv6) — тот же RAW_IP: версия берётся из первого полубайта."""
    data = bytes(
        IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=4321, dport=443, flags="SA", seq=7)
    )
    meta, frames, packets, stats = run_pipeline(
        write(tmp_path, "raw6.pcap", pcap_file([data], network=229))
    )
    assert meta.link_layer is LinkLayer.RAW_IP
    assert frames[0].link_layer is LinkLayer.RAW_IP
    assert stats.frames_received == 1
    packet = packets[0]
    assert packet is not None
    assert packet.src_addr == "2001:db8::1" and packet.dst_addr == "2001:db8::2"
    assert packet.protocol is TransportProtocol.TCP
    assert (packet.src_port, packet.dst_port) == (4321, 443)
    assert packet.flags == (FLAG_SYN_ACK,)


def test_corrupt_frames_decode_to_none(tmp_path):
    good = tcp_v4()
    garbage = [b"\xde\xad\xbe\xef" * 10, b"\x00" * 40]
    _, frames, packets, stats = run_pipeline(
        write(tmp_path, "corrupt.pcap", pcap_file([good, *garbage]))
    )
    assert stats.frames_received == 3
    assert len(frames) == 3
    assert packets[0] is not None
    assert packets[1] is None and packets[2] is None
    assert sum(p is not None for p in packets) + sum(p is None for p in packets) == len(frames)


# --- §1.15–1.16: усечённые кадры ---------------------------------------------


def test_truncated_frame_with_intact_headers_decodes(tmp_path):
    full = tcp_v4(body=b"x" * 50)
    headers_len = 14 + 20 + 20
    record = pcap_record(BASE_SEC, 0, full[:headers_len], orig_len=len(full))
    _, frames, packets, _ = run_pipeline(write(tmp_path, "trunc.pcap", pcap_global() + record))
    frame = frames[0]
    assert frame.truncated
    packet = packets[0]
    assert packet is not None
    assert packet.protocol is TransportProtocol.TCP
    assert packet.flags == (FLAG_SYN,)
    assert packet.payload_bytes == 0
    assert packet.wire_bytes == headers_len
    assert packet.wire_bytes < len(full)


def test_truncated_frame_with_incomplete_headers_is_none(tmp_path):
    full = tcp_v4(body=b"x" * 50)
    record = pcap_record(BASE_SEC, 0, full[:30], orig_len=len(full))
    _, frames, packets, _ = run_pipeline(write(tmp_path, "badtrunc.pcap", pcap_global() + record))
    assert frames[0].truncated
    assert packets == [None]


# --- §1.17–1.18: пустой PCAP и PCAPNG с несколькими интерфейсами --------------


def test_empty_pcap_yields_no_frames_and_no_packets(tmp_path):
    meta, frames, packets, stats = run_pipeline(write(tmp_path, "empty.pcap", pcap_global()))
    assert meta.link_layer is LinkLayer.ETHERNET
    assert frames == [] and packets == []
    assert stats.frames_received == 0


def test_pcapng_multi_interface_mixed_resolutions(tmp_path):
    eth_frame = tcp_v4()
    raw_frame = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=7, dport=8))
    ms_ticks = BASE_SEC * 1000 + 500
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_idb(101, tsresol=3)
        + ng_epb(0, BASE_US + 500, eth_frame)
        + ng_epb(1, ms_ticks, raw_frame)
    )
    meta, frames, packets, _ = run_pipeline(write(tmp_path, "multi.pcapng", data))
    assert meta.link_layer is LinkLayer.ETHERNET
    assert [f.link_layer for f in frames] == [LinkLayer.ETHERNET, LinkLayer.RAW_IP]
    assert [f.captured_at_us for f in frames] == [BASE_US + 500, BASE_US + 500_000]
    assert [p is not None for p in packets] == [True, True]
    assert (packets[0].src_port, packets[0].dst_port) == (1234, 80)
    assert (packets[1].src_port, packets[1].dst_port) == (7, 8)


# --- аналоги FIX-01 / FIX-02 / FIX-11 (план §8.1) ----------------------------


def test_fix01_ten_tcp_frames_all_decode_to_reference_table(tmp_path):
    frames_bytes = tcp_session_frames()
    _, _, packets, stats = run_pipeline(write(tmp_path, "fix01.pcap", pcap_file(frames_bytes)))
    assert stats.frames_received == 10
    assert all(p is not None for p in packets)
    reference = [
        ("10.0.0.1", "10.0.0.2", 1234, 80, (FLAG_SYN,)),
        ("10.0.0.2", "10.0.0.1", 80, 1234, (FLAG_SYN_ACK,)),
        ("10.0.0.1", "10.0.0.2", 1234, 80, ()),
        ("10.0.0.1", "10.0.0.2", 1234, 80, ()),
        ("10.0.0.2", "10.0.0.1", 80, 1234, ()),
        ("10.0.0.2", "10.0.0.1", 80, 1234, (FLAG_FIN,)),
        ("10.0.0.1", "10.0.0.2", 1234, 80, ()),
        ("10.0.0.1", "10.0.0.2", 1234, 80, (FLAG_FIN,)),
        ("10.0.0.2", "10.0.0.1", 80, 1234, ()),
        ("10.0.0.1", "10.0.0.2", 1234, 80, (FLAG_RST,)),
    ]
    table = [
        (p.src_addr, p.dst_addr, p.src_port, p.dst_port, p.flags) for p in packets if p is not None
    ]
    assert table == reference
    assert [p.seq for p in packets] == list(range(10))


def test_fix02_pcapng_result_identical_to_pcap(tmp_path):
    frames_bytes = tcp_session_frames()
    pcap_path = write(tmp_path, "fix02.pcap", pcap_file(frames_bytes))
    ng = ng_shb() + ng_idb(1)
    ng += b"".join(ng_epb(0, BASE_US + 1000 * i, data) for i, data in enumerate(frames_bytes))
    ng_path = write(tmp_path, "fix02.pcapng", ng)
    _, _, pcap_packets, _ = run_pipeline(pcap_path)
    _, _, ng_packets, _ = run_pipeline(ng_path)
    assert [project(p) for p in ng_packets] == [project(p) for p in pcap_packets]


def test_fix11_mixed_file_splits_into_packets_and_none(tmp_path):
    good = tcp_v4()
    v6 = bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / UDP(sport=1, dport=2)
    )
    frag = eth(IP(src="10.0.0.1", dst="10.0.0.2", flags="MF"), TCP(sport=1, dport=2))
    truncated = pcap_record(BASE_SEC, 0, good[:54], orig_len=len(good))
    garbage = b"\x11" * 32
    data = (
        pcap_global()
        + pcap_record(BASE_SEC, 0, good)
        + pcap_record(BASE_SEC, 1000, v6)
        + pcap_record(BASE_SEC, 2000, frag)
        + truncated
        + pcap_record(BASE_SEC, 3000, garbage)
    )
    _, frames, packets, stats = run_pipeline(write(tmp_path, "fix11.pcap", data))
    assert stats.frames_received == 5
    assert len(packets) == len(frames)
    decoded = [p for p in packets if p is not None]
    rejected = [p for p in packets if p is None]
    assert len(decoded) == 4 and len(rejected) == 1
    assert all(p.session_id == SESSION for p in decoded)
    assert [p.seq for p in decoded] == [0, 1, 2, 3]


# --- детерминизм двойного прогона (план §8.5) --------------------------------


def test_double_run_is_identical(tmp_path):
    data = pcap_file([tcp_v4(), b"\xde\xad\xbe\xef" * 10, tcp_v4(flags="A")])
    path = write(tmp_path, "double.pcap", data)
    first = run_pipeline(path)
    second = run_pipeline(path)
    assert [project(p) for p in first[2]] == [project(p) for p in second[2]]
    assert [f.payload for f in first[1]] == [f.payload for f in second[1]]


# --- ошибка декодирования считается вызывающей стороной (§4) ------------------


def test_decode_errors_counted_by_caller_not_source(tmp_path):
    _, _, packets, stats = run_pipeline(
        write(tmp_path, "counts.pcap", pcap_file([b"\xde\xad\xbe\xef" * 10, b"\x00" * 40]))
    )
    assert packets == [None, None]
    assert stats.decode_errors == 0
    caller_counted = sum(1 for p in packets if p is None)
    assert caller_counted == 2


# --- изоляция Scapy только в infrastructure/capture (план §8.5) ---------------


def test_scapy_imports_confined_to_infrastructure_capture():
    root = Path(cybertraffic_analyzer.__file__).parent
    offenders: list[str] = []
    users: list[str] = []
    for module in sorted(root.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = [node.module]
            else:
                continue
            for name in names:
                if name.split(".")[0] == "scapy":
                    rel = module.relative_to(root)
                    users.append(str(rel))
                    if rel.parts[:2] != ("infrastructure", "capture"):
                        offenders.append(str(rel))
    assert users, "ни один модуль не импортирует Scapy — проверка изоляции теряет смысл"
    assert offenders == []
