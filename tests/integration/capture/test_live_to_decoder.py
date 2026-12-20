"""Сквозная цепочка Live-источник → RawFrame → ScapyPacketDecoder → NetworkPacket.

Шаг 8 §2 финального аудита M9: Windows и Linux live-адаптеры соединяются с
декодером на фиктивных сокетах — реальные интерфейсы и Npcap/libpcap не
требуются. Проверяются нумерация ``seq``, конверсия метки времени в микросекунды,
``wire_bytes`` по фактическому кадру, ``tcp_seq`` только у TCP и DNS-имя
запроса; битый кадр — ``None`` без исключения (счёт ведёт вызывающий).
"""

import sys
from collections import deque

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import CookedLinux, Ether

from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_SYN,
    FLAG_SYN_ACK,
    NetworkPacket,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.capture import live_source_linux as lsl
from cybertraffic_analyzer.infrastructure.capture import live_source_windows as lsw
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

MAC_A = "aa:bb:cc:dd:ee:ff"
MAC_B = "11:22:33:44:55:66"
SESSION = "s-live-chain"
TS_A = 1_700_000_000.5
TS_B = 1_700_000_001.25
TS_A_US = 1_700_000_000_500_000
TS_B_US = 1_700_000_001_250_000


class FakeEndpoint:
    """Кольцо захвата scapy по скрипту: ``(метка, байты)`` либо ``(None, None)``."""

    def __init__(self, packets=(), datalink: int = 1) -> None:
        self.pcap = object()
        self._queue = deque(packets)
        self._datalink = datalink

    def next(self):
        if not self._queue:
            return None, None
        return self._queue.popleft()

    def datalink(self) -> int:
        return self._datalink


class FakeSocket:
    """Захват-сокет scapy: всегда готов, кадр читается из скрипта."""

    def __init__(self, packets=(), datalink: int = 1) -> None:
        self.pcap_fd = FakeEndpoint(packets=packets, datalink=datalink)
        self.closed = False

    def select(self, sockets, remain=None):
        return list(sockets)

    def close(self) -> None:
        self.closed = True


def as_linux(monkeypatch) -> None:
    """Точечно объявляет платформу Linux — тесты идут на машине разработки."""
    monkeypatch.setattr(sys, "platform", "linux")


def make_windows_source(monkeypatch, packets, datalink: int = 1):
    """Windows-источник с подменённым захват-сокетом и статистикой драйвера."""
    socket = FakeSocket(packets=packets, datalink=datalink)
    monkeypatch.setattr(lsw, "_open_live_socket", lambda used: socket)
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: False)
    monkeypatch.setattr(lsw, "_read_driver_drops", lambda handle: 0)
    return lsw.WindowsLiveSource("eth0"), socket


def make_linux_source(monkeypatch, packets, datalink: int = 1):
    """Linux-источник с подменёнными платформой, сокетом и статистикой драйвера."""
    as_linux(monkeypatch)
    socket = FakeSocket(packets=packets, datalink=datalink)
    monkeypatch.setattr(lsl, "_open_live_socket", lambda used: socket)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: False)
    monkeypatch.setattr(lsl, "_read_driver_drops", lambda handle: 0)
    return lsl.LinuxLiveSource("eth0"), socket


def ethernet_tcp(seq: int, flags: str, sport: int = 1234, dport: int = 80) -> bytes:
    """TCP-кадр поверх Ethernet с явными MAC — детерминированные байты."""
    return bytes(
        Ether(src=MAC_A, dst=MAC_B)
        / IP(src="10.0.0.1", dst="93.184.216.34")
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq)
    )


def sll_dns(qname: str = "example.com.") -> bytes:
    """SLL-кадр с DNS-запросом на порт 53 (LINKTYPE_LINUX_SLL)."""
    return bytes(
        CookedLinux()
        / IP(src="10.0.0.1", dst="8.8.8.8")
        / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname))
    )


def drain(source) -> list:
    """Вычитывает все кадры источника одним пакетом и закрывает его."""
    try:
        return list(source.read_batch(10, 0.05).frames)
    finally:
        source.close()


# ---------------------------------------------------------------------------
# Windows Live → RawFrame → декодер → NetworkPacket
# ---------------------------------------------------------------------------


def test_windows_live_ethernet_tcp_decodes_end_to_end(monkeypatch):
    source, _ = make_windows_source(monkeypatch, [(TS_A, ethernet_tcp(1000, "S"))], datalink=1)
    metadata = source.open()
    assert metadata.link_layer is LinkLayer.ETHERNET
    (frame,) = drain(source)

    packet = ScapyPacketDecoder(SESSION).decode(frame)

    assert isinstance(packet, NetworkPacket)
    assert packet.seq == 0
    assert packet.session_id == SESSION
    assert packet.captured_at_us == TS_A_US
    assert packet.src_addr == "10.0.0.1"
    assert packet.dst_addr == "93.184.216.34"
    assert packet.protocol is TransportProtocol.TCP
    assert (packet.src_port, packet.dst_port) == (1234, 80)
    assert packet.flags == (FLAG_SYN,)
    assert packet.tcp_seq == 1000
    assert packet.wire_bytes == len(frame.payload)
    assert packet.payload_bytes == 0


def test_windows_live_two_frames_keep_seq_and_time_order(monkeypatch):
    source, _ = make_windows_source(
        monkeypatch,
        [(TS_A, ethernet_tcp(1000, "S")), (TS_B, ethernet_tcp(5000, "SA", 80, 1234))],
        datalink=1,
    )
    source.open()
    frames = drain(source)
    decoder = ScapyPacketDecoder(SESSION)

    packets = [decoder.decode(frame) for frame in frames]

    assert [p.seq for p in packets] == [0, 1]
    assert [p.captured_at_us for p in packets] == [TS_A_US, TS_B_US]
    assert packets[1].flags == (FLAG_SYN_ACK,)
    assert packets[1].tcp_seq == 5000


def test_windows_live_sll_dns_decodes_query_name(monkeypatch):
    source, _ = make_windows_source(monkeypatch, [(TS_A, sll_dns())], datalink=113)
    metadata = source.open()
    assert metadata.link_layer is LinkLayer.LINUX_SLL
    (frame,) = drain(source)
    assert frame.link_layer is LinkLayer.LINUX_SLL

    packet = ScapyPacketDecoder(SESSION).decode(frame)

    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert (packet.src_port, packet.dst_port) == (5353, 53)
    assert packet.dns_query_name == "example.com"
    assert packet.tcp_seq is None


def test_windows_live_undecodable_frame_returns_none_without_error(monkeypatch):
    garbage = b"\xde\xad\xbe\xef" * 8
    source, _ = make_windows_source(monkeypatch, [(TS_A, garbage)], datalink=1)
    source.open()
    frames = drain(source)

    decoded = [ScapyPacketDecoder(SESSION).decode(frame) for frame in frames]

    assert decoded == [None]


# ---------------------------------------------------------------------------
# Linux Live → RawFrame → декодер → NetworkPacket
# ---------------------------------------------------------------------------


def test_linux_live_ethernet_tcp_decodes_end_to_end(monkeypatch):
    source, _ = make_linux_source(monkeypatch, [(TS_A, ethernet_tcp(1000, "S"))], datalink=1)
    metadata = source.open()
    assert metadata.link_layer is LinkLayer.ETHERNET
    (frame,) = drain(source)

    packet = ScapyPacketDecoder(SESSION).decode(frame)

    assert packet is not None
    assert packet.session_id == SESSION
    assert packet.captured_at_us == TS_A_US
    assert packet.protocol is TransportProtocol.TCP
    assert packet.tcp_seq == 1000
    assert packet.wire_bytes == len(frame.payload)


def test_linux_live_sll_dns_decodes_query_name(monkeypatch):
    source, _ = make_linux_source(monkeypatch, [(TS_A, sll_dns())], datalink=113)
    source.open()
    (frame,) = drain(source)

    packet = ScapyPacketDecoder(SESSION).decode(frame)

    assert packet is not None
    assert packet.protocol is TransportProtocol.UDP
    assert packet.dns_query_name == "example.com"


def test_linux_live_unknown_datalink_decodes_to_none(monkeypatch):
    source, _ = make_linux_source(monkeypatch, [(TS_A, ethernet_tcp(1, "S"))], datalink=276)
    metadata = source.open()
    assert metadata.link_layer is LinkLayer.UNKNOWN
    (frame,) = drain(source)

    assert ScapyPacketDecoder(SESSION).decode(frame) is None


# ---------------------------------------------------------------------------
# Статистика источника согласована с числом декодированных кадров
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("factory", "datalink"),
    [(make_windows_source, 1), (make_linux_source, 113)],
)
def test_source_statistics_match_decoded_chain(monkeypatch, factory, datalink):
    payload = ethernet_tcp(1000, "S") if datalink == 1 else sll_dns()
    source, _ = factory(monkeypatch, [(TS_A, payload), (TS_B, payload)], datalink=datalink)
    source.open()
    frames = drain(source)
    decoded = [ScapyPacketDecoder(SESSION).decode(frame) for frame in frames]

    stats = source.statistics()
    assert stats.frames_received == len(frames) == 2
    assert all(item is not None for item in decoded)
    assert stats.frames_dropped_driver == 0
    assert stats.frames_dropped_queue == 0
