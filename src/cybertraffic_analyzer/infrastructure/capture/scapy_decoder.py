"""Декодер пакетов на базе Scapy — адаптер ``PacketDecoderPort`` (CONTRACT §12).

Импорт ``scapy`` разрешён только здесь и в live-адаптерах ``capture`` —
граница зафиксирована CONTRACT §11 и защищается исполняемым аудитом
``.qwen/tmp/check_arch.py``. Сигнатура ``decode(frame)`` заморожена контрактом,
а ``NetworkPacket`` требует ``session_id`` — декодер получает его аргументом
конструктора (один экземпляр на сессию, ADR-9.1).

Битый или нераспознанный кадр — «рабочий отказ значением»: ``None`` без
исключения (M7.1 §5.5). Фрагменты IPv4/IPv6 не несут портов →
``TransportProtocol.OTHER`` с портами ``None`` (ADR-9.3); нераспознанный
link-layer (``LinkLayer.UNKNOWN``) не декодируется (ADR-9.4).
"""

import struct
from typing import Any, Final

from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.l2 import CookedLinux, Ether, Loopback
from scapy.layers.ppp import PPP

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, RawFrame
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    DNS_PORT,
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    NetworkPacket,
    TransportProtocol,
)

_IP_PROTO_ICMP: Final[int] = 1
_IPV6_NEXT_HEADER_ICMP: Final[int] = 58
_IPV4_VERSION: Final[int] = 4
_IPV6_VERSION: Final[int] = 6
_IPV4_FLAG_MORE_FRAGMENTS: Final[int] = 0x0001
_TCP_FLAG_FIN: Final[int] = 0x01
_TCP_FLAG_SYN: Final[int] = 0x02
_TCP_FLAG_RST: Final[int] = 0x04
_TCP_FLAG_ACK: Final[int] = 0x10
_DNS_QUERY: Final[int] = 0
_ICMPV6_CLASS_PREFIX: Final[str] = "ICMPv6"


def _build_raw_ip(data: bytes) -> Any:
    """Разбирает кадр без канальной обёртки по версии IP из первого полубайта."""
    version = data[0] >> 4
    if version == _IPV4_VERSION:
        return IP(data)
    if version == _IPV6_VERSION:
        return IPv6(data)
    return None


_BUILDERS: Final[dict[LinkLayer, Any]] = {
    LinkLayer.ETHERNET: Ether,
    LinkLayer.LINUX_SLL: CookedLinux,
    LinkLayer.LOOPBACK: Loopback,
    LinkLayer.RAW_IP: _build_raw_ip,
    LinkLayer.PPP: PPP,
}


def _is_fragment(ip_layer: Any) -> bool:
    """Проверяет, что IP-слой — фрагмент (ADR-9.3: портов у фрагмента нет)."""
    if ip_layer.haslayer(IPv6ExtHdrFragment):
        return True
    if not isinstance(ip_layer, IP):
        return False
    return bool(int(ip_layer.frag)) or bool(int(ip_layer.flags) & _IPV4_FLAG_MORE_FRAGMENTS)


def _tcp_flags(tcp: Any) -> tuple[str, ...]:
    """Канонизирует флаги TCP в закрытый доменный набор (константы ``packet.py``)."""
    value = int(tcp.flags)
    flags: list[str] = []
    if value & _TCP_FLAG_SYN:
        flags.append(FLAG_SYN_ACK if value & _TCP_FLAG_ACK else FLAG_SYN)
    if value & _TCP_FLAG_FIN:
        flags.append(FLAG_FIN)
    if value & _TCP_FLAG_RST:
        flags.append(FLAG_RST)
    return tuple(flags)


def _next_header_is_icmp(ip_layer: Any) -> bool:
    """Проверяет, что следующий заголовок IPv4/IPv6 — ICMP своего семейства."""
    if isinstance(ip_layer, IP):
        return int(ip_layer.proto) == _IP_PROTO_ICMP
    return int(ip_layer.nh) == _IPV6_NEXT_HEADER_ICMP


def _icmp_payload_bytes(ip_layer: Any) -> int:
    """Считает данные ICMPv6 после заголовка сообщения (классы ``ICMPv6*``)."""
    inner: Any = ip_layer.payload
    if type(inner).__name__.startswith(_ICMPV6_CLASS_PREFIX):
        return len(bytes(inner.payload))
    return 0


def _dns_name(packet: Any, dst_port: int | None) -> str | None:
    """Достаёт имя запроса из DNS-пакета; обрезанный ответ — ``None``.

    Имя возвращается только для запроса (``qr == 0``) на порт 53; хвостовая
    точка канонического имени отбрасывается. Разбор не кэшируется — декодер
    stateless (§5.6).
    """
    if dst_port != DNS_PORT:
        return None
    dns: Any = packet.getlayer(DNS)
    if dns is None or int(dns.qr) != _DNS_QUERY:
        return None
    question: Any = dns.qd
    raw_name = getattr(question, "qname", None)
    if raw_name is None:
        return None
    # Scapy 2.6 возвращает qname байтами — str() дал бы литерал "b'...'".
    name = raw_name.decode("utf-8", "replace") if isinstance(raw_name, bytes) else str(raw_name)
    if name.endswith("."):
        name = name[:-1]
    return name or None


class ScapyPacketDecoder:
    """Декодер ``RawFrame → NetworkPacket`` на слоях Scapy.

    Stateless: единственное состояние — ``session_id``, переданный в конструкторе
    (ADR-9.1). Повторный вызов для одного и того же кадра возвращает равный
    результат; входной кадр не мутируется.

    Attributes:
        session_id: идентификатор сессии захвата, проставляемый в каждый пакет.
    """

    def __init__(self, session_id: str) -> None:
        """Создаёт декодер для одной сессии захвата.

        Args:
            session_id: непустой идентификатор сессии.

        Raises:
            DomainError: ``session_id`` пуст.
        """
        if not session_id:
            raise DomainError("Идентификатор сессии декодера не может быть пустым")
        self.session_id = session_id

    def decode(self, frame: RawFrame) -> NetworkPacket | None:
        """Декодирует кадр в нормализованный пакет.

        Args:
            frame: сырой кадр с известным ``link_layer``.

        Returns:
            ``NetworkPacket`` либо ``None`` для UNKNOWN-link, мусора и кадров,
            из которых не читается IP-заголовок (обрезанный кадр декодируется
            по факту: читаются заголовки — пакет валиден).
        """
        packet = self._build(frame)
        if packet is None:
            return None
        ip_layer: Any = packet.getlayer(IP)
        if ip_layer is None:
            ip_layer = packet.getlayer(IPv6)
        if ip_layer is None:
            return None
        protocol, src_port, dst_port, flags, payload_bytes, tcp_seq = self._transport(
            packet, ip_layer
        )
        return NetworkPacket(
            seq=frame.seq,
            session_id=self.session_id,
            captured_at_us=frame.captured_at_us,
            src_addr=str(ip_layer.src),
            dst_addr=str(ip_layer.dst),
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            flags=flags,
            payload_bytes=payload_bytes,
            wire_bytes=len(frame.payload),
            dns_query_name=_dns_name(packet, dst_port),
            tcp_seq=tcp_seq,
        )

    @staticmethod
    def _build(frame: RawFrame) -> Any:
        """Разбирает байты кадра Scapy-слоем канального уровня.

        Returns:
            Разобраный Scapy-пакет либо ``None`` для UNKNOWN-link и кадров,
            которые Scapy не смог разобрать.
        """
        builder = _BUILDERS.get(frame.link_layer)
        if builder is None:
            return None
        try:
            return builder(frame.payload)
        except (Scapy_Exception, ValueError, TypeError, IndexError, KeyError, struct.error):
            return None

    @staticmethod
    def _transport(
        packet: Any, ip_layer: Any
    ) -> tuple[
        TransportProtocol,
        int | None,
        int | None,
        tuple[str, ...],
        int,
        int | None,
    ]:
        """Определяет транспорт: протокол, порты, флаги, длину нагрузки и TCP-нумерацию.

        Номер последовательности TCP возвращается только для TCP; для остальных
        протоколов — ``None`` (M9, R4).
        """
        if _is_fragment(ip_layer):
            return TransportProtocol.OTHER, None, None, (), len(bytes(ip_layer.payload)), None
        tcp: Any = packet.getlayer(TCP)
        if tcp is not None:
            ports = (int(tcp.sport), int(tcp.dport))
            tcp_payload = len(bytes(tcp.payload))
            flags = _tcp_flags(tcp)
            return (
                TransportProtocol.TCP,
                ports[0],
                ports[1],
                flags,
                tcp_payload,
                int(tcp.seq),
            )
        udp: Any = packet.getlayer(UDP)
        if udp is not None:
            ports = (int(udp.sport), int(udp.dport))
            return (
                TransportProtocol.UDP,
                ports[0],
                ports[1],
                (),
                len(bytes(udp.payload)),
                None,
            )
        icmp: Any = packet.getlayer(ICMP)
        if icmp is not None:
            return TransportProtocol.ICMP, None, None, (), len(bytes(icmp.payload)), None
        if _next_header_is_icmp(ip_layer):
            return TransportProtocol.ICMP, None, None, (), _icmp_payload_bytes(ip_layer), None
        return TransportProtocol.OTHER, None, None, (), len(bytes(ip_layer.payload)), None
