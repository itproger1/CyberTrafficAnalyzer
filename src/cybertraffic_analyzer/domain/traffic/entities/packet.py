"""Сущности контекста Traffic — нормализованный пакет.

Пакет создаётся декодером (infrastructure) из ``RawFrame`` контекста Network;
домен видит только нормализованную модель: адреса, протокол, порты, флаги и
размеры. Метки времени — целые микросекунды UNIX (UTC); ``datetime`` домену
запрещён (CONTRACT §3.2).

Валидаторы текстовых IP-адресов продублированы из контекста Network намеренно:
Traffic знает Network только как ``session_id`` и ``seq`` (NETWORK_DOMAIN.md §2),
поэтому импортировать их модуль не может.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from cybertraffic_analyzer.domain.exceptions import DomainError

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

MAX_PORT: Final[int] = 65535
"""Максимальный номер порта TCP/UDP."""

DNS_PORT: Final[int] = 53
"""Порт DNS — единственная признанная доменом прикладная примета пакета."""

FLAG_SYN: Final[str] = "syn"
"""Флаг SYN — запрос открытия TCP-соединения."""

FLAG_SYN_ACK: Final[str] = "syn_ack"
"""Флаг SYN-ACK — ответная половина рукопожатия."""

FLAG_FIN: Final[str] = "fin"
"""Флаг FIN — штатное закрытие стороны соединения."""

FLAG_RST: Final[str] = "rst"
"""Флаг RST — аварийный разрыв соединения."""

MAX_TCP_SEQ: Final[int] = 2**32 - 1
"""Максимальный номер последовательности TCP (32 бита без знака)."""


def _is_ipv4_text(value: str) -> bool:
    """Проверяет, что строка — канонический текстовый IPv4-адрес.

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для четырёх десятичных групп 0–255 без ведущих нулей.
    """
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        if int(part) > 255:
            return False
    return True


def _is_hextet(part: str) -> bool:
    """Проверяет, что строка — одна шестнадцатеричная группа IPv6 (1–4 цифры).

    Args:
        part: проверяемая группа.

    Returns:
        ``True`` для непустой строки длиной до четырёх шестнадцатеричных цифр.
    """
    return 1 <= len(part) <= 4 and all(char in _HEX_DIGITS for char in part)


def _ipv6_group_count(parts: list[str]) -> int | None:
    """Считает группы IPv6, допуская встроенный IPv4 в последней позиции.

    Args:
        parts: части адреса без учёта сжатия ``::``.

    Returns:
        Число эквивалентных 16-битных групп либо ``None``, если части некорректны.
    """
    count = 0
    for index, part in enumerate(parts):
        if "." in part:
            if index != len(parts) - 1 or not _is_ipv4_text(part):
                return None
            count += 2
        else:
            if not _is_hextet(part):
                return None
            count += 1
    return count


def _is_ipv6_text(value: str) -> bool:
    """Проверяет, что строка — текстовый IPv6-адрес (сжатие ``::`` допустимо).

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для корректного IPv6-представления.
    """
    if ":" not in value:
        return False
    halves = value.split("::")
    if len(halves) > 2:
        return False
    compressed = len(halves) == 2
    parts: list[str] = []
    for half in halves:
        if half == "":
            continue
        if half.startswith(":") or half.endswith(":"):
            return False
        parts.extend(half.split(":"))
    group_count = _ipv6_group_count(parts)
    if group_count is None:
        return False
    return group_count <= 8 if compressed else group_count == 8


def is_ip_text(value: str) -> bool:
    """Проверяет, что строка — корректный текстовый IPv4- или IPv6-адрес.

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для корректного адреса любого из двух семейств.
    """
    return _is_ipv4_text(value) or _is_ipv6_text(value)


class TransportProtocol(StrEnum):
    """Транспортный протокол нормализованного пакета.

    ``icmp`` и ``other`` портов не имеют — модель пакета требует ``None``.
    """

    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class NetworkPacket:
    """Нормализованный пакет, готовый для агрегации в потоки.

    ``dns_query_name`` проверяется в разрешающую сторону инварианта
    «⟺ UDP/53»: заполненное имя обязано быть у UDP-пакета на порт 53, но не
    каждый такой пакет несёт разобранное имя — обратное направление навязать
    нельзя без выдумывания данных (NETWORK_DOMAIN.md §2.1).

    ``tcp_seq`` — номер последовательности TCP (M9, R4): заполнен только у
    TCP-пакетов, у остальных протоколов обязан быть ``None``. Поле в потоки не
    агрегируется и на ``FlowKey`` не влияет — это атрибут пакета, а не ключа.

    Attributes:
        seq: номер пакета, наследует номер исходного кадра.
        session_id: сессия захвата, из которой пришёл пакет.
        captured_at_us: момент захвата, микросекунды UNIX (UTC).
        src_addr: текстовый IPv4/IPv6 адрес источника.
        dst_addr: текстовый IPv4/IPv6 адрес получателя.
        protocol: транспортный протокол.
        src_port: порт источника; заполнен ⟺ протокол ``tcp``/``udp``.
        dst_port: порт получателя; заполнен ⟺ протокол ``tcp``/``udp``.
        flags: нормализованные флаги (``syn``, ``fin``, ``rst`` …).
        payload_bytes: длина полезной нагрузки.
        wire_bytes: длина пакета на канале.
        dns_query_name: разобранное DNS-имя запроса либо ``None``.
        tcp_seq: номер последовательности TCP либо ``None`` (не-TCP-пакет).
    """

    seq: int
    session_id: str
    captured_at_us: int
    src_addr: str
    dst_addr: str
    protocol: TransportProtocol
    src_port: int | None
    dst_port: int | None
    flags: tuple[str, ...]
    payload_bytes: int
    wire_bytes: int
    dns_query_name: str | None
    tcp_seq: int | None = None

    def __post_init__(self) -> None:
        """Проверяет инварианты пакета: идентификаторы, адреса, порты и размеры.

        Raises:
            DomainError: seq отрицательный, сессия пуста, метка не положительна,
                адрес не текстовый IP, порты не согласованы с протоколом или вне
                диапазона, ``wire_bytes`` меньше ``payload_bytes``, DNS-имя не у
                UDP-пакета на порт 53, ``tcp_seq`` заполнен у не-TCP пакета или
                вне диапазона 32-битного счётчика.
        """
        if self.seq < 0:
            raise DomainError(f"Номер пакета не может быть отрицательным, получено {self.seq}")
        if not self.session_id:
            raise DomainError("Идентификатор сессии пакета не может быть пустым")
        if self.captured_at_us <= 0:
            msg = f"Метка времени пакета должна быть положительной, получено {self.captured_at_us}"
            raise DomainError(msg)
        for name, addr in (("источника", self.src_addr), ("получателя", self.dst_addr)):
            if not is_ip_text(addr):
                msg = f"Адрес {name} {addr!r} не является корректным IP"
                raise DomainError(msg)
        self._check_ports()
        self._check_sizes()
        self._check_dns_name()
        self._check_tcp_seq()

    def _check_ports(self) -> None:
        """Проверяет согласованность портов с протоколом и диапазон 0–65535.

        Raises:
            DomainError: у tcp/udp порт пуст или вне диапазона, либо у icmp/other
                порт заполнен.
        """
        has_ports = self.protocol in (TransportProtocol.TCP, TransportProtocol.UDP)
        for name, port in (("источника", self.src_port), ("получателя", self.dst_port)):
            if has_ports:
                if port is None:
                    raise DomainError(f"Протокол {self.protocol} обязан передать порт {name}")
                if not 0 <= port <= MAX_PORT:
                    msg = f"Порт {name} {port} вне диапазона 0–{MAX_PORT}"
                    raise DomainError(msg)
            elif port is not None:
                msg = f"Протокол {self.protocol} не может нести порт {name} {port}"
                raise DomainError(msg)

    def _check_sizes(self) -> None:
        """Проверяет неотрицательность и порядок размеров.

        Raises:
            DomainError: ``payload_bytes`` отрицательный либо ``wire_bytes``
                меньше ``payload_bytes``.
        """
        if self.payload_bytes < 0:
            msg = f"Длина нагрузки не может быть отрицательной, получено {self.payload_bytes}"
            raise DomainError(msg)
        if self.wire_bytes < self.payload_bytes:
            msg = (
                f"Длина пакета {self.wire_bytes} не может быть меньше "
                f"длины нагрузки {self.payload_bytes}"
            )
            raise DomainError(msg)

    def _check_dns_name(self) -> None:
        """Проверяет, что DNS-имя есть только у UDP-пакета на порт 53.

        Raises:
            DomainError: имя заполнено у не-UDP пакета, у UDP-пакета не на
                порт 53, либо это пустая строка.
        """
        if self.dns_query_name is None:
            return
        if not self.dns_query_name:
            raise DomainError("DNS-имя запроса не может быть пустой строкой")
        if self.protocol is not TransportProtocol.UDP or self.dst_port != DNS_PORT:
            msg = f"DNS-имя {self.dns_query_name} допустимо только у UDP-пакета на порт {DNS_PORT}"
            raise DomainError(msg)

    def _check_tcp_seq(self) -> None:
        """Проверяет, что номер последовательности TCP есть только у TCP (M9, R4).

        Raises:
            DomainError: ``tcp_seq`` заполнен у не-TCP пакета либо вне
                диапазона 32-битного счётчика 0–2**32-1.
        """
        if self.tcp_seq is None:
            return
        if self.protocol is not TransportProtocol.TCP:
            msg = f"Номер последовательности {self.tcp_seq} допустим только у TCP-пакета"
            raise DomainError(msg)
        if not 0 <= self.tcp_seq <= MAX_TCP_SEQ:
            msg = f"Номер последовательности {self.tcp_seq} вне диапазона 0–{MAX_TCP_SEQ}"
            raise DomainError(msg)
