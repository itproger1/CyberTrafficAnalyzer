"""Сущности контекста Traffic — потоки и агрегатная статистика.

``FlowKey`` — канонический 5-tuple: концы соединения упорядочиваются
лексикографически по строковому адресу, затем по порту; канонический источник —
меньший конец (M7.1 §2.1). Направление «up/down» потока считается относительно
канонического ``src_addr``, а инициатор соединения хранится отдельным полем.

``FragmentFlow`` — временная отдельная модель для хвостов фрагментированных
датаграмм по постановке этапа M8 §2: это не полноценный транспортный поток,
полноценная фрагментная модель появится позже.
"""

from dataclasses import dataclass
from enum import StrEnum

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    MAX_PORT,
    NetworkPacket,
    TransportProtocol,
    is_ip_text,
)


class FlowState(StrEnum):
    """Состояние потока: открытый либо закрытый.

    Закрытие бывает штатным (FIN с обеих сторон), аварийным (RST), по таймауту
    неактивности и итоговым (``finalize`` после EOF).
    """

    OPEN = "open"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Канонический 5-tuple потока.

    Ключ строится из пакета нормализацией ``None → 0`` портов ICMP/other и
    упорядочиванием концов; одинаковое соединение в обе стороны даёт один ключ
    (M7.1 §2.1, §2.4 кейс 1).

    Attributes:
        src_addr: канонический источник — меньший конец пары.
        dst_addr: канонический получатель — больший конец пары.
        protocol: транспортный протокол.
        src_port: порт канонического источника; ``0`` для icmp/other.
        dst_port: порт канонического получателя; ``0`` для icmp/other.
    """

    src_addr: str
    dst_addr: str
    protocol: TransportProtocol
    src_port: int
    dst_port: int

    @classmethod
    def from_packet(cls, packet: NetworkPacket) -> "FlowKey":
        """Строит канонический ключ из пакета.

        Args:
            packet: пакет, из которого берутся адреса, протокол и порты.

        Returns:
            Ключ с упорядоченными концами и нормализованными ``None → 0`` портами.
        """
        src_port = packet.src_port or 0
        dst_port = packet.dst_port or 0
        first = (packet.src_addr, src_port)
        second = (packet.dst_addr, dst_port)
        if first <= second:
            return cls(
                src_addr=packet.src_addr,
                dst_addr=packet.dst_addr,
                protocol=packet.protocol,
                src_port=src_port,
                dst_port=dst_port,
            )
        return cls(
            src_addr=packet.dst_addr,
            dst_addr=packet.src_addr,
            protocol=packet.protocol,
            src_port=dst_port,
            dst_port=src_port,
        )

    def __post_init__(self) -> None:
        """Проверяет адреса, диапазон портов, нули для icmp/other и каноничность.

        Raises:
            DomainError: адрес не текстовый IP, порт вне диапазона 0–65535,
                у icmp/other порт ненулевой либо концы не упорядочены.
        """
        for name, addr in (("источника", self.src_addr), ("получателя", self.dst_addr)):
            if not is_ip_text(addr):
                msg = f"Адрес {name} ключа потока {addr!r} не является корректным IP"
                raise DomainError(msg)
        for name, port in (("источника", self.src_port), ("получателя", self.dst_port)):
            if not 0 <= port <= MAX_PORT:
                msg = f"Порт {name} ключа потока {port} вне диапазона 0–{MAX_PORT}"
                raise DomainError(msg)
        portless = self.protocol not in (TransportProtocol.TCP, TransportProtocol.UDP)
        if portless and (self.src_port != 0 or self.dst_port != 0):
            msg = f"Ключ протокола {self.protocol} обязан иметь нулевые порты"
            raise DomainError(msg)
        if (self.src_addr, self.src_port) > (self.dst_addr, self.dst_port):
            msg = (
                f"Ключ {self.src_addr}:{self.src_port} → {self.dst_addr}:{self.dst_port} "
                "не канонический: меньший конец обязан быть источником"
            )
            raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class NetworkFlow:
    """Поток — агрегат пакетов с одинаковым каноническим ключом.

    Счётчики «up/down» считаются относительно канонического ``key.src_addr``,
    а не инициатора: инициатор — отдельное аддитивное поле (M7.1 §2.2).

    Attributes:
        id: идентификатор потока в рамках сессии.
        session_id: сессия захвата.
        key: канонический 5-tuple.
        state: открыт или закрыт.
        first_seen_us: момент первого пакета потока, мкс UNIX (UTC).
        last_seen_us: момент последнего пакета потока; ≥ ``first_seen_us``.
        packets_up: пакетов от канонического источника.
        packets_down: пакетов от канонического получателя.
        bytes_up: байт на канале от канонического источника.
        bytes_down: байт на канале от канонического получателя.
        syn_count: число наблюдавшихся SYN; повторная SYN-ретрансмиссия — 2.
        synack_seen: наблюдался ли SYN-ACK.
        dns_queries: число DNS-запросов потока; > 0 ⟹ протокол UDP.
        initiator_addr: адрес инициатора — первый SYN, иначе первый отправитель.
        initiator_by_syn: инициатор установлен по SYN, а не по первому пакету.
        fin_up: FIN наблюдался со стороны канонического источника.
        fin_down: FIN наблюдался со стороны канонического получателя.
        rst_seen: наблюдался ли RST.
    """

    id: str
    session_id: str
    key: FlowKey
    state: FlowState
    first_seen_us: int
    last_seen_us: int
    packets_up: int
    packets_down: int
    bytes_up: int
    bytes_down: int
    syn_count: int
    synack_seen: bool
    dns_queries: int
    initiator_addr: str
    initiator_by_syn: bool
    fin_up: bool
    fin_down: bool
    rst_seen: bool

    def __post_init__(self) -> None:
        """Проверяет инварианты идентификаторов, времени, счётчиков и DNS.

        Raises:
            DomainError: id/session_id/initiator пусты или адрес некорректен,
                время не положительно либо ``last_seen_us`` меньше ``first_seen_us``,
                любой счётчик отрицательный, ``dns_queries`` > 0 не у UDP-потока.
        """
        if not self.id:
            raise DomainError("Идентификатор потока не может быть пустым")
        if not self.session_id:
            raise DomainError(f"Сессия потока {self.id} не может быть пустой")
        if not is_ip_text(self.initiator_addr):
            msg = f"Адрес инициатора {self.initiator_addr!r} потока {self.id} некорректен"
            raise DomainError(msg)
        if self.first_seen_us <= 0:
            msg = f"Момент first_seen_us потока {self.id} должен быть положительным"
            raise DomainError(msg)
        if self.last_seen_us < self.first_seen_us:
            msg = (
                f"Момент last_seen_us потока {self.id} {self.last_seen_us} меньше "
                f"момента first_seen_us {self.first_seen_us}"
            )
            raise DomainError(msg)
        self._check_counters()
        if self.dns_queries > 0 and self.key.protocol is not TransportProtocol.UDP:
            msg = f"DNS-запросы потока {self.id} допустимы только у UDP-потока"
            raise DomainError(msg)

    def _check_counters(self) -> None:
        """Проверяет неотрицательность счётчиков пакета и байта.

        Raises:
            DomainError: какой-либо счётчик отрицательный.
        """
        for name in (
            "packets_up",
            "packets_down",
            "bytes_up",
            "bytes_down",
            "syn_count",
            "dns_queries",
        ):
            value: int = getattr(self, name)
            if value < 0:
                raise DomainError(f"Счётчик {name} потока {self.id} не может быть отрицательным")

    @property
    def total_bytes(self) -> int:
        """Суммарные байты на канале в обоих направлениях."""
        return self.bytes_up + self.bytes_down

    @property
    def total_packets(self) -> int:
        """Суммарное число пакетов в обоих направлениях."""
        return self.packets_up + self.packets_down


@dataclass(frozen=True, slots=True)
class FragmentFlow:
    """Временная модель хвостов фрагментированных датаграмм (постановка M8 §2).

    Фрагменты не образуют полноценного транспортного потока — пакет без смещения
    0 не содержит портов, поэтому выдумывать 5-tuple запрещено. Модель хранит
    только то, что реально несёт фрагмент: адреса, протокол, идентификатор
    IP-датаграммы и размеры.

    Attributes:
        session_id: сессия захвата.
        src_addr: текстовый адрес источника датаграммы.
        dst_addr: текстовый адрес получателя датаграммы.
        protocol: транспортный протокол верхнего уровня датаграммы.
        ip_id: идентификатор IP-датаграммы; ``None``, если источник его не дал.
        packets: число фрагментов.
        bytes_total: суммарные байты фрагментов на канале.
        first_seen_us: момент первого фрагмента, мкс UNIX (UTC).
        last_seen_us: момент последнего фрагмента; ≥ ``first_seen_us``.
    """

    session_id: str
    src_addr: str
    dst_addr: str
    protocol: TransportProtocol
    ip_id: int | None
    packets: int
    bytes_total: int
    first_seen_us: int
    last_seen_us: int

    def __post_init__(self) -> None:
        """Проверяет инварианты модели фрагментов.

        Raises:
            DomainError: сессия пуста, адреса некорректны, ``ip_id`` отрицательный,
                ``packets`` меньше 1, байты отрицательны, время не положительно
                либо ``last_seen_us`` меньше ``first_seen_us``.
        """
        if not self.session_id:
            raise DomainError("Сессия модели фрагментов не может быть пустой")
        for name, addr in (("источника", self.src_addr), ("получателя", self.dst_addr)):
            if not is_ip_text(addr):
                msg = f"Адрес {name} фрагментов {addr!r} не является корректным IP"
                raise DomainError(msg)
        if self.ip_id is not None and self.ip_id < 0:
            raise DomainError("Идентификатор датаграммы не может быть отрицательным")
        if self.packets < 1:
            msg = (
                "Модель фрагментов обязана содержать хотя бы один фрагмент, "
                f"получено {self.packets}"
            )
            raise DomainError(msg)
        if self.bytes_total < 0:
            msg = f"Байты фрагментов не могут быть отрицательными, получено {self.bytes_total}"
            raise DomainError(msg)
        if self.first_seen_us <= 0:
            raise DomainError("Момент first_seen_us фрагментов должен быть положительным")
        if self.last_seen_us < self.first_seen_us:
            msg = "Момент last_seen_us фрагментов не может быть раньше first_seen_us"
            raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class FlowStatistics:
    """Агрегатная статистика потоков сессии.

    ``top_talkers`` — пары «адрес → байты на канале», отсортированные по
    убыванию байт; медиана считается по суммарным байтам потоков и при чётном
    числе берётся нижняя из двух средних.

    Attributes:
        total_flows: число потоков.
        open_flows: число открытых потоков; ≤ ``total_flows``.
        top_talkers: адрес → байты, не более N записей, по убыванию.
        median_flow_bytes: медиана суммарных байт потока.
    """

    total_flows: int
    open_flows: int
    top_talkers: tuple[tuple[str, int], ...]
    median_flow_bytes: int

    def __post_init__(self) -> None:
        """Проверяет согласованность счётчиков и порядок top_talkers.

        Raises:
            DomainError: счётчики отрицательны, ``open_flows`` больше
                ``total_flows``, медиана отрицательна, top_talkers не отсортирован
                по убыванию, байты отрицательны или адрес повторяется.
        """
        if self.total_flows < 0:
            raise DomainError(f"Число потоков не может быть отрицательным: {self.total_flows}")
        if not 0 <= self.open_flows <= self.total_flows:
            msg = (
                f"Открытых потоков {self.open_flows} не может быть больше общего {self.total_flows}"
            )
            raise DomainError(msg)
        if self.median_flow_bytes < 0:
            msg = f"Медиана байт потока не может быть отрицательной: {self.median_flow_bytes}"
            raise DomainError(msg)
        seen: set[str] = set()
        previous_bytes: int | None = None
        for addr, addr_bytes in self.top_talkers:
            if addr in seen:
                raise DomainError(f"Адрес {addr} повторяется в top_talkers")
            seen.add(addr)
            if addr_bytes < 0:
                msg = f"Байты адресата {addr} в top_talkers не могут быть отрицательными"
                raise DomainError(msg)
            if previous_bytes is not None and addr_bytes > previous_bytes:
                msg = "top_talkers обязан быть отсортирован по убыванию байт"
                raise DomainError(msg)
            previous_bytes = addr_bytes


@dataclass(frozen=True, slots=True)
class ProtocolTotal:
    """Итог по одному транспортному протоколу.

    Attributes:
        protocol: транспортный протокол.
        packets: число пакетов.
        bytes: байты на канале.
    """

    protocol: TransportProtocol
    packets: int
    bytes: int

    def __post_init__(self) -> None:
        """Проверяет неотрицательность итога.

        Raises:
            DomainError: пакеты или байты отрицательны.
        """
        if self.packets < 0:
            raise DomainError(f"Число пакетов {self.protocol} не может быть отрицательным")
        if self.bytes < 0:
            raise DomainError(f"Байты протокола {self.protocol} не могут быть отрицательными")


@dataclass(frozen=True, slots=True)
class ProtocolStatistics:
    """Статистика пакетов сессии по транспортным протоколам.

    Attributes:
        session_id: сессия захвата.
        by_protocol: итоги по присутствовавшим протоколам, без повторов.
        total_packets: суммарное число пакетов.
        total_bytes: суммарные байты на канале.
    """

    session_id: str
    by_protocol: tuple[ProtocolTotal, ...]
    total_packets: int
    total_bytes: int

    def __post_init__(self) -> None:
        """Проверяет сессию, уникальность протоколов и равенство сумм итогам.

        Raises:
            DomainError: сессия пуста, протокол повторяется, суммы ``by_protocol``
                не равны ``total_packets``/``total_bytes``.
        """
        if not self.session_id:
            raise DomainError("Сессия статистики протоколов не может быть пустой")
        protocols = [total.protocol for total in self.by_protocol]
        if len(set(protocols)) != len(protocols):
            raise DomainError("Протоколы в by_protocol не должны повторяться")
        packets_sum = sum(total.packets for total in self.by_protocol)
        bytes_sum = sum(total.bytes for total in self.by_protocol)
        if packets_sum != self.total_packets:
            msg = f"Сумма пакетов по протоколам {packets_sum} не равна итогу {self.total_packets}"
            raise DomainError(msg)
        if bytes_sum != self.total_bytes:
            msg = f"Сумма байт по протоколам {bytes_sum} не равна итогу {self.total_bytes}"
            raise DomainError(msg)
