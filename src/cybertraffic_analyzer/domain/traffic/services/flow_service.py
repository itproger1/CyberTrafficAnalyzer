"""Сервисы контекста Traffic — агрегация пакетов в потоки и статистика.

Все функции чистые: входные сущности не изменяются, возвращается новый
экземпляр (паттерн ``analyze_array`` Algorithm Laboratory). Чужой пакет
поднимает :class:`~cybertraffic_analyzer.domain.exceptions.FlowMismatchError` —
это дефект кода, а не данные (NETWORK_DOMAIN.md §2.2).

Таймауты неактивности — значения по умолчанию ПАРАМЕТРОВ сервисов
(постановка M8 §2: TCP 120 с, UDP 30 с, прочие 10 с); настраиваются вызывающим
кодом, конфигурации домен не знает. Время простоя считается packet-time — по
меткам самих пакетов, а не часами реального времени (M7.1 §2.5).
"""

from dataclasses import replace
from typing import Final

from cybertraffic_analyzer.domain.exceptions import DomainError, FlowMismatchError
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowKey,
    FlowState,
    FlowStatistics,
    NetworkFlow,
    ProtocolStatistics,
    ProtocolTotal,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    FLAG_FIN,
    FLAG_RST,
    FLAG_SYN,
    FLAG_SYN_ACK,
    NetworkPacket,
    TransportProtocol,
)

DEFAULT_TCP_IDLE_MS: Final[int] = 120_000
"""Таймаут неактивности TCP по умолчанию, мс (постановка M8 §2)."""

DEFAULT_UDP_IDLE_MS: Final[int] = 30_000
"""Таймаут неактивности UDP по умолчанию, мс (постановка M8 §2)."""

DEFAULT_OTHER_IDLE_MS: Final[int] = 10_000
"""Таймаут неактивности прочих протоколов по умолчанию, мс (постановка M8 §2)."""

DEFAULT_TOP_TALKERS: Final[int] = 10
"""Число адресатов в top_talkers по умолчанию."""

_MICROSECONDS_IN_MILLISECOND: Final[int] = 1000


def _is_syn(flags: tuple[str, ...]) -> bool:
    """Проверяет, что флаги — чистый SYN (без SYN-ACK).

    Args:
        flags: нормализованные флаги пакета.

    Returns:
        ``True`` для SYN без SYN-ACK.
    """
    return FLAG_SYN in flags and FLAG_SYN_ACK not in flags


def _validate_idles(tcp_idle_ms: int, udp_idle_ms: int, other_idle_ms: int) -> None:
    """Проверяет положительность таймаутов неактивности.

    Args:
        tcp_idle_ms: таймаут TCP, мс.
        udp_idle_ms: таймаут UDP, мс.
        other_idle_ms: таймаут прочих протоколов, мс.

    Raises:
        DomainError: какой-либо таймаут неположителен.
    """
    for name, value in (
        ("tcp_idle_ms", tcp_idle_ms),
        ("udp_idle_ms", udp_idle_ms),
        ("other_idle_ms", other_idle_ms),
    ):
        if value <= 0:
            raise DomainError(f"Таймаут {name} должен быть положительным, получено {value}")


def _idle_us(
    protocol: TransportProtocol,
    tcp_idle_ms: int,
    udp_idle_ms: int,
    other_idle_ms: int,
) -> int:
    """Возвращает таймаут неактивности протокола в микросекундах.

    Args:
        protocol: транспортный протокол потока.
        tcp_idle_ms: таймаут TCP, мс.
        udp_idle_ms: таймаут UDP, мс.
        other_idle_ms: таймаут прочих протоколов, мс.

    Returns:
        Таймаут в микросекундах.
    """
    if protocol is TransportProtocol.TCP:
        return tcp_idle_ms * _MICROSECONDS_IN_MILLISECOND
    if protocol is TransportProtocol.UDP:
        return udp_idle_ms * _MICROSECONDS_IN_MILLISECOND
    return other_idle_ms * _MICROSECONDS_IN_MILLISECOND


def _expired(
    flow: NetworkFlow,
    now_us: int,
    tcp_idle_ms: int,
    udp_idle_ms: int,
    other_idle_ms: int,
) -> bool:
    """Проверяет, истёк ли открытый поток по packet-time неактивности.

    Args:
        flow: проверяемый поток.
        now_us: момент касания (метка очередного пакета либо итога), мкс.
        tcp_idle_ms: таймаут TCP, мс.
        udp_idle_ms: таймаут UDP, мс.
        other_idle_ms: таймаут прочих протоколов, мс.

    Returns:
        ``True`` для открытого потока без пакетов дольше таймаута.
    """
    if flow.state is not FlowState.OPEN:
        return False
    idle_us = _idle_us(flow.key.protocol, tcp_idle_ms, udp_idle_ms, other_idle_ms)
    return now_us - flow.last_seen_us > idle_us


def apply_packet(flow: NetworkFlow, packet: NetworkPacket) -> NetworkFlow:
    """Применяет пакет к потоку и возвращает обновлённую копию.

    Направление считается относительно канонического ``key.src_addr``. SYN
    устанавливает инициатора, SYN-ACK — только ``synack_seen`` (поздний SYN-ACK
    не меняет инициатора — M7.1 §2.4 кейс 4). RST закрывает поток немедленно,
    FIN — только когда конечные пакеты пришли с обеих сторон (кейс 2).

    Args:
        flow: открытый поток с тем же ключом, что и пакет.
        packet: пакет того же потока.

    Returns:
        Новый поток с обновлёнными счётчиками, флагами и состоянием.

    Raises:
        FlowMismatchError: пакет из другой сессии либо с другим ключом.
        DomainError: поток уже закрыт — пакет закрытого ключа обязан создать
            новый поток средствами агрегации (M7.1 §2.3).
    """
    if packet.session_id != flow.session_id or FlowKey.from_packet(packet) != flow.key:
        raise FlowMismatchError(flow.id, packet.seq)
    if flow.state is FlowState.CLOSED:
        msg = f"Поток {flow.id} закрыт — пакет {packet.seq} обязан открыть новый поток"
        raise DomainError(msg)

    up = packet.src_addr == flow.key.src_addr
    syn = _is_syn(packet.flags)
    fin_up = flow.fin_up or (FLAG_FIN in packet.flags and up)
    fin_down = flow.fin_down or (FLAG_FIN in packet.flags and not up)
    rst_seen = flow.rst_seen or FLAG_RST in packet.flags
    state = FlowState.CLOSED if rst_seen or (fin_up and fin_down) else flow.state
    adopt_initiator = syn and not flow.initiator_by_syn
    return replace(
        flow,
        state=state,
        first_seen_us=min(flow.first_seen_us, packet.captured_at_us),
        last_seen_us=max(flow.last_seen_us, packet.captured_at_us),
        packets_up=flow.packets_up + (1 if up else 0),
        packets_down=flow.packets_down + (0 if up else 1),
        bytes_up=flow.bytes_up + (packet.wire_bytes if up else 0),
        bytes_down=flow.bytes_down + (0 if up else packet.wire_bytes),
        syn_count=flow.syn_count + (1 if syn else 0),
        synack_seen=flow.synack_seen or FLAG_SYN_ACK in packet.flags,
        dns_queries=flow.dns_queries + (1 if packet.dns_query_name else 0),
        initiator_addr=packet.src_addr if adopt_initiator else flow.initiator_addr,
        initiator_by_syn=True if adopt_initiator else flow.initiator_by_syn,
        fin_up=fin_up,
        fin_down=fin_down,
        rst_seen=rst_seen,
    )


def close_flow(flow: NetworkFlow) -> NetworkFlow:
    """Закрывает открытый поток (переход ``open → closed``).

    Args:
        flow: открытый поток.

    Returns:
        Копия потока в состоянии ``closed``.

    Raises:
        DomainError: поток уже закрыт.
    """
    if flow.state is FlowState.CLOSED:
        raise DomainError(f"Поток {flow.id} уже закрыт")
    return replace(flow, state=FlowState.CLOSED)


def _new_flow(packet: NetworkPacket, flow_no: int) -> NetworkFlow:
    """Создаёт пустой открытый поток под первый пакет.

    Инициатор сначала предполагается «по первому пакету»; ``apply_packet``
    перепишет его по SYN, если первым придёт именно он (M7.1 §2.2).

    Args:
        packet: первый пакет потока.
        flow_no: порядковый номер потока в сессии (идентификатор детерминирован).

    Returns:
        Новый открытый поток с нулевыми счётчиками.
    """
    return NetworkFlow(
        id=f"{packet.session_id}-flow-{flow_no}",
        session_id=packet.session_id,
        key=FlowKey.from_packet(packet),
        state=FlowState.OPEN,
        first_seen_us=packet.captured_at_us,
        last_seen_us=packet.captured_at_us,
        packets_up=0,
        packets_down=0,
        bytes_up=0,
        bytes_down=0,
        syn_count=0,
        synack_seen=False,
        dns_queries=0,
        initiator_addr=packet.src_addr,
        initiator_by_syn=False,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def aggregate_flows(
    packets: tuple[NetworkPacket, ...],
    *,
    tcp_idle_ms: int = DEFAULT_TCP_IDLE_MS,
    udp_idle_ms: int = DEFAULT_UDP_IDLE_MS,
    other_idle_ms: int = DEFAULT_OTHER_IDLE_MS,
) -> tuple[NetworkFlow, ...]:
    """Агрегирует пакеты одной сессии в потоки по каноническому 5-tuple.

    Пакеты обрабатываются в переданном порядке. Касание открытого потока
    просроченным пакетом закрывает старый поток и открывает новый — так
    работают повторное использование портов и таймауты неактивности
    (M7.1 §2.3, §2.4 кейсы 5–6). Новый пакет по закрытому (FIN/RST) ключу также
    открывает новый поток, а не «оживляет» закрытый. Идентификаторы потоков
    детерминированы: ``{session_id}-flow-{номер}`` в порядке появления.

    Args:
        packets: пакеты одной сессии.
        tcp_idle_ms: таймаут неактивности TCP, мс.
        udp_idle_ms: таймаут неактивности UDP, мс.
        other_idle_ms: таймаут неактивности прочих протоколов, мс.

    Returns:
        Потоки в порядке их появления; состояние каждого — фактическое.

    Raises:
        DomainError: таймауты неположительны либо пакеты принадлежат разным
            сессиям.
    """
    _validate_idles(tcp_idle_ms, udp_idle_ms, other_idle_ms)
    flows: list[NetworkFlow] = []
    current: dict[FlowKey, int] = {}
    for packet in packets:
        if flows and packet.session_id != flows[0].session_id:
            msg = (
                f"Пакет {packet.seq} принадлежит сессии {packet.session_id}, "
                f"а агрегация идёт по сессии {flows[0].session_id}"
            )
            raise DomainError(msg)
        key = FlowKey.from_packet(packet)
        index = current.get(key)
        if index is not None and _expired(
            flows[index], packet.captured_at_us, tcp_idle_ms, udp_idle_ms, other_idle_ms
        ):
            flows[index] = close_flow(flows[index])
            del current[key]
            index = None
        if index is None:
            flows.append(_new_flow(packet, flow_no=len(flows) + 1))
            index = len(flows) - 1
            current[key] = index
        updated = apply_packet(flows[index], packet)
        flows[index] = updated
        if updated.state is FlowState.CLOSED:
            del current[key]
    return tuple(flows)


def sweep_flows(
    flows: tuple[NetworkFlow, ...],
    now_us: int,
    *,
    tcp_idle_ms: int = DEFAULT_TCP_IDLE_MS,
    udp_idle_ms: int = DEFAULT_UDP_IDLE_MS,
    other_idle_ms: int = DEFAULT_OTHER_IDLE_MS,
) -> tuple[NetworkFlow, ...]:
    """Закрывает открытые потоки, у которых к моменту ``now_us`` истёк простой.

    Плановая «уборка» между батчами конвейера (M7.1 §2.5): спящие потоки
    закрываются, активные возвращаются без изменений.

    Args:
        flows: текущие потоки.
        now_us: момент уборки, микросекунды UNIX (UTC).
        tcp_idle_ms: таймаут неактивности TCP, мс.
        udp_idle_ms: таймаут неактивности UDP, мс.
        other_idle_ms: таймаут неактивности прочих протоколов, мс.

    Returns:
        Кортеж потоков той же длины с закрытыми просроченными.

    Raises:
        DomainError: ``now_us`` неположителен либо таймауты неположительны.
    """
    if now_us <= 0:
        raise DomainError(f"Момент уборки должен быть положительным, получено {now_us}")
    _validate_idles(tcp_idle_ms, udp_idle_ms, other_idle_ms)
    return tuple(
        close_flow(flow)
        if _expired(flow, now_us, tcp_idle_ms, udp_idle_ms, other_idle_ms)
        else flow
        for flow in flows
    )


def finalize_flows(flows: tuple[NetworkFlow, ...]) -> tuple[NetworkFlow, ...]:
    """Закрывает все открытые потоки — итоговая обработка после EOF.

    Гарантию кейса 10 (M7.1 §2.4): после конца источника открытых состояний не
    остаётся.

    Args:
        flows: потоки сессии.

    Returns:
        Кортеж потоков, в котором все состояния ``closed``.
    """
    return tuple(close_flow(flow) if flow.state is FlowState.OPEN else flow for flow in flows)


def build_flow_statistics(
    flows: tuple[NetworkFlow, ...],
    top_n: int = DEFAULT_TOP_TALKERS,
) -> FlowStatistics:
    """Считает агрегатную статистику потоков.

    ``top_talkers`` складывает байты каждого направления его отправителю
    (``bytes_up`` — каноническому источнику, ``bytes_down`` — получателю); при
    равных байтах порядок — по возрастанию адреса, поэтому результат детерминирован.

    Args:
        flows: потоки сессии.
        top_n: максимум адресатов в ``top_talkers``.

    Returns:
        Статистика: число потоков, открытых, лучшие адресаты, медиана байт.

    Raises:
        DomainError: ``top_n`` меньше 1.
    """
    if top_n < 1:
        raise DomainError(f"top_n должен быть положительным, получено {top_n}")
    talkers: dict[str, int] = {}
    for flow in flows:
        talkers[flow.key.src_addr] = talkers.get(flow.key.src_addr, 0) + flow.bytes_up
        talkers[flow.key.dst_addr] = talkers.get(flow.key.dst_addr, 0) + flow.bytes_down
    ranked = sorted(talkers.items(), key=lambda item: (-item[1], item[0]))
    sizes = sorted(flow.total_bytes for flow in flows)
    median = sizes[(len(sizes) - 1) // 2] if sizes else 0
    return FlowStatistics(
        total_flows=len(flows),
        open_flows=sum(1 for flow in flows if flow.state is FlowState.OPEN),
        top_talkers=tuple(ranked[:top_n]),
        median_flow_bytes=median,
    )


def build_protocol_statistics(
    session_id: str,
    packets: tuple[NetworkPacket, ...],
) -> ProtocolStatistics:
    """Считает статистику пакетов сессии по транспортным протоколам.

    Протоколы идут в порядке объявления перечисления (tcp, udp, icmp, other);
    пустая сессия даёт пустой кортеж и нули.

    Args:
        session_id: идентификатор сессии.
        packets: пакеты этой сессии.

    Returns:
        Статистика с итогами по присутствовавшим протоколам.

    Raises:
        DomainError: сессия пуста либо пакет принадлежит другой сессии.
    """
    if not session_id:
        raise DomainError("Идентификатор сессии статистики не может быть пустым")
    totals: dict[TransportProtocol, tuple[int, int]] = {}
    for packet in packets:
        if packet.session_id != session_id:
            msg = (
                f"Пакет {packet.seq} принадлежит сессии {packet.session_id}, "
                f"а статистика считается по сессии {session_id}"
            )
            raise DomainError(msg)
        packets_count, bytes_count = totals.get(packet.protocol, (0, 0))
        totals[packet.protocol] = (packets_count + 1, bytes_count + packet.wire_bytes)
    by_protocol = tuple(
        ProtocolTotal(protocol=protocol, packets=totals[protocol][0], bytes=totals[protocol][1])
        for protocol in TransportProtocol
        if protocol in totals
    )
    return ProtocolStatistics(
        session_id=session_id,
        by_protocol=by_protocol,
        total_packets=len(packets),
        total_bytes=sum(packet.wire_bytes for packet in packets),
    )
