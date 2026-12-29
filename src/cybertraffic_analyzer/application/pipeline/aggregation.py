"""Инкрементальное состояние агрегации потоков для рабочего потока конвейера.

Доменный :func:`~cybertraffic_analyzer.domain.traffic.services.flow_service.aggregate_flows`
получает ВСЕ пакеты сессии разом и возвращает все потоки разом — для стриминга
на сотни тысяч кадров такой вход держать в памяти нельзя (план §5.4). Этот
модуль воспроизводит ровно тот же цикл поверх публичных функций домена:
``apply_packet`` / ``close_flow`` / ``sweep_flows`` / ``finalize_flows``.

Бизнес-правила (таблица таймаутов, направление ``up``/``down``, SYN/SYN-ACK,
FIN×2 и RST, канонический 5-tuple) остаются в домене: здесь только порядок
вызовов и владение изменяемым состоянием. Таблица таймаутов нигде не
дублируется — проверка «истёк ли поток при касании» делается вызовом
``sweep_flows`` на одном потоке, потому что публичного предиката «истёк» в
домене нет, а своя копия таблицы была бы второй реализацией правила.

Память ограничена открытыми потоками плюс ещё не отправленные закрытые:
закрытый поток снимается с учёта открытых сразу и ждёт только своей пачки в Q2
(план §5.4 п. 3).

Экземпляр :class:`FlowAggregatorState` — единственный владелец изменяемого
состояния потоков, и работает с ним ровно один поток (рабочий), поэтому
блокировок здесь нет и быть не может (план §13.2, AD-2).

Факты для правил-оценщиков (:class:`AggregationFacts`) :meth:`apply` возвращает
значением, а не копит во внутреннем буфере: факт живёт ровно один вызов и
дальше принадлежит только рабочему (поправка D3, M11.3).
"""

from __future__ import annotations

from dataclasses import dataclass

from cybertraffic_analyzer.application.dto.detection_dto import FlowUpdateFact, NewFlowFact
from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket
from cybertraffic_analyzer.domain.traffic.services.flow_service import (
    DEFAULT_OTHER_IDLE_MS,
    DEFAULT_TCP_IDLE_MS,
    DEFAULT_UDP_IDLE_MS,
    apply_packet,
    close_flow,
    finalize_flows,
    sweep_flows,
)


@dataclass(frozen=True, slots=True)
class AggregationFacts:
    """Факты одного вызова :meth:`FlowAggregatorState.apply` (поправка D3, M11.3).

    Возвращается значением: ни одного пакета — оба поля ``None``; создан поток —
    заполнен ``new_flow``; совершён переход ``synack_seen: False → True`` —
    заполнен ``flow_update``. Оба факта возможны в одном вызове одновременно:
    первый пакет SYN/ACK создаёт поток и сразу совершает переход.

    Attributes:
        new_flow: факт нового потока; ``None`` — поток не создавался.
        flow_update: факт перехода ``synack_seen``; ``None`` — перехода не было.
    """

    new_flow: NewFlowFact | None = None
    flow_update: FlowUpdateFact | None = None


def _validate_idles(tcp_idle_ms: int, udp_idle_ms: int, other_idle_ms: int) -> None:
    """Проверяет положительность таймаутов неактивности.

    Доменная проверка приватна, а проверить параметры нужно на входе — иначе
    неположительный таймаут всплыл бы только на первом ``sweep_flows``, то есть
    в середине сессии.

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


def _new_flow(packet: NetworkPacket, session_id: str, flow_no: int) -> NetworkFlow:
    """Создаёт пустой открытый поток под первый пакет потока.

    Копия доменной фабрики: публичного способа создать поток из application
    нет, а детерминированный идентификатор ``{session_id}-flow-{номер}`` обязан
    совпадать с ``aggregate_flows`` (CONTRACT §13.11), иначе повторный импорт
    того же файла породил бы другие ``id``.

    Args:
        packet: первый пакет потока.
        session_id: идентификатор сессии.
        flow_no: порядковый номер потока в сессии.

    Returns:
        Новый открытый поток с нулевыми счётчиками.
    """
    return NetworkFlow(
        id=f"{session_id}-flow-{flow_no}",
        session_id=session_id,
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


class FlowAggregatorState:
    """Состояние агрегации одной сессии, обновляемое пакет за пакетом.

    Открытые потоки хранятся под каноническим ключом: под одним ключом живёт
    не больше одного открытого потока, а закрытый ключ освобождается сразу —
    так работает повторное использование портов и таймауты неактивности
    (M7.1 §2.3). Номера потоков идут подряд в порядке появления, поэтому
    идентификаторы совпадают с результатом ``aggregate_flows`` на тех же
    пакетах.

    Attributes не публичные: наружу отдаются только снимки счётчиков и кортежи
    потоков — изменяемое состояние агрегатора не покидает.
    """

    def __init__(
        self,
        session_id: str,
        *,
        tcp_idle_ms: int = DEFAULT_TCP_IDLE_MS,
        udp_idle_ms: int = DEFAULT_UDP_IDLE_MS,
        other_idle_ms: int = DEFAULT_OTHER_IDLE_MS,
    ) -> None:
        """Инициализирует пустое состояние сессии.

        Args:
            session_id: идентификатор сессии; непустой.
            tcp_idle_ms: таймаут неактивности TCP, мс.
            udp_idle_ms: таймаут неактивности UDP, мс.
            other_idle_ms: таймаут неактивности прочих протоколов, мс.

        Raises:
            ValueError: ``session_id`` пуст.
            DomainError: какой-либо таймаут неположителен.
        """
        if not session_id:
            raise ValueError("Идентификатор сессии агрегатора не может быть пустым")
        _validate_idles(tcp_idle_ms, udp_idle_ms, other_idle_ms)
        self._session_id = session_id
        self._idles: dict[str, int] = {
            "tcp_idle_ms": tcp_idle_ms,
            "udp_idle_ms": udp_idle_ms,
            "other_idle_ms": other_idle_ms,
        }
        self._open_flows: dict[FlowKey, NetworkFlow] = {}
        self._pending: list[NetworkFlow] = []
        self._flow_no = 0
        self._closed = 0
        self._last_packet_us = 0

    @property
    def session_id(self) -> str:
        """Возвращает идентификатор сессии агрегатора."""
        return self._session_id

    @property
    def flows_open(self) -> int:
        """Возвращает число открытых сейчас потоков."""
        return len(self._open_flows)

    @property
    def flows_closed(self) -> int:
        """Возвращает накопительное число закрытых потоков."""
        return self._closed

    @property
    def flows_total(self) -> int:
        """Возвращает накопительное число созданных потоков."""
        return self._flow_no

    @property
    def pending_closed(self) -> int:
        """Возвращает число закрытых потоков, ещё не переданных в пачку."""
        return len(self._pending)

    @property
    def last_packet_us(self) -> int:
        """Возвращает максимальную метку пакета или ``0`` до первого пакета."""
        return self._last_packet_us

    @property
    def active_flows(self) -> tuple[NetworkFlow, ...]:
        """Возвращает снимок активных потоков: открытые плюс ещё не отправленные.

        Только чтение: кортеж новых ссылок, изменяемое состояние агрегатора не
        покидает (владение остаётся здесь). Закрытые потоки буфера включаются,
        потому что они ещё не переданы в Q2 и могут попадать в окно правил;
        буфер ограничен порогом ``commit_batch_rows`` рабочих пачек, поэтому
        снимок остаётся малым (план §5.4 п. 3).

        Returns:
            Кортеж потоков: сначала открытые, затем ожидающие пачки закрытые.
        """
        return (*self._open_flows.values(), *self._pending)

    def apply(self, packet: NetworkPacket) -> AggregationFacts:
        """Применяет пакет к агрегату и возвращает факты этого применения.

        Повторяет тело цикла ``aggregate_flows``: касание просроченного
        открытого потока сначала закрывает его и открывает новый под тем же
        ключом; пакет под ключом закрытого (FIN/RST) потока также открывает
        новый поток.

        Факты рождаются ровно в двух локальных точках и только из значений
        этого вызова (без сканирования состояния): ``NewFlowFact`` — в ветке
        создания потока (``first_is_syn`` — ``syn_count == 1`` уже
        применённого потока, ``subject_addr`` — адрес источника первого
        пакета, он же ``initiator_addr`` потока); ``FlowUpdateFact`` — на
        переходе ``synack_seen: False → True``, сравнивом до и после
        ``apply_packet``. Повторные SYN и повторные SYN/ACK переходов не
        совершают, поэтому дубликатов фактов нет. При исключении факты не
        возвращаются — пропущенный рабочим пакет не порождает фактов.

        Args:
            packet: пакет той же сессии, что и агрегатор.

        Returns:
            Факты применения: новый поток и/или переход ``synack_seen``, либо
            пустой :class:`AggregationFacts`.

        Raises:
            DomainError: пакет принадлежит другой сессии.
            FlowMismatchError: ключ или сессия пакета не совпали с потоком —
                дефект кода, перехватывается циклом рабочего потока (план §5.4
                п. 2), здесь не глотается.
        """
        if packet.session_id != self._session_id:
            msg = (
                f"Пакет {packet.seq} принадлежит сессии {packet.session_id}, "
                f"а агрегация идёт по сессии {self._session_id}"
            )
            raise DomainError(msg)
        self._last_packet_us = max(self._last_packet_us, packet.captured_at_us)
        key = FlowKey.from_packet(packet)
        flow = self._open_flows.get(key)
        if flow is not None and self._expired(flow, packet.captured_at_us):
            self._retire(close_flow(flow))
            flow = None
        is_new_flow = flow is None
        if flow is None:
            self._flow_no += 1
            flow = _new_flow(packet, self._session_id, self._flow_no)
            self._open_flows[key] = flow
        synack_before = flow.synack_seen
        updated = apply_packet(flow, packet)
        self._open_flows[key] = updated
        if updated.state is FlowState.CLOSED:
            self._retire(updated)
        new_flow = (
            NewFlowFact(
                flow_id=updated.id,
                session_id=self._session_id,
                subject_addr=packet.src_addr,
                first_is_syn=updated.syn_count == 1,
                captured_at_us=packet.captured_at_us,
            )
            if is_new_flow
            else None
        )
        flow_update = (
            FlowUpdateFact(
                flow_id=updated.id,
                synack_seen=updated.synack_seen,
                captured_at_us=packet.captured_at_us,
            )
            if not synack_before and updated.synack_seen
            else None
        )
        return AggregationFacts(new_flow=new_flow, flow_update=flow_update)

    def sweep(self, now_us: int) -> int:
        """Закрывает открытые потоки с истёкшим простоем по пакетному времени.

        Плановая уборка между батчами (план §5.4 п. 3): время передаётся
        пакетное — метка последнего пакета, а не часы реального времени.

        Args:
            now_us: момент уборки, мкс (метка последнего пакета батча).

        Returns:
            Число закрытых этой уборкой потоков.

        Raises:
            DomainError: ``now_us`` неположителен.
        """
        if not self._open_flows:
            return 0
        swept = sweep_flows(tuple(self._open_flows.values()), now_us, **self._idles)
        closed = tuple(flow for flow in swept if flow.state is FlowState.CLOSED)
        for flow in closed:
            self._retire(flow)
        return len(closed)

    def finalize(self) -> None:
        """Закрывает все оставшиеся открытые потоки (итог после конца источника).

        Гарантию кейса 10 (M7.1 §2.4): после финализации открытых состояний не
        остаётся, и финальная пачка ``FlowBatchCommand`` несёт все потоки.
        """
        if not self._open_flows:
            return
        for flow in finalize_flows(tuple(self._open_flows.values())):
            self._retire(flow)

    def take_closed(self, max_flows: int) -> tuple[NetworkFlow, ...]:
        """Забирает не более ``max_flows`` закрытых потоков в порядке закрытия.

        Освобождает буфер: взятые потоки больше не принадлежат агрегатору,
        поэтому память держит только открытые потоки плюс ещё не отправленное
        (план §5.4 п. 3).

        Args:
            max_flows: максимум потоков в пачке; положительный.

        Returns:
            Кортеж потоков; пустой, если буфер пуст.

        Raises:
            ValueError: ``max_flows`` меньше 1.
        """
        if max_flows < 1:
            raise ValueError(f"Размер пачки обязан быть не меньше 1, получено {max_flows}")
        taken = tuple(self._pending[:max_flows])
        del self._pending[: len(taken)]
        return taken

    def take_all_closed(self) -> tuple[NetworkFlow, ...]:
        """Забирает весь буфер закрытых потоков — финальная пачка.

        Returns:
            Кортеж всех ещё не переданных закрытых потоков; пустой при пустом
            буфере.
        """
        taken = tuple(self._pending)
        self._pending.clear()
        return taken

    def _expired(self, flow: NetworkFlow, now_us: int) -> bool:
        """Проверяет, просрочен ли открытый поток к моменту пакета.

        Проверка идёт через публичный ``sweep_flows`` на одном потоке, чтобы
        таблица таймаутов осталась единственной в домене.

        Args:
            flow: открытый поток.
            now_us: метка пакета, мкс.

        Returns:
            ``True``, если поток нужно закрыть до применения пакета.
        """
        swept = sweep_flows((flow,), now_us, **self._idles)
        return swept[0].state is FlowState.CLOSED

    def _retire(self, flow: NetworkFlow) -> None:
        """Снимает закрытый поток с учёта открытых и кладёт в буфер пачки.

        Вызывается ровно один раз на переход ``open → closed`` — и только для
        закрытого потока, иначе ``close_flow`` уже поднял бы ошибку.

        Args:
            flow: поток в состоянии ``closed``.
        """
        self._open_flows.pop(flow.key, None)
        self._pending.append(flow)
        self._closed += 1
