"""Production-адаптер окон правил для реального конвейера захвата.

Worker передаёт ``DetectionBatch`` с фактами, активными потоками агрегатора и
декодированными пакетами; :class:`DetectionEngine` ожидает при этом
иммутабельные ``RuleWindow``. Этот модуль — единственное место, где продакшен
конвейера превращает батч в окна: хранит ограниченный по времени и объёму
снимок пакетов и потоков сессии, доводит фиксированные traffic-окна и
перечисляет субъектов каждого правила.

Композиция (``rules``/``evaluators``) приходит извне — bootstrap уже применил
режим детектирования (``rule_based``/``ml_only``/``hybrid``), поэтому здесь нет
ни режимов, ни реестра, ни глобального состояния: фабрика создаётся один раз и
используется всеми сессиями через :meth:`engine_factory` и
:meth:`window_factory`.

Окна строятся только для включённых правил; правила фильтруют содержимое окна
по ``subject_key`` самостоятельно (проверено на всех пяти эвристиках), поэтому
в каждое окно кладётся полный снимок сессии — детерминированно и без второй
реализации группировки.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
from statistics import median
from typing import Final

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.dto.detection_dto import DetectionBatch
from cybertraffic_analyzer.domain.security.entities.detection import DetectionRule
from cybertraffic_analyzer.domain.security.rules.common import (
    parameter_int,
    target_for_initiator,
)
from cybertraffic_analyzer.domain.security.rules.models import (
    CompletedTrafficWindow,
    Evaluator,
    RuleWindow,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket
from cybertraffic_analyzer.infrastructure.detection.ml_rule import ML_RF_RULE_ID

_MICROSECONDS_IN_MILLISECOND: Final[int] = 1000
_PACKET_MEMORY_LIMIT: Final[int] = 50_000
"""Жёсткий потолок хранимых пакетов сессии (страх от флуда пакетов)."""

_HISTORY_WINDOWS: Final[int] = 32
"""Максимум хранимых завершённых traffic-окон одной сессии."""

_BASELINE_WINDOWS: Final[int] = 3
"""Число окон истории для медианного базиса (как у Traffic Spike)."""

_MAX_BUCKET_CLOSE_PER_BATCH: Final[int] = 8
"""Сколько пустых окон можно закрыть за один батч до признания простоя."""

_MAX_SESSIONS: Final[int] = 32
"""Максимум одновременно наблюдаемых сессий (LRU)."""

_DEFAULT_BUCKET_MS: Final[int] = 5_000
"""Длительность traffic-окна по умолчанию, если правило не настроено."""

_TRAFFIC_SPIKE_RULE_ID: Final[str] = "traffic_spike"
_DNS_RULE_ID: Final[str] = "dns_burst"
_INITIATOR_RULES: Final[frozenset[str]] = frozenset({"port_scan", "connection_burst"})
_DESTINATION_RULES: Final[frozenset[str]] = frozenset({"syn_flood"})
_SESSION_RULES: Final[frozenset[str]] = frozenset({_TRAFFIC_SPIKE_RULE_ID, ML_RF_RULE_ID})


def _session_of(batch: DetectionBatch) -> str | None:
    """Возвращает идентификатор сессии батча или ``None`` для пустого батча.

    Args:
        batch: батч конвейера.

    Returns:
        ``session_id`` первого потока, иначе первого пакета, иначе ``None``.
    """
    if batch.flows:
        return batch.flows[0].session_id
    if batch.decoded_packets:
        return batch.decoded_packets[0].session_id
    return None


class _SessionDetectionState:
    """Ограниченное состояние окон одной сессии захвата.

    Пакетное время монотонно внутри батчей Worker'а, поэтому состояние только
    двигает часы вперёд: ``now_us`` каждого следующего набора окон не меньше
    предыдущего (равенство допустимо контрактом Engine).
    """

    def __init__(
        self,
        session_id: str,
        rules: Sequence[DetectionRule],
        *,
        bucket_us: int,
        horizon_us: int,
    ) -> None:
        """Инициализирует пустое состояние сессии.

        Args:
            session_id: идентификатор сессии захвата.
            rules: правила, для которых строятся окна (включённые).
            bucket_us: длительность фиксированного traffic-окна, мкс.
            horizon_us: горизонт хранения пакетов и потоков, мкс.
        """
        self._session_id = session_id
        self._rules = tuple(rules)
        self._bucket_us = bucket_us
        self._horizon_us = horizon_us
        self._packets: deque[NetworkPacket] = deque()
        self._flows: dict[str, NetworkFlow] = {}
        self._completed: deque[CompletedTrafficWindow] = deque(maxlen=_HISTORY_WINDOWS)
        self._bucket_start: int | None = None
        self._bucket_bytes = 0
        self._last_now_us = 0

    def build_windows(self, batch: DetectionBatch) -> dict[str, tuple[RuleWindow, ...]]:
        """Обновляет состояние батчем и возвращает окна по идентификаторам правил.

        Args:
            batch: батч того же конвейера (пакеты, потоки, факты).

        Returns:
            Отображение ``rule_id -> окна``; пустое, если времени ещё нет.
        """
        now_us = self._now_us(batch)
        if now_us <= 0:
            return {}
        self._advance_buckets(now_us)
        self._ingest(batch, now_us)
        self._last_now_us = now_us

        flows = tuple(self._flows.values())
        packets = tuple(self._packets)
        history = tuple(self._completed)[-_BASELINE_WINDOWS:]
        subjects = self._subjects(flows, packets)
        streak = self._exceeding_streak()

        windows: dict[str, tuple[RuleWindow, ...]] = {}
        for rule in self._rules:
            keys = subjects.get(rule.rule_id)
            if not keys:
                continue
            windows[rule.rule_id] = tuple(
                RuleWindow(
                    session_id=self._session_id,
                    subject_key=key,
                    now_us=now_us,
                    flows=flows,
                    packets=packets,
                    previous_traffic_windows=history if rule.rule_id in _SESSION_RULES else (),
                    traffic_exceeding_windows=streak
                    if rule.rule_id == _TRAFFIC_SPIKE_RULE_ID
                    else 0,
                )
                for key in keys
            )
        return windows

    def _now_us(self, batch: DetectionBatch) -> int:
        """Максимум пакетного времени батча, неменьший предыдущего ``now_us``."""
        candidates = [self._last_now_us]
        if batch.decoded_packets:
            candidates.append(max(packet.captured_at_us for packet in batch.decoded_packets))
        if batch.flows:
            candidates.append(max(flow.last_seen_us for flow in batch.flows))
        for facts in (batch.packets, batch.new_flows, batch.flow_updates):
            if facts:
                candidates.append(max(fact.captured_at_us for fact in facts))
        return max(candidates)

    def _advance_buckets(self, now_us: int) -> None:
        """Закрывает завершившиеся фиксированные traffic-окна.

        Простой дольше ``_MAX_BUCKET_CLOSE_PER_BATCH`` окон обнуляет историю:
        базис после долгого затишья неактуален, а заполнять историю нулями
        вместо прыжка времени — плодить ложные медианы.
        """
        if self._bucket_start is None:
            self._bucket_start = (now_us // self._bucket_us) * self._bucket_us
            return
        closed = 0
        while self._bucket_start + self._bucket_us <= now_us:
            if closed >= _MAX_BUCKET_CLOSE_PER_BATCH:
                self._completed.clear()
                self._bucket_start = (now_us // self._bucket_us) * self._bucket_us
                self._bucket_bytes = 0
                return
            start = self._bucket_start
            if start > 0:
                self._completed.append(
                    CompletedTrafficWindow(
                        started_at_us=start,
                        ended_at_us=start + self._bucket_us,
                        bytes_total=self._bucket_bytes,
                    )
                )
            self._bucket_start = start + self._bucket_us
            self._bucket_bytes = 0
            closed += 1

    def _ingest(self, batch: DetectionBatch, now_us: int) -> None:
        """Добавляет пакеты и потоки батча и удаляет устаревшее по горизонту."""
        for packet in batch.decoded_packets:
            self._packets.append(packet)
            if self._bucket_start is not None and packet.captured_at_us >= self._bucket_start:
                self._bucket_bytes += packet.wire_bytes
        while len(self._packets) > _PACKET_MEMORY_LIMIT:
            self._packets.popleft()
        cutoff_us = now_us - self._horizon_us
        while self._packets and self._packets[0].captured_at_us < cutoff_us:
            self._packets.popleft()
        for flow in batch.flows:
            self._flows[flow.id] = flow
        stale = [flow_id for flow_id, flow in self._flows.items() if flow.last_seen_us < cutoff_us]
        for flow_id in stale:
            del self._flows[flow_id]

    def _subjects(
        self, flows: tuple[NetworkFlow, ...], packets: tuple[NetworkPacket, ...]
    ) -> dict[str, Sequence[str]]:
        """Перечисляет субъектов каждого правила по содержимому снимка.

        Args:
            flows: активные потоки сессии.
            packets: пакеты сессии в горизонте.

        Returns:
            Отображение ``rule_id -> отсортированные ключи субъектов``.
        """
        initiators = sorted({flow.initiator_addr for flow in flows})
        targets: set[str] = set()
        for flow in flows:
            target = target_for_initiator(flow, flow.initiator_addr)
            if target is not None:
                targets.add(target[0])
        dns_sources = sorted({packet.src_addr for packet in packets if packet.dns_query_name})
        return {
            rule.rule_id: initiators
            if rule.rule_id in _INITIATOR_RULES
            else sorted(targets)
            if rule.rule_id in _DESTINATION_RULES
            else dns_sources
            if rule.rule_id == _DNS_RULE_ID
            else (self._session_id,)
            if rule.rule_id in _SESSION_RULES
            else ()
            for rule in self._rules
        }

    def _exceeding_streak(self) -> int:
        """Хвостовая серия превышающих окон истории в семантике Traffic Spike.

        Правила-оценщики считают «текущее» окно сами (``+1`` при превышении),
        поэтому здесь считается только серия по завершённым окнам: медиана
        трёх предыдущих окон как базис, превышение — ``rate > baseline *
        factor`` и ``rate > min_rate``.
        """
        traffic_rule = next(
            (rule for rule in self._rules if rule.rule_id == _TRAFFIC_SPIKE_RULE_ID),
            None,
        )
        if traffic_rule is None:
            return 0
        rates = [window.rate_bytes_per_s for window in self._completed]
        factor = parameter_int(traffic_rule, "factor", 5)
        minimum_rate = parameter_int(traffic_rule, "min_rate", 1_000_000)
        streak = 0
        for index, rate in enumerate(rates):
            previous = rates[max(0, index - _BASELINE_WINDOWS) : index]
            if len(previous) < _BASELINE_WINDOWS:
                streak = 0
                continue
            baseline = int(median(previous))
            exceeds = baseline > 0 and rate > baseline * factor and rate > minimum_rate
            streak = streak + 1 if exceeds else 0
        return streak


class ProductionDetectionFactory:
    """Продакшен-фабрика Engine и окон правил для конвейера захвата.

    Один экземпляр обслуживает все сессии: Engine создаётся на сессию
    (:meth:`engine_factory` вызывается Worker'ом в его потоке), а состояние
    окон живёт в LRU-кэше состояний по идентификатору сессии.
    """

    def __init__(
        self,
        rules: Sequence[DetectionRule],
        evaluators: Mapping[str, Evaluator],
    ) -> None:
        """Сохраняет композицию правил и evaluators.

        Args:
            rules: полный набор правил (включая отключённые — их исключает
                Engine); режим детектирования применён вызывающим кодом.
            evaluators: evaluators по идентификаторам правил, включая ML_RF.
        """
        self._rules = tuple(rules)
        self._evaluators = dict(evaluators)
        self._active_rules = tuple(rule for rule in self._rules if rule.config.enabled)
        self._horizon_us = (
            max(rule.config.window_ms for rule in self._rules) * _MICROSECONDS_IN_MILLISECOND
        )
        bucket_rule = next(
            (rule for rule in self._rules if rule.rule_id == _TRAFFIC_SPIKE_RULE_ID),
            None,
        )
        self._bucket_us = (
            bucket_rule.config.window_ms if bucket_rule is not None else _DEFAULT_BUCKET_MS
        ) * _MICROSECONDS_IN_MILLISECOND
        self._states: OrderedDict[str, _SessionDetectionState] = OrderedDict()

    def engine_factory(self, session_id: str) -> DetectionEngine:
        """Собирает Engine для одной сессии конвейера.

        Args:
            session_id: идентификатор сессии захвата.

        Returns:
            Новый экземпляр :class:`DetectionEngine` с общей композицией
            правил и evaluators.
        """
        return DetectionEngine(session_id, self._rules, domain_evaluators=self._evaluators)

    def window_factory(self, batch: DetectionBatch) -> Mapping[str, Sequence[RuleWindow]]:
        """Строит окна правил для батча конвейера.

        Args:
            batch: батч Worker'а с фактами, потоками и декодированными
                пакетами.

        Returns:
            Отображение окон по идентификаторам правил; пустое для батча без
                идентификатора сессии и без пакетного времени.
        """
        session_id = _session_of(batch)
        if session_id is None:
            return {}
        state = self._states.get(session_id)
        if state is None:
            state = _SessionDetectionState(
                session_id,
                self._active_rules,
                bucket_us=self._bucket_us,
                horizon_us=self._horizon_us,
            )
            self._states[session_id] = state
            while len(self._states) > _MAX_SESSIONS:
                self._states.popitem(last=False)
        else:
            self._states.move_to_end(session_id)
        return state.build_windows(batch)
