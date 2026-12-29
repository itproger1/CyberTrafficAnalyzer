"""Рабочий поток конвейера захвата: Q1 → декод → агрегация → Q2 (план §5.4).

Рабочий забирает кадры из ограниченной очереди Q1, декодирует их портом
:class:`~cybertraffic_analyzer.application.ports.PacketDecoderPort`, ведёт
инкрементальную агрегацию, синхронно запускает принадлежащий ему Detection
Engine и кладёт неизменяемые команды записи в ограниченную очередь Q2. Он не
читает источник, не открывает транзакций и не знает про SQLite — запись за ним
делает писатель (Шаг 6).

Три свойства, ради которых поток выделен отдельно:

* **ни один уже принятый кадр не теряется молча** — каждый кадр оканчивает одно
  из состояний AD-6 (план §13.6) и виден в счётчиках снимка;
* **нет deadlock** — каждое обращение к Q2 ограничено бюджетом
  ``shutdown_timeout_ms``, поэтому зависший или мёртвый писатель не удерживает
  рабочий поток;
* **завершение контролируемо** — рабочий останавливается только маркером конца
  Q1 (план §13.6 шаг 5: по флагу отмены он не останавливается, иначе уже
  принятые данные были бы брошены), после чего отдаёт остаток Q1 в
  ``frames_not_decoded``, финализует потоки и ставит терминальную команду.

Время: доменное — пакетное (``captured_at_us``), системное приходит только как
аргумент терминальной команды (:data:`Clock`); периодичность уборки и прогресса
считается по :func:`time.monotonic`. Часы реального времени (``time.time``) в
конвейере запрещены.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Final, TypeAlias

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionBatch,
    DetectionBatchResult,
    FlowUpdateFact,
    NewFlowFact,
    PacketFact,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    FlowBatchCommand,
    PipelineConfig,
    PipelineSnapshot,
    SessionFailCommand,
    SessionFinishCommand,
    SessionProgressCommand,
    WriteCommand,
)
from cybertraffic_analyzer.application.pipeline.aggregation import (
    AggregationFacts,
    FlowAggregatorState,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    CommandQueue,
    FrameItem,
    FrameQueue,
    KeepGoing,
    ReaderReport,
    ReportQueue,
    SnapshotSlot,
    StopCause,
    StopRequest,
    await_frame,
    deliver_close,
    deliver_command,
    drain_frames,
    take_report,
)
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    PacketDecoderPort,
    PacketSourcePort,
)
from cybertraffic_analyzer.domain.exceptions import DomainError, FlowMismatchError
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureSession,
    CaptureStatistics,
    RawFrame,
)
from cybertraffic_analyzer.domain.network.services.capture_service import (
    begin_close,
    complete_close,
    mark_failed,
    record_batch,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket

Clock: TypeAlias = Callable[[], int]
"""Источник системного времени, мкс UNIX (UTC): передаётся параметром, потому что
домен не читает часы сам, а терминальной команде нужен абсолютный момент."""

DetectionSink: TypeAlias = Callable[[DetectionBatch], None]
"""Legacy channel for consumers that only observe immutable detection batches."""

DetectionEngineFactory: TypeAlias = Callable[[str], DetectionEngine]
"""Build one session-bound Detection Engine in the Worker thread."""

DetectionWindowFactory: TypeAlias = Callable[[DetectionBatch], Mapping[str, Sequence[RuleWindow]]]
"""Build immutable evaluator windows for the Worker-owned Detection Engine."""

_MS_PER_SECOND: Final = 1000.0
"""Перевод миллисекунд конфигурации в секунды аргументов ожидания."""

_CANCEL_MESSAGE: Final = "сессия отменена пользователем"
"""Русская причина отказа сессии при отмене (план §13.6 шаг 10)."""

_SOURCE_DETAIL: Final = "источник кадров отказал"
"""Причина отказа сессии, когда читатель не оставил подробностей."""

_DOWNSTREAM_DETAIL: Final = "очередь записи недоступна — данные не записаны"
"""Подробности, когда Q2 перестала принимать команды."""

_IDLE_DETAIL: Final = "бюджет ожидания данных источника исчерпан — очередь кадров не закрыта"
"""Подробности эскалации: отмена есть, а маркера конца Q1 нет до конца бюджета."""


def _always_true() -> bool:
    """Возвращает «писатель жив», когда проверять нечем.

    Returns:
        Всегда ``True``.
    """
    return True


class ProcessingWorker:
    """Рабочий поток одной сессии: Q1 → декод → агрегация → Q2.

    Поток запускается явным :meth:`start` (демон с именем ``cta-worker-*``) и
    завершается сам: увидев маркер конца Q1, он дорабатывает остаток батча,
    убирает просроченные потоки, финализует все открытые потоки, отдаёт в Q2
    последние пачки и итоговый прогресс, ставит терминальную команду и только
    затем сообщает Q2 о конце (план §5.4 «Получив ``_CLOSE``»).

    Терминальная команда выбирается по причине завершения: конец источника →
    ``SessionFinishCommand``, отмена → ``SessionFailCommand`` с русской причиной
    отмены, отказ источника → ``SessionFailCommand`` с подробностями читателя,
    отказ писателя → команда не отправляется (очередь мертва, врать о
    финализации нельзя — остаются только журнал и снимок).

    Сессию рабочий не меняет: переход в терминальное состояние делает писатель
    через порт репозитория, получив сессию и ``finished_at_us`` отдельными
    аргументами (доменная :func:`~...mark_failed` умеет снимать только
    ``open``, а сессия к моменту финала уже может быть ``closing``).

    Изменяемое состояние (агрегатор, счётчики) принадлежит только этому потоку,
    поэтому блокировок здесь нет: единственная блокировка конвейера живёт в
    :class:`~...queueing.SnapshotSlot` (план §13.2, AD-2).
    """

    def __init__(
        self,
        *,
        session_id: str,
        session: CaptureSession,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        frames: FrameQueue,
        commands: CommandQueue,
        reports: ReportQueue,
        snapshots: SnapshotSlot,
        config: PipelineConfig,
        logger: AnalysisLogger,
        clock: Clock,
        stop: StopRequest | None = None,
        downstream_alive: KeepGoing | None = None,
        detection_sink: DetectionSink | None = None,
        detection_engine: DetectionEngine | None = None,
        detection_engine_factory: DetectionEngineFactory | None = None,
        detection_window_factory: DetectionWindowFactory | None = None,
    ) -> None:
        """Инициализирует рабочий поток одной сессии.

        Args:
            session_id: идентификатор сессии; непустой, входит в имя потока.
            session: нетерминальная сессия с ``finished_at_us is None`` и тем же
                идентификатором; её счётчики — стартовая точка учёта.
            source: порт-источник — нужен только потокобезопасный ``statistics``
                для счётчиков драйвера (план §5.4 п. 4).
            decoder: порт декодирования кадра в пакет.
            frames: ограниченная очередь Q1.
            commands: ограниченная очередь Q2.
            reports: одноразовый ящик отчётов читателя.
            snapshots: защищённый слот снимка конвейера.
            config: конфигурация (размер батча, период уборки, порог пачки,
                бюджет ожидания).
            logger: порт журналирования.
            clock: системное время, мкс UNIX (UTC), для терминальной команды.
            stop: общий флаг отмены конвейера; ``None`` — собственный опущенный
                флаг (одиночный запуск и тесты).
            downstream_alive: предикат живости писателя; ``None`` — считать
                живым.
            detection_sink: канал передачи батча фактов правилам-оценщикам;
                ``None`` — legacy-наблюдатель отключён.
            detection_engine: экземпляр движка, принадлежащий этому Worker-
                потоку; ``None`` — интеграция движка отключена.
            detection_engine_factory: фабрика одного Engine для этой session;
                вызывается в Worker-потоке перед обработкой первого батча.
            detection_window_factory: функция построения immutable
                ``RuleWindow`` из текущего ``DetectionBatch``. Обязательна при
                переданном Engine или его factory.

        Raises:
            ValueError: ``session_id`` пуст, идентификатор не совпал с
                идентификатором сессии, сессия уже терминальна либо имеет
                момент завершения.
        """
        if not session_id:
            raise ValueError("Идентификатор сессии рабочего не может быть пустым")
        if session.id != session_id:
            msg = f"Рабочий собран для {session_id}, а передана сессия {session.id}"
            raise ValueError(msg)
        if session.is_terminal or session.finished_at_us is not None:
            raise ValueError(f"Сессия {session_id} уже терминальна — обрабатывать нечего")
        self._session_id = session_id
        self._session = session
        self._source = source
        self._decoder = decoder
        self._frames = frames
        self._commands = commands
        self._reports = reports
        self._snapshots = snapshots
        self._config = config
        self._logger = logger
        self._clock = clock
        self._stop = stop if stop is not None else StopRequest()
        self._downstream_alive: KeepGoing = downstream_alive or _always_true
        self._detection_sink: DetectionSink | None = detection_sink
        if detection_engine is not None and detection_engine_factory is not None:
            raise ValueError("Рабочему передан и Detection Engine, и его factory")
        if (
            detection_engine is not None or detection_engine_factory is not None
        ) and detection_window_factory is None:
            raise ValueError("Для Detection Engine рабочему требуется detection_window_factory")
        if (
            detection_engine is not None or detection_engine_factory is not None
        ) and detection_sink is not None:
            raise ValueError("Detection Engine и legacy detection_sink нельзя подключать вместе")
        self._detection_engine = detection_engine
        self._detection_engine_factory = detection_engine_factory
        self._detection_window_factory = detection_window_factory
        self._aggregator = FlowAggregatorState(session_id)
        self._thread: threading.Thread | None = None
        self._drained = threading.Event()
        self._stats: CaptureStatistics = session.statistics
        self._report_cached: ReaderReport | None = None
        self._decode_errors = 0
        self._frames_decoded = 0
        self._frames_not_decoded = 0
        self._sweep_deadline = 0.0
        self._progress_deadline = 0.0
        self._idle_deadline: float | None = None
        self._delivery_deadline: float | None = None

    @property
    def session_id(self) -> str:
        """Возвращает идентификатор сессии рабочего."""
        return self._session_id

    @property
    def worker_drained(self) -> threading.Event:
        """Возвращает флаг «все данные переданы в Q2».

        Поднимается после постановки последней команды (в том числе
        терминальной) — до попытки поставить маркер конца, чтобы ожидание
        зависшего писателя не удерживало протокол остановки (план §13.6 шаг 5).
        """
        return self._drained

    def start(self) -> None:
        """Запускает рабочий поток.

        Raises:
            RuntimeError: рабочий уже запускали — ``Thread`` не перезапускается,
                а второй рабочий той же сессии означал бы двойную агрегацию.
        """
        if self._thread is not None:
            raise RuntimeError(f"Рабочий сессии {self._session_id} уже запущен")
        thread = threading.Thread(
            target=self._run,
            name=f"cta-worker-{self._session_id}",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def is_running(self) -> bool:
        """Проверяет, работает ли рабочий поток.

        Returns:
            ``True``, если поток запущен и ещё не завершён.
        """
        return self._thread is not None and self._thread.is_alive()

    def wait_done(self, timeout_s: float | None = None) -> bool:
        """Ждёт полного завершения потока (включая маркер конца Q2 и финальный снимок).

        Отличается от :attr:`worker_drained`: здесь дожидается ещё и доставки
        ``_CLOSE``, поэтому финальный снимок гарантированно опубликован.

        Args:
            timeout_s: максимальное ожидание; ``None`` — сколько потребуется.

        Returns:
            ``True``, если поток завершён (или не запускался).
        """
        thread = self._thread
        if thread is None:
            return True
        thread.join(timeout_s)
        return not thread.is_alive()

    def _run(self) -> None:
        """Тело потока: рабочий цикл, затем защищённый финал.

        Любое неучтённое исключение портит только эту сессию: оно переводит её в
        отказ участка записи, а финал выполняется в любом случае — иначе
        наблюдатель остался бы ждать ``worker_drained`` вечно.
        """
        try:
            if self._detection_engine_factory is not None:
                self._detection_engine = self._detection_engine_factory(self._session_id)
            cause, detail = self._pump()
        except Exception as exc:
            # Поток не имеет права умереть молча: без финала протокол остановки завис бы.
            self._logger.error(
                "Рабочий завершился непредвиденной ошибкой",
                session=self._session_id,
                error=str(exc),
            )
            cause, detail = StopCause.DOWNSTREAM_FAILED, str(exc)
        try:
            self._finish(cause, detail)
        except Exception as exc:
            self._logger.error(
                "Финал рабочего не завершён",
                session=self._session_id,
                error=str(exc),
            )
            self._drained.set()
        finally:
            self._detection_engine = None
            self._detection_engine_factory = None
            self._detection_window_factory = None

    def _pump(self) -> tuple[StopCause, str | None]:
        """Цикл: батч из Q1 → обработка; остановка только маркером конца.

        Короткий таймаут забора — штатная ситуация (источник молчит), а не
        ошибка: поток просыпается, проверяет писателя и бюджет, и ждёт дальше.
        По флагу отмены цикл сознательно **не** выходит: уже принятые кадры
        обязаны быть обработаны (план §13.6 шаг 5).

        Returns:
            Пару «причина завершения, подробности».
        """
        timeout_s = self._config.read_timeout_ms / _MS_PER_SECOND
        while True:
            if not self._downstream_alive():
                return self._delivery_lost()
            first = await_frame(self._frames, timeout_s=timeout_s)
            if first is None:
                escalation = self._idle_escalation()
                if escalation is not None:
                    return escalation
                continue
            batch, closed = self._collect(first)
            if not self._process(batch):
                return self._delivery_lost()
            if closed:
                return self._end_of_source()

    def _collect(self, first: FrameItem) -> tuple[list[RawFrame], bool]:
        """Добирает батч из Q1 до размера ``read_batch_frames``.

        Один блокирующий забор плюс дозабор не блокирующимися вызовами (план
        §5.4). Маркер конца распознаётся по типу элемента, а не по тождеству:
        рабочему нужна типизированная ветка «кадр», и так же заодно проверяется
        нарушение протокола — кадр после маркера конца не имеет права
        существовать и уходит в ``frames_not_decoded``, а не исчезает.

        Args:
            first: уже извлечённый из Q1 элемент.

        Returns:
            Пару «кадры батча, встретился ли маркер конца».
        """
        taken: list[FrameItem] = [first]
        taken.extend(drain_frames(self._frames, max_items=self._config.read_batch_frames - 1))
        batch: list[RawFrame] = []
        closed = False
        for item in taken:
            if isinstance(item, RawFrame):
                if closed:
                    self._frames_not_decoded += 1
                else:
                    batch.append(item)
            else:
                closed = True
        return batch, closed

    def _process(self, batch: Sequence[RawFrame]) -> bool:
        """Обрабатывает батч кадров и отдаёт готовые пачки в Q2.

        Порядок фиксирован планом §5.4 пп. 1–4: декод каждого кадра, уборка
        просроченных потоков по пакетному времени, отправка накопившихся пачек,
        учёт и публикация снимка, периодически — команда прогресса. Факты
        текущего батча собираются в исходном порядке пакетов и передаются
        оценщикам сразу после применения последнего пакета батча (M11.3).

        Args:
            batch: кадры, извлечённые из Q1.

        Returns:
            ``True``, если доставка в Q2 не прерывалась.
        """
        packets: list[PacketFact] = []
        new_flows: list[NewFlowFact] = []
        flow_updates: list[FlowUpdateFact] = []
        decoded: list[NetworkPacket] = []
        for frame in batch:
            applied = self._apply(frame)
            if applied is None:
                continue
            self._frames_decoded += 1
            packet_fact, facts, packet = applied
            if packet_fact is not None:
                packets.append(packet_fact)
            if facts.new_flow is not None:
                new_flows.append(facts.new_flow)
            if facts.flow_update is not None:
                flow_updates.append(facts.flow_update)
            if packet is not None:
                decoded.append(packet)
        if not self._dispatch_detection(packets, new_flows, flow_updates, decoded):
            return False
        self._sweep_due()
        if not self._flush_pending():
            return False
        stats = self._account()
        self._publish(stats)
        if self._progress_due():
            return self._progress(stats)
        return True

    def _apply(
        self, frame: RawFrame
    ) -> tuple[PacketFact | None, AggregationFacts, NetworkPacket | None] | None:
        """Декодирует кадр и применяет полученный пакет к агрегату.

        Битый кадр (``decode`` вернул ``None``) и отказ декодера — штатные
        рабочие данные: кадр уходит в ``decode_errors`` и в
        ``frames_not_decoded``, сессия живёт (план §4, §5.4 п. 1).
        :class:`~...FlowMismatchError` и прочий :class:`~...DomainError` из
        агрегатора — дефект кода или битый пакет: пакет пропускается с
        ``logger.error``, сессия тоже живёт (план §5.4 п. 2).

        Поля :class:`PacketFact` берутся из пакета 1:1 (``byte_count`` — это
        ``wire_bytes``): пакет уже прошёл доменную валидацию, поэтому
        пересчитывать или проверять значения повторно нельзя — источник факта
        обязан оставаться единственным (поправка D11).

        Args:
            frame: кадр из Q1.

        Returns:
            ``None`` — кадр не дал пакета (состояния S1/S2 AD-6); иначе тройку
            «факт пакета, факты применения, декодированный пакет». У пропущенного
            из-за ошибки агрегатора пакета фактов нет — тройку составляют
            ``None``, пустой :class:`AggregationFacts` и ``None`` (кадр при этом
            пакет дал, состояние S3).
        """
        try:
            packet = self._decoder.decode(frame)
        except DomainError as exc:
            self._decode_errors += 1
            self._frames_not_decoded += 1
            self._logger.warning(
                "Декодер отклонил кадр",
                session=self._session_id,
                seq=frame.seq,
                error=str(exc),
            )
            return None
        if packet is None:
            self._decode_errors += 1
            self._frames_not_decoded += 1
            return None
        try:
            facts = self._aggregator.apply(packet)
        except FlowMismatchError as exc:
            self._logger.error(
                "Пакет не соответствует ключу потока и пропущен",
                session=self._session_id,
                flow=exc.flow_id,
                seq=exc.packet_seq,
            )
            return None, AggregationFacts(), None
        except DomainError as exc:
            self._logger.error(
                "Агрегатор отклонил пакет и пропустил его",
                session=self._session_id,
                seq=packet.seq,
                error=str(exc),
            )
            return None, AggregationFacts(), None
        packet_fact = PacketFact(
            captured_at_us=packet.captured_at_us,
            src_addr=packet.src_addr,
            dst_addr=packet.dst_addr,
            dst_port=packet.dst_port,
            byte_count=packet.wire_bytes,
            dns_query_name=packet.dns_query_name,
        )
        return packet_fact, facts, packet

    def _dispatch_detection(
        self,
        packets: Sequence[PacketFact],
        new_flows: Sequence[NewFlowFact],
        flow_updates: Sequence[FlowUpdateFact],
        decoded: Sequence[NetworkPacket],
    ) -> bool:
        """Передаёт текущий batch в legacy sink или Worker-owned Engine.

        ``DetectionBatch`` создаётся только при активном sink или Engine.
        Engine вызывается синхронно в потоке Worker, его mutable state не
        покидает Worker, а каждое ``DetectionEmission`` сразу поступает в
        существующий bounded Q2 через тот же backpressure budget.

        Батч дополняется полными сущностями: активными потоками агрегатора и
        декодированными пакетами батча — production-окнам правил и ML-инференсу
        нужны поля, которых нет в фактах (``synack_seen``, ``session_id``
        пакета, полный ``FlowKey``).

        Args:
            packets: факты пакетов батча в порядке обработки.
            new_flows: факты новых потоков батча в порядке пакетов.
            flow_updates: факты переходов ``synack_seen`` в порядке пакетов.
            decoded: декодированные пакеты батча в том же порядке.

        Returns:
            ``False`` только если emission-команда не принята Q2.
        """
        if self._detection_sink is None and self._detection_engine is None:
            return True
        if not packets and not new_flows and not flow_updates:
            return True
        batch = DetectionBatch(
            packets=tuple(packets),
            new_flows=tuple(new_flows),
            flow_updates=tuple(flow_updates),
            flows=self._aggregator.active_flows,
            decoded_packets=tuple(decoded),
        )
        engine = self._detection_engine
        if engine is not None:
            window_factory = self._detection_window_factory
            assert window_factory is not None
            result = engine.process_detection_batch(batch, window_factory(batch))
            self._log_detection_errors(result)
            return all(self._deliver(emission.to_command()) for emission in result.emissions)
        sink = self._detection_sink
        assert sink is not None
        sink(batch)
        return True

    def _log_detection_errors(self, result: DetectionBatchResult) -> None:
        """Expose isolated rule errors without stopping the Worker."""
        for evaluation in result.evaluations:
            if evaluation.error_message is not None:
                self._logger.error(
                    "Оценщик правила изолирован движком",
                    session=self._session_id,
                    rule_id=evaluation.rule_id,
                    subject=evaluation.subject_key,
                    error=evaluation.error_message,
                )

    def _sweep_due(self) -> None:
        """Убирает просроченные потоки по пакетному времени, если срок наступил.

        Время уборки — метка последнего пакета, а не часы реального времени:
        иначе повторный импорт файла закрыл бы все потоки мгновенно. Период
        считается по монотонным часам, потому что это внутренний темп потока.
        """
        now_packet_us = self._aggregator.last_packet_us
        if now_packet_us <= 0:
            return
        now = time.monotonic()
        if now < self._sweep_deadline:
            return
        self._aggregator.sweep(now_packet_us)
        self._sweep_deadline = now + self._config.sweep_interval_ms / _MS_PER_SECOND

    def _flush_pending(self) -> bool:
        """Отправляет в Q2 все пачки закрытых потоков, достигшие порога.

        Цикл, а не одиночная проверка: после большой уборки закрытых потоков
        может быть больше одной пачки, и оставлять их в памяти до следующего
        батча значило бы держать лишнее (план §5.4 п. 3).

        Returns:
            ``True``, если ни одна пачка не отклонена очередью.
        """
        while self._aggregator.pending_closed >= self._config.commit_batch_rows:
            flows = self._aggregator.take_closed(self._config.commit_batch_rows)
            if not self._deliver(FlowBatchCommand(flows=flows)):
                return False
        return True

    def _flush_all(self) -> bool:
        """Отправляет в Q2 весь остаток закрытых потоков — финальная пачка.

        Returns:
            ``True``, если пачка принята (или её не было).
        """
        flows = self._aggregator.take_all_closed()
        if not flows:
            return True
        return self._deliver(FlowBatchCommand(flows=flows))

    def _deliver(self, command: WriteCommand) -> bool:
        """Ставит команду в Q2, ограничив ожидание бюджетом завершения.

        Политика Q2 — «не терять молча»: попытка повторяется, пока писатель жив
        и бюджет не исчерпан. Отказ фиксируется в журнале, и вызывающий обязан
        учесть содержимое команды как незаписанное.

        Args:
            command: команда записи.

        Returns:
            ``True``, если команда принята очередью.
        """
        self._delivery_deadline = self._budget_deadline()
        accepted = deliver_command(
            command,
            self._commands,
            timeout_s=self._config.read_timeout_ms / _MS_PER_SECOND,
            keep_going=self._delivery_allowed,
        )
        self._delivery_deadline = None
        if not accepted:
            self._logger.warning(
                "Команда записи не принята очередью Q2 — данные учтены незаписанными",
                session=self._session_id,
                command=type(command).__name__,
            )
            return False
        return True

    def _delivery_allowed(self) -> bool:
        """Предикат доставки: писатель жив и бюджет ожидания не исчерпан.

        Именно ограничение бюджета по времени отличает «ждём медленного
        писателя» от deadlock: зависший писатель не удерживает рабочий поток
        дольше ``shutdown_timeout_ms`` (постановка §8).

        Returns:
            ``True``, если попытку ставить можно.
        """
        if not self._downstream_alive():
            return False
        deadline = self._delivery_deadline
        if deadline is None:
            return True
        return time.monotonic() < deadline

    def _budget_deadline(self) -> float:
        """Возвращает момент, после которого ждать места в Q2 бессмысленно.

        Returns:
            Значение монотонных часов.
        """
        return time.monotonic() + self._config.shutdown_timeout_ms / _MS_PER_SECOND

    def _idle_escalation(self) -> tuple[StopCause, str | None] | None:
        """Проверяет, исчерпан ли бюджет ожидания данных после запроса остановки.

        Отсчёт начинается с первого холостого пробуждения после отмены и
        сбрасывается, пока кадры продолжают приходить: читатель, дочитывающий
        большой файл, — не зависший писатель. Эскалация нужна, чтобы поток не
        ждал маркер конца, который может и не прийти.

        Причина берётся из запроса остановки, а не назначается «отказом
        писателя»: план §13.6 относит эскалацию к шагу 10′, где статус
        производен от реальной причины. Отмена обязана остаться отменой — с
        терминальным отказом сессии и русской причиной, а не превратиться в
        «данные не записаны», который к тому же отменил бы постановку
        терминальной команды.

        Returns:
            Пару «причина, подробности» при исчерпанном бюджете либо ``None``,
            пока бюджет действует.
        """
        if not self._stop.stopped():
            return None
        if self._idle_deadline is None:
            self._idle_deadline = self._budget_deadline()
            return None
        if time.monotonic() < self._idle_deadline:
            return None
        reason = self._stop.reason()
        if reason is None:
            return StopCause.DOWNSTREAM_FAILED, _IDLE_DETAIL
        cause, stop_detail = reason
        detail = f"{_IDLE_DETAIL}: {stop_detail}" if stop_detail else _IDLE_DETAIL
        return cause, detail

    def _account(self) -> CaptureStatistics:
        """Обновляет счётчики сессии накопительными значениями источника.

        ``frames_dropped_queue`` берётся из отчёта читателя (источник про Q1 не
        знает), поэтому до отчёта остаётся прежним; ``decode_errors`` — счётчик
        рабочего. Уменьшение любого счётчика домен запрещает.

        Returns:
            Новые накопительные счётчики сессии.
        """
        source_stats = self._source.statistics()
        report = self._report()
        self._stats = record_batch(
            self._stats,
            source_stats.frames_received,
            source_stats.frames_dropped_driver,
            report.frames_dropped_queue if report is not None else 0,
            decode_errors=self._decode_errors,
            bytes_received=source_stats.bytes_received,
        )
        return self._stats

    def _progress(self, stats: CaptureStatistics) -> bool:
        """Ставит в Q2 команду прогресса с абсолютными счётчиками.

        Args:
            stats: абсолютные счётчики сессии на момент команды.

        Returns:
            ``True``, если команда принята.
        """
        return self._deliver(SessionProgressCommand(stats=stats))

    def _progress_due(self) -> bool:
        """Проверяет срок публикации прогресса и переносит его.

        Период равен ``commit_interval_ms``: чаще, чем писатель делает коммитов,
        прогресс всё равно не виден, а каждая команда — место в ограниченной Q2.

        Returns:
            ``True``, если команду прогресса пора ставить.
        """
        now = time.monotonic()
        if now < self._progress_deadline:
            return False
        self._progress_deadline = now + self._config.commit_interval_ms / _MS_PER_SECOND
        return True

    def _report(self) -> ReaderReport | None:
        """Забирает (и кэширует) отчёт читателя, не блокируясь.

        Кэш нужен, чтобы отчёт читателя не пропадал: ящик одноразовый, а
        счётчики нужны и промежуточным снимкам, и финалу.

        Returns:
            Отчёт читателя либо ``None``, если он ещё не опубликован.
        """
        if self._report_cached is None:
            self._report_cached = take_report(self._reports)
        return self._report_cached

    def _publish(self, stats: CaptureStatistics) -> None:
        """Публикует промежуточный снимок конвейера.

        ``frames_read`` восстанавливается из состояния самого рабочего
        (обработано + не декодировано + остаток Q1) — это ровно множество
        кадров, успевших попасть в Q1; отчёт читателя для этого не нужен.

        Args:
            stats: накопительные счётчики сессии.
        """
        q1_depth = self._frames.qsize()
        self._snapshots.publish_snapshot(
            self._snapshot(
                stats,
                frames_read=self._frames_decoded + self._frames_not_decoded + q1_depth,
                q1_depth=q1_depth,
                degraded=False,
                last_error=None,
            )
        )

    def _publish_final(
        self,
        stats: CaptureStatistics,
        report: ReaderReport | None,
        *,
        degraded: bool,
        last_error: str | None,
    ) -> None:
        """Публикует финальный снимок с авторитетными числами читателя.

        Args:
            stats: накопительные счётчики сессии.
            report: отчёт читателя либо ``None``, если он не пришёл.
            degraded: ``True`` при отказе участка записи.
            last_error: текст последней деградации либо ``None``.
        """
        q1_depth = self._frames.qsize()
        frames_read = (
            report.frames_delivered
            if report is not None
            else self._frames_decoded + self._frames_not_decoded + q1_depth
        )
        self._snapshots.publish_snapshot(
            self._snapshot(
                stats,
                frames_read=frames_read,
                q1_depth=q1_depth,
                degraded=degraded,
                last_error=last_error,
            )
        )

    def _snapshot(
        self,
        stats: CaptureStatistics,
        *,
        frames_read: int,
        q1_depth: int,
        degraded: bool,
        last_error: str | None,
    ) -> PipelineSnapshot:
        """Собирает целиком готовый frozen-снимок.

        ``events_written``/``events_not_written`` всегда ``0``: детекции событий
        в M10 нет, а счёт записанных событий ведёт писатель (план §5.5).

        Args:
            stats: накопительные счётчики сессии.
            frames_read: кадров доставлено в Q1 (состояние S1 AD-6).
            q1_depth: глубина Q1 на момент снимка.
            degraded: флаг деградации записи.
            last_error: текст последней деградации либо ``None``.

        Returns:
            Снимок для слота.
        """
        return PipelineSnapshot(
            session_id=self._session_id,
            session_state=self._session.state,
            statistics=stats,
            flows_open=self._aggregator.flows_open,
            flows_closed=self._aggregator.flows_closed,
            events_written=0,
            events_not_written=0,
            writer_degraded=degraded,
            last_error=last_error,
            frames_read=frames_read,
            frames_decoded=self._frames_decoded,
            frames_not_decoded=self._frames_not_decoded,
            flows_not_persisted=0,
            q1_depth=q1_depth,
            q2_depth=self._commands.qsize(),
        )

    def _end_of_source(self) -> tuple[StopCause, str | None]:
        """Возвращает причину завершения из отчёта читателя.

        Returns:
            Пару «причина, подробности»; при отсутствии отчёта — конец файла.
        """
        report = self._report()
        if report is None:
            return StopCause.SOURCE_EXHAUSTED, None
        return report.cause, report.detail

    def _delivery_lost(self) -> tuple[StopCause, str | None]:
        """Возвращает причину выхода, когда доставка в Q2 прекратилась.

        Зафиксированная отмена приоритетнее: она уже означает терминальный
        отказ сессии с русской причиной, а не ложный успех.

        Returns:
            Пару «причина, подробности».
        """
        reason = self._stop.reason()
        if reason is not None:
            return reason
        return StopCause.DOWNSTREAM_FAILED, _DOWNSTREAM_DETAIL

    def _terminal_command(self, cause: StopCause, detail: str | None) -> WriteCommand | None:
        """Строит терминальную команду по причине завершения.

        ``finished_at_us`` приходит из :data:`Clock` отдельным аргументом —
        доменное время пакетное, системное в сущность не записывается.

        Args:
            cause: причина завершения рабочего цикла.
            detail: подробности причины.

        Returns:
            Команда финализации/отказа либо ``None`` при отказе участка записи:
            в мёртвую очередь ставить нечего, а объявлять сессию
            финализованной, когда её не записали, запрещено.
        """
        finished_at_us = self._clock()
        if cause is StopCause.SOURCE_EXHAUSTED:
            closing = begin_close(replace(self._session, statistics=self._stats))
            closed = complete_close(closing, finished_at_us)
            return SessionFinishCommand(session=closed, finished_at_us=finished_at_us)
        if cause is StopCause.CANCELLED:
            failed = mark_failed(replace(self._session, statistics=self._stats), finished_at_us)
            return SessionFailCommand(
                session=failed,
                finished_at_us=finished_at_us,
                error_message=_CANCEL_MESSAGE,
            )
        if cause is StopCause.SOURCE_FAILED:
            failed = mark_failed(replace(self._session, statistics=self._stats), finished_at_us)
            return SessionFailCommand(
                session=failed,
                finished_at_us=finished_at_us,
                error_message=detail if detail else _SOURCE_DETAIL,
            )
        return None

    def _finish(self, cause: StopCause, detail: str | None) -> None:
        """Завершает обработку: остаток Q1 → финализация → финальные команды → ``_CLOSE``.

        Порядок жёсткий (план §5.4 «Получив ``_CLOSE``», §13.6 шаги 5–9):
        доработать остатки, финализовать открытые потоки относительно последней
        метки пакета, отдать последние пачки и итоговый прогресс, поставить
        терминальную команду, поднять ``worker_drained`` — и только затем
        сообщать Q2 о конце. Маркер ставится последним, чтобы писатель увидел
        терминальную команду раньше него (FIFO-гарантия Q2).

        Args:
            cause: причина завершения рабочего цикла.
            detail: подробности причины.
        """
        self._drain_remainder()
        report = self._report()
        self._aggregator.finalize()
        self._flush_all()
        stats = self._account()
        terminal = self._terminal_command(cause, detail)
        if terminal is not None:
            self._deliver(terminal)
        self._drained.set()
        closed = self._close_commands()
        degraded = cause is StopCause.DOWNSTREAM_FAILED
        self._publish_final(
            stats,
            report,
            degraded=degraded,
            last_error=detail if degraded else None,
        )
        self._logger.info(
            "Рабочий завершён",
            session=self._session_id,
            cause=cause.value,
            decoded=self._frames_decoded,
            not_decoded=self._frames_not_decoded,
            not_persisted=self._commands.accounting_snapshot().flows_not_persisted,
            flows_closed=self._aggregator.flows_closed,
            close_delivered=closed,
        )

    def _drain_remainder(self) -> None:
        """Списывает остаток Q1 в ``frames_not_decoded`` и ищет маркер конца.

        Вызывается только на финале: в штатном пути Q1 уже пуста, а при
        досрочном выходе (отказ писателя, эскалация бюджета) уже принятые кадры
        обязаны быть учтены как не декодированные, а не исчезнуть (план §13.6).
        """
        while True:
            taken = drain_frames(self._frames, max_items=self._config.read_batch_frames)
            if not taken:
                return
            for item in taken:
                if isinstance(item, RawFrame):
                    self._frames_not_decoded += 1

    def _close_commands(self) -> bool:
        """Сообщает Q2 о конце данных, ограничив ожидание бюджетом.

        Returns:
            ``True``, если маркер конца принят очередью.
        """
        self._delivery_deadline = self._budget_deadline()
        closed = deliver_close(
            self._commands,
            timeout_s=self._config.read_timeout_ms / _MS_PER_SECOND,
            keep_going=self._delivery_allowed,
        )
        self._delivery_deadline = None
        if not closed:
            self._logger.warning(
                "Маркер конца не поставлен в очередь команд — писатель не узнаёт о финале",
                session=self._session_id,
            )
        return closed
