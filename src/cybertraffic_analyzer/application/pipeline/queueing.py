"""Очереди конвейера, флаг остановки и защищённый слот снимка (план §5.3, §13.2).

Модуль — единственное место конвейера, где живут примитивы многопоточности, и
набор их жёстко ограничен планом §13.2 (AD-2): ``queue.Queue``,
``threading.Event``, ``threading.Lock`` — к ним добавляются
``threading.Thread`` и ``time.monotonic`` в модулях-потоках. ``time.time()`` и
wall-clock в конвейере запрещены: порядок и таймауты считаются по монотонным
часам и по меткам пакетов.

Исключения ``queue.Full``/``queue.Empty`` неотделимы от ``queue.Queue`` — они
её штатная семантика переполнения и опустошения, а не отдельные примитивы.

Очереди всегда ограничены: глубина приходит из ``PipelineConfig`` (план §13.3,
AD-3). Неограниченная очередь запрещена как класс — иначе разрастание памяти
при медленном писателе осталось бы неучтённым.
"""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Final, TypeAlias, cast

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    EventIncidentCommand,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    FlowBatchCommand,
    PipelineSnapshot,
    SessionFailCommand,
    SessionFinishCommand,
    SessionProgressCommand,
    WriteCommand,
)
from cybertraffic_analyzer.domain.network.entities.capture import RawFrame

_MIN_MAXSIZE: Final = 1
"""Минимальная глубина очереди; ``queue.Queue`` трактует ``0`` как «без предела»."""


class _CloseSentinel:
    """Маркер конца очереди: данных больше не будет.

    Не является DTO и не покидает конвейер: наружу не отдаётся, распознаётся
    только через :func:`is_close` сравнением по тождеству. Один экземпляр
    служит одновременно для Q1 и Q2 — очередям достаточно различать «конец» и
    «не конец», а не происхождение маркера.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        """Возвращает служебное имя для логов и отладочных дампов."""
        return "<CTA_CLOSE>"


_CLOSE: Final = _CloseSentinel()
"""Единственный экземпляр маркера конца очереди."""


def is_close(item: object) -> bool:
    """Проверяет, является ли элемент очереди маркером конца.

    Args:
        item: элемент, извлечённый из очереди конвейера.

    Returns:
        ``True`` только для единственного экземпляра ``_CLOSE``.
    """
    return item is _CLOSE


FrameItem: TypeAlias = RawFrame | _CloseSentinel
"""Элемент Q1: кадр либо маркер конца."""

CommandItem: TypeAlias = WriteCommand | _CloseSentinel
"""Элемент Q2: неизменяемая команда записи либо маркер конца."""

FrameQueue: TypeAlias = queue.Queue[FrameItem]
"""Очередь кадров Q1 (источник → рабочий)."""


@dataclass(frozen=True, slots=True)
class CommandCounts:
    """Счётчики команд, без хранения самих объектов ``WriteCommand``."""

    commands: int = 0
    flow_rows: int = 0
    events: int = 0
    repeat_updates: int = 0


@dataclass(frozen=True, slots=True)
class _Offer:
    """Идентификатор одной попытки доставки и размер её payload."""

    delivery_id: int
    command_identity: int
    counts: CommandCounts


@dataclass(frozen=True, slots=True)
class CommandAccountingSnapshot:
    """Неизменяемый срез Q2 accounting без ссылок на команды."""

    offered: CommandCounts
    queued: CommandCounts
    pending: CommandCounts
    committing: CommandCounts
    outcome_unknown: CommandCounts
    committed: CommandCounts
    not_written: CommandCounts
    repeat_updates_written: int = 0
    repeat_updates_not_written: int = 0

    @property
    def flows_not_persisted(self) -> int:
        """Return only Flow rows confirmed not written."""
        return self.not_written.flow_rows

    @property
    def events_not_written(self) -> int:
        """Return only Events confirmed not written."""
        return self.not_written.events


@dataclass(frozen=True, slots=True)
class _AccountingState:
    offered: CommandCounts = CommandCounts()
    queued: CommandCounts = CommandCounts()
    pending: CommandCounts = CommandCounts()
    committing: CommandCounts = CommandCounts()
    outcome_unknown: CommandCounts = CommandCounts()
    committed: CommandCounts = CommandCounts()
    not_written: CommandCounts = CommandCounts()
    offers: tuple[_Offer, ...] = ()
    next_delivery_id: int = 1


_WRITE_COMMAND_TYPES = (
    FlowBatchCommand,
    EventCommand,
    SessionProgressCommand,
    SessionFinishCommand,
    SessionFailCommand,
    RepeatUpdateCommand,
    EventIncidentCommand,
    RepeatIncidentCommand,
    AcknowledgeEventCommand,
    CloseEventCommand,
)


def command_counts(command: WriteCommand) -> CommandCounts:
    """Return one command's accounting size without retaining the command."""
    if isinstance(command, FlowBatchCommand):
        return CommandCounts(commands=1, flow_rows=len(command.flows))
    if isinstance(command, EventCommand):
        return CommandCounts(commands=1, events=1)
    if isinstance(command, EventIncidentCommand):
        return CommandCounts(commands=1, events=1)
    if isinstance(command, (RepeatUpdateCommand, RepeatIncidentCommand)):
        return CommandCounts(commands=1, repeat_updates=1)
    if isinstance(command, (AcknowledgeEventCommand, CloseEventCommand)):
        return CommandCounts(commands=1)
    return CommandCounts(commands=1)


def batch_counts(commands: Sequence[WriteCommand]) -> CommandCounts:
    """Count a Writer batch directly from its owned command objects."""
    result = CommandCounts()
    for command in commands:
        result = _add_counts(result, command_counts(command))
    return result


def _add_counts(left: CommandCounts, right: CommandCounts) -> CommandCounts:
    return CommandCounts(
        commands=left.commands + right.commands,
        flow_rows=left.flow_rows + right.flow_rows,
        events=left.events + right.events,
        repeat_updates=left.repeat_updates + right.repeat_updates,
    )


def _subtract_counts(left: CommandCounts, right: CommandCounts) -> CommandCounts:
    values = (
        left.commands - right.commands,
        left.flow_rows - right.flow_rows,
        left.events - right.events,
        left.repeat_updates - right.repeat_updates,
    )
    if min(values) < 0:
        raise RuntimeError("Q2 accounting transition exceeds its source bucket")
    return CommandCounts(*values)


class CommandQueue(queue.Queue[CommandItem]):
    """Bounded Q2 queue with accounting guarded by Queue's existing mutex."""

    def __init__(self, maxsize: int) -> None:
        """Initialize standard Queue semantics and an empty immutable ledger."""
        super().__init__(maxsize=maxsize)
        self._accounting = _AccountingState()
        self._terminal_enqueued = False

    def begin_delivery(self, command: WriteCommand) -> int:
        """Register one producer offer before its first potentially blocking put."""
        counts = command_counts(command)
        with self.mutex:
            state = self._accounting
            delivery_id = state.next_delivery_id
            offer = _Offer(delivery_id, id(command), counts)
            self._accounting = replace(
                state,
                offered=_add_counts(state.offered, counts),
                offers=(*state.offers, offer),
                next_delivery_id=delivery_id + 1,
            )
            return delivery_id

    def fail_delivery(self, delivery_id: int) -> None:
        """Close an unsuccessful offer exactly once as not-written."""
        with self.mutex:
            state = self._accounting
            offer = next(
                (candidate for candidate in state.offers if candidate.delivery_id == delivery_id),
                None,
            )
            if offer is None:
                return
            self._accounting = replace(
                state,
                offered=_subtract_counts(state.offered, offer.counts),
                not_written=_add_counts(state.not_written, offer.counts),
                offers=tuple(
                    candidate for candidate in state.offers if candidate.delivery_id != delivery_id
                ),
            )

    def put_offered(self, item: WriteCommand, delivery_id: int, timeout: float) -> None:
        """Put one registered offer, preserving ``Queue.put`` timeout semantics."""
        if timeout < 0:
            raise ValueError("'timeout' must be a non-negative number")
        with self.not_full:
            if self.maxsize > 0:
                endtime = time.monotonic() + timeout
                while self._qsize() >= self.maxsize:
                    remaining = endtime - time.monotonic()
                    if remaining <= 0.0:
                        raise queue.Full
                    self.not_full.wait(remaining)
            self._enqueue(item, delivery_id)
            self.unfinished_tasks += 1
            self.not_empty.notify()

    def put_moderation_offered(self, item: WriteCommand, delivery_id: int, timeout: float) -> bool:
        """Put moderation before terminal admission, or reject it atomically.

        Returns ``False`` when a terminal session command was already queued or
        taken by the Writer. The terminal marker remains a FIFO boundary even
        after the command leaves the queue, so moderation can never be accepted
        behind it.
        """
        if timeout < 0:
            raise ValueError("'timeout' must be a non-negative number")
        with self.not_full:
            if self._terminal_admitted():
                return False
            if self.maxsize > 0:
                endtime = time.monotonic() + timeout
                while self._qsize() >= self.maxsize:
                    remaining = endtime - time.monotonic()
                    if remaining <= 0.0:
                        raise queue.Full
                    self.not_full.wait(remaining)
                    if self._terminal_admitted():
                        return False
            self._enqueue(item, delivery_id)
            self.unfinished_tasks += 1
            self.not_empty.notify()
            return True

    def _terminal_admitted(self) -> bool:
        """Read terminal admission without narrowing the mutable flag."""
        return self._terminal_enqueued

    def _put(self, item: CommandItem) -> None:
        """Track direct standard ``put`` calls and append under Queue's mutex."""
        self._enqueue(item, None)

    def _enqueue(self, item: CommandItem, delivery_id: int | None) -> None:
        """Append and transition offered → queued without a post-append failure point."""
        state = self._accounting
        counts = command_counts(item) if isinstance(item, _WRITE_COMMAND_TYPES) else CommandCounts()
        offer = next(
            (
                candidate
                for candidate in state.offers
                if candidate.delivery_id == delivery_id and candidate.command_identity == id(item)
            ),
            None,
        )
        if offer is not None:
            new_state = replace(
                state,
                offered=_subtract_counts(state.offered, offer.counts),
                queued=_add_counts(state.queued, counts),
                offers=tuple(
                    candidate
                    for candidate in state.offers
                    if candidate.delivery_id != offer.delivery_id
                ),
            )
        else:
            new_state = replace(state, queued=_add_counts(state.queued, counts))
        super()._put(item)
        if isinstance(item, (SessionFinishCommand, SessionFailCommand)):
            self._terminal_enqueued = True
        self._accounting = new_state

    def _get(self) -> CommandItem:
        """Transition queued → pending under Queue's existing mutex."""
        item = self.queue[0]
        counts = command_counts(item) if isinstance(item, _WRITE_COMMAND_TYPES) else CommandCounts()
        state = self._accounting
        new_state = replace(
            state,
            queued=_subtract_counts(state.queued, counts),
            pending=_add_counts(state.pending, counts),
        )
        removed = super()._get()
        self._accounting = new_state
        return removed

    def take_into(self, batch: list[WriteCommand]) -> CommandItem:
        """Atomically move Q2 head into Writer's actual pending batch."""
        with self.not_empty:
            if not self._qsize():
                raise queue.Empty
            item = self.queue[0]
            appended = False
            if isinstance(item, _WRITE_COMMAND_TYPES):
                batch.append(item)
                appended = True
            elif not is_close(item):
                raise TypeError(f"Неизвестная команда Q2: {type(item).__name__}")
            try:
                removed = self._get()
            except BaseException:
                if appended:
                    batch.pop()
                raise
            self.not_full.notify()
            return removed

    def _transition(
        self,
        source: str,
        target: str,
        counts: CommandCounts,
    ) -> None:
        """Move one batch between ledger buckets under Queue's mutex."""
        if source not in {
            "pending",
            "committing",
            "outcome_unknown",
        } or target not in {
            "pending",
            "committing",
            "outcome_unknown",
            "committed",
            "not_written",
        }:
            raise ValueError("Недопустимый переход Q2 accounting")
        with self.mutex:
            state = self._accounting
            source_counts = getattr(state, source)
            target_counts = getattr(state, target)
            updated = replace(
                cast(Any, state),
                **{
                    source: _subtract_counts(source_counts, counts),
                    target: _add_counts(target_counts, counts),
                },
            )
            self._accounting = cast(_AccountingState, updated)

    def mark_committing(self, counts: CommandCounts, *, from_unknown: bool = False) -> None:
        """Move pending or uncertain commands into an active COMMIT attempt."""
        self._transition("outcome_unknown" if from_unknown else "pending", "committing", counts)

    def mark_retryable(self, counts: CommandCounts) -> None:
        """Return a confirmed-rollback batch to pending for another attempt."""
        self._transition("committing", "pending", counts)

    def mark_committed(self, counts: CommandCounts) -> None:
        """Mark a batch committed only after repository COMMIT returned successfully."""
        self._transition("committing", "committed", counts)

    def mark_outcome_unknown(self, counts: CommandCounts) -> None:
        """Keep a batch unresolved when COMMIT/rollback outcome is ambiguous."""
        self._transition("committing", "outcome_unknown", counts)

    def mark_not_written(self, counts: CommandCounts, *, source: str = "pending") -> None:
        """Mark a definitely unpersisted batch after its retry policy terminates."""
        self._transition(source, "not_written", counts)

    def accounting_snapshot(self) -> CommandAccountingSnapshot:
        """Return a consistent immutable ledger snapshot under Queue's mutex."""
        with self.mutex:
            state = self._accounting
            return CommandAccountingSnapshot(
                offered=state.offered,
                queued=state.queued,
                pending=state.pending,
                committing=state.committing,
                outcome_unknown=state.outcome_unknown,
                committed=state.committed,
                not_written=state.not_written,
                repeat_updates_written=state.committed.repeat_updates,
                repeat_updates_not_written=state.not_written.repeat_updates,
            )


def _checked_maxsize(maxsize: int, name: str) -> None:
    """Проверяет, что глубина очереди конечна и положительна.

    Args:
        maxsize: проверяемая глубина.
        name: название очереди для сообщения об ошибке.

    Raises:
        ValueError: ``maxsize`` меньше ``_MIN_MAXSIZE`` — то есть очередь
            вышла бы неограниченной.
    """
    if maxsize < _MIN_MAXSIZE:
        msg = f"Глубина {name} обязана быть не меньше {_MIN_MAXSIZE}, получено {maxsize}"
        raise ValueError(msg)


def create_frame_queue(maxsize: int) -> FrameQueue:
    """Создаёт ограниченную очередь кадров Q1.

    Args:
        maxsize: глубина очереди из ``PipelineConfig.queue_maxsize``.

    Returns:
        Пустая ограниченная очередь.

    Raises:
        ValueError: ``maxsize`` меньше 1.
    """
    _checked_maxsize(maxsize, "очереди кадров Q1")
    return queue.Queue(maxsize=maxsize)


def create_command_queue(maxsize: int) -> CommandQueue:
    """Создаёт ограниченную очередь команд записи Q2.

    Args:
        maxsize: глубина очереди из ``PipelineConfig.event_queue_maxsize``.

    Returns:
        Пустая ограниченная очередь.

    Raises:
        ValueError: ``maxsize`` меньше 1.
    """
    _checked_maxsize(maxsize, "очереди команд Q2")
    return CommandQueue(maxsize=maxsize)


class StopCause(StrEnum):
    """Причина остановки конвейера, которую фиксирует инициатор остановки."""

    SOURCE_EXHAUSTED = "source_exhausted"
    """Источник исчерпан — штатное завершение чтения."""

    CANCELLED = "cancelled"
    """Отмена пользователем."""

    SOURCE_FAILED = "source_failed"
    """Отказ источника при чтении."""

    DOWNSTREAM_FAILED = "downstream_failed"
    """Отказ участка ниже по потоку: рабочего или писателя."""


class StopRequest:
    """Флаг отмены с причиной; один объект на конвейер.

    Причина пишется строго до ``Event.set()`` и читается только после того, как
    флаг наблюден поднятым. Чтение идёт через ``Event.wait(0)``: он всегда
    захватывает внутренний lock события, поэтому наблюдатель видит записанную
    причину, не полагаясь на атомарность присваивания атрибута. Отдельного
    ``threading.Lock`` здесь нет — единственная блокировка конвейера живёт в
    :class:`SnapshotSlot` (план §13.2.1).

    Первый вызов :meth:`request` побеждает: последующие причины не перезаписывают
    зафиксированную. Если отмена приходит одновременно с концом файла, исход
    недетерминирован по конструкции (оба события терминальны) и фиксируется
    фактически первой записанной причиной.
    """

    def __init__(self) -> None:
        """Инициализирует опущенный флаг и пустую причину."""
        self._event = threading.Event()
        self._cause: StopCause | None = None
        self._detail: str | None = None

    def request(self, cause: StopCause, detail: str | None = None) -> None:
        """Фиксирует причину и поднимает флаг отмены.

        Args:
            cause: причина остановки.
            detail: русский текст подробности (например, причина отказа).
        """
        if self._event.is_set():
            return
        self._cause = cause
        self._detail = detail
        self._event.set()

    def stopped(self) -> bool:
        """Проверяет, поднят ли флаг отмены.

        Returns:
            ``True``, если остановка запрошена.
        """
        return self._event.is_set()

    def reason(self) -> tuple[StopCause, str | None] | None:
        """Возвращает зафиксированную причину остановки.

        Returns:
            Пару «причина, подробности» либо ``None``, если остановка ещё не
            запрошена.
        """
        if not self._event.wait(0):
            return None
        cause = self._cause
        if cause is None:
            return None
        return cause, self._detail

    def wait(self, timeout_s: float) -> bool:
        """Ждёт флага отмены не дольше ``timeout_s``.

        Args:
            timeout_s: максимальное ожидание, секунды.

        Returns:
            ``True``, если флаг поднят (в том числе был поднят ранее).
        """
        return self._event.wait(timeout_s)


KeepGoing = Callable[[], bool]
"""Предикат «продолжать доставку»: ``False`` — остановка уже запрошена."""


class PutResult(StrEnum):
    """Исход попытки положить кадр в ограниченную очередь Q1."""

    ACCEPTED = "accepted"
    """Кадр принят очередью — он перешёл в состояние S2 (план §13.6)."""

    DROPPED = "dropped"
    """Q1 полна и кадр списан: учтённая потеря ``frames_dropped_queue``."""

    STOPPED = "stopped"
    """Остановка запрошена до доставки: кадр не передан и не потерян молча."""


_MAX_LIVE_ATTEMPTS: Final = 2
"""Число попыток доставки кадра live-источника: попытка, пауза, повтор."""


def deliver_frame(
    frame: RawFrame,
    target: FrameQueue,
    *,
    timeout_s: float,
    drop_on_full: bool,
    keep_going: KeepGoing,
) -> PutResult:
    """Доставляет один кадр в Q1 с ограничением по времени на попытку.

    Полная Q1 обрабатывается по-разному для двух типов источника, потому что
    цена ожидания у них разная (план §5.3 п. 3):

    * файл (``drop_on_full=False``) — кадры никуда не деваются, поэтому
      попытка повторяется неограниченно, и ``frames_dropped_queue`` не растёт:
      переполнение меняет только темп чтения;
    * live (``drop_on_full=True``) — кольцо драйвера перезаписывает кадры,
      вечное ожидание превратило бы backpressure в потерю whole-пачки, поэтому
      делаются :data:`_MAX_LIVE_ATTEMPTS` попытки (``put`` с ``timeout_s`` сам и
      есть пауза), после чего кадр списывается как учтённая потеря.

    Каждая итерация проверяет :data:`KeepGoing`, поэтому постановка при полной
    очереди не может удержать поток дольше ``timeout_s`` — это и есть отсутствие
    deadlock при мёртвом downstream (план §13.6 шаг 3).

    Args:
        frame: кадр, который нужно поставить.
        target: очередь Q1.
        timeout_s: ожидание одной попытки, секунды.
        drop_on_full: ``True`` для live-источника — списывать при полноте.
        keep_going: предикат «продолжать доставку».

    Returns:
        :attr:`PutResult.ACCEPTED`, :attr:`PutResult.DROPPED` или
        :attr:`PutResult.STOPPED`.
    """
    attempts = 0
    while True:
        if not keep_going():
            return PutResult.STOPPED
        try:
            target.put(frame, timeout=timeout_s)
        except queue.Full:
            if not drop_on_full:
                continue
            attempts += 1
            if attempts >= _MAX_LIVE_ATTEMPTS:
                return PutResult.DROPPED
            continue
        return PutResult.ACCEPTED


@dataclass(frozen=True, slots=True)
class DeliveryOutcome:
    """Разбор батча кадров по исходам доставки в Q1.

    Ни один кадр батча не остаётся неучтённым: сумма :attr:`total` равна
    размеру батча (проверяется тестами).

    Attributes:
        accepted: кадров поставлено в Q1.
        dropped: кадров списано из-за полноты Q1 (только live).
        abandoned: кадров не передано из-за запроса остановки.
    """

    accepted: int = 0
    dropped: int = 0
    abandoned: int = 0

    @property
    def total(self) -> int:
        """Возвращает число кадров, разложенное по трём исходам."""
        return self.accepted + self.dropped + self.abandoned


def deliver_batch(
    frames: Sequence[RawFrame],
    target: FrameQueue,
    *,
    timeout_s: float,
    drop_on_full: bool,
    keep_going: KeepGoing,
) -> DeliveryOutcome:
    """Доставляет батч кадров в Q1 целиком либо останавливается на предике.

    После первого :attr:`PutResult.DROPPED` остаток батча списывается сразу:
    повторять попытки для live бессмысленно — очередь не освободилась бы
    быстрее, чем драйвер перезаписал бы кольцо (план §5.3 п. 3: «непринятые
    кадры этого батча» уходят в ``frames_dropped_queue`` одной пачкой).

    Args:
        frames: кадры одного ``read_batch``.
        target: очередь Q1.
        timeout_s: ожидание одной попытки, секунды.
        drop_on_full: ``True`` для live-источника.
        keep_going: предикат «продолжать доставку».

    Returns:
        Разбор батча по исходам.
    """
    accepted = 0
    dropped = 0
    remaining = len(frames)
    for frame in frames:
        result = deliver_frame(
            frame,
            target,
            timeout_s=timeout_s,
            drop_on_full=drop_on_full,
            keep_going=keep_going,
        )
        if result is PutResult.ACCEPTED:
            accepted += 1
            remaining -= 1
            continue
        if result is PutResult.DROPPED:
            return DeliveryOutcome(accepted=accepted, dropped=dropped + remaining)
        return DeliveryOutcome(accepted=accepted, dropped=dropped, abandoned=remaining)
    return DeliveryOutcome(accepted=accepted, dropped=dropped)


def await_frame(source: FrameQueue, *, timeout_s: float) -> FrameItem | None:
    """Ждёт один элемент Q1 не дольше ``timeout_s``.

    ``None`` означает только таймаут, а не «кадров больше не будет». Рабочий
    поток обязан проснуться, проверить флаг остановки и бюджет ожидания, и
    ждать дальше: иначе отмена не дошла бы до потока, сидящего в блокирующем
    заборе (план §13.6 шаг 7 — таймаут не маскируется под успех).

    Args:
        source: очередь Q1.
        timeout_s: ожидание, секунды.

    Returns:
        Элемент очереди (кадр либо маркер конца) либо ``None`` при таймауте.
    """
    try:
        return source.get(timeout=timeout_s)
    except queue.Empty:
        return None


def drain_frames(source: FrameQueue, *, max_items: int) -> list[FrameItem]:
    """Выгребает из Q1 не более ``max_items`` элементов без ожидания.

    Дополняет :func:`await_frame` до батча по плану §5.4: один блокирующий забор
    плюс дозабор не блокирующимися вызовами. Встреченный маркер конца
    возвращается общим списком — он тоже элемент очереди и не вправе исчезнуть
    молча; цикл рабочего сам разберётся, что после него брать нечего.

    Args:
        source: очередь Q1.
        max_items: максимум элементов; значения меньше 1 дают пустой результат.

    Returns:
        Список забранных элементов; пустой, когда очередь пуста.
    """
    taken: list[FrameItem] = []
    while len(taken) < max_items:
        try:
            taken.append(source.get_nowait())
        except queue.Empty:
            break
    return taken


def deliver_command(
    item: CommandItem,
    target: CommandQueue,
    *,
    timeout_s: float,
    keep_going: KeepGoing,
) -> bool:
    """Ставит команду записи (или маркер конца) в Q2.

    Для Q2 политики «списать» нет: команда не может быть потеряна молча
    (постановка §6 Шага 5). Поэтому попытка повторяется, пока downstream жив;
    ``False`` возвращается только когда доставка прекращена по остановке —
    вызывающий обязан учесть команду как незаписанную.

    Args:
        item: команда либо :func:`is_close` маркер.
        target: очередь Q2.
        timeout_s: ожидание одной попытки, секунды.
        keep_going: предикат «продолжать доставку».

    Returns:
        ``True``, если команда принята очередью.
    """
    if is_close(item):
        while keep_going():
            try:
                target.put(item, timeout=timeout_s)
            except queue.Full:
                continue
            return True
        return False
    if not isinstance(item, _WRITE_COMMAND_TYPES):
        raise TypeError(f"Неизвестная команда Q2: {type(item).__name__}")
    delivery_id = target.begin_delivery(item)
    try:
        while keep_going():
            try:
                target.put_offered(item, delivery_id, timeout_s)
            except queue.Full:
                continue
            return True
        return False
    finally:
        target.fail_delivery(delivery_id)


def deliver_close(
    target: FrameQueue | CommandQueue,
    *,
    timeout_s: float,
    keep_going: KeepGoing,
) -> bool:
    """Ставит маркер конца очереди в Q1 или Q2.

    Маркер — не данные и не DTO, поэтому для него отдельная функция, а не
    :func:`deliver_command`: тип элемента Q1 отличается от типа элемента Q2, а
    смысл доставки одинаков — «данных больше не будет». Как и команда, маркер
    не теряется молча: ``False`` возвращается только при остановке, и тогда
    потребитель узнаёт о конце только из флага отмены (план §13.6 шаг 3).

    Args:
        target: очередь, которой сообщают о конце.
        timeout_s: ожидание одной попытки, секунды.
        keep_going: предикат «продолжать доставку».

    Returns:
        ``True``, если маркер принят очередью.
    """
    while True:
        if not keep_going():
            return False
        try:
            target.put(_CLOSE, timeout=timeout_s)
        except queue.Full:
            continue
        return True


@dataclass(frozen=True, slots=True)
class ReaderReport:
    """Итог работы читателя: его раздельные счётчики и причина завершения.

    Снимок публикует только рабочий поток (план §5.4 п. 4), поэтому читателю
    нужен канал, чтобы передать свои счётчики без второй блокировки. Роль
    канала играет одноразовый ящик на ``queue.Queue(maxsize=1)`` — тот же
    разрешённый символ AD-2, а не новый примитив: слот снимка сохраняет ровно
    одну блокировку и одну операцию под ней (план §13.2.1).

    Счётчики не смешиваются: сколько вернул источник, сколько принято в Q1,
    сколько списано из-за полноты Q1 и сколько не передано из-за остановки —
    четыре разных числа.

    Attributes:
        frames_delivered: кадров поставлено в Q1 (состояние S1).
        frames_dropped_queue: кадров списано из-за полноты Q1.
        frames_not_delivered: кадров получено от источника, но не передано
            из-за остановки. В ``PipelineSnapshot`` отдельного поля под них нет
            (он их и не должен прятать), поэтому они живут здесь и в отчёте
            об останове; в снимке они выводятся остатком
            ``frames_received - frames_read - frames_dropped_queue``.
        frames_received: накопительный счётчик источника на момент остановки.
        frames_dropped_driver: накопительный отсев драйвера (live).
        cause: причина, по которой читатель завершился.
        detail: русское пояснение причины (например текст отказа источника).
    """

    frames_delivered: int = 0
    frames_dropped_queue: int = 0
    frames_not_delivered: int = 0
    frames_received: int = 0
    frames_dropped_driver: int = 0
    cause: StopCause = StopCause.SOURCE_EXHAUSTED
    detail: str | None = None


ReportQueue: TypeAlias = queue.Queue[ReaderReport]
"""Одноразовый ящик отчётов читателя для рабочего потока."""


def create_report_queue() -> ReportQueue:
    """Создаёт ящик отчётов читателя.

    Глубина ровно 1: читатель отчитывается один раз, лишнее сообщение означало
    бы двойной финал и обязано всплыть, а не затеряться.

    Returns:
        Пустой ящик отчётов.
    """
    return queue.Queue(maxsize=1)


def publish_report(target: ReportQueue, report: ReaderReport) -> None:
    """Кладёт отчёт читателя в ящик.

    Вызывается строго до постановки маркера конца в Q1: тогда рабочий, увидев
    маркер, гарантированно находит отчёт на месте, и финальный снимок
    собирается детерминированно.

    Args:
        target: ящик отчётов.
        report: итоговый отчёт читателя.

    Raises:
        queue.Full: ящик уже занят — двойная публикация отчёта.
    """
    target.put_nowait(report)


def take_report(source: ReportQueue) -> ReaderReport | None:
    """Забирает отчёт читателя, не блокируясь.

    Args:
        source: ящик отчётов.

    Returns:
        Отчёт либо ``None``, если читатель ещё не отчитался.
    """
    try:
        return source.get_nowait()
    except queue.Empty:
        return None


class SnapshotSlot:
    """Слот последнего снимка конвейера под единственной блокировкой.

    Контракт плана §13.2.1: публикация и чтение идут под одним ``Lock``, слот
    заменяется целиком готовым ``frozen``-объектом, поэтому наблюдатель всегда
    видит либо старый снимок, либо новый — «полуснимка» не существует.
    Критическая секция — ровно одна операция (присваивание либо чтение ссылки):
    никакого слияния счётчиков и вызовов портов под замком.

    Это единственная блокировка конвейера. Отвергнуты публикация снимков через
    Q1/Q2 (смешала бы данные и наблюдения, обязала бы наблюдателя дренировать
    очередь), seqlock и двойная буферизация (сложнее при том же результате) и
    ``RLock``/семафоры/``Condition`` (вне списка AD-2).

    Присваивание ссылки в CPython атомарно, но полагаться на это как на
    гарантию языка нельзя — поэтому и чтение, и запись идут под замком.
    """

    def __init__(self, initial: PipelineSnapshot) -> None:
        """Инициализирует слот первым снимком.

        Args:
            initial: снимок, отдаваемый до первой публикации.
        """
        self._lock = threading.Lock()
        self._current = initial

    def publish_snapshot(self, new: PipelineSnapshot) -> None:
        """Заменяет снимок целиком.

        Args:
            new: полностью собранный неизменяемый снимок.
        """
        with self._lock:
            self._current = new

    def current_snapshot(self) -> PipelineSnapshot:
        """Возвращает актуальный снимок.

        Returns:
            Последний опубликованный снимок либо ``initial``.
        """
        with self._lock:
            return self._current
