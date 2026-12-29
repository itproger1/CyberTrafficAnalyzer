"""Сервисы контекста Network — жизненный цикл сессии и учёт кадров.

Все функции чистые: входные сущности не изменяются, возвращается новый
экземпляр. Недопустимый переход состояния поднимает
:class:`~cybertraffic_analyzer.domain.exceptions.InvalidCaptureStateError`,
уменьшение накопительного счётчика — ``DomainError`` (защита от перепутанных
источников, NETWORK_DOMAIN.md §1.2).
"""

from dataclasses import replace
from typing import Final

from cybertraffic_analyzer.domain.exceptions import (
    DomainError,
    InvalidCaptureStateError,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)

ALLOWED_TRANSITIONS: Final[dict[SessionState, frozenset[SessionState]]] = {
    SessionState.OPEN: frozenset({SessionState.CLOSING, SessionState.FAILED}),
    SessionState.CLOSING: frozenset({SessionState.CLOSED}),
    SessionState.CLOSED: frozenset(),
    SessionState.FAILED: frozenset(),
}
"""Допустимые переходы конечного автомата сессии: ``open → closing → closed``
и ``open → failed``; из терминальных состояний выход запрещён."""


def _ensure_transition(current: SessionState, target: SessionState) -> None:
    """Проверяет разрешён ли переход и поднимает ошибку иначе.

    Args:
        current: состояние, из которого запрошен переход.
        target: целевое состояние.

    Raises:
        InvalidCaptureStateError: переход не входит в конечный автомат.
    """
    if target not in ALLOWED_TRANSITIONS[current]:
        raise InvalidCaptureStateError(current.value, target.value)


def open_session(
    session_id: str,
    kind: CaptureKind,
    source_ref: str,
    started_at_us: int,
) -> CaptureSession:
    """Открывает сессию захвата в состоянии ``open`` с нулевыми счётчиками.

    Args:
        session_id: идентификатор сессии.
        kind: род захвата (live либо файл).
        source_ref: ссылка на источник.
        started_at_us: момент открытия, микросекунды UNIX (UTC).

    Returns:
        Новая сессия в состоянии ``open``.

    Raises:
        DomainError: нарушен инвариант сессии (пустые id/source_ref, время).
    """
    return CaptureSession(
        id=session_id,
        kind=kind,
        source_ref=source_ref,
        state=SessionState.OPEN,
        started_at_us=started_at_us,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def begin_close(session: CaptureSession) -> CaptureSession:
    """Переводит открытую сессию в ``closing`` — штатное начало закрытия.

    Args:
        session: сессия в состоянии ``open``.

    Returns:
        Копия сессии в состоянии ``closing``.

    Raises:
        InvalidCaptureStateError: сессия не в состоянии ``open``.
    """
    _ensure_transition(session.state, SessionState.CLOSING)
    return replace(session, state=SessionState.CLOSING)


def complete_close(session: CaptureSession, finished_at_us: int) -> CaptureSession:
    """Завершает закрывающуюся сессию переходом в ``closed``.

    Args:
        session: сессия в состоянии ``closing``.
        finished_at_us: момент закрытия, микросекунды UNIX (UTC).

    Returns:
        Копия сессии в состоянии ``closed`` с заполненным моментом закрытия.

    Raises:
        InvalidCaptureStateError: сессия не в состоянии ``closing``.
        DomainError: момент закрытия раньше момента открытия.
    """
    _ensure_transition(session.state, SessionState.CLOSED)
    return replace(session, state=SessionState.CLOSED, finished_at_us=finished_at_us)


def mark_failed(session: CaptureSession, finished_at_us: int) -> CaptureSession:
    """Отмечает отказ открытой сессии — переход ``open → failed``.

    Так конвейер реагирует на :class:`~cybertraffic_analyzer.domain.exceptions.CaptureError`,
    :class:`~cybertraffic_analyzer.domain.exceptions.PcapFormatError` и
    :class:`~cybertraffic_analyzer.domain.exceptions.PlatformCapabilityError`.

    Args:
        session: сессия в состоянии ``open``.
        finished_at_us: момент отказа, микросекунды UNIX (UTC).

    Returns:
        Копия сессии в состоянии ``failed`` с заполненным моментом закрытия.

    Raises:
        InvalidCaptureStateError: сессия не в состоянии ``open``.
        DomainError: момент отказа раньше момента открытия.
    """
    _ensure_transition(session.state, SessionState.FAILED)
    return replace(session, state=SessionState.FAILED, finished_at_us=finished_at_us)


def record_batch(
    stats: CaptureStatistics,
    received: int,
    dropped_driver: int,
    dropped_queue: int,
    decode_errors: int | None = None,
    bytes_received: int | None = None,
) -> CaptureStatistics:
    """Возвращает счётчики после очередной партии кадров источника.

    Аргументы — новые накопительные значения, объявленные источником (или
    посчитанные конвейером для ``decode_errors``). Уменьшение любого счётчика
    означает, что значения пришли от другого источника, и запрещено.

    Args:
        stats: текущие счётчики сессии.
        received: накопительное число принятых кадров.
        dropped_driver: накопительное число потерь драйвера.
        dropped_queue: накопительное число потерь очереди.
        decode_errors: накопительное число ошибок декодирования; ``None`` —
            оставить прежнее значение.
        bytes_received: накопительный объём принятых кадров; ``None`` —
            оставить прежнее значение.

    Returns:
        Новые счётчики с переданными значениями.

    Raises:
        DomainError: какой-либо счётчик уменьшился либо новое значение
            отрицательное.
    """
    targets: tuple[tuple[str, int, int], ...] = (
        ("frames_received", received, stats.frames_received),
        ("frames_dropped_driver", dropped_driver, stats.frames_dropped_driver),
        ("frames_dropped_queue", dropped_queue, stats.frames_dropped_queue),
    )
    if decode_errors is not None:
        targets = (*targets, ("decode_errors", decode_errors, stats.decode_errors))
    if bytes_received is not None:
        targets = (
            *targets,
            ("bytes_received", bytes_received, stats.bytes_received or 0),
        )
    for name, new_value, old_value in targets:
        if new_value < 0:
            raise DomainError(f"Счётчик {name} не может быть отрицательным, получено {new_value}")
        if new_value < old_value:
            msg = f"Счётчик {name} не может уменьшаться: было {old_value}, предложено {new_value}"
            raise DomainError(msg)
    return CaptureStatistics(
        frames_received=received,
        bytes_received=stats.bytes_received if bytes_received is None else bytes_received,
        frames_dropped_driver=dropped_driver,
        frames_dropped_queue=dropped_queue,
        decode_errors=stats.decode_errors if decode_errors is None else decode_errors,
    )
