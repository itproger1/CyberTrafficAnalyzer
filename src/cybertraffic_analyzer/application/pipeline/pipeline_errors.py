"""Ошибки и служебные модели конвейера захвата — Application-слой (ADR-8).

Исключения адаптеров (``sqlite3.Error``, ``DatabaseError``) наружу из
Infrastructure не выпускаются: репозитории на границе порта отображают их на
классы этого модуля, сохраняя первоначальную причину через ``raise ... from``
(CONTRACT §14, план §13.4). Use cases и presentation зависят только отсюда.

Здесь же живут результаты операций конвейера (:class:`SessionStartResult`,
:class:`ShutdownReport`) и исход завершения (:class:`ShutdownStatus`): это
замкнутые frozen-модели границы «конвейер → вызывающий», а не DTO передачи
данных, поэтому они не относятся ни в ``network_dto`` (там — содержимое
очередей Q1/Q2), ни в ``queueing`` (там — примитивы).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class PersistenceError(Exception):
    """Отказ операции хранилища: запись, чтение или изменение состояния.

    Единая ошибка портов постоянства (``SessionRepositoryPort``,
    ``FlowRepositoryPort``, ``SecurityEventRepositoryPort``,
    ``DetectionRuleRepositoryPort``): вызывающий слой видит русское сообщение и
    исходную причину в ``__cause__``, не зная про SQLite.
    """


@dataclass(frozen=True, slots=True)
class SessionStartResult:
    """Исход запуска сессии: разрешён запуск или отказ и почему.

    frozen-модель вместо исключения: отказ запуска (нет прав на интерфейс,
    битый PCAP, занята БД) — штатный рабочий результат, который интерфейс
    показывает пользователю русским текстом. Исключение уместно только для
    ситуации, когда сам конвейер сломался.

    Attributes:
        ok: ``True`` — сессия запущена.
        reason: русский текст отказа; ``None`` при успехе и обязан быть
            заполнен при отказе.
    """

    ok: bool = True
    reason: str | None = None

    def __post_init__(self) -> None:
        """Проверяет согласованность флага и текста причины.

        Raises:
            ValueError: отказ без причины либо успех с заполненной причиной.
        """
        if not self.ok and not self.reason:
            raise ValueError("Отказ запуска сессии обязан нести русскую причину")
        if self.ok and self.reason:
            raise ValueError("Успешный запуск сессии не может нести причину отказа")


class ShutdownStatus(StrEnum):
    """Исход остановки конвейера (план §13.6 шаг 10, §13.7).

    Значения разделены намеренно: ``INCOMPLETE_TIMEOUT`` — не успех, и
    показывать его как «завершено» запрещено, потому что часть данных осталась
    не записанной.
    """

    COMPLETED = "completed"
    """Штатный финал: источник исчерпан, drain выполнен, финальный COMMIT подтверждён."""

    CANCELLED = "cancelled"
    """Отмена пользователем; сессия уходит в терминальную с русской причиной отмены."""

    INCOMPLETE_TIMEOUT = "incomplete_timeout"
    """Бюджет ``shutdown_timeout_ms`` исчерпан; хвост списан в счётчики, успехом не считается."""

    FAILED = "failed"
    """Отказ участка конвейера (источника, рабочего или писателя)."""


@dataclass(frozen=True, slots=True)
class ShutdownReport:
    """Итог остановки: исход и учтённые незаписанные данные.

    Счётчики приходят из финального снимка конвейера (план §13.6 AD-6) и
    позволяют показать пользователю «остановлено, N кадров не записано» вместо
    ложного «готово».

    Счётчики не смешиваются: кадр, не переданный из источника в Q1, — это
    потеря читателя, а не рабочего потока; сводить их в одно число означало бы
    прятать, на какой стадии оборвалась обработка.

    Attributes:
        status: исход остановки.
        frames_not_decoded: кадров не дошло до декодирования (терминал AD-6).
        frames_not_delivered: кадров получено от источника, но не передано в Q1
            из-за остановки (счётчик читателя; в снимке конвейера поля под ним
            нет, и без него остановка «съедает» кадры молча).
        flows_not_persisted: flow-данных не дошло до COMMIT (терминал AD-6).
        events_not_written: событий не дошло до COMMIT (терминал AD-6).
        detail: русское пояснение; при ``INCOMPLETE_TIMEOUT`` и ``FAILED``
            заполнено.
    """

    status: ShutdownStatus
    frames_not_decoded: int = 0
    frames_not_delivered: int = 0
    flows_not_persisted: int = 0
    events_not_written: int = 0
    detail: str | None = None

    def __post_init__(self) -> None:
        """Проверяет неотрицательность счётчиков и текст подробности.

        Raises:
            ValueError: любой счётчик отрицателен либо ``detail`` — пустая
                строка.
        """
        for name in (
            "frames_not_decoded",
            "frames_not_delivered",
            "flows_not_persisted",
            "events_not_written",
        ):
            value: int = getattr(self, name)
            if value < 0:
                raise ValueError(f"Счётчик {name} не может быть отрицательным, получено {value}")
        if self.detail is not None and not self.detail:
            raise ValueError("Поле detail обязано быть текстом причины или None")
