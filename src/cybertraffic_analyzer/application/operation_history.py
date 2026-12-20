"""История операций текущего запуска приложения (ТЗ §5.5).

Единственный изменяемый объект приложения: записи хранятся только в оперативной
памяти и не переживают завершение работы. Наружу история отдаёт кортежи —
получатели не могут изменить её содержимое.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

#: Значение по умолчанию для :meth:`OperationHistory.recent`.
DEFAULT_RECENT_LIMIT = 5


class OperationKind(StrEnum):
    """Вид записанной операции анализа."""

    ARRAY_1D = "1D"
    ARRAY_2D = "2D"
    STRING = "STRING"


#: Виды операций, обрабатывающие числовые данные.
_NUMERIC_KINDS = frozenset({OperationKind.ARRAY_1D, OperationKind.ARRAY_2D})


@dataclass(frozen=True, slots=True)
class OperationRecord:
    """Одна запись истории операций.

    Attributes:
        kind: вид анализа.
        performed_at: момент выполнения с указанием часового пояса.
        items: количество обработанных элементов.
        headline: основной результат операции одной строкой.
    """

    kind: OperationKind
    performed_at: datetime
    items: int
    headline: str


@dataclass(frozen=True, slots=True)
class SessionTotals:
    """Итоги текущей сессии для главной панели.

    Attributes:
        analyses: количество выполненных операций анализа.
        numeric_items: суммарное количество обработанных числовых элементов.
        strings: количество проанализированных строк.
    """

    analyses: int
    numeric_items: int
    strings: int


class OperationHistory:
    """Последовательность операций анализа текущего запуска."""

    def __init__(self) -> None:
        """Создаёт пустую историю."""
        self._entries: list[OperationRecord] = []

    def record(self, record: OperationRecord) -> None:
        """Добавляет запись в конец истории.

        Args:
            record: запись выполненной операции.
        """
        self._entries.append(record)

    def entries(self) -> tuple[OperationRecord, ...]:
        """Возвращает все записи в порядке выполнения.

        Returns:
            Кортеж записей от самой старой к самой новой.
        """
        return tuple(self._entries)

    def recent(self, limit: int = DEFAULT_RECENT_LIMIT) -> tuple[OperationRecord, ...]:
        """Возвращает последние записи, новые — первыми.

        Args:
            limit: максимальное количество записей.

        Returns:
            Кортеж последних записей; пустой при неположительном лимите.
        """
        if limit <= 0:
            return ()

        return tuple(reversed(self._entries[-limit:]))

    def totals(self) -> SessionTotals:
        """Подводит итоги сессии.

        Returns:
            Количество операций, суммарное количество числовых элементов и
                количество проанализированных строк.
        """
        return SessionTotals(
            analyses=len(self._entries),
            numeric_items=sum(entry.items for entry in self._entries if self._is_numeric(entry)),
            strings=sum(1 for entry in self._entries if entry.kind is OperationKind.STRING),
        )

    def clear(self) -> None:
        """Очищает историю."""
        self._entries.clear()

    @staticmethod
    def _is_numeric(entry: OperationRecord) -> bool:
        """Проверяет, относится ли запись к числовому анализу.

        Args:
            entry: запись истории.

        Returns:
            ``True`` для одномерного и двумерного анализа, иначе ``False``.
        """
        return entry.kind in _NUMERIC_KINDS
