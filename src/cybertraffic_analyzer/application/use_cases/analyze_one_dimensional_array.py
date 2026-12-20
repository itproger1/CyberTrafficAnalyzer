"""Сценарий анализа одномерного массива (ТЗ §2B, §3.2).

Сценарий не дублирует проверки домена: предусловия входа — инвариант самой
доменной операции, и повторная проверка дала бы два источника истины
(контракт §3.3). Здесь сценарий добавляет только то, чего домен не знает:
запись в историю сессии и в журнал.
"""

from datetime import UTC, datetime

from cybertraffic_analyzer.application.dto.analysis_dto import (
    OneDimensionalRequest,
    OneDimensionalResult,
)
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    OperationRecord,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.domain.services.array_analysis_service import analyze_array

_LOG_MESSAGE = "Одномерный массив проанализирован"


class AnalyzeOneDimensionalArrayUseCase:
    """Преобразует массив функцией f(x) и считает нечётные элементы результата."""

    def __init__(self, logger: AnalysisLogger, history: OperationHistory) -> None:
        """Сохраняет зависимости сценария.

        Args:
            logger: порт журналирования.
            history: история операций текущей сессии.
        """
        self._logger = logger
        self._history = history

    def execute(self, request: OneDimensionalRequest) -> OneDimensionalResult:
        """Выполняет анализ и фиксирует операцию в истории и журнале.

        Args:
            request: значения массива в порядке ввода.

        Returns:
            Результат доменного анализа в структурированном виде.

        Raises:
            EmptyInputError: если массив пуст.
            UnsupportedValueTypeError: если элемент имеет тип не ``int``.
        """
        analysis = analyze_array(request.values)
        items = len(analysis.source)

        self._history.record(
            OperationRecord(
                kind=OperationKind.ARRAY_1D,
                performed_at=datetime.now(UTC),
                items=items,
                headline=f"Одномерный массив: элементов {items}, нечётных {analysis.odd_count}",
            )
        )
        self._logger.info(_LOG_MESSAGE, items=items, odd_count=analysis.odd_count)

        return OneDimensionalResult(analysis=analysis)
