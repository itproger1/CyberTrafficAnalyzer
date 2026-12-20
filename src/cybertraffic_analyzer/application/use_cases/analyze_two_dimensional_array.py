"""Сценарий анализа двумерного массива (ТЗ §2B, §3.2).

Проверки пустоты и прямоугольности матрицы принадлежат домену (контракт §3.3):
дублировать их здесь означало бы иметь два правила, способных разойтись.
"""

from datetime import UTC, datetime

from cybertraffic_analyzer.application.dto.analysis_dto import (
    TwoDimensionalRequest,
    TwoDimensionalResult,
)
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    OperationRecord,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.domain.services.array_analysis_service import analyze_matrix

_LOG_MESSAGE = "Двумерный массив проанализирован"


class AnalyzeTwoDimensionalArrayUseCase:
    """Преобразует матрицу функцией f(x) и считает нечётные элементы результата."""

    def __init__(self, logger: AnalysisLogger, history: OperationHistory) -> None:
        """Сохраняет зависимости сценария.

        Args:
            logger: порт журналирования.
            history: история операций текущей сессии.
        """
        self._logger = logger
        self._history = history

    def execute(self, request: TwoDimensionalRequest) -> TwoDimensionalResult:
        """Выполняет анализ и фиксирует операцию в истории и журнале.

        Args:
            request: строки матрицы в порядке ввода.

        Returns:
            Результат доменного анализа в структурированном виде.

        Raises:
            EmptyInputError: если матрица не содержит строк или столбцов.
            InvalidMatrixShapeError: если строки имеют разную длину.
            UnsupportedValueTypeError: если элемент имеет тип не ``int``.
        """
        analysis = analyze_matrix(request.rows)
        cells = analysis.rows * analysis.columns

        self._history.record(
            OperationRecord(
                kind=OperationKind.ARRAY_2D,
                performed_at=datetime.now(UTC),
                items=cells,
                headline=(
                    f"Матрица {analysis.rows}x{analysis.columns}: "
                    f"элементов {cells}, нечётных {analysis.odd_count}"
                ),
            )
        )
        self._logger.info(
            _LOG_MESSAGE,
            rows=analysis.rows,
            columns=analysis.columns,
            items=cells,
            odd_count=analysis.odd_count,
        )

        return TwoDimensionalResult(analysis=analysis)
