"""Сценарий анализа текстовой строки (ТЗ §2C, §3.2).

Пустая строка — валидный вход (контракт §4.5), поэтому предусловий у сценария
нет: он только вызывает домен и фиксирует операцию.
"""

from datetime import UTC, datetime

from cybertraffic_analyzer.application.dto.analysis_dto import StringRequest, StringResult
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    OperationRecord,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.domain.services.string_analysis_service import analyze_text

_LOG_MESSAGE = "Строка проанализирована"


class AnalyzeStringUseCase:
    """Считает символы строки по классам и фиксирует операцию сессии."""

    def __init__(self, logger: AnalysisLogger, history: OperationHistory) -> None:
        """Сохраняет зависимости сценария.

        Args:
            logger: порт журналирования.
            history: история операций текущей сессии.
        """
        self._logger = logger
        self._history = history

    def execute(self, request: StringRequest) -> StringResult:
        """Выполняет анализ и фиксирует операцию в истории и журнале.

        Args:
            request: исходная строка; пустая строка допустима.

        Returns:
            Статистика символов в структурированном виде.
        """
        statistics = analyze_text(request.text)

        self._history.record(
            OperationRecord(
                kind=OperationKind.STRING,
                performed_at=datetime.now(UTC),
                items=statistics.total_characters,
                headline=(
                    f"Строка: символов {statistics.total_characters}, букв {statistics.letters}"
                ),
            )
        )
        self._logger.info(
            _LOG_MESSAGE,
            total_characters=statistics.total_characters,
            letters=statistics.letters,
            digits=statistics.digits,
        )

        return StringResult(statistics=statistics)
