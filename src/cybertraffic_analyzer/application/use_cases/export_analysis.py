"""Сценарий экспорта результата анализа (ТЗ §6).

Выбор экспортёра по формату и отказ при неподдерживаемом формате — часть
сценария; кодировка, файл и ``OSError`` остаются в infrastructure.
"""

from collections.abc import Mapping

from cybertraffic_analyzer.application.dto.analysis_dto import (
    ExportFormat,
    ExportRequest,
    ExportResult,
    ExportSubject,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger, ResultsExporter
from cybertraffic_analyzer.domain.entities.analysis_result import (
    MatrixAnalysis,
    StringStatistics,
)
from cybertraffic_analyzer.domain.exceptions import ExportError

_LOG_MESSAGE = "Результат экспортирован"
_UNSUPPORTED_FORMAT = "формат «{fmt}» не поддерживается"

#: Количество полей выгрузки для каждого вида результата (ТЗ §6).
_ARRAY_FIELDS = 3
_MATRIX_FIELDS = 5
_STRING_FIELDS = 6


def _field_count(subject: ExportSubject) -> int:
    """Возвращает количество полей выгрузки для вида результата.

    Args:
        subject: результат анализа любого типа.

    Returns:
        Количество полей: 3 для массива, 5 для матрицы, 6 для строки.
    """
    if isinstance(subject, StringStatistics):
        return _STRING_FIELDS
    if isinstance(subject, MatrixAnalysis):
        return _MATRIX_FIELDS

    return _ARRAY_FIELDS


class ExportAnalysisUseCase:
    """Пишет результат анализа в файл выбранного формата."""

    def __init__(
        self, exporters: Mapping[ExportFormat, ResultsExporter], logger: AnalysisLogger
    ) -> None:
        """Сохраняет набор экспортёров и порт журналирования.

        Args:
            exporters: экспортёры, сопоставленные форматам файла.
            logger: порт журналирования.
        """
        self._exporters = exporters
        self._logger = logger

    def execute(self, request: ExportRequest) -> ExportResult:
        """Выбирает экспортёр по формату и пишет результат.

        Args:
            request: результат, целевой путь и формат.

        Returns:
            Фактический путь, формат и количество полей выгрузки.

        Raises:
            ExportError: если формат не поддерживается или запись не удалась.
        """
        exporter = self._exporters.get(request.fmt)
        if exporter is None:
            raise ExportError(str(request.path), _UNSUPPORTED_FORMAT.format(fmt=request.fmt.value))

        exported_path = exporter.export(request.subject, request.path)
        fields = _field_count(request.subject)
        self._logger.info(
            _LOG_MESSAGE,
            path=str(exported_path),
            format=request.fmt.value,
            fields=fields,
        )

        return ExportResult(path=exported_path, fmt=request.fmt, fields=fields)
