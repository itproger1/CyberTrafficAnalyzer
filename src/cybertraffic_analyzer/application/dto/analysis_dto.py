"""DTO сценариев использования прикладного слоя (контракт §5).

Запросы и результаты — неизменяемые датаклассы: сценарий не может испортить
данные вызывающего адаптера, а адаптер не зависит от сущностей домена.
"""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from cybertraffic_analyzer.domain.entities.analysis_result import (
    ArrayAnalysis,
    MatrixAnalysis,
    StringStatistics,
)


class ExportFormat(StrEnum):
    """Поддерживаемый формат файла экспорта."""

    CSV = "csv"
    JSON = "json"


ExportSubject = ArrayAnalysis | MatrixAnalysis | StringStatistics


@dataclass(frozen=True, slots=True)
class OneDimensionalRequest:
    """Запрос анализа одномерного массива.

    Attributes:
        values: значения массива в порядке ввода.
    """

    values: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class OneDimensionalResult:
    """Результат анализа одномерного массива.

    Attributes:
        analysis: результат доменного анализа.
    """

    analysis: ArrayAnalysis


@dataclass(frozen=True, slots=True)
class TwoDimensionalRequest:
    """Запрос анализа двумерного массива.

    Attributes:
        rows: строки матрицы в порядке ввода.
    """

    rows: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class TwoDimensionalResult:
    """Результат анализа двумерного массива.

    Attributes:
        analysis: результат доменного анализа.
    """

    analysis: MatrixAnalysis


@dataclass(frozen=True, slots=True)
class StringRequest:
    """Запрос анализа текстовой строки.

    Attributes:
        text: исходная строка; пустая строка допустима.
    """

    text: str


@dataclass(frozen=True, slots=True)
class StringResult:
    """Результат анализа текстовой строки.

    Attributes:
        statistics: статистика символов строки.
    """

    statistics: StringStatistics


@dataclass(frozen=True, slots=True)
class ExportRequest:
    """Запрос экспорта результата анализа в файл.

    Attributes:
        subject: результат анализа любого типа.
        path: целевой путь файла.
        fmt: формат файла.
    """

    subject: ExportSubject
    path: Path
    fmt: ExportFormat


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Результат экспорта.

    Attributes:
        path: фактический путь записанного файла.
        fmt: формат записи.
        fields: количество полей выгрузки.
    """

    path: Path
    fmt: ExportFormat
    fields: int
