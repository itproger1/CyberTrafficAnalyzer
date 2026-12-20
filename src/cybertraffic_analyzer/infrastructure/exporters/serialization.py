"""Единый сериализатор результата анализа для CSV и JSON (контракт §6.2).

Набор полей задан один раз: `ArrayAnalysis` — 3 поля, `MatrixAnalysis` — 5,
`StringStatistics` — 6. Оба экспортёра читают его отсюда, поэтому форматы
не могут разойтись, а `ExportResult.fields` обязан совпадать с длиной отображения.
"""

from typing import Any

from cybertraffic_analyzer.application.dto.analysis_dto import ExportSubject
from cybertraffic_analyzer.domain.entities.analysis_result import (
    MatrixAnalysis,
    StringStatistics,
)

_ARRAY_TYPE = "array_1d"
_MATRIX_TYPE = "matrix_2d"
_STRING_TYPE = "string"


def analysis_type_of(subject: ExportSubject) -> str:
    """Возвращает техническое имя вида результата.

    Args:
        subject: результат анализа любого типа.

    Returns:
        Одно из значений: `array_1d`, `matrix_2d`, `string`.
    """
    if isinstance(subject, StringStatistics):
        return _STRING_TYPE
    if isinstance(subject, MatrixAnalysis):
        return _MATRIX_TYPE

    return _ARRAY_TYPE


def result_to_mapping(subject: ExportSubject) -> dict[str, Any]:
    """Преобразует результат анализа в отображение полей выгрузки.

    Args:
        subject: результат анализа любого типа.

    Returns:
        Поля результата в фиксированном порядке; последовательности становятся
            списками, счётчики остаются числами. Исходная сущность не изменяется.
    """
    mapping: dict[str, Any]
    if isinstance(subject, StringStatistics):
        mapping = {
            "source": subject.source,
            "total_characters": subject.total_characters,
            "letters": subject.letters,
            "digits": subject.digits,
            "spaces": subject.spaces,
            "other": subject.other,
        }
    elif isinstance(subject, MatrixAnalysis):
        mapping = {
            "source": [list(row) for row in subject.source],
            "transformed": [list(row) for row in subject.transformed],
            "odd_count": subject.odd_count,
            "rows": subject.rows,
            "columns": subject.columns,
        }
    else:
        mapping = {
            "source": list(subject.source),
            "transformed": list(subject.transformed),
            "odd_count": subject.odd_count,
        }

    return mapping


def _render_value(value: Any) -> str:
    """Рендерит значение поля как текст для табличного выгруженного файла.

    Args:
        value: значение поля результата.

    Returns:
        Строка без кавычек для текста и вида `[5, 10]` / `[[5, 10], [7, 3]]`
            для последовательностей; числа — десятичной записью.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_render_value(item) for item in value) + "]"

    return str(value)


def flatten_rows(subject: ExportSubject) -> tuple[tuple[str, str], ...]:
    """Разворачивает результат в пары `имя поля — текстовое значение`.

    Args:
        subject: результат анализа любого типа.

    Returns:
        Пары в том же порядке, что и ключи :func:`result_to_mapping`.
    """
    return tuple(
        (field, _render_value(value)) for field, value in result_to_mapping(subject).items()
    )
