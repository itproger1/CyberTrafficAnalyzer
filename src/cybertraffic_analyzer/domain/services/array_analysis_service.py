"""Сервис анализа одномерных и двумерных массивов (ТЗ §2B).

Подсчёт нечётных элементов выполняется по преобразованному массиву: сначала
применяется функция f(x), затем считается чётность результатов. Преобразование
не дублируется — сервис вызывает :mod:`transformation_service`.
"""

from collections.abc import Sequence

from cybertraffic_analyzer.domain.entities.analysis_result import ArrayAnalysis, MatrixAnalysis
from cybertraffic_analyzer.domain.exceptions import EmptyInputError, InvalidMatrixShapeError
from cybertraffic_analyzer.domain.services.transformation_service import (
    transform_matrix,
    transform_sequence,
)

#: Делитель проверки чётности: остаток от деления на него отличен от нуля у нечётных
#: значений и отрицательных, и положительных (для отрицательных Python даёт непустой остаток).
_PARITY_DIVISOR = 2


def is_odd(value: int) -> bool:
    """Проверяет, является ли значение нечётным.

    Args:
        value: целое число, в том числе отрицательное или ноль.

    Returns:
        ``True`` для нечётных значений, иначе ``False``.
    """
    return value % _PARITY_DIVISOR != 0


def count_odd(values: Sequence[int]) -> int:
    """Считает количество нечётных элементов последовательности.

    Args:
        values: последовательность целых чисел.

    Returns:
        Количество нечётных элементов; для пустой последовательности — ноль.
    """
    return sum(1 for value in values if is_odd(value))


def count_odd_matrix(rows: Sequence[Sequence[int]]) -> int:
    """Считает количество нечётных элементов во всех строках матрицы.

    Args:
        rows: строки матрицы.

    Returns:
        Количество нечётных элементов; для пустой матрицы — ноль.
    """
    return sum(count_odd(row) for row in rows)


def analyze_array(values: Sequence[int]) -> ArrayAnalysis:
    """Преобразует массив функцией f(x) и считает нечётные элементы результата.

    Args:
        values: значения массива в порядке ввода.

    Returns:
        Результат анализа с исходными и преобразованными значениями.

    Raises:
        EmptyInputError: если массив пуст.
        UnsupportedValueTypeError: если хотя бы один элемент недопустим.
    """
    if not values:
        raise EmptyInputError("Массив не содержит элементов для анализа")

    source = tuple(values)
    transformed = transform_sequence(source)
    return ArrayAnalysis(
        source=source,
        transformed=transformed,
        odd_count=count_odd(transformed),
    )


def analyze_matrix(rows: Sequence[Sequence[int]]) -> MatrixAnalysis:
    """Преобразует матрицу функцией f(x) и считает нечётные элементы результата.

    Args:
        rows: строки матрицы в порядке ввода.

    Returns:
        Результат анализа с исходными и преобразованными строками, количеством
            строк и столбцов.

    Raises:
        EmptyInputError: если матрица не содержит строк или столбцов.
        InvalidMatrixShapeError: если строки имеют разную длину.
        UnsupportedValueTypeError: если хотя бы один элемент недопустим.
    """
    if not rows:
        raise EmptyInputError("Матрица не содержит строк для анализа")

    columns = len(rows[0])
    if columns == 0:
        raise EmptyInputError("Матрица не содержит столбцов для анализа")

    for index, row in enumerate(rows):
        if len(row) != columns:
            raise InvalidMatrixShapeError(index, columns, len(row))

    source = tuple(tuple(row) for row in rows)
    transformed = transform_matrix(source)
    return MatrixAnalysis(
        source=source,
        transformed=transformed,
        odd_count=count_odd_matrix(transformed),
        rows=len(source),
        columns=columns,
    )
