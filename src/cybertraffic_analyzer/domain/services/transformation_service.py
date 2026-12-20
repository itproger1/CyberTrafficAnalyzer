"""Сервис преобразования числовых значений по функции f(x) (ТЗ §2A).

Формула реализована ровно один раз в :func:`transform_value`; работа с
последовательностями и матрицами строится поверх неё, поэтому вторая копия
формулы в проекте отсутствует (ТЗ §2B, контракт §4.3).
"""

from collections.abc import Sequence

from cybertraffic_analyzer.domain.exceptions import UnsupportedValueTypeError

#: Делитель функции f(x): значение делится на него, только если делится нацело.
_DIVISOR = 5


def _ensure_integer(value: object) -> int:
    """Проверяет, что значение является целым числом.

    Args:
        value: значение, переданное сервису домена.

    Returns:
        То же значение, суженное до типа ``int``.

    Raises:
        UnsupportedValueTypeError: если значение имеет тип ``bool`` либо тип,
            отличный от ``int``.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise UnsupportedValueTypeError(value)
    return value


def transform_value(value: int) -> int:
    """Преобразует одно значение по формуле f(x) = x / 5, если x кратно 5, иначе x + 1.

    Args:
        value: исходное целое число.

    Returns:
        Результат преобразования.

    Raises:
        UnsupportedValueTypeError: если значение имеет тип ``bool`` либо тип,
            отличный от ``int``.
    """
    number = _ensure_integer(value)
    if number % _DIVISOR == 0:
        return number // _DIVISOR
    return number + 1


def transform_sequence(values: Sequence[int]) -> tuple[int, ...]:
    """Преобразует каждый элемент последовательности функцией :func:`transform_value`.

    Args:
        values: исходная последовательность целых чисел.

    Returns:
        Новый кортеж преобразованных значений; исходная последовательность не
            изменяется.

    Raises:
        UnsupportedValueTypeError: если хотя бы один элемент недопустим.
    """
    return tuple(transform_value(value) for value in values)


def transform_matrix(rows: Sequence[Sequence[int]]) -> tuple[tuple[int, ...], ...]:
    """Преобразует каждую строку матрицы функцией :func:`transform_sequence`.

    Args:
        rows: исходные строки матрицы.

    Returns:
        Новый кортеж кортежей преобразованных значений; исходные строки не
            изменяются.

    Raises:
        UnsupportedValueTypeError: если хотя бы один элемент недопустим.
    """
    return tuple(transform_sequence(row) for row in rows)
