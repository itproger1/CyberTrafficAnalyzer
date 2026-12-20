"""Разбор пользовательского ввода (ТЗ §7).

Слой application, а не domain: разбор текста поля и разделителей — предусловие
сценария, а не бизнес-правило (контракт §3.3). Значения собираются в кортежи,
исходная строка не изменяется.

Разделители значений: точка с запятой, запятая, перевод строки, табуляция, пробел.
Строки матрицы разделяются переводом строки; пустые строки игнорируются.
"""

import re

from cybertraffic_analyzer.domain.exceptions import (
    EmptyInputError,
    InvalidDimensionError,
    InvalidMatrixShapeError,
    SizeMismatchError,
)

#: Разделители значений внутри одной строки ввода.
_VALUE_SEPARATOR = re.compile(r"[;,\s]+")

_MISSING_VALUE = "Поле «{name}»: значение не указано"
_NOT_AN_INTEGER = "{subject} «{token}» не является целым числом"
_ARRAY_ELEMENT = "Элемент массива"
_MATRIX_ELEMENT = "Элемент матрицы"


def _split_values(raw: str) -> list[str]:
    """Разбивает текст ввода на непустые токены значений.

    Args:
        raw: исходный текст поля ввода.

    Returns:
        Непустые токены в порядке появления; для пустого ввода — пустой список.
    """
    return [token for token in _VALUE_SEPARATOR.split(raw.strip()) if token]


def _to_integer(token: str, subject: str) -> int:
    """Преобразует токен в целое число.

    Args:
        token: токен значения.
        subject: название объекта ввода для сообщения об ошибке.

    Returns:
        Целое число.

    Raises:
        ValueError: если токен не является целым числом.
    """
    try:
        return int(token)
    except ValueError:
        raise ValueError(_NOT_AN_INTEGER.format(subject=subject, token=token)) from None


def parse_dimension(raw: str, name: str) -> int:
    """Разбирает поле размерности и проверяет, что значение положительное.

    Args:
        raw: текст поля ввода.
        name: название поля для сообщений об ошибке.

    Returns:
        Положительное значение размерности.

    Raises:
        ValueError: если поле не заполнено или текст не является целым числом.
        InvalidDimensionError: если значение меньше или равно нулю.
    """
    text = raw.strip()
    if not text:
        raise ValueError(_MISSING_VALUE.format(name=name))

    dimension = _to_integer(text, f"Поле «{name}»")
    if dimension <= 0:
        raise InvalidDimensionError(dimension, name)

    return dimension


def parse_integer_sequence(raw: str, expected: int) -> tuple[int, ...]:
    """Разбирает ввод одномерного массива в кортеж целых чисел.

    Args:
        raw: текст поля ввода.
        expected: ожидаемое количество элементов (размерность массива).

    Returns:
        Значения элементов в порядке ввода.

    Raises:
        EmptyInputError: если не введено ни одного элемента.
        SizeMismatchError: если количество элементов не равно ожидаемому.
        ValueError: если хотя бы один элемент не является целым числом.
    """
    tokens = _split_values(raw)
    if not tokens:
        raise EmptyInputError("Не введено ни одного элемента массива")
    if len(tokens) != expected:
        raise SizeMismatchError(expected, len(tokens))

    return tuple(_to_integer(token, _ARRAY_ELEMENT) for token in tokens)


def parse_integer_matrix(raw: str, rows: int, columns: int) -> tuple[tuple[int, ...], ...]:
    """Разбирает ввод двумерного массива в кортеж строк целых чисел.

    Args:
        raw: текст поля ввода; строки матрицы разделены переводом строки.
        rows: ожидаемое количество строк.
        columns: ожидаемое количество столбцов.

    Returns:
        Строки матрицы со значениями в порядке ввода.

    Raises:
        EmptyInputError: если не введено ни одной строки.
        SizeMismatchError: если количество строк не равно ожидаемому.
        InvalidMatrixShapeError: если длина строки не равна количеству столбцов.
        ValueError: если хотя бы один элемент не является целым числом.
    """
    lines = [line for line in raw.splitlines() if _split_values(line)]
    if not lines:
        raise EmptyInputError("Не введено ни одного элемента матрицы")
    if len(lines) != rows:
        raise SizeMismatchError(rows, len(lines))

    matrix: list[tuple[int, ...]] = []
    for index, line in enumerate(lines):
        tokens = _split_values(line)
        if len(tokens) != columns:
            raise InvalidMatrixShapeError(index, columns, len(tokens))
        matrix.append(tuple(_to_integer(token, _MATRIX_ELEMENT) for token in tokens))

    return tuple(matrix)
