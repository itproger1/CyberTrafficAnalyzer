"""Сущности результатов анализа предметной области.

Все сущности неизменяемы: сервисы домена возвращают новые объекты, а исходные
данные пользователя не изменяются. Это позволяет свободно передавать результаты
между слоями приложения без побочных эффектов.
"""

from dataclasses import dataclass
from enum import StrEnum


class CharacterClass(StrEnum):
    """Класс символа юникод-строки.

    Значения используются как ключи статистики и как значения при экспорте,
    поэтому их текстовое написание является частью контракта.
    """

    LETTER = "letter"
    DIGIT = "digit"
    SPACE = "space"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ArrayAnalysis:
    """Результат анализа одномерного массива.

    Attributes:
        source: исходные значения в порядке ввода.
        transformed: значения, полученные функцией f(x).
        odd_count: количество нечётных элементов в transformed.
    """

    source: tuple[int, ...]
    transformed: tuple[int, ...]
    odd_count: int


@dataclass(frozen=True, slots=True)
class MatrixAnalysis:
    """Результат анализа двумерного массива.

    Attributes:
        source: исходные строки в порядке ввода.
        transformed: строки, полученные функцией f(x).
        odd_count: количество нечётных элементов во всей матрице.
        rows: количество строк.
        columns: количество столбцов.
    """

    source: tuple[tuple[int, ...], ...]
    transformed: tuple[tuple[int, ...], ...]
    odd_count: int
    rows: int
    columns: int


@dataclass(frozen=True, slots=True)
class StringStatistics:
    """Результат подсчёта символов строки.

    Attributes:
        source: исходная строка.
        total_characters: общее количество символов.
        letters: количество буквенных символов.
        digits: количество цифр.
        spaces: количество пробельных символов.
        other: количество прочих символов.
    """

    source: str
    total_characters: int
    letters: int
    digits: int
    spaces: int
    other: int
