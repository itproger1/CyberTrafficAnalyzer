"""Сервис анализа текстовых строк (ТЗ §2C).

Классификация символа реализована один раз в :func:`classify_character` и
полагается на стандарт юникода, поэтому кириллица и таджикские буквы
(Ғ ғ Ӣ ӣ Қ қ Ӯ ӯ Ҳ ҳ Ҷ ҷ) обрабатываются без специальных таблиц.
"""

from cybertraffic_analyzer.domain.entities.analysis_result import CharacterClass, StringStatistics


def classify_character(character: str) -> CharacterClass:
    """Относит символ к классу по приоритету: буква, цифра, пробел, прочее.

    Args:
        character: одиночный символ строки.

    Returns:
        Класс символа. Буквенные символы имеют приоритет над цифрами и пробелами,
            цифры — над пробелами; всё остальное относится к прочим.
    """
    if character.isalpha():
        return CharacterClass.LETTER
    if character.isdigit():
        return CharacterClass.DIGIT
    if character.isspace():
        return CharacterClass.SPACE
    return CharacterClass.OTHER


def count_letters(text: str) -> int:
    """Считает количество буквенных символов строки.

    Args:
        text: исходная строка; пустая строка допустима.

    Returns:
        Количество символов, отнесённых к классу букв.
    """
    return sum(1 for character in text if classify_character(character) is CharacterClass.LETTER)


def analyze_text(text: str) -> StringStatistics:
    """Считает символы строки по всем классам.

    Args:
        text: исходная строка; пустая строка — валидный вход со всеми нулевыми
            счётчиками.

    Returns:
        Статистика: общее количество символов и разбивка по классам.
    """
    counts: dict[CharacterClass, int] = dict.fromkeys(CharacterClass, 0)
    for character in text:
        counts[classify_character(character)] += 1

    return StringStatistics(
        source=text,
        total_characters=len(text),
        letters=counts[CharacterClass.LETTER],
        digits=counts[CharacterClass.DIGIT],
        spaces=counts[CharacterClass.SPACE],
        other=counts[CharacterClass.OTHER],
    )
