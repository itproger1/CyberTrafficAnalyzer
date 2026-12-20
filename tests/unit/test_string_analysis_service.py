"""Тесты сервиса анализа строк домена (ТЗ §8.4)."""

import pytest

from cybertraffic_analyzer.domain.entities.analysis_result import CharacterClass, StringStatistics
from cybertraffic_analyzer.domain.services import string_analysis_service
from cybertraffic_analyzer.domain.services.string_analysis_service import (
    analyze_text,
    classify_character,
    count_letters,
)

# (строка, буквы, цифры, пробелы, прочие, всего) — значения получены фактическим прогоном
TEXT_CASES = [
    ("Cyber Security 2026!", 13, 4, 2, 1, 20),
    ("Привет мир", 9, 0, 1, 0, 10),
    ("Сомонӣ Ҷаббор", 12, 0, 1, 0, 13),
    ("Сомонӣ, Ҷаббор! Қулов ӯ Ҳисор 2026", 23, 4, 5, 2, 34),
    ("café naïve", 9, 0, 1, 0, 10),
    ("2026 12", 0, 6, 1, 0, 7),
    ("!?.;,", 0, 0, 0, 5, 5),
    ("a1 !", 1, 1, 1, 1, 4),
    ("", 0, 0, 0, 0, 0),
]

TAJIK_LETTERS = "ҒғӢӣҚқӮӯҲҳҶҷ"


@pytest.mark.parametrize(
    ("character", "expected"),
    [
        ("A", CharacterClass.LETTER),
        ("z", CharacterClass.LETTER),
        ("С", CharacterClass.LETTER),
        ("ь", CharacterClass.LETTER),
        ("é", CharacterClass.LETTER),
        ("²", CharacterClass.DIGIT),
        ("5", CharacterClass.DIGIT),
        ("0", CharacterClass.DIGIT),
        (" ", CharacterClass.SPACE),
        ("\t", CharacterClass.SPACE),
        ("\n", CharacterClass.SPACE),
        ("\u00a0", CharacterClass.SPACE),
        ("!", CharacterClass.OTHER),
        ("-", CharacterClass.OTHER),
        ("½", CharacterClass.OTHER),
        ("Ⅷ", CharacterClass.OTHER),
    ],
)
def test_classify_character_by_priority(character, expected):
    assert classify_character(character) is expected


@pytest.mark.parametrize("character", list(TAJIK_LETTERS))
def test_classify_character_treats_tajik_letters_as_letters(character):
    assert classify_character(character) is CharacterClass.LETTER


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Cyber Security 2026!", 13),
        ("Привет мир", 9),
        ("Сомонӣ Ҷаббор", 12),
        ("2026 12", 0),
        ("", 0),
    ],
)
def test_count_letters(text, expected):
    assert count_letters(text) == expected


@pytest.mark.parametrize(
    ("text", "letters", "digits", "spaces", "other", "total"),
    TEXT_CASES,
)
def test_analyze_text_counts_every_character_class(text, letters, digits, spaces, other, total):
    result = analyze_text(text)

    assert isinstance(result, StringStatistics)
    assert result.source == text
    assert result.letters == letters
    assert result.digits == digits
    assert result.spaces == spaces
    assert result.other == other
    assert result.total_characters == total


@pytest.mark.parametrize(
    ("text", "letters", "digits", "spaces", "other", "total"),
    TEXT_CASES,
)
def test_analyze_text_counters_sum_to_total(text, letters, digits, spaces, other, total):
    result = analyze_text(text)
    assert letters + digits + spaces + other == total
    assert result.letters + result.digits + result.spaces + result.other == result.total_characters


def test_analyze_text_empty_string_is_valid_input():
    result = analyze_text("")

    assert result.total_characters == 0
    assert result.letters == 0
    assert result.digits == 0
    assert result.spaces == 0
    assert result.other == 0


def test_analyze_text_total_uses_code_points_not_bytes():
    assert analyze_text("Сомонӣ").total_characters == 6
    assert analyze_text("Сомонӣ").letters == 6


def test_analyze_text_reuses_classify_character(monkeypatch):
    """Единственная классификация символа в проекте — через classify_character."""
    calls = []

    def spy(character):
        calls.append(character)
        return CharacterClass.OTHER

    monkeypatch.setattr(string_analysis_service, "classify_character", spy)

    result = analyze_text("a1 ")

    assert calls == ["a", "1", " "]
    assert (result.letters, result.digits, result.spaces, result.other) == (0, 0, 0, 3)


def test_character_class_values_are_stable():
    assert [item.value for item in CharacterClass] == ["letter", "digit", "space", "other"]
