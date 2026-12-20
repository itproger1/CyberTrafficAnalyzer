"""Тесты общего сериализатора результатов (инфраструктура, ТЗ §6).

Один набор полей для CSV и JSON (контракт §6.2): массив — 3 поля, матрица — 5,
строка — 6. Отклонение набора от числа `ExportResult.fields` = дефект.
"""

import pytest

from cybertraffic_analyzer.domain.entities.analysis_result import (
    ArrayAnalysis,
    MatrixAnalysis,
    StringStatistics,
)
from cybertraffic_analyzer.infrastructure.exporters.serialization import (
    analysis_type_of,
    flatten_rows,
    result_to_mapping,
)

ARRAY = ArrayAnalysis(source=(5, 10, 15, 7, 3), transformed=(1, 2, 3, 8, 4), odd_count=2)
MATRIX = MatrixAnalysis(
    source=((5, 10, 7), (15, 3, 20)),
    transformed=((1, 2, 8), (3, 4, 4)),
    odd_count=2,
    rows=2,
    columns=3,
)
TEXT = StringStatistics(
    source="Cyber Security 2026!",
    total_characters=20,
    letters=13,
    digits=4,
    spaces=2,
    other=1,
)

EXPECTED_KEYS = {
    "array_1d": ["source", "transformed", "odd_count"],
    "matrix_2d": ["source", "transformed", "odd_count", "rows", "columns"],
    "string": ["source", "total_characters", "letters", "digits", "spaces", "other"],
}


@pytest.mark.parametrize(
    ("subject", "expected"),
    [(ARRAY, "array_1d"), (MATRIX, "matrix_2d"), (TEXT, "string")],
)
def test_analysis_type_of_identifies_subject(subject, expected):
    assert analysis_type_of(subject) == expected


@pytest.mark.parametrize(
    ("subject", "kind"),
    [(ARRAY, "array_1d"), (MATRIX, "matrix_2d"), (TEXT, "string")],
)
def test_result_to_mapping_uses_fixed_key_set_in_order(subject, kind):
    assert list(result_to_mapping(subject)) == EXPECTED_KEYS[kind]


@pytest.mark.parametrize(
    ("subject", "kind"),
    [(ARRAY, "array_1d"), (MATRIX, "matrix_2d"), (TEXT, "string")],
)
def test_mapping_length_matches_flatten_rows_length(subject, kind):
    mapping = result_to_mapping(subject)

    assert len(mapping) == len(EXPECTED_KEYS[kind])
    assert len(flatten_rows(subject)) == len(mapping)


def test_array_mapping_keeps_native_values():
    mapping = result_to_mapping(ARRAY)

    assert mapping["source"] == [5, 10, 15, 7, 3]
    assert mapping["transformed"] == [1, 2, 3, 8, 4]
    assert mapping["odd_count"] == 2


def test_matrix_mapping_keeps_nested_lists_and_shape():
    mapping = result_to_mapping(MATRIX)

    assert mapping["source"] == [[5, 10, 7], [15, 3, 20]]
    assert mapping["transformed"] == [[1, 2, 8], [3, 4, 4]]
    assert (mapping["rows"], mapping["columns"]) == (2, 3)


def test_string_mapping_keeps_all_counters():
    mapping = result_to_mapping(TEXT)

    assert mapping["source"] == "Cyber Security 2026!"
    assert mapping["total_characters"] == 20
    assert mapping["letters"] == 13
    assert mapping["digits"] == 4
    assert mapping["spaces"] == 2
    assert mapping["other"] == 1


def test_flatten_rows_returns_string_pairs():
    rows = flatten_rows(ARRAY)

    assert all(isinstance(row, tuple) and len(row) == 2 for row in rows)
    assert all(isinstance(field, str) and isinstance(value, str) for field, value in rows)


def test_flatten_rows_renders_one_dimensional_sequence():
    assert dict(flatten_rows(ARRAY))["source"] == "[5, 10, 15, 7, 3]"
    assert dict(flatten_rows(ARRAY))["transformed"] == "[1, 2, 3, 8, 4]"


def test_flatten_rows_renders_matrix():
    assert dict(flatten_rows(MATRIX))["source"] == "[[5, 10, 7], [15, 3, 20]]"


def test_flatten_rows_keeps_string_source_verbatim():
    assert dict(flatten_rows(TEXT))["source"] == "Cyber Security 2026!"


def test_flatten_rows_keeps_cyrillic_and_tajik_text_verbatim():
    cyrillic = StringStatistics(
        source="Сомонӣ Ҷаббор",
        total_characters=13,
        letters=12,
        digits=0,
        spaces=1,
        other=0,
    )

    assert dict(flatten_rows(cyrillic))["source"] == "Сомонӣ Ҷаббор"


def test_flatten_rows_renders_counters_as_decimal_strings():
    rows = dict(flatten_rows(MATRIX))

    assert rows["odd_count"] == "2"
    assert rows["rows"] == "2"
    assert rows["columns"] == "3"


def test_result_to_mapping_does_not_mutate_domain_entity():
    result_to_mapping(ARRAY)
    flatten_rows(ARRAY)

    assert ARRAY.source == (5, 10, 15, 7, 3)
    assert MATRIX.source == ((5, 10, 7), (15, 3, 20))
