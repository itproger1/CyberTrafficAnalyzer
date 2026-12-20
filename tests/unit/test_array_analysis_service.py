"""Тесты сервиса анализа массивов домена (ТЗ §8.2, §8.3)."""

import dataclasses

import pytest

from cybertraffic_analyzer.domain.entities.analysis_result import ArrayAnalysis, MatrixAnalysis
from cybertraffic_analyzer.domain.exceptions import (
    EmptyInputError,
    InvalidMatrixShapeError,
    UnsupportedValueTypeError,
)
from cybertraffic_analyzer.domain.services.array_analysis_service import (
    analyze_array,
    analyze_matrix,
    count_odd,
    count_odd_matrix,
    is_odd,
)


@pytest.mark.parametrize("value", [1, 3, -1, -7, 5])
def test_is_odd_accepts_odd_values(value):
    assert is_odd(value) is True


@pytest.mark.parametrize("value", [0, 2, 8, -6, -10])
def test_is_odd_rejects_even_values(value):
    assert is_odd(value) is False


@pytest.mark.parametrize(
    ("values", "expected"),
    [((1, 2, 3, 8, 4), 2), ((), 0), ((2, 4, 6), 0), ((1, 3, 5), 3)],
)
def test_count_odd_counts_transformed_values(values, expected):
    assert count_odd(values) == expected


@pytest.mark.parametrize(
    ("rows", "expected"),
    [(((1, 2, 8), (3, 4, 4)), 2), (((), ()), 0), (((1, 1), (1, 1)), 4)],
)
def test_count_odd_matrix_counts_all_rows(rows, expected):
    assert count_odd_matrix(rows) == expected


def test_analyze_array_matches_specification():
    result = analyze_array([5, 10, 15, 7, 3])

    assert isinstance(result, ArrayAnalysis)
    assert result.source == (5, 10, 15, 7, 3)
    assert result.transformed == (1, 2, 3, 8, 4)
    assert result.odd_count == 2


def test_analyze_array_counts_odd_in_transformed_not_in_source():
    """В исходном [5, 10, 15, 7, 3] нечётных 4, в преобразованном — 2 (контракт §9)."""
    assert count_odd([5, 10, 15, 7, 3]) == 4
    assert analyze_array([5, 10, 15, 7, 3]).odd_count == 2


def test_analyze_array_returns_new_tuples_and_keeps_source():
    source = [5, 10, 7]
    result = analyze_array(source)

    assert source == [5, 10, 7]
    assert isinstance(result.source, tuple)
    assert isinstance(result.transformed, tuple)


def test_analyze_array_single_element():
    result = analyze_array([5])
    assert (result.source, result.transformed, result.odd_count) == ((5,), (1,), 1)


def test_analyze_array_rejects_empty_input():
    with pytest.raises(EmptyInputError):
        analyze_array([])


def test_analyze_array_propagates_unsupported_value():
    with pytest.raises(UnsupportedValueTypeError):
        analyze_array([5, False])


def test_analyze_matrix_matches_specification():
    result = analyze_matrix([[5, 10, 7], [15, 3, 20]])

    assert isinstance(result, MatrixAnalysis)
    assert result.source == ((5, 10, 7), (15, 3, 20))
    assert result.transformed == ((1, 2, 8), (3, 4, 4))
    assert result.odd_count == 2
    assert result.rows == 2
    assert result.columns == 3


def test_analyze_matrix_keeps_source_and_returns_tuples():
    rows = [[5, 10, 7], [15, 3, 20]]
    result = analyze_matrix(rows)

    assert rows == [[5, 10, 7], [15, 3, 20]]
    assert all(isinstance(row, tuple) for row in result.source)
    assert all(isinstance(row, tuple) for row in result.transformed)


def test_analyze_matrix_single_cell():
    result = analyze_matrix([[7]])
    assert (result.transformed, result.odd_count, result.rows, result.columns) == (((8,),), 0, 1, 1)


def test_analyze_matrix_rejects_empty_rows():
    with pytest.raises(EmptyInputError):
        analyze_matrix([])


def test_analyze_matrix_rejects_matrix_without_columns():
    with pytest.raises(EmptyInputError):
        analyze_matrix([[]])


@pytest.mark.parametrize(
    ("rows", "row_index", "expected", "actual"),
    [
        ([[5, 10], [15]], 1, 2, 1),
        ([[5], [15, 3]], 1, 1, 2),
        ([[5, 10], [1, 2], [3]], 2, 2, 1),
    ],
)
def test_analyze_matrix_rejects_ragged_rows(rows, row_index, expected, actual):
    with pytest.raises(InvalidMatrixShapeError) as exc_info:
        analyze_matrix(rows)

    assert exc_info.value.row_index == row_index
    assert exc_info.value.expected == expected
    assert exc_info.value.actual == actual


def test_analysis_entities_are_frozen():
    array = analyze_array([5])
    matrix = analyze_matrix([[5]])

    for entity, field in ((array, "odd_count"), (matrix, "rows")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(entity, field, 0)


def test_analysis_entities_use_slots():
    assert not hasattr(analyze_array([5]), "__dict__")
    assert not hasattr(analyze_matrix([[5]]), "__dict__")
