"""Тесты разбора пользовательского ввода прикладным слоем (ТЗ §7).

Разделители значений: точка с запятой, запятая, перевод строки, табуляция и пробел.
Проверки пустоты, размерности, количества элементов и прямоугольности матрицы живут
в application/parsing.py, а не в домене и не в GUI (контракт §3.3).
"""

import pytest

from cybertraffic_analyzer.application.parsing import (
    parse_dimension,
    parse_integer_matrix,
    parse_integer_sequence,
)
from cybertraffic_analyzer.domain.exceptions import (
    EmptyInputError,
    InvalidDimensionError,
    InvalidMatrixShapeError,
    SizeMismatchError,
)

# ---------------------------------------------------------------- parse_dimension


@pytest.mark.parametrize("raw", ["3", " 3 ", "\t3\n", "+3"])
def test_parse_dimension_accepts_positive_integers(raw):
    assert parse_dimension(raw, "размерность") == 3


def test_parse_dimension_keeps_name_in_message():
    with pytest.raises(InvalidDimensionError) as exc_info:
        parse_dimension("0", "количество столбцов")

    assert exc_info.value.dimension == 0
    assert exc_info.value.name == "количество столбцов"
    assert "количество столбцов" in str(exc_info.value)


@pytest.mark.parametrize("raw", ["0", "-4", " -4 "])
def test_parse_dimension_rejects_non_positive_values(raw):
    with pytest.raises(InvalidDimensionError):
        parse_dimension(raw, "размерность")


@pytest.mark.parametrize("raw", ["abc", "3.5", "3 4", "12abc"])
def test_parse_dimension_rejects_non_integer_text(raw):
    with pytest.raises(ValueError) as exc_info:
        parse_dimension(raw, "размерность")

    assert "не является целым числом" in str(exc_info.value)


@pytest.mark.parametrize("raw", ["", "   ", "\t\n"])
def test_parse_dimension_reports_missing_value_separately(raw):
    with pytest.raises(ValueError) as exc_info:
        parse_dimension(raw, "Rows")

    assert "не указано" in str(exc_info.value)


# ------------------------------------------------------------ parse_integer_sequence


@pytest.mark.parametrize(
    "raw",
    ["5;10;15;7;3", "5,10,15,7,3", "5\t10\t15\t7\t3", "5 10 15 7 3", "5\n10\n15\n7\n3"],
)
def test_parse_integer_sequence_accepts_every_delimiter(raw):
    assert parse_integer_sequence(raw, 5) == (5, 10, 15, 7, 3)


def test_parse_integer_sequence_accepts_mixed_delimiters_and_spaces():
    raw = " 5 ; 10 ,\t15\n 7 3 "
    assert parse_integer_sequence(raw, 5) == (5, 10, 15, 7, 3)


def test_parse_integer_sequence_keeps_negative_values():
    assert parse_integer_sequence("-5, -10, -7", 3) == (-5, -10, -7)


def test_parse_integer_sequence_returns_tuple_of_ints():
    result = parse_integer_sequence("5;10", 2)

    assert isinstance(result, tuple)
    assert all(isinstance(item, int) for item in result)


@pytest.mark.parametrize("raw", ["", "   ", ";", " ; , \n"])
def test_parse_integer_sequence_rejects_empty_input(raw):
    with pytest.raises(EmptyInputError):
        parse_integer_sequence(raw, 3)


@pytest.mark.parametrize(("raw", "expected", "actual"), [("5;10", 3, 2), ("5;10;7;3", 3, 4)])
def test_parse_integer_sequence_reports_count_mismatch(raw, expected, actual):
    with pytest.raises(SizeMismatchError) as exc_info:
        parse_integer_sequence(raw, expected)

    assert exc_info.value.expected == expected
    assert exc_info.value.actual == actual


@pytest.mark.parametrize("raw", ["5;abc;7", "5;3.5;7", "5;12abc;7"])
def test_parse_integer_sequence_rejects_non_integer_element(raw):
    with pytest.raises(ValueError) as exc_info:
        parse_integer_sequence(raw, 3)

    assert "не является целым числом" in str(exc_info.value)


def test_parse_integer_sequence_names_the_offending_element():
    with pytest.raises(ValueError) as exc_info:
        parse_integer_sequence("5;oops;7", 3)

    assert "oops" in str(exc_info.value)


def test_parse_integer_sequence_checks_count_before_element_values():
    """Порядок проверок зафиксирован: сначала количество, затем значения токенов."""
    with pytest.raises(SizeMismatchError):
        parse_integer_sequence("5;abc", 3)


# ------------------------------------------------------------- parse_integer_matrix


def test_parse_integer_matrix_parses_rows_and_columns():
    raw = "5;10;7\n15;3;20"
    assert parse_integer_matrix(raw, 2, 3) == ((5, 10, 7), (15, 3, 20))


def test_parse_integer_matrix_accepts_delimiters_inside_a_row():
    raw = " 5 , 10 \t 7 \n 15 3 20"
    assert parse_integer_matrix(raw, 2, 3) == ((5, 10, 7), (15, 3, 20))


def test_parse_integer_matrix_returns_tuple_of_int_tuples():
    result = parse_integer_matrix("5\n15", 2, 1)

    assert isinstance(result, tuple)
    assert all(isinstance(row, tuple) for row in result)
    assert all(isinstance(value, int) for row in result for value in row)


def test_parse_integer_matrix_ignores_blank_lines():
    assert parse_integer_matrix("5;10\n\n15;3\n", 2, 2) == ((5, 10), (15, 3))


@pytest.mark.parametrize("raw", ["", "   ", "\n\n", ";"])
def test_parse_integer_matrix_rejects_empty_input(raw):
    with pytest.raises(EmptyInputError):
        parse_integer_matrix(raw, 2, 2)


@pytest.mark.parametrize(("raw", "rows", "actual"), [("5;10", 2, 1), ("5;10\n1;2\n3;4", 2, 3)])
def test_parse_integer_matrix_reports_row_count_mismatch(raw, rows, actual):
    with pytest.raises(SizeMismatchError) as exc_info:
        parse_integer_matrix(raw, rows, 2)

    assert exc_info.value.expected == rows
    assert exc_info.value.actual == actual


@pytest.mark.parametrize(
    ("raw", "rows", "columns", "row_index", "actual"),
    [
        ("5;10\n15;3;9", 2, 2, 1, 3),
        ("5;10;9\n15;3", 2, 3, 1, 2),
        ("5;10\n1;2\n3", 3, 2, 2, 1),
        ("5\n15;3", 2, 1, 1, 2),
    ],
)
def test_parse_integer_matrix_reports_ragged_rows(raw, rows, columns, row_index, actual):
    with pytest.raises(InvalidMatrixShapeError) as exc_info:
        parse_integer_matrix(raw, rows, columns)

    assert exc_info.value.row_index == row_index
    assert exc_info.value.expected == columns
    assert exc_info.value.actual == actual


def test_parse_integer_matrix_rejects_non_integer_element():
    with pytest.raises(ValueError) as exc_info:
        parse_integer_matrix("5;x\n1;2", 2, 2)

    assert "x" in str(exc_info.value)
