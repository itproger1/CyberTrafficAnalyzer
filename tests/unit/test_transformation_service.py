"""Тесты сервиса преобразования домена (ТЗ §8.1)."""

import pytest

from cybertraffic_analyzer.domain.exceptions import UnsupportedValueTypeError
from cybertraffic_analyzer.domain.services import transformation_service
from cybertraffic_analyzer.domain.services.transformation_service import (
    transform_matrix,
    transform_sequence,
    transform_value,
)

# (вход, ожидание) — таблица обязательных проверок ТЗ §8.1
TRANSFORMATION_CASES = [
    (5, 1),
    (10, 2),
    (15, 3),
    (7, 8),
    (3, 4),
    (0, 0),
    (-5, -1),
    (-10, -2),
    (-7, -6),
]


@pytest.mark.parametrize(("value", "expected"), TRANSFORMATION_CASES)
def test_transform_value_matches_specification(value, expected):
    assert transform_value(value) == expected


def test_transform_value_returns_new_int():
    assert type(transform_value(5)) is int


@pytest.mark.parametrize("value", [True, False])
def test_transform_value_rejects_bool(value):
    with pytest.raises(UnsupportedValueTypeError) as exc_info:
        transform_value(value)
    assert exc_info.value.value is value


@pytest.mark.parametrize("value", [2.5, "5", None, [5]])
def test_transform_value_rejects_non_integer(value):
    with pytest.raises(UnsupportedValueTypeError):
        transform_value(value)


def test_transform_sequence_maps_every_element():
    assert transform_sequence([5, 10, 15, 7, 3]) == (1, 2, 3, 8, 4)


def test_transform_sequence_accepts_any_sequence_and_returns_tuple():
    assert transform_sequence((5, -7)) == (1, -6)
    assert transform_sequence(range(0, 11, 5)) == (0, 1, 2)


def test_transform_sequence_of_empty_input_is_empty_tuple():
    result = transform_sequence([])
    assert result == ()
    assert isinstance(result, tuple)


def test_transform_sequence_does_not_mutate_source():
    source = [5, 10, 7]
    transform_sequence(source)
    assert source == [5, 10, 7]


def test_transform_sequence_propagates_unsupported_value():
    with pytest.raises(UnsupportedValueTypeError):
        transform_sequence([5, True])


def test_transform_matrix_maps_every_row():
    rows = [[5, 10, 7], [15, 3, 20]]
    assert transform_matrix(rows) == ((1, 2, 8), (3, 4, 4))


def test_transform_matrix_does_not_mutate_source():
    rows = [[5, 10, 7], [15, 3, 20]]
    transform_matrix(rows)
    assert rows == [[5, 10, 7], [15, 3, 20]]


def test_transform_matrix_reuses_transform_sequence(monkeypatch):
    """Второй реализации формулы в проекте быть не может (ТЗ §2B, контракт §4.3)."""
    calls = []

    def spy(values):
        calls.append(tuple(values))
        return tuple((-1,) * len(values))

    monkeypatch.setattr(transformation_service, "transform_sequence", spy)

    assert transform_matrix([[5, 10], [7]]) == ((-1, -1), (-1,))
    assert calls == [(5, 10), (7,)]
