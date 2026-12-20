"""Тесты истории операций текущей сессии (ТЗ §5.5).

OperationHistory — единственный изменяемый объект приложения и хранится только в памяти.
"""

import dataclasses
from datetime import UTC, datetime

import pytest

from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    OperationRecord,
    SessionTotals,
)


def make_record(kind=OperationKind.ARRAY_1D, items=5, headline="Одномерный массив", minute=0):
    return OperationRecord(
        kind=kind,
        performed_at=datetime(2026, 12, 1, 10, minute, tzinfo=UTC),
        items=items,
        headline=headline,
    )


def test_operation_kind_values_are_stable():
    assert [(item.name, item.value) for item in OperationKind] == [
        ("ARRAY_1D", "1D"),
        ("ARRAY_2D", "2D"),
        ("STRING", "STRING"),
    ]


def test_operation_record_is_frozen_with_slots():
    record = make_record()

    with pytest.raises(dataclasses.FrozenInstanceError):
        record.items = 0

    assert not hasattr(record, "__dict__")


def test_empty_history_has_no_entries_and_zero_totals():
    history = OperationHistory()

    assert history.entries() == ()
    assert history.recent() == ()
    assert history.totals() == SessionTotals(analyses=0, numeric_items=0, strings=0)


def test_record_appends_in_chronological_order():
    history = OperationHistory()
    first = make_record(minute=0)
    second = make_record(minute=1)

    history.record(first)
    history.record(second)

    assert history.entries() == (first, second)


def test_entries_returns_detached_copy():
    history = OperationHistory()
    history.record(make_record())

    snapshot = history.entries()
    history.record(make_record(minute=2))

    assert len(snapshot) == 1
    assert len(history.entries()) == 2


def test_recent_returns_newest_first():
    history = OperationHistory()
    for minute in range(3):
        history.record(make_record(minute=minute))

    assert [item.performed_at.minute for item in history.recent()] == [2, 1, 0]


def test_recent_defaults_to_five_entries():
    history = OperationHistory()
    for minute in range(7):
        history.record(make_record(minute=minute))

    assert [item.performed_at.minute for item in history.recent()] == [6, 5, 4, 3, 2]


def test_recent_respects_explicit_limit():
    history = OperationHistory()
    for minute in range(7):
        history.record(make_record(minute=minute))

    assert [item.performed_at.minute for item in history.recent(2)] == [6, 5]


def test_recent_tolerates_limit_larger_than_history():
    history = OperationHistory()
    history.record(make_record(minute=0))

    assert len(history.recent(10)) == 1


@pytest.mark.parametrize("limit", [0, -1])
def test_recent_returns_nothing_for_non_positive_limit(limit):
    history = OperationHistory()
    history.record(make_record())

    assert history.recent(limit) == ()


def test_totals_split_numeric_and_string_operations():
    history = OperationHistory()
    history.record(make_record(kind=OperationKind.ARRAY_1D, items=5, minute=0))
    history.record(make_record(kind=OperationKind.ARRAY_2D, items=6, minute=1))
    history.record(make_record(kind=OperationKind.STRING, items=20, minute=2))

    assert history.totals() == SessionTotals(analyses=3, numeric_items=11, strings=1)


def test_totals_do_not_mutate_between_calls():
    history = OperationHistory()
    history.record(make_record(items=5))
    first = history.totals()
    history.record(make_record(items=7, minute=1))

    assert first == SessionTotals(analyses=1, numeric_items=5, strings=0)
    assert history.totals() == SessionTotals(analyses=2, numeric_items=12, strings=0)


def test_clear_removes_all_entries_but_keeps_history_usable():
    history = OperationHistory()
    history.record(make_record())

    history.clear()

    assert history.entries() == ()
    assert history.totals() == SessionTotals(analyses=0, numeric_items=0, strings=0)

    history.record(make_record(minute=3))
    assert len(history.entries()) == 1


def test_session_totals_are_frozen_with_slots():
    totals = SessionTotals(analyses=1, numeric_items=2, strings=0)

    with pytest.raises(dataclasses.FrozenInstanceError):
        totals.analyses = 5

    assert not hasattr(totals, "__dict__")
