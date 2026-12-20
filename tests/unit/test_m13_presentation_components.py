"""Targeted tests for immutable M13 Presentation components."""

from __future__ import annotations

import dataclasses
import os

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.presentation.components.filter_toolbar import (
    FilterState,
    FilterToolbar,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.paged_table_model import PagedTableModel

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@dataclasses.dataclass(frozen=True, slots=True)
class _Row:
    name: str
    value: int


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for this module."""
    return QApplication.instance() or QApplication([])


def test_page_state_supports_immutable_typed_states() -> None:
    loading = PageState[_Row].loading(generation=1)
    ready = PageState.ready(_Row("one", 1), generation=2)
    empty = PageState.empty(generation=3)
    error = PageState[_Row].error("failure", generation=4)
    stale = PageState.stale(_Row("old", 1), generation=5, error_message="busy")

    assert loading.status is PageStatus.LOADING
    assert ready.status is PageStatus.READY
    assert empty.status is PageStatus.EMPTY
    assert error.status is PageStatus.ERROR
    assert stale.status is PageStatus.STALE
    with pytest.raises(dataclasses.FrozenInstanceError):
        ready.value = _Row("new", 2)  # type: ignore[misc]
    with pytest.raises(ValueError):
        PageState[_Row].error("")


def test_paged_table_model_replaces_only_tuple_rows(qapp: QApplication) -> None:
    model = PagedTableModel[_Row](
        ("Name", "Value"),
        lambda row: (row.name, row.value),
    )
    model.set_rows((_Row("one", 1), _Row("two", 2)))

    assert model.rowCount() == 2
    assert model.columnCount() == 2
    assert model.data(model.index(0, 0), Qt.ItemDataRole.DisplayRole) == "one"
    assert model.data(model.index(1, 1), Qt.ItemDataRole.DisplayRole) == "2"
    assert model.rows == (("one", 1), ("two", 2))
    with pytest.raises(TypeError):
        model.set_rows([_Row("bad", 0)])  # type: ignore[arg-type]


def test_filter_toolbar_emits_immutable_filter_state(qapp: QApplication) -> None:
    toolbar = FilterToolbar()
    toolbar.set_text("tcp")

    assert toolbar.state == FilterState("tcp")
    assert dataclasses.is_dataclass(toolbar.state)
    with pytest.raises(dataclasses.FrozenInstanceError):
        toolbar.state.text = "udp"  # type: ignore[misc]

    toolbar.clear()
    assert toolbar.state.text == ""
