"""Тесты окраски столбца тяжести в модели постраничной таблицы.

Проверяется контракт приоритета «тема»: таблица показывает уровень тяжести
палитрным цветом, не меняя подписи. Цвет берётся из темы, а не из модели, и
неизвестная подпись остаётся без цвета — выдумывать оттенок модель не вправе.
"""

from __future__ import annotations

import os

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.presentation.components.paged_table_model import PagedTableModel
from cybertraffic_analyzer.presentation.i18n import display_enum
from cybertraffic_analyzer.presentation.styles import theme

os.environ["QT_QPA_PLATFORM"] = "offscreen"

_HEADERS = ("Событие", "Критичность")
_SEVERITY_COLUMN = 1
_LEVELS = ("info", "low", "medium", "high", "critical")


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Возвращает единственный offscreen-экземпляр QApplication."""
    return QApplication.instance() or QApplication([])


def _identity(row: tuple[object, ...]) -> tuple[object, ...]:
    """Отдаёт строку как есть — маппинг в этих тестах не проверяется."""
    return row


def _model(severity_column: int | None = _SEVERITY_COLUMN) -> PagedTableModel[tuple[object, ...]]:
    """Собирает модель с одним показанным столбцом тяжести."""
    model: PagedTableModel[tuple[object, ...]] = PagedTableModel(
        _HEADERS,
        _identity,
        severity_column=severity_column,
    )
    model.set_rows((("event-1", display_enum("high")),))
    return model


def _foreground(model: PagedTableModel[tuple[object, ...]], column: int) -> object:
    """Запрашивает цвет текста ячейки первой строки."""
    return model.data(model.index(0, column), Qt.ItemDataRole.ForegroundRole)


@pytest.mark.parametrize("level", _LEVELS)
def test_severity_caption_is_painted_with_palette_color(qapp, level):
    model: PagedTableModel[tuple[object, ...]] = PagedTableModel(
        _HEADERS,
        _identity,
        severity_column=_SEVERITY_COLUMN,
    )
    model.set_rows((("event-1", display_enum(level)),))

    assert _foreground(model, _SEVERITY_COLUMN) == QColor(theme.COLORS[f"severity_{level}"])


def test_untranslated_machine_value_is_painted_too(qapp):
    """Таблица настроек показывает уровень без перевода — цвет всё равно нужен."""
    model = _model()
    model.set_rows((("rule-1", "high"),))

    assert _foreground(model, _SEVERITY_COLUMN) == QColor(theme.COLORS["severity_high"])


def test_display_text_is_not_replaced_by_color(qapp):
    """Окраска не меняет подпись: локализация строк остаётся прежней."""
    model = _model()

    assert model.data(model.index(0, _SEVERITY_COLUMN), Qt.ItemDataRole.DisplayRole) == "Высокий"


def test_other_columns_keep_the_default_text_color(qapp):
    assert _foreground(_model(), 0) is None


@pytest.mark.parametrize("caption", ["—", "", "неизвестно"])
def test_unknown_caption_stays_uncolored(qapp, caption):
    model = _model()
    model.set_rows((("event-1", caption),))

    assert _foreground(model, _SEVERITY_COLUMN) is None


def test_model_without_severity_column_never_colors(qapp):
    model = _model(None)

    assert _foreground(model, _SEVERITY_COLUMN) is None


def test_severity_column_out_of_headers_is_rejected():
    with pytest.raises(ValueError, match="Столбец тяжести"):
        PagedTableModel(_HEADERS, _identity, severity_column=len(_HEADERS))


def test_headers_must_be_a_tuple():
    with pytest.raises(TypeError, match="кортежем"):
        PagedTableModel(["Событие"], _identity)
