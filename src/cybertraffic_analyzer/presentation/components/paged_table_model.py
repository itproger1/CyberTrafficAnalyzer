"""Read-only Qt table model for immutable presentation rows."""

from __future__ import annotations

from collections.abc import Callable
from typing import Generic, TypeVar

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt
from PySide6.QtGui import QColor

from cybertraffic_analyzer.presentation.i18n import severity_machine_value
from cybertraffic_analyzer.presentation.styles.theme import severity_color

_RowT = TypeVar("_RowT")


class PagedTableModel(QAbstractTableModel, Generic[_RowT]):
    """Display one bounded immutable page without exposing domain objects."""

    def __init__(
        self,
        headers: tuple[str, ...],
        row_mapper: Callable[[_RowT], tuple[object, ...]],
        parent: object | None = None,
        *,
        severity_column: int | None = None,
    ) -> None:
        """Create a model with a fixed header and presentation mapper.

        Args:
            headers: Horizontal header captions.
            row_mapper: Maps a source row onto an immutable presentation tuple.
            parent: Optional Qt parent.
            severity_column: Index of the column holding a severity caption; when
                set, that column is painted with the palette severity color.
        """
        super().__init__(parent)  # type: ignore[arg-type]
        if not isinstance(headers, tuple):
            raise TypeError("Заголовки таблицы обязаны быть кортежем")
        if severity_column is not None and not 0 <= severity_column < len(headers):
            raise ValueError("Столбец тяжести выходит за границы заголовков таблицы")
        self._headers = headers
        self._row_mapper = row_mapper
        self._severity_column = severity_column
        self._rows: tuple[tuple[object, ...], ...] = ()

    def set_rows(self, rows: tuple[_RowT, ...]) -> None:
        """Replace the current bounded page with an immutable tuple."""
        if not isinstance(rows, tuple):
            raise TypeError("Строки страницы обязаны быть кортежем")
        mapped = tuple(self._row_mapper(row) for row in rows)
        if any(not isinstance(row, tuple) for row in mapped):
            raise TypeError("Отображение строки обязано вернуть кортеж")
        self.beginResetModel()
        self._rows = mapped
        self.endResetModel()

    @property
    def rows(self) -> tuple[tuple[object, ...], ...]:
        """Return the immutable presentation rows currently displayed."""
        return self._rows

    def rowCount(  # noqa: N802
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        """Return the number of rows in the current page."""
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(  # noqa: N802
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        """Return the fixed number of columns."""
        if parent.isValid():
            return 0
        return len(self._headers)

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> object:
        """Return a display value without exposing mutable source data."""
        if not index.isValid():
            return None
        if index.row() >= len(self._rows) or index.column() >= len(self._headers):
            return None
        if role == Qt.ItemDataRole.ForegroundRole:
            return self._severity_foreground(index.row(), index.column())
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        value = self._rows[index.row()][index.column()]
        return "" if value is None else str(value)

    def _severity_foreground(self, row: int, column: int) -> QColor | None:
        """Return the palette color of the severity caption, if this cell has one."""
        if self._severity_column is None or column != self._severity_column:
            return None
        machine = severity_machine_value(str(self._rows[row][column]))
        if machine is None:
            return None
        palette_color = severity_color(machine)
        return None if palette_color is None else QColor(palette_color)

    def headerData(  # noqa: N802
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> object:
        """Return immutable horizontal headers."""
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation is Qt.Orientation.Horizontal and section < len(self._headers):
            return self._headers[section]
        return None
