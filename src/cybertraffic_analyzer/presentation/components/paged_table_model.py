"""Read-only Qt table model for immutable presentation rows."""

from __future__ import annotations

from collections.abc import Callable
from typing import Generic, TypeVar

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt

_RowT = TypeVar("_RowT")


class PagedTableModel(QAbstractTableModel, Generic[_RowT]):
    """Display one bounded immutable page without exposing domain objects."""

    def __init__(
        self,
        headers: tuple[str, ...],
        row_mapper: Callable[[_RowT], tuple[object, ...]],
        parent: object | None = None,
    ) -> None:
        """Create a model with a fixed header and presentation mapper."""
        super().__init__(parent)  # type: ignore[arg-type]
        if not isinstance(headers, tuple):
            raise TypeError("Заголовки таблицы обязаны быть кортежем")
        self._headers = headers
        self._row_mapper = row_mapper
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
        if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
            return None
        if index.row() >= len(self._rows) or index.column() >= len(self._headers):
            return None
        value = self._rows[index.row()][index.column()]
        return "" if value is None else str(value)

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
