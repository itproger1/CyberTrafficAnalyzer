"""Таблица для матриц и истории операций (контракт §7).

Только отображение: данные приходят готовыми строками из контроллера, редактирование
ячеек закрыто — правки пользователь вводит в полях анализа, а не в результате.
"""

from collections.abc import Sequence

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from cybertraffic_analyzer.presentation.styles.theme import SPACING

#: Минимальная ширина колонки, чтобы заголовки не обрезались.
MIN_COLUMN_WIDTH = 56


class DataTable(QTableWidget):
    """Таблица только для чтения с заполнением из последовательности строк."""

    def __init__(self, parent: QWidget | None = None) -> None:
        """Создаёт пустую таблицу в режиме отображения.

        Args:
            parent: родительский виджет.
        """
        super().__init__(parent)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setShowGrid(True)
        self.setWordWrap(False)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setHighlightSections(False)
        self.horizontalHeader().setMinimumSectionSize(MIN_COLUMN_WIDTH)
        self.verticalHeader().setDefaultSectionSize(int(SPACING["xl"]))

    def fill(self, rows: Sequence[Sequence[object]], header: Sequence[str] | None = None) -> None:
        """Заполняет таблицу строками.

        Args:
            rows: строки данных; ячейки переводятся в текст.
            header: заголовки столбцов; при ``None`` шапка скрывается.
        """
        materialized = [list(row) for row in rows]
        columns = max((len(row) for row in materialized), default=0)
        if header is not None:
            columns = max(columns, len(header))

        self.clear()
        self.setColumnCount(columns)
        self.setRowCount(len(materialized))
        self.setHorizontalHeaderLabels(
            [str(title) for title in header] if header is not None else [""] * columns
        )
        self.horizontalHeader().setVisible(header is not None)

        for row_index, row in enumerate(materialized):
            for column_index, cell in enumerate(row):
                self.setItem(row_index, column_index, QTableWidgetItem(str(cell)))

        self._resize_columns(columns)

    def _resize_columns(self, columns: int) -> None:
        """Подгоняет столбцы под содержимое, последний растягивает.

        Args:
            columns: количество столбцов.
        """
        header = self.horizontalHeader()
        for index in range(columns):
            self.resizeColumnToContents(index)
        if columns > 1:
            header.setSectionResizeMode(columns - 1, QHeaderView.ResizeMode.Stretch)
        else:
            header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

    @property
    def data_rows(self) -> int:
        """Возвращает количество показанных строк.

        Returns:
            Число строк таблицы.
        """
        return self.rowCount()
