"""Раздел истории операций (ТЗ §5.5, контракт §7).

Источник данных один — ``OperationHistory`` текущей сессии через контроллер; второй
независимой истории или журнала в интерфейсе нет.
"""

from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from cybertraffic_analyzer.presentation.components.data_table import DataTable
from cybertraffic_analyzer.presentation.controllers.analysis_controller import (
    HISTORY_EMPTY_HINT,
    HISTORY_HEADER,
    AnalysisController,
)
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

_TITLE = "История операций"
_DESCRIPTION = "Операции текущего запуска: тип, время, количество элементов и результат."
_HINT_LIMIT = 200


class HistoryView(QWidget):
    """Раздел истории операций сессии."""

    def __init__(self, controller: AnalysisController, parent: QWidget | None = None) -> None:
        """Создаёт раздел истории.

        Args:
            controller: контроллер раздела presentation.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._controller = controller

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xl"]))

        header = QWidget(self)
        box = QVBoxLayout(header)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["xs"]))

        title = QLabel(_TITLE, header)
        title.setObjectName("SectionTitle")
        title.setStyleSheet(f"font-size: {font_size('size_xl')};")
        description = QLabel(_DESCRIPTION, header)
        description.setObjectName("MutedText")
        description.setWordWrap(True)
        box.addWidget(title)
        box.addWidget(description)
        layout.addWidget(header)

        self._table = DataTable(self)
        self._hint = QLabel(HISTORY_EMPTY_HINT, self)
        self._hint.setObjectName("MutedText")
        self._hint.setStyleSheet(f"font-size: {font_size('size_sm')};")

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self._hint)
        row.addStretch(1)

        layout.addWidget(self._table)
        layout.addLayout(row)
        layout.addStretch(1)

        self.refresh()

    @property
    def rows(self) -> tuple[tuple[str, str, str, str], ...]:
        """Возвращает показанные строки истории.

        Returns:
            Строки «операция — время — элементов — результат».
        """
        return self._controller.history_rows(_HINT_LIMIT)

    @property
    def is_empty(self) -> bool:
        """Возвращает признак пустой истории.

        Returns:
            ``True``, если операций ещё не было.
        """
        return self._table.data_rows == 0

    def refresh(self) -> None:
        """Перечитывает историю и обновляет таблицу."""
        rows = self.rows
        self._table.fill(rows, HISTORY_HEADER)
        self._hint.setVisible(not rows)
