"""Раздел двумерного анализа (ТЗ §5.3, контракт §7).

Матрицы показываются в таблицах :class:`DataTable`; ввод — текстовое поле, где каждая
строка матрицы записана отдельной строкой. Вычисления делает domain, оформляет
результат контроллер.
"""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.domain.entities.analysis_result import MatrixAnalysis
from cybertraffic_analyzer.presentation.components.data_table import DataTable
from cybertraffic_analyzer.presentation.components.result_card import (
    ResultCard,
    render_metric_cards,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

_TITLE = "Двумерный анализ"
_DESCRIPTION = "Целочисленная матрица, преобразование каждого элемента и подсчёт нечётных."
_FIELD_ROWS = "Количество строк"
_FIELD_COLUMNS = "Количество столбцов"
_FIELD_MATRIX = "Значения матрицы: по строке на каждую строку матрицы"
_PLACEHOLDER_MATRIX = "5 10 7\n15 3 20"
_BUTTON_RANDOM = "Случайная матрица"
_BUTTON_ANALYZE = "Анализ"
_BUTTON_CSV = "Экспорт CSV"
_BUTTON_JSON = "Экспорт JSON"
_CAPTION_SOURCE = "Исходная матрица"
_CAPTION_TRANSFORMED = "Преобразованная матрица"
_WAIT_MESSAGE = "Введите размеры и значения матрицы"
_CANCELLED = "Экспорт отменён"

_STATUS_OK = "ok"
_STATUS_ERROR = "error"
_FIELD_VALID = "false"
_FIELD_INVALID = "true"
_INPUT_HEIGHT = 8


def _repolish(widget: QWidget) -> None:
    """Заставляет Qt перечитать таблицу стилей после смены свойства.

    Args:
        widget: виджет, у которого изменилось свойство стиля.
    """
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


class MatrixView(QWidget):
    """Раздел анализа двумерного массива."""

    def __init__(self, controller: AnalysisController, parent: QWidget | None = None) -> None:
        """Создаёт раздел анализа матрицы.

        Args:
            controller: контроллер раздела presentation.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._controller = controller
        self._result: MatrixAnalysis | None = None
        self._cards: list[ResultCard] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xl"]))

        layout.addWidget(self._header_block())
        layout.addWidget(self._input_panel())
        layout.addLayout(self._tables_block())
        self._summary = QHBoxLayout()
        self._summary.setSpacing(int(SPACING["gutter"]))
        layout.addLayout(self._summary)
        layout.addStretch(1)

        self._set_status(_WAIT_MESSAGE, _STATUS_OK)
        self.refresh()

    def _header_block(self) -> QWidget:
        """Строит заголовок раздела с пояснением.

        Returns:
            Виджет шапки раздела.
        """
        widget = QWidget(self)
        box = QVBoxLayout(widget)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["xs"]))

        title = QLabel(_TITLE, widget)
        title.setObjectName("SectionTitle")
        title.setStyleSheet(f"font-size: {font_size('size_xl')};")
        description = QLabel(_DESCRIPTION, widget)
        description.setObjectName("MutedText")
        description.setWordWrap(True)

        box.addWidget(title)
        box.addWidget(description)
        return widget

    def _input_panel(self) -> QFrame:
        """Строит панель размеров, ввода матрицы и кнопок.

        Returns:
            Панель раздела.
        """
        panel = QFrame(self)
        panel.setProperty("cardKind", "panel")
        box = QVBoxLayout(panel)
        box.setContentsMargins(
            int(SPACING["xl"]), int(SPACING["lg"]), int(SPACING["xl"]), int(SPACING["lg"])
        )
        box.setSpacing(int(SPACING["md"]))

        box.addLayout(self._dimensions_row())

        label = QLabel(_FIELD_MATRIX, panel)
        label.setObjectName("FieldLabel")
        self._matrix = QPlainTextEdit(panel)
        self._matrix.setObjectName("MatrixInput")
        self._matrix.setPlaceholderText(_PLACEHOLDER_MATRIX)
        self._matrix.setFixedHeight(int(SPACING["xl"]) * _INPUT_HEIGHT)
        box.addWidget(label)
        box.addWidget(self._matrix)
        box.addLayout(self._actions_row())
        return panel

    def _dimensions_row(self) -> QHBoxLayout:
        """Строит строку полей размеров и кнопки генерации.

        Returns:
            Раскладка строки.
        """
        row = QHBoxLayout()
        row.setSpacing(int(SPACING["md"]))

        self._rows = QLineEdit(self)
        self._rows.setObjectName("DimensionInput")
        self._rows.setPlaceholderText("2")
        self._columns = QLineEdit(self)
        self._columns.setObjectName("DimensionInput")
        self._columns.setPlaceholderText("3")

        for name, field in ((_FIELD_ROWS, self._rows), (_FIELD_COLUMNS, self._columns)):
            box = QVBoxLayout()
            box.setSpacing(int(SPACING["xs"]))
            caption = QLabel(name, self)
            caption.setObjectName("FieldLabel")
            field.setFixedWidth(int(SPACING["xxl"]) * 4)
            box.addWidget(caption)
            box.addWidget(field)
            row.addLayout(box)

        self._random_button = QPushButton(_BUTTON_RANDOM, self)
        self._random_button.setProperty("buttonRole", "ghost")
        self._random_button.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._random_button.clicked.connect(self._generate)
        row.addWidget(self._random_button, alignment=Qt.AlignmentFlag.AlignBottom)
        row.addStretch(1)
        return row

    def _actions_row(self) -> QHBoxLayout:
        """Строит строку кнопок запуска и экспорта со статусом.

        Returns:
            Раскладка строки.
        """
        row = QHBoxLayout()
        row.setSpacing(int(SPACING["sm"]))

        self._analyze_button = QPushButton(_BUTTON_ANALYZE, self)
        self._analyze_button.setProperty("buttonRole", "primary")
        self._csv_button = QPushButton(_BUTTON_CSV, self)
        self._json_button = QPushButton(_BUTTON_JSON, self)
        self._status = QLabel(self)
        self._status.setObjectName("StatusText")

        for button, fmt in (
            (self._csv_button, ExportFormat.CSV),
            (self._json_button, ExportFormat.JSON),
        ):
            button.setProperty(
                "buttonRole",
                "primary" if fmt is self._controller.preferred_export_format() else "secondary",
            )
            button.clicked.connect(lambda checked=False, item=fmt: self._export(item))

        self._analyze_button.clicked.connect(self.run_analysis)
        self._csv_button.setEnabled(False)
        self._json_button.setEnabled(False)

        row.addWidget(self._analyze_button)
        row.addWidget(self._csv_button)
        row.addWidget(self._json_button)
        row.addStretch(1)
        row.addWidget(self._status)
        return row

    def _tables_block(self) -> QHBoxLayout:
        """Строит ряд таблиц исходной и преобразованной матриц.

        Returns:
            Раскладка с двумя таблицами.
        """
        row = QHBoxLayout()
        row.setSpacing(int(SPACING["gutter"]))

        self._source_table = DataTable(self)
        self._transformed_table = DataTable(self)
        for caption, table in (
            (_CAPTION_SOURCE, self._source_table),
            (_CAPTION_TRANSFORMED, self._transformed_table),
        ):
            box = QVBoxLayout()
            box.setSpacing(int(SPACING["sm"]))
            title = QLabel(caption, self)
            title.setObjectName("SectionTitle")
            box.addWidget(title)
            box.addWidget(table)
            row.addLayout(box)

        return row

    @property
    def rows_text(self) -> str:
        """Возвращает текст поля строк.

        Returns:
            Введённое количество строк.
        """
        return self._rows.text()

    @rows_text.setter
    def rows_text(self, value: str) -> None:
        """Заполняет поле строк.

        Args:
            value: текст количества строк.
        """
        self._rows.setText(value)

    @property
    def columns_text(self) -> str:
        """Возвращает текст поля столбцов.

        Returns:
            Введённое количество столбцов.
        """
        return self._columns.text()

    @columns_text.setter
    def columns_text(self, value: str) -> None:
        """Заполняет поле столбцов.

        Args:
            value: текст количества столбцов.
        """
        self._columns.setText(value)

    @property
    def matrix_text(self) -> str:
        """Возвращает текст поля матрицы.

        Returns:
            Введённые строки матрицы.
        """
        return self._matrix.toPlainText()

    @matrix_text.setter
    def matrix_text(self, value: str) -> None:
        """Заполняет поле матрицы.

        Args:
            value: текст строк матрицы через перевод строки.
        """
        self._matrix.setPlainText(value)

    @property
    def status_text(self) -> str:
        """Возвращает показанное сообщение статуса.

        Returns:
            Текст под кнопками.
        """
        return self._status.text()

    @property
    def metrics(self) -> dict[str, str]:
        """Возвращает показанные значения карточек сводки.

        Returns:
            Отображение «подпись — значение».
        """
        return {card.title: card.value for card in self._cards}

    @property
    def source_rows(self) -> tuple[tuple[str, ...], ...]:
        """Возвращает показанные строки исходной таблицы.

        Returns:
            Строки таблицы текста.
        """
        return _table_rows(self._source_table)

    @property
    def transformed_rows(self) -> tuple[tuple[str, ...], ...]:
        """Возвращает показанные строки преобразованной таблицы.

        Returns:
            Строки таблицы текста.
        """
        return _table_rows(self._transformed_table)

    def run_analysis(self) -> None:
        """Выполняет анализ матрицы и обновляет таблицы и сводку."""
        outcome = self._controller.analyze_matrix(
            self._rows.text(), self._columns.text(), self._matrix.toPlainText()
        )
        if not outcome.ok or outcome.analysis is None:
            self._mark_fields(valid=False)
            self._set_status(outcome.error_message, _STATUS_ERROR)
            return

        self._result = outcome.analysis
        self._mark_fields(valid=True)
        self._render()
        odd = outcome.analysis.odd_count
        self._set_status(f"Анализ выполнен: нечётных элементов {odd}", _STATUS_OK)

    def refresh(self) -> None:
        """Обновляет состояние раздела при его показе."""
        self._render()

    def _generate(self) -> None:
        """Заполняет поле матрицы случайными значениями."""
        outcome = self._controller.generate_matrix(self._rows.text(), self._columns.text())
        if not outcome.ok:
            self._mark_fields(valid=False)
            self._set_status(outcome.error_message, _STATUS_ERROR)
            return

        self._mark_fields(valid=True)
        self._matrix.setPlainText(outcome.text)
        self._set_status("Матрица заполнена случайными значениями", _STATUS_OK)

    def _export(self, fmt: ExportFormat) -> None:
        """Сохраняет текущий результат в файл выбранного формата.

        Args:
            fmt: формат файла.
        """
        if self._result is None:
            return

        filter_text = "Файлы CSV (*.csv)" if fmt is ExportFormat.CSV else "Файлы JSON (*.json)"
        suggested = str(self._controller.suggest_export_path(fmt))
        target, _ = QFileDialog.getSaveFileName(self, "Сохранить результат", suggested, filter_text)
        if not target:
            self._set_status(_CANCELLED, _STATUS_OK)
            return

        outcome = self._controller.export(self._result, fmt, Path(target))
        if outcome.ok:
            self._set_status(f"Сохранено: {outcome.path}", _STATUS_OK)
            return
        self._set_status(outcome.error_message, _STATUS_ERROR)

    def _render(self) -> None:
        """Перестраивает таблицы и карточки сводки по текущему анализу."""
        if self._result is None:
            return

        analysis = self._result
        header = self._controller.matrix_header(analysis.columns)
        self._source_table.fill(self._controller.matrix_source_rows(analysis), header)
        self._transformed_table.fill(self._controller.matrix_transformed_rows(analysis), header)
        self._cards = render_metric_cards(self._summary, self._controller.matrix_rows(analysis))
        self._csv_button.setEnabled(True)
        self._json_button.setEnabled(True)

    def _mark_fields(self, valid: bool) -> None:
        """Подсвечивает поля ввода при ошибке (ТЗ §7).

        Args:
            valid: ``True``, если предыдущий ввод приняли.
        """
        mark = _FIELD_VALID if valid else _FIELD_INVALID
        for field in (self._rows, self._columns, self._matrix):
            if field.property("invalid") != mark:
                field.setProperty("invalid", mark)
                _repolish(field)

    def _set_status(self, text: str, kind: str) -> None:
        """Показывает сообщение статуса с цветом по смыслу.

        Args:
            text: текст сообщения.
            kind: ``ok`` или ``error`` — см. правила ``#StatusText`` в theme.py.
        """
        self._status.setText(text)
        if self._status.property("statusKind") != kind:
            self._status.setProperty("statusKind", kind)
            _repolish(self._status)


def _table_rows(table: DataTable) -> tuple[tuple[str, ...], ...]:
    """Считывает показанные строки таблицы.

    Args:
        table: таблица только для чтения.

    Returns:
        Строки непустых ячеек текста.
    """
    rows: list[tuple[str, ...]] = []
    for index in range(table.data_rows):
        row: list[str] = []
        for column in range(table.columnCount()):
            item = table.item(index, column)
            row.append(item.text() if item is not None else "")
        rows.append(tuple(row))
    return tuple(rows)
