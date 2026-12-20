"""Раздел одномерного анализа (ТЗ §5.2, контракт §7).

Виджет только собирает ввод и показывает готовое: разбор текста, вызов сценария,
формулировку ошибки и подписи значений даёт контроллер. Никакой математики здесь нет.
"""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.domain.entities.analysis_result import ArrayAnalysis
from cybertraffic_analyzer.presentation.components.result_card import (
    ResultCard,
    render_metric_cards,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import (
    AnalysisController,
)
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

_TITLE = "Одномерный анализ"
_DESCRIPTION = "Целочисленная последовательность, преобразование f(x) и подсчёт нечётных элементов."
_FIELD_SIZE = "Размерность массива"
_FIELD_VALUES = "Последовательность значений"
_PLACEHOLDER_VALUES = (
    "5, 10, 15, 7, 3 — разделители: запятая, точка с запятой, пробел, перенос строки"
)
_BUTTON_RANDOM = "Случайные данные"
_BUTTON_ANALYZE = "Анализ"
_BUTTON_CSV = "Экспорт CSV"
_BUTTON_JSON = "Экспорт JSON"
_WAIT_MESSAGE = "Введите данные и запустите анализ"
_CANCELLED = "Экспорт отменён"

_STATUS_OK = "ok"
_STATUS_ERROR = "error"
_FIELD_VALID = "false"
_FIELD_INVALID = "true"


def _repolish(widget: QWidget) -> None:
    """Заставляет Qt перечитать таблицу стилей после смены свойства.

    Args:
        widget: виджет, у которого изменилось свойство стиля.
    """
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


class ArrayView(QWidget):
    """Раздел анализа одномерного массива."""

    def __init__(self, controller: AnalysisController, parent: QWidget | None = None) -> None:
        """Создаёт раздел анализа массива.

        Args:
            controller: контроллер раздела presentation.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._controller = controller
        self._result: ArrayAnalysis | None = None
        self._cards: list[ResultCard] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xl"]))

        layout.addWidget(self._header_block())
        layout.addWidget(self._input_panel())

        self._results = QHBoxLayout()
        self._results.setSpacing(int(SPACING["gutter"]))
        layout.addLayout(self._results)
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
        """Строит панель ввода, кнопок и статуса.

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

        box.addLayout(self._fields_row())

        values_label = QLabel(_FIELD_VALUES, panel)
        values_label.setObjectName("FieldLabel")
        self._values = QLineEdit(panel)
        self._values.setObjectName("SequenceInput")
        self._values.setPlaceholderText(_PLACEHOLDER_VALUES)
        box.addWidget(values_label)
        box.addWidget(self._values)
        box.addLayout(self._actions_row())
        return panel

    def _fields_row(self) -> QHBoxLayout:
        """Строит строку поля размерности и кнопки генерации.

        Returns:
            Раскладка строки.
        """
        row = QHBoxLayout()
        row.setSpacing(int(SPACING["md"]))

        size_box = QVBoxLayout()
        size_box.setSpacing(int(SPACING["xs"]))
        label = QLabel(_FIELD_SIZE, self)
        label.setObjectName("FieldLabel")
        self._size = QLineEdit(self)
        self._size.setObjectName("DimensionInput")
        self._size.setPlaceholderText("5")
        self._size.setFixedWidth(int(SPACING["xxl"]) * 4)
        size_box.addWidget(label)
        size_box.addWidget(self._size)

        self._random_button = QPushButton(_BUTTON_RANDOM, self)
        self._random_button.setProperty("buttonRole", "ghost")
        self._random_button.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._random_button.clicked.connect(self._generate)

        row.addLayout(size_box)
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

    @property
    def size_text(self) -> str:
        """Возвращает текст поля размерности.

        Returns:
            Введённая размерность.
        """
        return self._size.text()

    @size_text.setter
    def size_text(self, value: str) -> None:
        """Заполняет поле размерности.

        Args:
            value: текст размерности.
        """
        self._size.setText(value)

    @property
    def values_text(self) -> str:
        """Возвращает текст поля последовательности.

        Returns:
            Введённую последовательность.
        """
        return self._values.text()

    @values_text.setter
    def values_text(self, value: str) -> None:
        """Заполняет поле последовательности.

        Args:
            value: текст последовательности.
        """
        self._values.setText(value)

    @property
    def status_text(self) -> str:
        """Возвращает показанное сообщение статуса.

        Returns:
            Текст под кнопками.
        """
        return self._status.text()

    @property
    def metrics(self) -> dict[str, str]:
        """Возвращает показанные значения карточек результата.

        Returns:
            Отображение «подпись — значение».
        """
        return {card.title: card.value for card in self._cards}

    def run_analysis(self) -> None:
        """Выполняет анализ по введённым данным и обновляет результат."""
        outcome = self._controller.analyze_array(self._size.text(), self._values.text())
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
        """Заполняет поля случайными значениями."""
        outcome = self._controller.generate_array(self._size.text())
        if not outcome.ok:
            self._mark_fields(valid=False)
            self._set_status(outcome.error_message, _STATUS_ERROR)
            return

        self._mark_fields(valid=True)
        self._values.setText(outcome.text)
        self._set_status("Последовательность заполнена случайными значениями", _STATUS_OK)

    def _export(self, fmt: ExportFormat) -> None:
        """Сохраняет текущий результат в файл выбранного формата.

        Args:
            fmt: формат файла.
        """
        if self._result is None:
            return

        suggested = self._controller.suggest_export_path(fmt)
        target = self._save_dialog(fmt, suggested)
        if not target:
            self._set_status(_CANCELLED, _STATUS_OK)
            return

        outcome = self._controller.export(self._result, fmt, Path(target))
        if outcome.ok:
            self._set_status(f"Сохранено: {outcome.path}", _STATUS_OK)
            return
        self._set_status(outcome.error_message, _STATUS_ERROR)

    def _save_dialog(self, fmt: ExportFormat, suggested: Path) -> str:
        """Открывает диалог сохранения файла.

        Args:
            fmt: формат файла.
            suggested: предлагаемый путь.

        Returns:
            Выбранный путь; пустая строка означает отмену.
        """
        filter_text = "Файлы CSV (*.csv)" if fmt is ExportFormat.CSV else "Файлы JSON (*.json)"
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить результат", str(suggested), filter_text
        )
        return path

    def _render(self) -> None:
        """Перестраивает карточки результата по текущему анализу."""
        if self._result is None:
            self._cards = render_metric_cards(self._results, ())
            return
        self._cards = render_metric_cards(self._results, self._controller.array_rows(self._result))
        self._csv_button.setEnabled(True)
        self._json_button.setEnabled(True)

    def _mark_fields(self, valid: bool) -> None:
        """Подсвечивает поля ввода при ошибке (ТЗ §7).

        Args:
            valid: ``True``, если предыдущий ввод приняли.
        """
        mark = _FIELD_VALID if valid else _FIELD_INVALID
        for field in (self._size, self._values):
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
