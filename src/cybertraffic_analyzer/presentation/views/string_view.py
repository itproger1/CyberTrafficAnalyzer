"""Раздел анализа строки (ТЗ §5.4, контракт §7).

Многострочное поле ввода, подсчёт букв, цифр, пробелов и специальных символов.
Unicode, кириллица и таджикские буквы покрывает доменный классификатор — здесь
только ввод, запуск и вывод.
"""

from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.domain.entities.analysis_result import StringStatistics
from cybertraffic_analyzer.presentation.components.result_card import (
    ResultCard,
    render_metric_cards,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

_TITLE = "Анализ строки"
_DESCRIPTION = (
    "Подсчёт букв, цифр, пробелов и специальных символов. "
    "Поддерживаются Unicode, кириллица и таджикские буквы Ғ ғ Ӣ ӣ Қ қ Ӯ ӯ Ҳ ҳ Ҷ ҷ."
)
_FIELD_TEXT = "Текст для анализа"
_PLACEHOLDER = "Введите или вставьте текст; пустая строка допустима"
_BUTTON_ANALYZE = "Анализ"
_BUTTON_CSV = "Экспорт CSV"
_BUTTON_JSON = "Экспорт JSON"
_WAIT_MESSAGE = "Введите текст и запустите анализ"
_CANCELLED = "Экспорт отменён"

_STATUS_OK = "ok"
_STATUS_ERROR = "error"
_FIELD_VALID = "false"
_FIELD_INVALID = "true"
_INPUT_HEIGHT = 10


def _repolish(widget: QWidget) -> None:
    """Заставляет Qt перечитать таблицу стилей после смены свойства.

    Args:
        widget: виджет, у которого изменилось свойство стиля.
    """
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


class StringView(QWidget):
    """Раздел статистики символов."""

    def __init__(self, controller: AnalysisController, parent: QWidget | None = None) -> None:
        """Создаёт раздел анализа строки.

        Args:
            controller: контроллер раздела presentation.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._controller = controller
        self._result: StringStatistics | None = None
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
        """Строит панель текстового поля, кнопок и статуса.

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

        label = QLabel(_FIELD_TEXT, panel)
        label.setObjectName("FieldLabel")
        self._text = QPlainTextEdit(panel)
        self._text.setObjectName("StringInput")
        self._text.setPlaceholderText(_PLACEHOLDER)
        self._text.setFixedHeight(int(SPACING["xl"]) * _INPUT_HEIGHT)
        box.addWidget(label)
        box.addWidget(self._text)
        box.addLayout(self._actions_row())
        return panel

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
    def text_value(self) -> str:
        """Возвращает текст поля ввода.

        Returns:
            Введённый текст.
        """
        return self._text.toPlainText()

    @text_value.setter
    def text_value(self, value: str) -> None:
        """Заполняет поле текста.

        Args:
            value: текст анализа.
        """
        self._text.setPlainText(value)

    @property
    def status_text(self) -> str:
        """Возвращает показанное сообщение статуса.

        Returns:
            Текст под кнопками.
        """
        return self._status.text()

    @property
    def metrics(self) -> dict[str, str]:
        """Возвращает показанные значения карточек статистики.

        Returns:
            Отображение «подпись — значение».
        """
        return {card.title: card.value for card in self._cards}

    def run_analysis(self) -> None:
        """Выполняет анализ текста и обновляет карточки."""
        outcome = self._controller.analyze_text(self._text.toPlainText())
        if not outcome.ok or outcome.statistics is None:
            self._mark_field(valid=False)
            self._set_status(outcome.error_message, _STATUS_ERROR)
            return

        self._result = outcome.statistics
        self._mark_field(valid=True)
        self._render()
        total = outcome.statistics.total_characters
        self._set_status(f"Анализ выполнен: всего символов {total}", _STATUS_OK)

    def refresh(self) -> None:
        """Обновляет состояние раздела при его показе."""
        self._render()

    def _export(self, fmt: ExportFormat) -> None:
        """Сохраняет текущую статистику в файл выбранного формата.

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
        """Перестраивает карточки статистики по текущему результату."""
        if self._result is None:
            return

        self._cards = render_metric_cards(self._results, self._controller.string_rows(self._result))
        self._csv_button.setEnabled(True)
        self._json_button.setEnabled(True)

    def _mark_field(self, valid: bool) -> None:
        """Подсвечивает поле ввода при ошибке (ТЗ §7).

        Args:
            valid: ``True``, если предыдущий ввод приняли.
        """
        mark = _FIELD_VALID if valid else _FIELD_INVALID
        if self._text.property("invalid") != mark:
            self._text.setProperty("invalid", mark)
            _repolish(self._text)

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
