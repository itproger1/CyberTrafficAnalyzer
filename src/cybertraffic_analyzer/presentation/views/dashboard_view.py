"""Главная панель приложения (ТЗ §5.1, контракт §7).

Показывает только реальные данные: счётчики берутся из ``OperationHistory`` через
контроллер, выдуманных показателей нет. Карточки модулей отдают выбор раздела
наружу сигналом ``section_requested`` — окно связывает его с навигацией.
"""

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeyEvent, QMouseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.presentation.components.data_table import DataTable
from cybertraffic_analyzer.presentation.components.result_card import ResultCard
from cybertraffic_analyzer.presentation.components.sidebar import (
    SECTION_ARRAY_1D,
    SECTION_ARRAY_2D,
    SECTION_HISTORY,
    SECTION_STRING,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import (
    HISTORY_EMPTY_HINT,
    HISTORY_HEADER,
    AnalysisController,
)
from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

#: Название продукта в шапке (ТЗ §5.1).
APP_TITLE = "CyberTraffic Analyzer"

#: Короткое описание системы под названием.
APP_DESCRIPTION = (
    "Автономный анализ числовых последовательностей, матриц и Unicode-строк: "
    "преобразование по формуле, подсчёт нечётных элементов, статистика символов "
    "и выгрузка результатов в CSV и JSON."
)

#: Подписи счётчиков сессии (ТЗ §5.1).
_TITLE_ANALYSES = "Выполнено анализов"
_TITLE_NUMERIC = "Обработано числовых элементов"
_TITLE_STRINGS = "Проанализировано строк"

#: Переходы к модулям: (раздел, заголовок карточки, пояснение).
MODULE_CARDS: tuple[tuple[str, str, str], ...] = (
    (SECTION_ARRAY_1D, "Одномерный массив", "Последовательность целых чисел и нечётные элементы"),
    (SECTION_ARRAY_2D, "Двумерная матрица", "Матрица в таблице и нечётные элементы"),
    (SECTION_STRING, "Анализ строки", "Буквы, цифры, пробелы и специальные символы"),
    (SECTION_HISTORY, "История операций", "Операции текущей сессии"),
)

#: Сколько последних операций показывать на главной панели.
RECENT_LIMIT = 5


class _ModuleCard(QFrame):
    """Карточка перехода к модулю анализа."""

    clicked = Signal(str)

    def __init__(self, section: str, title: str, hint: str, parent: QWidget | None = None) -> None:
        """Создаёт карточку модуля.

        Args:
            section: идентификатор раздела для перехода.
            title: заголовок карточки.
            hint: пояснение назначения модуля.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._section = section
        self.setProperty("cardKind", "card")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["lg"]), int(SPACING["md"]), int(SPACING["lg"]), int(SPACING["md"])
        )
        layout.setSpacing(int(SPACING["md"]))

        badge = QLabel(section.upper(), self)
        badge.setProperty("navBadge", "code")
        texts = QVBoxLayout()
        texts.setSpacing(int(SPACING["xs"]))
        title_label = QLabel(title, self)
        title_label.setObjectName("SectionTitle")
        hint_label = QLabel(hint, self)
        hint_label.setObjectName("MutedText")
        hint_label.setWordWrap(True)
        texts.addWidget(title_label)
        texts.addWidget(hint_label)

        layout.addWidget(badge)
        layout.addLayout(texts)
        layout.addStretch(1)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        """Отдаёт выбор раздела наружу по клику.

        Args:
            event: объект события мыши.
        """
        super().mousePressEvent(event)
        self.clicked.emit(self._section)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        """Отдаёт выбор раздела по Enter или пробелу.

        Args:
            event: событие клавиатуры.
        """
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit(self._section)
            return
        super().keyPressEvent(event)


class DashboardView(QWidget):
    """Панель обзора: заголовок, счётчики сессии, последние операции, модули."""

    section_requested = Signal(str)

    def __init__(self, controller: AnalysisController, parent: QWidget | None = None) -> None:
        """Создаёт панель обзора.

        Args:
            controller: контроллер раздела presentation.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._controller = controller
        self._module_cards: dict[str, _ModuleCard] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xl"]))

        layout.addWidget(self._header_block())
        layout.addLayout(self._metrics_row())
        layout.addWidget(self._recent_block())
        layout.addWidget(self._modules_block())
        layout.addStretch(1)

        self.refresh()

    def _header_block(self) -> QWidget:
        """Строит шапку с названием и описанием системы.

        Returns:
            Виджет шапки.
        """
        widget = QWidget(self)
        box = QVBoxLayout(widget)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["xs"]))

        title = QLabel(APP_TITLE, widget)
        title.setObjectName("AppTitle")
        subtitle = QLabel(APP_DESCRIPTION, widget)
        subtitle.setObjectName("AppSubtitle")
        subtitle.setWordWrap(True)

        box.addWidget(title)
        box.addWidget(subtitle)
        return widget

    def _metrics_row(self) -> QHBoxLayout:
        """Строит ряд карточек счётчиков сессии.

        Returns:
            Раскладка карточек.
        """
        row = QHBoxLayout()
        row.setSpacing(int(SPACING["gutter"]))
        self._card_analyses = ResultCard(_TITLE_ANALYSES, self)
        self._card_numeric = ResultCard(_TITLE_NUMERIC, self)
        self._card_strings = ResultCard(_TITLE_STRINGS, self)
        for card in (self._card_analyses, self._card_numeric, self._card_strings):
            row.addWidget(card)
        return row

    def _recent_block(self) -> QWidget:
        """Строит блок последних операций.

        Returns:
            Виджет блока с таблицей.
        """
        widget = QWidget(self)
        box = QVBoxLayout(widget)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["sm"]))

        caption = QLabel("Последние операции", widget)
        caption.setObjectName("SectionTitle")
        self._recent_table = DataTable(widget)
        self._recent_hint = QLabel(HISTORY_EMPTY_HINT, widget)
        self._recent_hint.setObjectName("MutedText")
        self._recent_hint.setStyleSheet(f"font-size: {font_size('size_sm')};")

        box.addWidget(caption)
        box.addWidget(self._recent_table)
        box.addWidget(self._recent_hint)
        return widget

    def _modules_block(self) -> QWidget:
        """Строит блок карточек перехода к модулям.

        Returns:
            Виджет блока.
        """
        widget = QWidget(self)
        box = QVBoxLayout(widget)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(int(SPACING["sm"]))

        caption = QLabel("Модули анализа", widget)
        caption.setObjectName("SectionTitle")
        box.addWidget(caption)

        grid = QHBoxLayout()
        grid.setSpacing(int(SPACING["gutter"]))
        for section, title, hint in MODULE_CARDS:
            card = _ModuleCard(section, title, hint, widget)
            card.clicked.connect(self.section_requested.emit)
            self._module_cards[section] = card
            grid.addWidget(card)
        box.addLayout(grid)
        return widget

    @property
    def metrics(self) -> dict[str, str]:
        """Возвращает показанные счётчики сессии.

        Returns:
            Отображение «подпись — значение».
        """
        return {
            self._card_analyses.title: self._card_analyses.value,
            self._card_numeric.title: self._card_numeric.value,
            self._card_strings.title: self._card_strings.value,
        }

    @property
    def recent_rows(self) -> int:
        """Возвращает количество показанных строк последних операций.

        Returns:
            Число строк таблицы.
        """
        return self._recent_table.data_rows

    @property
    def shows_empty_hint(self) -> bool:
        """Возвращает признак показа подсказки о пустой истории.

        Returns:
            ``True``, если операций ещё не было.
        """
        return not self._recent_hint.isHidden()

    def refresh(self) -> None:
        """Перечитывает историю сессии и обновляет счётчики с таблицей."""
        totals = self._controller.session_totals()
        self._card_analyses.set_value(str(totals.analyses))
        self._card_numeric.set_value(str(totals.numeric_items))
        self._card_strings.set_value(str(totals.strings))

        rows = self._controller.history_rows(RECENT_LIMIT)
        self._recent_table.fill(rows, HISTORY_HEADER)
        self._recent_hint.setVisible(not rows)
