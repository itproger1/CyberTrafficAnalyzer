"""Боковая навигация приложения (контракт §7).

Пять разделов ТЗ §5.1—§5.5. Компонент ничего не знает о сценариях использования:
он только сообщает наружу, какой раздел выбран, через сигнал `section_changed`.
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

from cybertraffic_analyzer.presentation.styles.theme import SPACING, font_size

SECTION_DASHBOARD = "dashboard"
SECTION_ARRAY_1D = "array-1d"
SECTION_ARRAY_2D = "array-2d"
SECTION_STRING = "string"
SECTION_HISTORY = "history"

#: Разделы навигации: (идентификатор, видимая подпись).
SECTIONS: tuple[tuple[str, str], ...] = (
    (SECTION_DASHBOARD, "Обзор"),
    (SECTION_ARRAY_1D, "Одномерный массив"),
    (SECTION_ARRAY_2D, "Двумерная матрица"),
    (SECTION_STRING, "Анализ строки"),
    (SECTION_HISTORY, "История операций"),
)

#: Короткие индексы разделов в стиле SOC-панели.
SECTION_BADGES: dict[str, str] = {
    SECTION_DASHBOARD: "00",
    SECTION_ARRAY_1D: "01",
    SECTION_ARRAY_2D: "02",
    SECTION_STRING: "03",
    SECTION_HISTORY: "04",
}

#: Подпись верхнего блока навигации.
BRAND_MARK = "CTA // SOC"

#: Ширина навигации, чтобы макет окна не «прыгал» при смене раздела.
SIDEBAR_MIN_WIDTH = 236

_NAV_STATE_IDLE = "idle"
_NAV_STATE_ACTIVE = "active"


def _repolish(widget: QWidget) -> None:
    """Заставляет Qt перечитать таблицу стилей после смены свойства.

    Args:
        widget: виджет, у которого изменилось свойство стиля.
    """
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


class _NavItem(QFrame):
    """Одна строка навигации: бейдж раздела и его название."""

    clicked = Signal(str)

    def __init__(self, section: str, title: str, parent: QWidget | None = None) -> None:
        """Создаёт строку навигации.

        Args:
            section: идентификатор раздела.
            title: видимая подпись.
            parent: родительский виджет.
        """
        super().__init__(parent)
        self._section = section
        self.setProperty("cardKind", "nav")
        self.setProperty("navState", _NAV_STATE_IDLE)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["sm"]), int(SPACING["sm"]), int(SPACING["sm"]), int(SPACING["sm"])
        )
        layout.setSpacing(int(SPACING["sm"]))

        badge = QLabel(SECTION_BADGES.get(section, ""), self)
        badge.setProperty("navBadge", "code")
        label = QLabel(title, self)
        layout.addWidget(badge)
        layout.addWidget(label)
        layout.addStretch(1)

    @property
    def section(self) -> str:
        """Возвращает идентификатор раздела.

        Returns:
            Идентификатор, переданный в конструкторе.
        """
        return self._section

    def mark_active(self, active: bool) -> None:
        """Показывает или снимает выделение активного раздела.

        Args:
            active: ``True`` для выбранного раздела.
        """
        state = _NAV_STATE_ACTIVE if active else _NAV_STATE_IDLE
        if self.property("navState") == state:
            return
        self.setProperty("navState", state)
        _repolish(self)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        """Выбирает раздел по клику мышью.

        Args:
            event: объект события мыши.
        """
        super().mousePressEvent(event)
        self.clicked.emit(self._section)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        """Выбирает раздел по Enter или пробелу.

        Args:
            event: событие клавиатуры.
        """
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit(self._section)
            return
        super().keyPressEvent(event)


class Sidebar(QWidget):
    """Вертикальное меню разделов приложения."""

    section_changed = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        """Создаёт навигацию со всеми разделами ТЗ §5.

        Args:
            parent: родительский виджет.
        """
        super().__init__(parent)
        self.setObjectName("SidebarRoot")
        self.setProperty("cardKind", "panel")
        self.setMinimumWidth(SIDEBAR_MIN_WIDTH)

        self._items: list[_NavItem] = []
        self._current = ""

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["md"]),
            int(SPACING["lg"]),
            int(SPACING["md"]),
            int(SPACING["lg"]),
        )
        layout.setSpacing(int(SPACING["xs"]))

        brand = QLabel(BRAND_MARK, self)
        brand.setObjectName("BrandMark")
        brand.setStyleSheet(f"font-size: {font_size('size_md')};")
        layout.addWidget(brand)
        layout.addSpacing(int(SPACING["lg"]))

        for section, title in SECTIONS:
            item = _NavItem(section, title, self)
            item.clicked.connect(self.select)
            self._items.append(item)
            layout.addWidget(item)

        layout.addStretch(1)

    def select(self, section: str) -> None:
        """Выделяет раздел и сообщает о выборе наружу.

        Args:
            section: идентификатор раздела из :data:`SECTIONS`.
        """
        self._current = section
        for item in self._items:
            item.mark_active(item.section == section)
        self.section_changed.emit(section)

    @property
    def current(self) -> str:
        """Возвращает идентификатор выбранного раздела.

        Returns:
            Идентификатор или пустую строку, если выбор ещё не делался.
        """
        return self._current
