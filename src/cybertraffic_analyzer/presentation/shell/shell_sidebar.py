"""Professional Shell navigation built from the existing SectionRegistry."""

from __future__ import annotations

from collections.abc import Iterable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QLabel,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.presentation.components.ui_primitives import StatusBadge
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SectionDescriptor,
    SectionRegistry,
)
from cybertraffic_analyzer.presentation.styles.theme import SPACING

SIDEBAR_WIDTH = 232

_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("РАБОЧАЯ ОБЛАСТЬ", ("00",)),
    ("ТРАФИК", ("01", "02", "03", "04")),
    ("БЕЗОПАСНОСТЬ", ("05", "06", "07")),
    ("СИСТЕМА", ("08", "09")),
)

_ICONS: dict[str, str] = {
    "00": "◈",
    "01": "◉",
    "02": "▣",
    "03": "↔",
    "04": "⌁",
    "05": "△",
    "06": "◎",
    "07": "∿",
    "08": "∑",
    "09": "⚙",
}


def _repolish(widget: QWidget) -> None:
    """Apply a changed Qt dynamic property immediately."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


class ShellSidebar(QFrame):
    """Grouped, keyboard-accessible navigation for the ten Shell routes."""

    section_changed = Signal(str)

    def __init__(self, registry: SectionRegistry, parent: QWidget | None = None) -> None:
        """Render registered sections without maintaining a second route list."""
        super().__init__(parent)
        self._registry = registry
        self._buttons: dict[str, QToolButton] = {}
        self._current = ""
        self.setObjectName("ShellSidebar")
        self.setFixedWidth(SIDEBAR_WIDTH)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["lg"]),
            int(SPACING["lg"]),
            int(SPACING["lg"]),
            int(SPACING["lg"]),
        )
        layout.setSpacing(int(SPACING["xs"]))

        brand = QLabel("CYBERTRAFFIC", self)
        brand.setObjectName("ShellBrand")
        layout.addWidget(brand)
        product = QLabel("РАЗВЕДКА СЕТИ", self)
        product.setObjectName("ShellProductLabel")
        layout.addWidget(product)
        layout.addSpacing(int(SPACING["xl"]))

        descriptors = {descriptor.section_id: descriptor for descriptor in registry.descriptors}
        for group_name, section_ids in _GROUPS:
            group_descriptors = tuple(
                descriptors[section_id] for section_id in section_ids if section_id in descriptors
            )
            if not group_descriptors:
                continue
            heading = QLabel(group_name, self)
            heading.setObjectName("NavGroupLabel")
            layout.addWidget(heading)
            for descriptor in group_descriptors:
                button = self._build_button(descriptor)
                layout.addWidget(button)
            layout.addSpacing(int(SPACING["md"]))
        layout.addStretch(1)

        health = QLabel("СОСТОЯНИЕ СИСТЕМЫ", self)
        health.setObjectName("SidebarHealthLabel")
        layout.addWidget(health)
        self._capture_status = StatusBadge("ЗАХВАТ", "НЕДОСТУПЕН", "unknown", self)
        self._processing_status = StatusBadge("ОБРАБОТКА", "НЕДОСТУПНА", "unknown", self)
        layout.addWidget(self._capture_status)
        layout.addWidget(self._processing_status)
        footer = QLabel("ЛОКАЛЬНЫЙ УЗЕЛ АНАЛИТИКИ", self)
        footer.setObjectName("ShellFooterLabel")
        layout.addWidget(footer)

    def _build_button(self, descriptor: SectionDescriptor) -> QToolButton:
        """Build one button from a registry descriptor."""
        button = QToolButton(self)
        button.setObjectName("ShellNavButton")
        button.setText(f"{_ICONS.get(descriptor.section_id, '•')}   {descriptor.title}")
        button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        button.setCheckable(True)
        button.setAutoExclusive(True)
        button.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setMinimumHeight(40)
        button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        button.setProperty("sectionId", descriptor.section_id)
        button.setProperty("navState", "idle")
        button.clicked.connect(
            lambda _checked=False, value=descriptor.section_id: self.select(value)
        )
        self._buttons[descriptor.section_id] = button
        return button

    @property
    def current(self) -> str:
        """Return the selected route identifier."""
        return self._current

    @property
    def group_titles(self) -> tuple[str, ...]:
        """Return rendered navigation group headings."""
        return tuple(
            cast_text(widget.text()) for widget in self.findChildren(QLabel, "NavGroupLabel")
        )

    def select(self, section_id: str) -> None:
        """Select a registry route and emit the existing navigation signal."""
        self._registry.get(section_id)
        self._current = section_id
        for route, button in self._buttons.items():
            active = route == section_id
            button.setChecked(active)
            button.setProperty("navState", "active" if active else "idle")
            _repolish(button)
        self.section_changed.emit(section_id)

    def currentRow(self) -> int:  # noqa: N802
        """Return the registry index for compatibility with the old test surface."""
        if not self._current:
            return -1
        return self._registry.index(self._current)

    def navigation_buttons(self) -> tuple[QToolButton, ...]:
        """Return buttons in registry order for focused Presentation tests."""
        return tuple(
            self._buttons[descriptor.section_id] for descriptor in self._registry.descriptors
        )

    def set_operational_status(
        self,
        capture_value: str,
        capture_state: str,
        processing_value: str,
        processing_state: str,
    ) -> None:
        """Render the single operational status surface in the sidebar footer."""
        self._capture_status.set_status(capture_value, capture_state)
        self._processing_status.set_status(processing_value, processing_state)


def cast_text(value: object) -> str:
    """Return a QLabel string without exposing Qt-specific values."""
    return str(value)


def iter_group_sections() -> Iterable[tuple[str, tuple[str, ...]]]:
    """Expose immutable group metadata for tests without making a route registry."""
    return _GROUPS
