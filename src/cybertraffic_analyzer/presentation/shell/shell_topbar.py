"""Topbar chrome for the professional Application Shell."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QResizeEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.presentation.components.ui_primitives import StatusBadge
from cybertraffic_analyzer.presentation.i18n import tr
from cybertraffic_analyzer.presentation.styles.theme import SPACING


class ShellTopbar(QFrame):
    """Display product identity, current context and truthful status badges."""

    refresh_requested = Signal()

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        """Create the topbar with explicit unavailable status until a provider exists."""
        super().__init__(parent)
        self.setObjectName("ShellTopbar")
        self.setFixedHeight(64)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["xl"]),
            int(SPACING["sm"]),
            int(SPACING["xl"]),
            int(SPACING["sm"]),
        )
        layout.setSpacing(int(SPACING["lg"]))

        identity = QVBoxLayout()
        identity.setSpacing(0)
        product_name = title.split(" —", maxsplit=1)[0].strip() or "CYBERTRAFFIC ANALYZER"
        product = QLabel(product_name.upper(), self)
        product.setObjectName("TopbarProduct")
        identity.addWidget(product)
        self._product_subline = QLabel("ПЛАТФОРМА СЕТЕВОЙ АНАЛИТИКИ И БЕЗОПАСНОСТИ", self)
        self._product_subline.setObjectName("TopbarProductSubline")
        identity.addWidget(self._product_subline)
        layout.addLayout(identity)

        separator = QFrame(self)
        separator.setObjectName("TopbarSeparator")
        separator.setFrameShape(QFrame.Shape.VLine)
        separator.setFixedHeight(32)
        layout.addWidget(separator)

        context = QVBoxLayout()
        context.setSpacing(0)
        eyebrow = QLabel("ТЕКУЩИЙ РАЗДЕЛ", self)
        eyebrow.setObjectName("TopbarEyebrow")
        context.addWidget(eyebrow)
        self._section = QLabel("Обзор", self)
        self._section.setObjectName("TopbarSection")
        context.addWidget(self._section)
        layout.addLayout(context)
        layout.addStretch(1)

        self._refresh_button = QPushButton(tr("refresh_data"), self)
        self._refresh_button.setObjectName("RefreshDataButton")
        self._refresh_button.setProperty("buttonRole", "primary")
        self._refresh_button.setToolTip(tr("refresh_data_hint"))
        self._refresh_button.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(self._refresh_button)

        self._capture = StatusBadge("ЗАХВАТ", "НЕДОСТУПЕН", "unknown", self)
        self._pipeline = StatusBadge("КОНВЕЙЕР", "НЕДОСТУПЕН", "unknown", self)
        layout.addWidget(self._capture)
        layout.addWidget(self._pipeline)

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        """Keep status context visible when the workspace reaches compact width."""
        compact = self.width() < 960
        self._product_subline.setVisible(not compact)
        self._capture.set_compact(compact)
        self._pipeline.set_compact(compact)
        super().resizeEvent(event)

    @property
    def section_title(self) -> str:
        """Return the visible current section title."""
        return self._section.text()

    @property
    def capture_status(self) -> str:
        """Return the explicit capture status shown to the user."""
        return self._capture.value

    @property
    def pipeline_status(self) -> str:
        """Return the explicit pipeline status shown to the user."""
        return self._pipeline.value

    @property
    def refresh_button(self) -> QPushButton:
        """Expose the refresh action for focused Presentation tests."""
        return self._refresh_button

    def set_section(self, title: str) -> None:
        """Update only the route context; status badges remain truthful."""
        self._section.setText(title)

    def set_capture_status(self, value: str, state: str = "unknown") -> None:
        """Update capture status when a future typed provider is available."""
        self._capture.set_status(value, state)

    def set_pipeline_status(self, value: str, state: str = "unknown") -> None:
        """Update pipeline status when a future typed provider is available."""
        self._pipeline.set_status(value, state)

    def set_operational_status(
        self,
        capture_value: str,
        capture_state: str,
        pipeline_value: str,
        pipeline_state: str,
    ) -> None:
        """Update both shell badges from one truthful operational projection."""
        self.set_capture_status(capture_value, capture_state)
        self.set_pipeline_status(pipeline_value, pipeline_state)
