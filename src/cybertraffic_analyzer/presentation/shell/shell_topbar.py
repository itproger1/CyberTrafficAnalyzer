"""Topbar chrome for the professional Application Shell."""

from __future__ import annotations

from typing import Final

from PySide6.QtCore import Qt, QTimer, Signal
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

REFRESH_FEEDBACK_MS: Final[int] = 450


class ShellTopbar(QFrame):
    """Display product identity, current context and truthful status badges."""

    refresh_requested = Signal()
    about_requested = Signal()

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
        self._product_name = product_name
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

        self._refreshing = False
        self._refresh_button = QPushButton(tr("refresh_data"), self)
        self._refresh_button.setObjectName("ShellRefreshButton")
        self._refresh_button.setProperty("buttonRole", "primary")
        self._refresh_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_button.setToolTip(tr("refresh_data_hint"))
        self._refresh_button.clicked.connect(self._refresh_clicked)
        layout.addWidget(self._refresh_button)

        self._capture = StatusBadge("ЗАХВАТ", "НЕДОСТУПЕН", "unknown", self)
        self._pipeline = StatusBadge("ОБРАБОТКА", "НЕДОСТУПЕН", "unknown", self)
        # Operational status lives in the sidebar footer; keep the objects for
        # the stable API surface without duplicating them in the clean topbar.
        self._capture.setVisible(False)
        self._pipeline.setVisible(False)

        self._about_button = QPushButton(tr("about"), self)
        self._about_button.setObjectName("ShellAboutButton")
        self._about_button.setProperty("buttonRole", "ghost")
        self._about_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._about_button.setToolTip(tr("about_hint"))
        self._about_button.clicked.connect(self._about_clicked)
        layout.addWidget(self._about_button)

        self._refresh_feedback = QTimer(self)
        self._refresh_feedback.setSingleShot(True)
        self._refresh_feedback.setInterval(REFRESH_FEEDBACK_MS)
        self._refresh_feedback.timeout.connect(self._end_refresh_feedback)

    @property
    def refreshing(self) -> bool:
        """Report whether a refresh request is currently in the visual feedback window."""
        return self._refreshing

    @property
    def refresh_button(self) -> QPushButton:
        """Expose the refresh action for focused Presentation tests."""
        return self._refresh_button

    @property
    def about_button(self) -> QPushButton:
        """Expose the About control for presentation tests."""
        return self._about_button

    @property
    def product_name(self) -> str:
        """Return the displayed product identity used by the About dialog."""
        return self._product_name

    def _about_clicked(self) -> None:
        """Request the About dialog; the window owns the modal presentation."""
        self.about_requested.emit()

    def _refresh_clicked(self) -> None:
        """Ignore re-entry while busy and emit one refresh request per accepted click."""
        if self._refreshing:
            return
        self._set_refreshing(True)
        self._refresh_feedback.start()
        self.refresh_requested.emit()

    def _end_refresh_feedback(self) -> None:
        """Release the busy state once the feedback window elapses."""
        self._set_refreshing(False)

    def _set_refreshing(self, busy: bool) -> None:
        """Show accepted-refresh feedback without claiming that data was persisted.

        Страницы владеют собственными координаторами обновления и не публикуют сигнал
        завершения, поэтому занятость ограничена константным окном обратной связи.
        Видимая надпись остаётся постоянной — подсказка и недоступность кнопки сообщают
        о принятом запросе, а не о подтверждённых данных.
        """
        self._refreshing = busy
        self._refresh_button.setEnabled(not busy)
        self._refresh_button.setToolTip(tr("refreshing") if busy else tr("refresh_data_hint"))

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
