"""Shared visual primitives for the Presentation layer."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.presentation.styles.theme import COLORS, SPACING


class SectionHeading(QLabel):
    """Small uppercase heading used to establish visual grouping."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        """Create a semantic section heading."""
        super().__init__(text.upper(), parent)
        self.setObjectName("SectionHeading")


class PageHeader(QFrame):
    """Reusable title and supporting-copy block for Shell pages."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        parent: QWidget | None = None,
    ) -> None:
        """Create a compact page header without owning page data."""
        super().__init__(parent)
        self.setObjectName("PageHeader")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["xs"]))
        heading = QLabel(title, self)
        heading.setObjectName("PageTitle")
        layout.addWidget(heading)
        if subtitle:
            description = QLabel(subtitle, self)
            description.setObjectName("PageSubtitle")
            description.setWordWrap(True)
            layout.addWidget(description)


def configure_table_view(table: QTableView) -> QTableView:
    """Apply the shared readable table behavior used by data-heavy pages."""
    table.setAlternatingRowColors(True)
    table.setWordWrap(False)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    header = table.horizontalHeader()
    header.setMinimumSectionSize(72)
    header.setDefaultSectionSize(104)
    header.setStretchLastSection(True)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.verticalHeader().setDefaultSectionSize(30)
    return table


class Panel(QFrame):
    """Surface container with a shared panel token and content layout."""

    def __init__(self, title: str = "", parent: QWidget | None = None) -> None:
        """Create a panel and optionally add its heading."""
        super().__init__(parent)
        self.setProperty("cardKind", "panel")
        self.setMinimumWidth(0)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["lg"]),
            int(SPACING["lg"]),
            int(SPACING["lg"]),
            int(SPACING["lg"]),
        )
        layout.setSpacing(int(SPACING["md"]))
        if title:
            layout.addWidget(SectionHeading(title, self))

    @property
    def content_layout(self) -> QVBoxLayout:
        """Return the panel's content layout for additive composition."""
        layout = self.layout()
        if not isinstance(layout, QVBoxLayout):
            raise RuntimeError("Panel content layout is not available")
        return layout


class StatusBadge(QFrame):
    """Compact status indicator with explicit semantic state."""

    def __init__(
        self,
        label: str,
        value: str,
        state: str = "unknown",
        parent: QWidget | None = None,
    ) -> None:
        """Create a badge whose state is explicit and never inferred."""
        super().__init__(parent)
        self.setProperty("badgeKind", "status")
        self.setProperty("statusKind", state)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["sm"]),
            int(SPACING["xs"]),
            int(SPACING["sm"]),
            int(SPACING["xs"]),
        )
        layout.setSpacing(int(SPACING["xs"]))
        self._label = QLabel(label.upper(), self)
        self._label.setObjectName("StatusBadgeLabel")
        self._value = QLabel(value, self)
        self._value.setObjectName("StatusBadgeValue")
        self.setToolTip(label.upper())
        layout.addWidget(self._label, alignment=Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self._value, alignment=Qt.AlignmentFlag.AlignVCenter)

    @property
    def value(self) -> str:
        """Return the displayed status value."""
        return self._value.text()

    def set_status(self, value: str, state: str = "unknown") -> None:
        """Update the explicit status without inventing a fallback."""
        self._value.setText(value)
        self.setProperty("statusKind", state)
        style = self.style()
        style.unpolish(self)
        style.polish(self)

    def set_compact(self, compact: bool) -> None:
        """Hide the redundant label when a narrow topbar only has value space."""
        self._label.setVisible(not compact)


class EmptyState(QFrame):
    """Professional empty/loading state that explains the next useful action."""

    def __init__(
        self,
        title: str,
        message: str,
        parent: QWidget | None = None,
    ) -> None:
        """Create a compact, truthful state panel without inventing data."""
        super().__init__(parent)
        self.setObjectName("EmptyState")
        self.setMinimumWidth(0)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            int(SPACING["xl"]),
            int(SPACING["lg"]),
            int(SPACING["xl"]),
            int(SPACING["lg"]),
        )
        layout.setSpacing(int(SPACING["xs"]))
        heading = QLabel(title, self)
        heading.setObjectName("EmptyStateTitle")
        layout.addWidget(heading)
        detail = QLabel(message, self)
        detail.setObjectName("EmptyStateMessage")
        detail.setWordWrap(True)
        layout.addWidget(detail)


class ProtocolDonutChart(QWidget):
    """Small Qt-painted donut chart backed by actual protocol byte totals."""

    _COLORS = (
        COLORS["chart_1"],
        COLORS["chart_2"],
        COLORS["chart_3"],
        COLORS["chart_4"],
        COLORS["chart_5"],
        COLORS["chart_6"],
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        """Create an empty chart; no placeholder slices are drawn."""
        super().__init__(parent)
        self.setMinimumSize(180, 160)
        self._values: tuple[tuple[str, int], ...] = ()

    def set_values(self, values: Sequence[tuple[str, int]]) -> None:
        """Replace chart data with immutable, already aggregated values."""
        self._values = tuple((name, max(0, value)) for name, value in values)
        self.update()

    def sizeHint(self) -> QSize:  # noqa: N802
        """Return the compact analytical panel footprint."""
        return QSize(220, 180)

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        """Paint only real slices and a center total."""
        del event
        total = sum(value for _, value in self._values)
        if total <= 0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height()) - 24
        rect = QRectF(
            (self.width() - side) / 2,
            (self.height() - side) / 2,
            side,
            side,
        )
        start = 90 * 16
        for index, (_, value) in enumerate(self._values):
            span = round(360 * 16 * value / total)
            pen = QPen(QColor(self._COLORS[index % len(self._COLORS)]), 18)
            pen.setCapStyle(Qt.PenCapStyle.FlatCap)
            painter.setPen(pen)
            painter.drawArc(rect, start, -span)
            start -= span
        inner = rect.adjusted(18, 18, -18, -18)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(COLORS["panel"]))
        painter.drawEllipse(inner)
        painter.setPen(QColor(COLORS["text"]))
        painter.drawText(inner, Qt.AlignmentFlag.AlignCenter, f"{total:,}".replace(",", " "))
        painter.end()


class ShareBarDelegate(QStyledItemDelegate):
    """Paint a compact horizontal share bar inside a table cell."""

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> None:
        """Draw the percentage as both a bar and a precise label."""
        rect = option.rect
        value = str(index.data() or "0%").replace("%", "").replace(",", ".")
        try:
            ratio = min(1.0, max(0.0, float(value) / 100.0))
        except ValueError:
            super().paint(painter, option, index)
            return
        painter.save()
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(rect, option.palette.highlight())
        bar = rect.adjusted(8, rect.height() // 2 - 4, -8, -(rect.height() // 2 - 4))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(COLORS["surface_alt"]))
        painter.drawRoundedRect(bar, 4, 4)
        filled = bar.adjusted(0, 0, int(bar.width() * ratio - bar.width()), 0)
        if ratio > 0:
            painter.setBrush(QColor(COLORS["accent"]))
            painter.drawRoundedRect(filled, 4, 4)
        painter.setPen(QColor(COLORS["text"]))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, str(index.data() or ""))
        painter.restore()
