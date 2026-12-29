"""Application Shell window with stable navigation and page lifecycle."""

from collections.abc import Callable
from typing import Protocol, cast

from PySide6.QtCore import QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer import __version__
from cybertraffic_analyzer.presentation.i18n import about_text, tr
from cybertraffic_analyzer.presentation.shell.section_registry import SectionRegistry
from cybertraffic_analyzer.presentation.shell.shell_sidebar import ShellSidebar
from cybertraffic_analyzer.presentation.shell.shell_topbar import ShellTopbar

MIN_WIDTH = 1024
MIN_HEIGHT = 680


class ShutdownSignalPort(Protocol):
    """Minimal typed signal surface consumed by ShellWindow."""

    def connect(self, slot: Callable[[object, str], None]) -> None:
        """Connect a state listener to the coordinator signal."""
        ...


class ShutdownPort(Protocol):
    """Typed shutdown request boundary accepted by the Shell."""

    state_changed: ShutdownSignalPort

    def request_shutdown(self) -> bool:
        """Begin shutdown once without blocking the caller."""
        ...


class ShellWindow(QMainWindow):
    """Navigate registered pages without calling application or persistence APIs."""

    def __init__(
        self,
        registry: SectionRegistry,
        title: str,
        width: int,
        height: int,
        parent: QWidget | None = None,
        shutdown_coordinator: ShutdownPort | None = None,
    ) -> None:
        """Create each registered page once and place it in a stacked widget."""
        super().__init__(parent)
        self._registry = registry
        self._shutdown_coordinator = shutdown_coordinator
        self._shutdown_complete = shutdown_coordinator is None
        self._closing_requested = False
        self.setWindowTitle(title)
        self.resize(width, height)
        self.setMinimumSize(MIN_WIDTH, MIN_HEIGHT)

        self._navigation = ShellSidebar(self._registry, self)
        self._topbar = ShellTopbar(title, self)
        self._topbar.refresh_requested.connect(self.refresh)
        self._topbar.about_requested.connect(self._show_about)
        self._stack = QStackedWidget(self)
        self._stack.setObjectName("ShellPageStack")
        self._stack.setMinimumWidth(0)
        self._stack.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._content_scroll = QScrollArea(self)
        self._content_scroll.setObjectName("ShellContentScroll")
        self._content_scroll.setWidgetResizable(True)
        self._content_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._content = QWidget(self._content_scroll)
        self._content.setObjectName("ShellContent")
        self._content.setMinimumWidth(0)
        self._content.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        content_layout = QVBoxLayout(self._content)
        content_layout.setContentsMargins(24, 24, 24, 24)
        content_layout.addWidget(self._stack)
        self._content_scroll.setWidget(self._content)
        self._pages: dict[str, QWidget] = {}
        self._build_pages()
        self._connect_operational_status()
        self._build_layout()
        self._navigation.section_changed.connect(self._section_changed)
        self._navigation.select(self._registry.section_ids[0])
        if shutdown_coordinator is not None:
            shutdown_coordinator.state_changed.connect(self._shutdown_state_changed)

    def _build_pages(self) -> None:
        """Create exactly one page per registry descriptor in order."""
        for descriptor in self._registry.descriptors:
            try:
                page = self._registry.create_page(descriptor.section_id, self._stack)
            except Exception as error:
                page = QWidget(self._stack)
                layout = QVBoxLayout(page)
                layout.addWidget(QLabel(descriptor.title, page))
                status = QLabel(f"Не удалось создать раздел: {error or type(error).__name__}", page)
                status.setWordWrap(True)
                status.setObjectName("ErrorState")
                layout.addWidget(status)
            self._pages[descriptor.section_id] = page
            self._stack.addWidget(page)
            data_updated = getattr(page, "data_updated", None)
            if data_updated is not None:
                data_updated.connect(self._refresh_visible_page)

    def _build_layout(self) -> None:
        """Build the sidebar, topbar and scrollable page container."""
        root = QWidget(self)
        root.setObjectName("ShellRoot")
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._navigation)

        workspace = QWidget(root)
        workspace.setObjectName("ShellWorkspace")
        workspace_layout = QVBoxLayout(workspace)
        workspace_layout.setContentsMargins(0, 0, 0, 0)
        workspace_layout.setSpacing(0)
        workspace_layout.addWidget(self._topbar)
        workspace_layout.addWidget(self._content_scroll, stretch=1)
        layout.addWidget(workspace, stretch=1)
        self.setCentralWidget(root)

    def _connect_operational_status(self) -> None:
        """Forward the Overview's immutable live projection into shell chrome."""
        overview = self._pages.get("00")
        signal = getattr(overview, "operational_status_changed", None)
        if signal is not None:
            signal.connect(self._topbar.set_operational_status)
            signal.connect(self._navigation.set_operational_status)

    @property
    def registry(self) -> SectionRegistry:
        """Return the injected immutable route catalog."""
        return self._registry

    @property
    def current_section(self) -> str:
        """Return the selected stable section ID."""
        return self._registry.section_ids[self._stack.currentIndex()]

    @property
    def page_ids(self) -> tuple[str, ...]:
        """Return page IDs in stack order."""
        return tuple(self._pages)

    @property
    def page_count(self) -> int:
        """Return the number of instantiated pages."""
        return self._stack.count()

    @property
    def navigation(self) -> ShellSidebar:
        """Expose the navigation widget for presentation-level tests."""
        return self._navigation

    @property
    def topbar(self) -> ShellTopbar:
        """Expose topbar context for focused Presentation tests."""
        return self._topbar

    @property
    def content_scroll(self) -> QScrollArea:
        """Expose the scroll boundary for responsive layout tests."""
        return self._content_scroll

    def page(self, section_id: str) -> QWidget:
        """Return a known page or raise for an unknown route."""
        try:
            return self._pages[section_id]
        except KeyError as error:
            raise KeyError(f"Неизвестный идентификатор страницы: {section_id}") from error

    def select_section(self, section_id: str) -> None:
        """Select a registered section and refresh it immediately."""
        index = self._registry.index(section_id)
        if self._navigation.currentRow() == index:
            self._show_index(index)
            return
        self._navigation.select(section_id)

    def refresh(self) -> None:
        """Refresh data for the currently visible page without blocking Qt."""
        self._refresh_data_page(self._pages[self.current_section])

    def _refresh_visible_page(self) -> None:
        """Refresh the visible page after another page committed new data."""
        self._refresh_page(self._pages[self.current_section])

    def _show_about(self) -> None:
        """Show the About dialog built by the pure Presentation helper."""
        QMessageBox.about(self, tr("about"), about_text(self._topbar.product_name, __version__))

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        """Keep Qt alive until Bootstrap confirms asynchronous resource shutdown."""
        if self._shutdown_complete:
            event.accept()
            return
        event.ignore()
        if self._closing_requested:
            return
        self._closing_requested = True
        coordinator = cast(ShutdownPort, self._shutdown_coordinator)
        coordinator.request_shutdown()

    def _shutdown_state_changed(self, state: object, detail: str) -> None:
        """Render coordinator progress and permit teardown only on completion."""
        state_text = str(getattr(state, "value", state))
        if state_text == "completed":
            self._shutdown_complete = True
            QTimer.singleShot(0, self.close)
            return
        if state_text in {"incomplete_timeout", "failed"}:
            self._closing_requested = False
            page = self._stack.currentWidget()
            status = page.findChild(QLabel, "ShutdownStatus") if page is not None else None
            if status is None:
                if page is None:
                    return
                status = QLabel(page)
                status.setObjectName("ShutdownStatus")
                status.setWordWrap(True)
                layout = page.layout()
                if layout is not None:
                    layout.addWidget(status)
            status.setText(tr("shutdown_status", state=state_text, detail=detail))

    def _section_changed(self, section_id: str) -> None:
        """Switch the stack and refresh the selected page."""
        self._show_index(self._registry.index(section_id))

    def _show_index(self, index: int) -> None:
        """Switch the stack, update the topbar and refresh the selected page."""
        if not 0 <= index < self._stack.count():
            return
        self._stack.setCurrentIndex(index)
        self._topbar.set_section(self._registry.descriptors[index].title)
        self._refresh_page(self._stack.currentWidget())

    @staticmethod
    def _refresh_page(page: QWidget | None) -> None:
        """Invoke only the page refresh contract, if present."""
        if page is None:
            return
        refresh = getattr(page, "refresh", None)
        if callable(refresh):
            refresh()

    @staticmethod
    def _refresh_data_page(page: QWidget | None) -> None:
        """Prefer a forced data refresh while preserving existing page contracts."""
        if page is None:
            return
        refresh_data = getattr(page, "refresh_data", None)
        if callable(refresh_data):
            refresh_data()
            return
        ShellWindow._refresh_page(page)
