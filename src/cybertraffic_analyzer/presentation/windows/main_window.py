"""Главное окно приложения (контракт §7).

Знает только навигацию и view: связывает выбор раздела с нужной страницей и вызывает
у view ``refresh()``. О полях, таблицах и сценариях использования window не знает —
всё это живёт внутри view и контроллера.
"""

from PySide6.QtCore import QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QMainWindow,
    QStackedWidget,
    QWidget,
)

from cybertraffic_analyzer.presentation.components.sidebar import (
    SECTION_ARRAY_1D,
    SECTION_ARRAY_2D,
    SECTION_DASHBOARD,
    SECTION_HISTORY,
    SECTION_STRING,
    SECTIONS,
    Sidebar,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.i18n import tr
from cybertraffic_analyzer.presentation.shell.shell_window import ShutdownPort
from cybertraffic_analyzer.presentation.styles.theme import SPACING
from cybertraffic_analyzer.presentation.views.array_view import ArrayView
from cybertraffic_analyzer.presentation.views.dashboard_view import DashboardView
from cybertraffic_analyzer.presentation.views.history_view import HistoryView
from cybertraffic_analyzer.presentation.views.matrix_view import MatrixView
from cybertraffic_analyzer.presentation.views.string_view import StringView

#: Минимальные размеры окна, чтобы таблицы и поля не схлопывались.
MIN_WIDTH = 900
MIN_HEIGHT = 600

#: Сообщение строки состояния до первого действия пользователя.
READY_MESSAGE = "Готово"

#: Сообщение строки состояния при показе главной панели.
DASHBOARD_MESSAGE = "Показаны итоги текущей сессии"


class MainWindow(QMainWindow):
    """Окно с боковой навигацией и пятью разделами."""

    def __init__(
        self,
        controller: AnalysisController,
        title: str,
        width: int,
        height: int,
        parent: QWidget | None = None,
        shutdown_coordinator: ShutdownPort | None = None,
    ) -> None:
        """Создаёт окно и собирает все разделы.

        Args:
            controller: контроллер раздела presentation.
            title: заголовок окна.
            width: ширина окна в пикселях.
            height: высота окна в пикселях.
            parent: родительский виджет.
            shutdown_coordinator: optional owner-thread lifecycle boundary.

        Note:
            Заголовок и размеры переданы отдельными значениями, а не объектом
            ``WindowSpec``: ``WindowSpec`` объявлен в ``presentation.app``, а тот
            создаёт это окно — импорт спека сюда вернул бы цикл (контракт §3.2,
            правило «сузить тип параметра до примитива»).
        """
        super().__init__(parent)
        self._shutdown_coordinator = shutdown_coordinator
        self._shutdown_complete = shutdown_coordinator is None
        self._closing_requested = False
        self.setWindowTitle(title)
        self.resize(width, height)
        self.setMinimumSize(MIN_WIDTH, MIN_HEIGHT)

        self._dashboard = DashboardView(controller, self)
        self._views: dict[
            str, DashboardView | ArrayView | MatrixView | StringView | HistoryView
        ] = {
            SECTION_DASHBOARD: self._dashboard,
            SECTION_ARRAY_1D: ArrayView(controller, self),
            SECTION_ARRAY_2D: MatrixView(controller, self),
            SECTION_STRING: StringView(controller, self),
            SECTION_HISTORY: HistoryView(controller, self),
        }

        self.setCentralWidget(self._central_widget())
        self.statusBar().showMessage(READY_MESSAGE)
        self._sidebar.select(SECTION_DASHBOARD)
        if shutdown_coordinator is not None:
            shutdown_coordinator.state_changed.connect(self._shutdown_state_changed)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        """Keep the legacy GUI responsive until Bootstrap confirms shutdown."""
        if self._shutdown_complete:
            event.accept()
            return
        event.ignore()
        if self._closing_requested:
            return
        self._closing_requested = True
        coordinator = self._shutdown_coordinator
        if coordinator is not None:
            coordinator.request_shutdown()

    def _shutdown_state_changed(self, state: object, detail: str) -> None:
        """Render asynchronous shutdown state on the owner Qt thread."""
        state_text = str(getattr(state, "value", state))
        if state_text == "completed":
            self._shutdown_complete = True
            QTimer.singleShot(0, self.close)
            return
        if state_text in {"incomplete_timeout", "failed"}:
            self._closing_requested = False
            self.statusBar().showMessage(tr("shutdown_status", state=state_text, detail=detail))

    def _central_widget(self) -> QWidget:
        """Собирает навигацию и стек страниц.

        Returns:
            Центральный виджет окна.
        """
        widget = QWidget(self)
        layout = QHBoxLayout(widget)
        margin = int(SPACING["gutter"])
        layout.setContentsMargins(margin, margin, margin, margin)
        layout.setSpacing(int(SPACING["xxl"]))

        self._sidebar = Sidebar(widget)
        self._sidebar.section_changed.connect(self._show_section)
        self._dashboard.section_requested.connect(self._sidebar.select)

        self._stack = QStackedWidget(widget)
        for section, _ in SECTIONS:
            self._stack.addWidget(self._views[section])

        layout.addWidget(self._sidebar)
        layout.addWidget(self._stack, stretch=1)
        return widget

    @property
    def current_section(self) -> str:
        """Возвращает идентификатор показанного раздела.

        Returns:
            Идентификатор раздела из :data:`SECTIONS`.
        """
        return self._sidebar.current

    @property
    def status_message(self) -> str:
        """Возвращает текст строки состояния.

        Returns:
            Показанное сообщение.
        """
        bar = self.statusBar()
        return bar.currentMessage()

    def _show_section(self, section: str) -> None:
        """Показывает раздел и обновляет его данные.

        Args:
            section: идентификатор раздела из :data:`SECTIONS`.
        """
        view = self._views.get(section)
        if view is None:
            return

        self._stack.setCurrentWidget(view)
        view.refresh()
        if section == SECTION_DASHBOARD:
            self.statusBar().showMessage(DASHBOARD_MESSAGE)
