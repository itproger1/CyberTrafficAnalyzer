"""Composition wrapper for the unchanged Algorithm Laboratory views."""

from PySide6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from cybertraffic_analyzer.application.use_cases.query_ml_model_status import (
    QueryMlModelStatusUseCase,
)
from cybertraffic_analyzer.presentation.components.sidebar import (
    SECTION_ARRAY_1D,
    SECTION_ARRAY_2D,
    SECTION_DASHBOARD,
    SECTION_HISTORY,
    SECTION_STRING,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.i18n import tr
from cybertraffic_analyzer.presentation.views.array_view import ArrayView
from cybertraffic_analyzer.presentation.views.dashboard_view import DashboardView
from cybertraffic_analyzer.presentation.views.history_view import HistoryView
from cybertraffic_analyzer.presentation.views.matrix_view import MatrixView
from cybertraffic_analyzer.presentation.views.ml_intelligence_view import MlIntelligenceView
from cybertraffic_analyzer.presentation.views.string_view import StringView

SECTION_ML_INTELLIGENCE = "ml_intelligence"
"""Laboratory-internal route id for the ML detector panel (not a sidebar route)."""


class AlgorithmLaboratorySection(QWidget):
    """Host the five existing Algorithm Laboratory views plus the ML panel."""

    _TAB_SPECS: tuple[tuple[str, str], ...] = (
        (SECTION_DASHBOARD, tr("algorithm_dashboard")),
        (SECTION_ARRAY_1D, tr("algorithm_array")),
        (SECTION_ARRAY_2D, tr("algorithm_matrix")),
        (SECTION_STRING, tr("algorithm_string")),
        (SECTION_HISTORY, tr("algorithm_history")),
        (SECTION_ML_INTELLIGENCE, tr("algorithm_ml")),
    )

    def __init__(
        self,
        controller: AnalysisController,
        parent: QWidget | None = None,
        ml_status_query: QueryMlModelStatusUseCase | None = None,
    ) -> None:
        """Create the wrapper and compose the pre-existing views."""
        super().__init__(parent)
        self._tabs = QTabWidget(self)
        self._views: dict[str, QWidget] = {
            SECTION_DASHBOARD: DashboardView(controller, self._tabs),
            SECTION_ARRAY_1D: ArrayView(controller, self._tabs),
            SECTION_ARRAY_2D: MatrixView(controller, self._tabs),
            SECTION_STRING: StringView(controller, self._tabs),
            SECTION_HISTORY: HistoryView(controller, self._tabs),
            SECTION_ML_INTELLIGENCE: MlIntelligenceView(ml_status_query, self._tabs),
        }
        for section_id, title in self._TAB_SPECS:
            self._tabs.addTab(self._views[section_id], title)

        dashboard = self._views[SECTION_DASHBOARD]
        if isinstance(dashboard, DashboardView):
            dashboard.section_requested.connect(self.select)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._tabs)

    @property
    def views(self) -> dict[str, QWidget]:
        """Return the composed view mapping for navigation and tests."""
        return self._views.copy()

    @property
    def current_section(self) -> str:
        """Return the legacy section ID of the selected laboratory tab."""
        return self._TAB_SPECS[self._tabs.currentIndex()][0]

    def select(self, section_id: str) -> None:
        """Select a composed view or ignore an unrelated route."""
        for index, (known_id, _) in enumerate(self._TAB_SPECS):
            if known_id == section_id:
                self._tabs.setCurrentIndex(index)
                return

    def refresh(self) -> None:
        """Refresh each existing laboratory view through its public contract."""
        for view in self._views.values():
            view.refresh()  # type: ignore[attr-defined]
