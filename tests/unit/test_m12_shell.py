"""Unit tests for M12 Shell registry and laboratory composition."""

import os

import pytest
from PySide6.QtWidgets import QApplication, QWidget

from cybertraffic_analyzer.application.operation_history import OperationHistory
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.shell.algorithm_laboratory_section import (
    AlgorithmLaboratorySection,
)
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SECTION_IDS,
    SECTION_SPECS,
    PlaceholderPage,
    SectionDescriptor,
    SectionRegistry,
    build_default_section_registry,
)
from cybertraffic_analyzer.presentation.views.array_view import ArrayView
from cybertraffic_analyzer.presentation.views.dashboard_view import DashboardView
from cybertraffic_analyzer.presentation.views.history_view import HistoryView
from cybertraffic_analyzer.presentation.views.matrix_view import MatrixView
from cybertraffic_analyzer.presentation.views.string_view import StringView

os.environ["QT_QPA_PLATFORM"] = "offscreen"


class _SilentLogger:
    """Logger double for the existing Algorithm Laboratory controller."""

    def info(self, message: str, /, **fields: object) -> None:
        """Ignore informational messages."""

    def warning(self, message: str, /, **fields: object) -> None:
        """Ignore warning messages."""

    def error(self, message: str, /, **fields: object) -> None:
        """Ignore error messages."""


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for the module."""
    return QApplication.instance() or QApplication([])


@pytest.fixture
def laboratory_controller() -> AnalysisController:
    """Build the unchanged controller consumed by the existing laboratory views."""
    logger = _SilentLogger()
    history = OperationHistory()
    return AnalysisController(
        analyze_1d=AnalyzeOneDimensionalArrayUseCase(logger, history),
        analyze_2d=AnalyzeTwoDimensionalArrayUseCase(logger, history),
        analyze_string=AnalyzeStringUseCase(logger, history),
        export=ExportAnalysisUseCase(
            exporters={},
            logger=logger,
        ),
        history=history,
    )


def test_default_registry_has_stable_unique_routes(
    laboratory_controller: AnalysisController,
) -> None:
    """The registry exposes exactly the ten approved route IDs in order."""
    registry = build_default_section_registry(laboratory_controller)

    assert (
        registry.section_ids == SECTION_IDS == tuple(section_id for section_id, _ in SECTION_SPECS)
    )
    assert len(registry.section_ids) == 10
    assert len(set(registry.section_ids)) == 10
    assert tuple(descriptor.title for descriptor in registry.descriptors) == tuple(
        title for _, title in SECTION_SPECS
    )


def test_registry_rejects_duplicates_and_unknown_routes() -> None:
    """Registry validation prevents ambiguous or silently ignored navigation."""

    def factory(parent: QWidget | None = None) -> QWidget:
        return QWidget(parent)

    descriptor = SectionDescriptor("00", "Overview", "00", factory)

    with pytest.raises(ValueError, match="дублирующие"):
        SectionRegistry((descriptor, descriptor))

    registry = SectionRegistry((descriptor,))
    with pytest.raises(KeyError, match="Неизвестный"):
        registry.get("99")
    with pytest.raises(KeyError, match="Неизвестный"):
        registry.create_page("99")


def test_placeholder_has_truthful_unavailable_state(
    qapp: QApplication, laboratory_controller: AnalysisController
) -> None:
    """M12 placeholder pages do not pretend to contain network data."""
    page = build_default_section_registry(laboratory_controller).create_page("06")

    assert isinstance(page, PlaceholderPage)
    assert page.state == "unavailable"
    assert "недоступны" in page.status_message
    assert "M13" in page.status_message


def test_algorithm_laboratory_composes_only_existing_views(
    qapp: QApplication, laboratory_controller: AnalysisController
) -> None:
    """Section 08 wraps the six existing views without replacing their classes."""
    section = AlgorithmLaboratorySection(laboratory_controller)

    assert set(section.views) == {
        "dashboard",
        "array-1d",
        "array-2d",
        "string",
        "history",
        "ml_intelligence",
    }
    assert isinstance(section.views["dashboard"], DashboardView)
    assert isinstance(section.views["array-1d"], ArrayView)
    assert isinstance(section.views["array-2d"], MatrixView)
    assert isinstance(section.views["string"], StringView)
    assert isinstance(section.views["history"], HistoryView)
    section.select("array-2d")
    assert section.current_section == "array-2d"
    section.refresh()
