"""Offscreen integration tests for M12 Shell navigation."""

import os

import pytest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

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
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SECTION_IDS,
    SectionDescriptor,
    SectionRegistry,
    build_default_section_registry,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow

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


def _laboratory_controller() -> AnalysisController:
    logger = _SilentLogger()
    history = OperationHistory()
    return AnalysisController(
        analyze_1d=AnalyzeOneDimensionalArrayUseCase(logger, history),
        analyze_2d=AnalyzeTwoDimensionalArrayUseCase(logger, history),
        analyze_string=AnalyzeStringUseCase(logger, history),
        export=ExportAnalysisUseCase(exporters={}, logger=logger),
        history=history,
    )


def test_shell_instantiates_ten_pages_and_switches_routes(qapp: QApplication) -> None:
    """Each route gets one page and selection follows registry order."""
    window = ShellWindow(build_default_section_registry(_laboratory_controller()), "CTA", 1000, 700)
    try:
        assert window.page_ids == SECTION_IDS
        assert window.page_count == 10
        assert window.current_section == "00"

        window.select_section("06")
        assert window.current_section == "06"
        assert window.navigation.currentRow() == 6

        window.select_section("08")
        assert window.current_section == "08"
        assert type(window.page("08")).__name__ == "AlgorithmLaboratorySection"
    finally:
        window.close()


def test_shell_refreshes_page_and_does_not_duplicate_factory_calls(qapp: QApplication) -> None:
    """Eager lifecycle creates each page once and refreshes selected pages."""
    calls: dict[str, int] = dict.fromkeys(SECTION_IDS, 0)

    class RefreshPage(QWidget):
        def __init__(self, section_id: str, parent: QWidget | None = None) -> None:
            super().__init__(parent)
            self.section_id = section_id
            self.refresh_count = 0
            QLabel(section_id, self)

        def refresh(self) -> None:
            self.refresh_count += 1

    def factory(section_id: str):
        def create(parent: QWidget | None = None) -> QWidget:
            calls[section_id] += 1
            return RefreshPage(section_id, parent)

        return create

    registry = SectionRegistry(
        tuple(
            SectionDescriptor(section_id, section_id, section_id, factory(section_id))
            for section_id in SECTION_IDS
        )
    )
    window = ShellWindow(registry, "CTA", 1000, 700)
    try:
        assert calls == dict.fromkeys(SECTION_IDS, 1)
        first_page = window.page("00")
        assert isinstance(first_page, RefreshPage)
        initial_refreshes = first_page.refresh_count

        window.select_section("00")
        assert first_page.refresh_count == initial_refreshes + 1
        window.select_section("09")
        assert window.page("09").refresh_count == 1  # type: ignore[attr-defined]
    finally:
        window.close()


def test_shell_keeps_other_routes_available_when_page_factory_fails(
    qapp: QApplication,
) -> None:
    """A broken page factory produces an error page without aborting Shell creation."""
    from PySide6.QtWidgets import QLabel

    def broken_factory(parent: QWidget | None = None) -> QWidget:
        del parent
        raise RuntimeError("page construction failed")

    descriptors = tuple(
        SectionDescriptor(
            section_id,
            section_id,
            section_id,
            broken_factory if section_id == "03" else lambda parent=None: QWidget(parent),
        )
        for section_id in SECTION_IDS
    )
    window = ShellWindow(SectionRegistry(descriptors), "CTA", 1000, 700)
    try:
        assert window.page_count == 10
        assert any(
            isinstance(child, QLabel) and "page construction failed" in child.text()
            for child in window.page("03").findChildren(QLabel)
        )
        window.select_section("04")
        assert window.current_section == "04"
    finally:
        window.close()
