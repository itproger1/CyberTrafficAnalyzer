"""Focused UI.1 tests for the global Shell chrome."""

from __future__ import annotations

import os

import pytest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from cybertraffic_analyzer.presentation.shell.section_registry import (
    SECTION_IDS,
    SectionDescriptor,
    SectionRegistry,
)
from cybertraffic_analyzer.presentation.shell.shell_sidebar import ShellSidebar
from cybertraffic_analyzer.presentation.shell.shell_topbar import ShellTopbar
from cybertraffic_analyzer.presentation.shell.shell_window import MIN_HEIGHT, MIN_WIDTH, ShellWindow

os.environ["QT_QPA_PLATFORM"] = "offscreen"


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for Shell chrome tests."""
    return QApplication.instance() or QApplication([])


def _registry() -> SectionRegistry:
    """Build all approved routes without controllers or persistence."""

    def factory(section_id: str):
        def create(parent: QWidget | None = None) -> QWidget:
            return QLabel(section_id, parent)

        return create

    return SectionRegistry(
        tuple(
            SectionDescriptor(section_id, section_id, section_id, factory(section_id))
            for section_id in SECTION_IDS
        )
    )


def test_sidebar_renders_grouped_registry_routes(qapp: QApplication) -> None:
    """Navigation groups contain every registry route exactly once."""
    sidebar = ShellSidebar(_registry())

    assert sidebar.group_titles == ("РАБОЧАЯ ОБЛАСТЬ", "ТРАФИК", "БЕЗОПАСНОСТЬ", "СИСТЕМА")
    assert (
        tuple(button.property("sectionId") for button in sidebar.navigation_buttons())
        == SECTION_IDS
    )
    assert sidebar.width() == 232


def test_sidebar_active_state_and_keyboard_focus_surface(qapp: QApplication) -> None:
    """Selecting a route updates one active button and keeps the route signal typed."""
    sidebar = ShellSidebar(_registry())
    selected: list[str] = []
    sidebar.section_changed.connect(selected.append)

    sidebar.select("06")

    assert sidebar.current == "06"
    assert sidebar.currentRow() == 6
    assert selected == ["06"]
    active = [button for button in sidebar.navigation_buttons() if button.isChecked()]
    assert len(active) == 1
    assert active[0].property("navState") == "active"


def test_topbar_exposes_context_and_truthful_unavailable_status(qapp: QApplication) -> None:
    """Topbar does not fabricate capture or pipeline readiness."""
    topbar = ShellTopbar("CyberTraffic Analyzer — Network Intelligence & Security Platform")

    topbar.set_section("Security Center")

    assert topbar.section_title == "Security Center"
    assert topbar.capture_status == "НЕДОСТУПЕН"
    assert topbar.pipeline_status == "НЕДОСТУПЕН"


def test_topbar_emits_manual_data_refresh_request(qapp: QApplication) -> None:
    """The visible refresh action emits one explicit request when clicked."""
    topbar = ShellTopbar("CyberTraffic Analyzer — Network Intelligence & Security Platform")
    requested: list[bool] = []
    topbar.refresh_requested.connect(lambda: requested.append(True))

    topbar.refresh_button.click()

    assert topbar.refresh_button.text() == "Обновить данные"
    assert requested == [True]


def test_shell_window_has_professional_dimensions_and_scroll_boundary(qapp: QApplication) -> None:
    """Shell keeps existing pages while exposing responsive chrome boundaries."""
    window = ShellWindow(
        _registry(),
        "CyberTraffic Analyzer — Network Intelligence & Security Platform",
        1440,
        900,
    )
    try:
        assert window.windowTitle() == (
            "CyberTraffic Analyzer — Network Intelligence & Security Platform"
        )
        assert window.width() == 1440
        assert window.height() == 900
        assert window.minimumWidth() == MIN_WIDTH
        assert window.minimumHeight() == MIN_HEIGHT
        assert window.content_scroll.widgetResizable()
        assert window.page_count == 10
        window.select_section("08")
        assert window.current_section == "08"
        assert window.topbar.section_title == "08"
    finally:
        window.close()
