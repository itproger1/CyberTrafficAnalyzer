"""Tests for the Shell topbar «Обновить данные» control and its page refresh wiring."""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget

from cybertraffic_analyzer.presentation.shell.section_registry import (
    SECTION_IDS,
    SectionDescriptor,
    SectionRegistry,
)
from cybertraffic_analyzer.presentation.shell.shell_topbar import (
    REFRESH_FEEDBACK_MS,
    ShellTopbar,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow

os.environ["QT_QPA_PLATFORM"] = "offscreen"

_TITLE = "CyberTraffic Analyzer — Network Intelligence & Security Platform"


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for Shell refresh tests."""
    return QApplication.instance() or QApplication([])


class _SpyPage(QWidget):
    """Page stub implementing only the Shell refresh contract."""

    def __init__(self, section_id: str, parent: QWidget | None = None) -> None:
        """Remember the route and count refresh invocations."""
        super().__init__(parent)
        self.section_id = section_id
        self.refresh_calls = 0

    def refresh(self) -> None:
        """Record one refresh request."""
        self.refresh_calls += 1


def _registry(spy_pages: dict[str, _SpyPage]) -> SectionRegistry:
    """Build the real route order over refresh-counting page stubs."""

    def factory(section_id: str):
        def create(parent: QWidget | None = None) -> QWidget:
            page = _SpyPage(section_id, parent)
            spy_pages[section_id] = page
            return page

        return create

    return SectionRegistry(
        tuple(
            SectionDescriptor(section_id, section_id, section_id, factory(section_id))
            for section_id in SECTION_IDS
        )
    )


def _window(spy_pages: dict[str, _SpyPage]) -> ShellWindow:
    """Create a Shell window over page stubs without controllers or persistence."""
    return ShellWindow(_registry(spy_pages), _TITLE, 1280, 800)


def test_topbar_exposes_visible_refresh_button(qapp: QApplication) -> None:
    """The top toolbar renders an enabled «Обновить данные» control with a tooltip."""
    topbar = ShellTopbar(_TITLE)

    button = topbar.findChild(QPushButton, "ShellRefreshButton")

    assert button is not None
    assert button.text() == "Обновить данные"
    assert button.isEnabled()
    assert button.toolTip() == "Перечитать данные текущего раздела"
    assert topbar.refreshing is False


def test_refresh_click_shows_feedback_and_ignores_reentry(qapp: QApplication) -> None:
    """One accepted click emits one request and shows bounded busy feedback."""
    topbar = ShellTopbar(_TITLE)
    requests: list[str] = []
    topbar.refresh_requested.connect(lambda: requests.append("request"))
    button = topbar.refresh_button

    button.click()

    assert requests == ["request"]
    assert topbar.refreshing is True
    assert button.isEnabled() is False
    assert button.text() == "Обновить данные"
    assert button.toolTip() == "Обновление…"

    button.click()
    assert requests == ["request"]

    QTest.qWait(REFRESH_FEEDBACK_MS + 500)

    assert topbar.refreshing is False
    assert button.isEnabled()
    assert button.text() == "Обновить данные"
    assert button.toolTip() == "Перечитать данные текущего раздела"

    button.click()
    assert requests == ["request", "request"]


def test_refresh_button_updates_only_the_visible_page(qapp: QApplication) -> None:
    """The control refreshes current section data, events and counters only."""
    pages: dict[str, _SpyPage] = {}
    window = _window(pages)
    try:
        baseline = {sid: page.refresh_calls for sid, page in pages.items()}

        window.topbar.refresh_button.click()

        assert pages["00"].refresh_calls == baseline["00"] + 1
        assert all(
            pages[section_id].refresh_calls == baseline[section_id]
            for section_id in SECTION_IDS
            if section_id != "00"
        )

        window.select_section("05")
        baseline = {sid: page.refresh_calls for sid, page in pages.items()}

        QTest.qWait(REFRESH_FEEDBACK_MS + 500)
        window.topbar.refresh_button.click()

        assert pages["05"].refresh_calls == baseline["05"] + 1
        assert pages["00"].refresh_calls == baseline["00"]
    finally:
        window.close()


def test_busy_topbar_does_not_duplicate_page_refresh_work(qapp: QApplication) -> None:
    """Repeated clicks while busy never queue duplicate refresh work."""
    pages: dict[str, _SpyPage] = {}
    window = _window(pages)
    try:
        baseline = pages["00"].refresh_calls

        for _ in range(3):
            window.topbar.refresh_button.click()

        assert pages["00"].refresh_calls == baseline + 1
    finally:
        window.close()


def test_presentation_never_imports_persistence_or_repositories() -> None:
    """Architecture audit keeps DB and repository access outside the GUI."""
    root = Path("src/cybertraffic_analyzer/presentation")
    forbidden_roots = {"sqlite3", "os"}
    forbidden_segments = {"infrastructure", "repository", "repositories"}
    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            for module in modules:
                segments = module.split(".")
                if segments[0] in forbidden_roots or forbidden_segments.intersection(segments):
                    violations.append(f"{path}: {module}")
    assert violations == []
