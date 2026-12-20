"""M13 Step 7 Settings composition and read-only integration tests."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
from cybertraffic_analyzer.presentation.components.page_state import PageState
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsOutcome,
    PlatformDiagnosticsView,
    PlatformInterfaceView,
)
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    DetectionRuleRow,
    SecurityOutcome,
)
from cybertraffic_analyzer.presentation.views.settings_page import SettingsPage


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for Settings composition tests."""
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def restore_logging() -> None:
    """Prevent composition-root logging handlers from leaking across tests."""
    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    yield
    for handler in list(root.handlers):
        if handler not in handlers:
            root.removeHandler(handler)
            handler.close()
    root.handlers[:] = handlers
    root.setLevel(level)


def _build(tmp_path: Path) -> AppContainer:
    """Build an isolated real composition root."""
    return build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_EXPORT_DIR": str(tmp_path / "exports"),
            "CTA_LOG_FILE": str(tmp_path / "app.log"),
            "CTA_READ_TIMEOUT_MS": "10",
        }
    )


def test_settings_route_uses_diagnostics_and_real_rule_read_path(
    tmp_path: Path, qapp: QApplication
) -> None:
    """Section 09 is composed through controllers and keeps rule settings read-only."""
    container = _build(tmp_path)
    try:
        assert isinstance(container.diagnostics_controller, object)
        assert container.query_detection_rules.execute()
        snapshot = container.query_platform_diagnostics.execute()
        assert snapshot.capture_defaults == container.settings.pipeline_config()
        page = container.shell_registry.create_page("09")
        assert isinstance(page, SettingsPage)
        assert page._rules_model.columnCount() == 8  # type: ignore[attr-defined]
        assert not hasattr(page, "save_rule")
    finally:
        assert container.shutdown().successful


def test_settings_loading_empty_and_error_states_render_without_failure(
    tmp_path: Path, qapp: QApplication
) -> None:
    """Settings shows direct loading, empty, and error feedback in its UI."""
    container = _build(tmp_path)
    try:
        page = container.shell_registry.create_page("09")
        assert isinstance(page, SettingsPage)
        page._render_diagnostics(PageState.loading())
        assert page._status.text() == "Загрузка диагностики…"
        page._render_diagnostics(PageState.empty())
        assert page._status.text() == "Диагностика платформы недоступна"
        page._render_rules(PageState.empty())
        assert page._status.text() == "Правила обнаружения недоступны"
        page._render_diagnostics(PageState.error("probe failed"))
        assert page._status.text() == "probe failed"
        page._render_rules(PageState.error("rules failed"))
        assert page._status.text() == "rules failed"
    finally:
        assert container.shutdown().successful


def test_settings_ready_renders_partial_and_unavailable_diagnostics(
    tmp_path: Path, qapp: QApplication
) -> None:
    """Settings presents real values, partial capability and unavailable warnings."""
    container = _build(tmp_path)
    try:
        page = container.shell_registry.create_page("09")
        assert isinstance(page, SettingsPage)
        partial = PlatformDiagnosticsView(
            platform="unknown-os",
            python_version=None,
            driver_name="unavailable",
            driver_available=None,
            permissions_granted=False,
            permission_message="permission denied",
            interfaces=(
                PlatformInterfaceView(
                    "eth0",
                    "Ethernet",
                    "partial",
                    True,
                    False,
                    (),
                    None,
                    False,
                    None,
                    "capture capability unknown",
                ),
            ),
            capture_ready=None,
            warnings=("driver unavailable", "interfaces incomplete"),
            errors=("interface API partial failure",),
            capture_defaults=(("Q1 maxsize", "128"),),
        )
        page._render_diagnostics(PageState.ready(DiagnosticsOutcome(True, "", partial)))
        assert page._status.text() == "Диагностика готова"
        summary = tuple(
            page._summary_model.index(row, 1).data()
            for row in range(page._summary_model.rowCount())
        )
        assert "unknown-os" in summary
        assert "Недоступно" in summary
        assert "Недоступно" in summary[1]
        assert "Недоступно" in summary[2]
        assert "Недоступно" in summary[3]
        assert "driver unavailable" in summary[5]
        assert "interface API partial failure" in summary[6]
        assert page._interfaces_model.rowCount() == 1
        assert page._interfaces_model.index(0, 5).data() == "Недоступно"
        assert page._interfaces_model.index(0, 7).data() == "capture capability unknown"
        assert page._defaults_model.index(0, 1).data() == "128"

        rules = (DetectionRuleRow("rule-1", "Test", "high", True, 1000, 3, 500, ()),)
        page._render_rules(PageState.ready(SecurityOutcome(True, "", rules)))
        assert page._rules_model.rowCount() == 1
        assert page._rules_model.index(0, 0).data() == "rule-1"

        unavailable = PlatformDiagnosticsView(
            "unsupported",
            None,
            "unavailable",
            None,
            None,
            "unavailable",
            (),
            None,
            ("No platform probe is implemented",),
            (),
            (),
        )
        page._render_diagnostics(PageState.ready(DiagnosticsOutcome(True, "", unavailable)))
        summary = tuple(
            page._summary_model.index(row, 1).data()
            for row in range(page._summary_model.rowCount())
        )
        assert "unsupported" in summary
        assert "Неизвестно" in summary[2]
        assert "Неизвестно" in summary[3]
        assert "No platform probe is implemented" in summary[5]
        assert page._interfaces_model.rowCount() == 0
    finally:
        assert container.shutdown().successful
