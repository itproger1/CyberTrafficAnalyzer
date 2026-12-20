"""Step 8 integration checks for the complete Bootstrap and Shell graph."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
from cybertraffic_analyzer.infrastructure.capture.platform_probe import UnavailablePlatformProbe
from cybertraffic_analyzer.infrastructure.capture.platform_probe_linux import LinuxPlatformProbe
from cybertraffic_analyzer.infrastructure.capture.platform_probe_windows import WindowsPlatformProbe
from cybertraffic_analyzer.presentation.shell.algorithm_laboratory_section import (
    AlgorithmLaboratorySection,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow
from cybertraffic_analyzer.presentation.views.analytics_page import AnalyticsPage
from cybertraffic_analyzer.presentation.views.connections_page import ConnectionsPage
from cybertraffic_analyzer.presentation.views.live_monitor_page import LiveMonitorPage
from cybertraffic_analyzer.presentation.views.overview_page import OverviewPage
from cybertraffic_analyzer.presentation.views.pcap_analyzer_page import PcapAnalyzerPage
from cybertraffic_analyzer.presentation.views.protocols_page import ProtocolsPage
from cybertraffic_analyzer.presentation.views.security_center_page import SecurityCenterPage
from cybertraffic_analyzer.presentation.views.settings_page import SettingsPage
from cybertraffic_analyzer.presentation.views.threat_detection_page import ThreatDetectionPage


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Provide an offscreen Qt application for composed Shell pages."""
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def restore_logging() -> None:
    """Prevent Bootstrap-owned logging handlers from escaping the test."""
    root_logger = logging.getLogger()
    handlers = list(root_logger.handlers)
    level = root_logger.level
    yield
    for handler in list(root_logger.handlers):
        if handler not in handlers:
            root_logger.removeHandler(handler)
            handler.close()
    root_logger.handlers[:] = handlers
    root_logger.setLevel(level)


def _container(tmp_path: Path) -> AppContainer:
    """Build an isolated real composition root."""
    return build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_EXPORT_DIR": str(tmp_path / "exports"),
            "CTA_LOG_FILE": str(tmp_path / "app.log"),
        }
    )


def test_bootstrap_composes_each_section_once_with_expected_page_type(
    tmp_path: Path, qapp: QApplication
) -> None:
    """All ten routes use one composed page each, including standalone lab UI."""
    container = _container(tmp_path)
    window = ShellWindow(container.shell_registry, "CTA", 1000, 700)
    expected: tuple[type[object], ...] = (
        OverviewPage,
        LiveMonitorPage,
        PcapAnalyzerPage,
        ConnectionsPage,
        ProtocolsPage,
        ThreatDetectionPage,
        SecurityCenterPage,
        AnalyticsPage,
        AlgorithmLaboratorySection,
        SettingsPage,
    )
    try:
        assert window.page_ids == container.shell_registry.section_ids
        assert window.page_count == 10
        for section_id, page_type in zip(window.page_ids, expected, strict=True):
            assert isinstance(window.page(section_id), page_type)
        cached_pages = tuple(window.page(section_id) for section_id in window.page_ids)
        window.select_section("09")
        window.select_section("08")
        assert cached_pages == tuple(window.page(section_id) for section_id in window.page_ids)
        assert container.query_executor.pending_count <= 8
        assert container._lifecycle.pipeline is None
    finally:
        window.close()
        assert container.shutdown().successful


def test_bootstrap_selects_platform_probe_in_composition_root(tmp_path: Path) -> None:
    """Platform adapter selection matches the host and remains injectable."""
    import platform

    container = _container(tmp_path)
    try:
        probe = container.query_platform_diagnostics._probe
        system = platform.system().lower()
        if system == "windows":
            assert isinstance(probe, WindowsPlatformProbe)
        elif system == "linux":
            assert isinstance(probe, LinuxPlatformProbe)
        else:
            assert isinstance(probe, UnavailablePlatformProbe)
    finally:
        assert container.shutdown().successful
