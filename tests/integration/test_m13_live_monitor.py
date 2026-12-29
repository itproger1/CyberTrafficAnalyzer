"""M13 Step 2 composition and Shell integration checks."""

import logging
import threading
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureKind,
    CaptureStatistics,
    LinkLayer,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.network.services.capture_service import open_session
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import InterfaceRow
from cybertraffic_analyzer.presentation.views.live_monitor_page import LiveMonitorPage


class _HoldingLiveSource:
    """Deterministic live source that remains observable until shutdown."""

    def __init__(self) -> None:
        self._released = threading.Event()

    def capabilities(self) -> SourceCapabilities:
        return SourceCapabilities.for_live()

    def open(self) -> SourceMetadata:
        return SourceMetadata(
            kind=SourceKind.LIVE,
            source_ref="eth0",
            link_layer=LinkLayer.ETHERNET,
            description="test live source",
            file_name="",
            file_bytes=0,
            file_sha256="",
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        return BatchRead(frames=(), eof=self._released.is_set())

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics()

    def close(self) -> None:
        self._released.set()


class _EmptyDecoder:
    """Decoder double for the source-to-projection integration path."""

    def decode(self, frame: object) -> None:
        del frame
        return


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return the offscreen Qt application used by page composition tests."""
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def restore_logging() -> None:
    """Prevent bootstrap logging handlers from leaking across integration tests."""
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
    """Build an isolated composition root."""
    return build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_EXPORT_DIR": str(tmp_path / "exports"),
            "CTA_LOG_FILE": str(tmp_path / "app.log"),
            "CTA_READ_TIMEOUT_MS": "10",
        }
    )


def test_bootstrap_wires_live_monitor_page_without_pipeline_leak(
    tmp_path: Path, qapp: QApplication
) -> None:
    """The Shell creates a real page while only the controller crosses the boundary."""
    container = _build(tmp_path)
    try:
        page = container.shell_registry.create_page("01")
        assert isinstance(page, LiveMonitorPage)
        assert page is not container._lifecycle.pipeline
        assert container.query_live_monitor.execute().available is False
        assert container.live_monitor_controller._lifecycle is container.live_capture_lifecycle
        assert len(page._metric_cards) == 4
        assert page._advanced_body.isHidden()
        page._operation_finished(
            "interfaces",
            (
                InterfaceRow("down", "Ethernet", "Disconnected", False, False, ()),
                InterfaceRow("wifi", "Wi-Fi", "Wireless", False, True, ("10.0.0.8",)),
            ),
        )
        assert page._interface.currentData() == "wifi"
        assert "[Активен]" in page._interface.currentText()
    finally:
        assert container.shutdown().successful


def test_real_pipeline_snapshot_reaches_projection_and_page(
    tmp_path: Path, qapp: QApplication
) -> None:
    """One existing pipeline feeds an immutable projection consumed by the page."""
    container = _build(tmp_path)
    source = _HoldingLiveSource()
    pipeline = container.create_capture_pipeline(
        source,
        _EmptyDecoder(),
        clock=lambda: 1_700_000_000_000_000,
    )
    source.open()
    session = open_session(
        "m13-live-session",
        CaptureKind.LIVE,
        "eth0",
        1_700_000_000_000_000,
    )
    try:
        assert pipeline.start(session).ok
        projection = container.query_live_monitor.execute()
        page = container.shell_registry.create_page("01")
        assert isinstance(page, LiveMonitorPage)
        assert projection.available is True
        assert projection.session_id == "m13-live-session"
        page._render(projection)
        assert page._labels["session_id"].text() == "m13-live-session"
    finally:
        assert container.shutdown().successful
