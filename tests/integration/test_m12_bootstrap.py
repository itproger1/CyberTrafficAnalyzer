"""Integration tests for the M12 composition root."""

import logging
import threading
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.detection_dto import ModerationGatewayOutcome
from cybertraffic_analyzer.application.dto.network_dto import DashboardQuery, SessionQuery
from cybertraffic_analyzer.application.pipeline.pipeline_errors import ShutdownStatus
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
from cybertraffic_analyzer.presentation.shell.algorithm_laboratory_section import (
    AlgorithmLaboratorySection,
)


class _HoldingSource:
    """File-like source that keeps a real pipeline alive until shutdown."""

    def __init__(self) -> None:
        self._released = threading.Event()

    def capabilities(self) -> SourceCapabilities:
        return SourceCapabilities.for_file()

    def open(self) -> SourceMetadata:
        return SourceMetadata(
            kind=SourceKind.FILE,
            source_ref="bootstrap-test.pcap",
            link_layer=LinkLayer.ETHERNET,
            description="bootstrap test source",
            file_name="bootstrap-test.pcap",
            file_bytes=1,
            file_sha256="a" * 64,
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        return BatchRead(frames=(), eof=self._released.is_set())

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics()

    def close(self) -> None:
        self._released.set()


class _EmptyDecoder:
    """Decoder double for an empty integration source."""

    def decode(self, frame: object) -> None:
        del frame
        return


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for Shell composition tests."""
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
    """Build a container with isolated database, export and log paths."""
    return build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_EXPORT_DIR": str(tmp_path / "exports"),
            "CTA_LOG_FILE": str(tmp_path / "app.log"),
            "CTA_READ_TIMEOUT_MS": "10",
            # Правила проверяются в базовом составе из пяти эвристик: загрузка
            # ML-модели зависит от файла на диске и проверяется отдельными тестами.
            "CTA_ML_ENABLED": "0",
        }
    )


def test_bootstrap_builds_query_graph_and_all_shell_routes(
    tmp_path: Path, qapp: QApplication
) -> None:
    """The real container wires query use cases, controllers and ten Shell routes."""
    container = _build(tmp_path)
    try:
        assert isinstance(container, AppContainer)
        assert container.query_repository_factory is container.persistence_factory
        assert len(container.shell_registry.section_ids) == 10
        assert container.network_controller._query_flows is container.query_flows
        assert (
            container.security_controller._query_detection_rules is container.query_detection_rules
        )

        assert container.query_capture_sessions.execute(SessionQuery()) == ()
        assert len(container.query_detection_rules.execute()) == 5
        dashboard = container.query_dashboard.execute(DashboardQuery())
        assert dashboard.sessions_total == 0
        assert dashboard.recent_events == ()
    finally:
        result = container.shutdown()
        assert result.successful


def test_capture_use_cases_and_pcap_import_are_composed_without_live_source(
    tmp_path: Path,
) -> None:
    """Typed capture factories exist and invalid PCAP import does not start live capture."""
    container = _build(tmp_path)
    try:
        start = container.create_start_capture(_HoldingSource())
        assert start.pipeline is None
        result = container.import_pcap.execute(tmp_path / "missing.pcap", "pcap-session")
        assert not result.ok
        assert result.reason
        assert container._lifecycle.pipeline is None
        assert container.stop_capture.execute().status is ShutdownStatus.FAILED
    finally:
        assert container.shutdown().successful


def test_moderation_uses_the_active_pipeline_writer_and_shutdown_closes_it(
    tmp_path: Path,
) -> None:
    """Moderation is admitted by the existing Q2 and becomes unavailable after shutdown."""
    container = _build(tmp_path)
    source = _HoldingSource()
    pipeline = container.create_capture_pipeline(
        source, _EmptyDecoder(), clock=lambda: 1_700_000_000_000_000
    )
    metadata = source.open()
    session = open_session(
        "bootstrap-session",
        CaptureKind.FILE,
        metadata.source_ref,
        1_700_000_000_000_000,
    )
    try:
        assert pipeline.start(session).ok
        accepted = container.security_controller.acknowledge_security_event("event-1", "review")
        assert accepted.outcome is ModerationGatewayOutcome.ACCEPTED

        result = container.shutdown()
        assert result.resources_closed
        assert result.pipeline_report is not None
        assert result.pipeline_report.status is ShutdownStatus.FAILED
        unavailable = container.security_controller.close_security_event("event-1")
        assert unavailable.outcome is ModerationGatewayOutcome.WRITER_UNAVAILABLE
        assert not pipeline.is_running()
    finally:
        if container.database.is_open:
            container.shutdown()


def test_algorithm_laboratory_is_composed_through_bootstrap_without_replacement(
    tmp_path: Path, qapp: QApplication
) -> None:
    """Bootstrap supplies the Shell wrapper while existing laboratory views stay intact."""
    container = _build(tmp_path)
    try:
        page = container.shell_registry.create_page("08")
        assert isinstance(page, AlgorithmLaboratorySection)
        assert len(page.views) == 6
    finally:
        assert container.shutdown().successful
