"""M13 Step 3 PCAP Analyzer integration tests."""

import logging
import struct
import time
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapFormat,
    PcapImportSnapshot,
    PcapImportState,
    PcapPreparation,
    PcapProgressKind,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import ShutdownStatus
from cybertraffic_analyzer.application.use_cases.import_pcap import ImportPcapUseCase
from cybertraffic_analyzer.application.use_cases.prepare_pcap import PreparePcapUseCase
from cybertraffic_analyzer.bootstrap.container import (
    AppContainer,
    _ContainerPcapImportLifecycle,
    build_container,
)
from cybertraffic_analyzer.presentation.controllers.capture_controller import (
    CaptureController,
    CaptureOutcome,
    PcapResultsSummary,
)
from cybertraffic_analyzer.presentation.i18n import tr
from cybertraffic_analyzer.presentation.views.pcap_analyzer_page import PcapAnalyzerPage


def _pcap_header() -> bytes:
    """Return a valid empty little-endian PCAP."""
    return b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65_535, 1)


def _pcapng_header() -> bytes:
    """Return a valid empty PCAPNG section and Ethernet interface."""
    shb_body = b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)
    shb_length = 8 + len(shb_body) + 4
    shb = struct.pack("<II", 0x0A0D0D0A, shb_length) + shb_body + struct.pack("<I", shb_length)
    idb_body = struct.pack("<HHI", 1, 0, 65_535) + struct.pack("<HH", 0, 0)
    idb_length = 8 + len(idb_body) + 4
    return shb + struct.pack("<II", 1, idb_length) + idb_body + struct.pack("<I", idb_length)


def _pcap_record(payload: bytes, index: int) -> bytes:
    """Return one PCAP record: Ethernet frame with bytes no decoder in this test accepts."""
    return struct.pack("<IIII", 1_700_000_000, index, len(payload), len(payload)) + payload


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return the offscreen Qt application for page composition tests."""
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def restore_logging() -> None:
    """Prevent bootstrap logging handlers from leaking between tests."""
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


class _EmptyDecoder:
    """Decoder fake keeps this integration independent of platform Scapy config."""

    def decode(self, frame: object) -> None:
        del frame
        return


def _wait_until_finished(
    lifecycle: _ContainerPcapImportLifecycle, timeout_s: float = 10.0
) -> PcapImportSnapshot:
    """Дожидается естественного исчерпания файла, а не обрыва по остановке.

    ``status()`` сам замечает что конвейер уже не работает и выполняет финальный
    останов, поэтому цикл дочитывает файл до конца. Без ожидания ``stop()`` сразу
    после ``start()`` обрывает читателя до первой доставки кадров — они не доходят
    даже до рабочего, и проверка счётчиков теряла бы смысл.

    Args:
        lifecycle: запущенный импорт PCAP.
        timeout_s: предел ожидания в секундах.

    Returns:
        Снимок состояния после завершения импорта.

    Raises:
        Failed: если импорт не завершился за отведённое время.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = lifecycle.status()
        if status.state is not PcapImportState.RUNNING:
            return status
        if time.monotonic() >= deadline:
            pytest.fail(f"Импорт не завершился за {timeout_s} с: {status.state}")
        time.sleep(0.05)


@pytest.mark.parametrize(
    ("name", "payload", "expected"),
    [
        ("capture.pcap", _pcap_header(), PcapFormat.PCAP),
        ("capture.pcapng", _pcapng_header(), PcapFormat.PCAPNG),
    ],
)
def test_prepare_confirms_pcap_and_pcapng_without_live_capture(
    tmp_path: Path,
    name: str,
    payload: bytes,
    expected: PcapFormat,
) -> None:
    """Preparation uses the file source and never requires a live interface."""
    path = tmp_path / name
    path.write_bytes(payload)
    container = _build(tmp_path / "container")
    try:
        preparation = container.pcap_lifecycle.prepare(path)
        assert preparation.format is expected
        assert preparation.file_bytes == len(payload)
        assert container.pcap_lifecycle.status().state is PcapImportState.READY
    finally:
        assert container.shutdown().successful


@pytest.mark.parametrize("payload", [b"missing magic", b"\xa1\xb2\xc3\xd4\x02"])
def test_prepare_reports_missing_or_malformed_file(tmp_path: Path, payload: bytes) -> None:
    """Invalid selection is visible before decoder and pipeline admission."""
    path = tmp_path / "broken.pcap"
    if payload == b"missing magic":
        path = tmp_path / "missing.pcap"
    else:
        path.write_bytes(payload)
    container = _build(tmp_path / "container")
    try:
        outcome = container.capture_controller.prepare(path).future.result(timeout=1)
        assert outcome.ok is False
        assert outcome.error_message
        assert container._lifecycle.pipeline is None
    finally:
        assert container.shutdown().successful


def test_real_import_confirms_persistence_before_query_results(tmp_path: Path) -> None:
    """The existing file source and single pipeline produce queryable results only after stop."""
    path = tmp_path / "empty.pcap"
    path.write_bytes(_pcap_header())
    container = _build(tmp_path / "container")
    import_use_case = ImportPcapUseCase(
        container.pcap_source_factory,
        lambda _session_id: _EmptyDecoder(),
        container.capture_pipeline_factory,
        lambda: 1_700_000_000_000_000,
    )
    lifecycle = _ContainerPcapImportLifecycle(
        lifecycle=container._lifecycle,
        prepare_use_case=PreparePcapUseCase(container.pcap_source_factory),
        import_use_case=import_use_case,
        stop_use_case=container.stop_capture,
        clock=lambda: 1_700_000_000_000_000,
    )
    controller = CaptureController(
        lifecycle,
        container.query_flows,
        container.query_protocol_totals,
        container.query_security_events,
        container.query_executor,
    )
    try:
        started = lifecycle.start(path)
        assert started.ok
        report = lifecycle.stop()
        assert report.status.value in {"completed", "cancelled"}
        status = lifecycle.status()
        assert status.persistence_confirmed is True
        assert status.session_id is not None
        result = controller.query_results(status.session_id).future.result(timeout=1)
        assert result.ok
        assert result.value is not None
        assert result.value.session_id == status.session_id
    finally:
        assert container.shutdown().successful


def test_import_without_a_single_decoded_frame_discloses_the_loss(tmp_path: Path) -> None:
    """COMPLETED never means "data was calculated": loss counters must reach the interface.

    Иначе импорт, в котором не декодировался ни один кадр, показывается как успешный
    с пустыми таблицами — прямое нарушение требования «нельзя показывать статистику
    или события, которые фактически не были рассчитаны».
    """
    path = tmp_path / "undecodable.pcap"
    path.write_bytes(_pcap_header() + _pcap_record(b"\xde\xad\xbe\xef" * 12, 0) * 3)
    container = _build(tmp_path / "container")
    import_use_case = ImportPcapUseCase(
        container.pcap_source_factory,
        lambda _session_id: _EmptyDecoder(),
        container.capture_pipeline_factory,
        lambda: 1_700_000_000_000_000,
    )
    lifecycle = _ContainerPcapImportLifecycle(
        lifecycle=container._lifecycle,
        prepare_use_case=PreparePcapUseCase(container.pcap_source_factory),
        import_use_case=import_use_case,
        stop_use_case=container.stop_capture,
        clock=lambda: 1_700_000_000_000_000,
    )
    try:
        assert lifecycle.start(path).ok
        status = _wait_until_finished(lifecycle)
        report = lifecycle.stop()
        assert report.status is ShutdownStatus.COMPLETED
        assert report.frames_not_decoded == 3
        assert status.state is PcapImportState.COMPLETED
        assert status.persistence_confirmed is True
        assert status.error_message is not None
        assert "не декодировано кадров: 3" in status.error_message
    finally:
        assert container.shutdown().successful


def test_percent_progress_is_claimed_only_after_the_source_was_exhausted(
    tmp_path: Path,
) -> None:
    """Процент законен лишь там, где исчерпание источника доказано.

    ``COMPLETED`` по своему определению означает «источник исчерпан, drain
    выполнен, финальный COMMIT подтверждён», поэтому 100 % там честен. До старта,
    на подготовке и при ошибке доля файла неизвестна, и любая оценка показала бы
    статистику, которую никто не считал.
    """
    path = tmp_path / "capture.pcap"
    path.write_bytes(_pcap_header() + _pcap_record(b"\xde\xad\xbe\xef" * 12, 0) * 3)
    container = _build(tmp_path / "container")
    import_use_case = ImportPcapUseCase(
        container.pcap_source_factory,
        lambda _session_id: _EmptyDecoder(),
        container.capture_pipeline_factory,
        lambda: 1_700_000_000_000_000,
    )
    lifecycle = _ContainerPcapImportLifecycle(
        lifecycle=container._lifecycle,
        prepare_use_case=PreparePcapUseCase(container.pcap_source_factory),
        import_use_case=import_use_case,
        stop_use_case=container.stop_capture,
        clock=lambda: 1_700_000_000_000_000,
    )
    try:
        idle = lifecycle.status()
        assert idle.state is PcapImportState.IDLE
        assert idle.progress_kind is PcapProgressKind.INDETERMINATE
        assert idle.progress_percent is None

        preparation = lifecycle.prepare(path)
        assert preparation.format is PcapFormat.PCAP
        ready = lifecycle.status()
        assert ready.state is PcapImportState.READY
        assert ready.progress_kind is PcapProgressKind.INDETERMINATE
        assert ready.progress_percent is None

        assert lifecycle.start(path).ok
        final = _wait_until_finished(lifecycle)
        assert final.state is PcapImportState.COMPLETED
        assert final.progress_kind is PcapProgressKind.PERCENT
        assert final.progress_percent == 100
    finally:
        assert container.shutdown().successful


def test_shell_wires_pcap_page_and_progress_stays_busy_without_a_fake_percent(
    tmp_path: Path, qapp: QApplication
) -> None:
    """The Shell page is real, and no packet-total percentage is fabricated.

    Пока доля файла не подтверждена, полоса остаётся неопределённой (0–0): шкала
    0–100 со значением 0 читалась бы как «пройдено 0 %», то есть как цифра,
    которую никто не считал.
    """
    path = tmp_path / "capture.pcap"
    path.write_bytes(_pcap_header())
    container = _build(tmp_path / "container")
    try:
        page = container.shell_registry.create_page("02")
        assert isinstance(page, PcapAnalyzerPage)
        assert page._metadata_body.isHidden()
        assert page._incident_summary.text() == "Импортируйте PCAP, чтобы проверить индикатор."
        page.set_path(path)
        assert page._progress.isHidden() is False
        assert (page._progress.minimum(), page._progress.maximum()) == (0, 0)
        assert "Прогресс: неопределённый" in page._progress_text.text()
    finally:
        assert container.shutdown().successful


def test_pcap_page_renders_progress_only_from_proven_lifecycle_data(
    tmp_path: Path, qapp: QApplication
) -> None:
    """Полоса меняет режим только по данным которые жизненный цикл доказал.

    ``RUNNING`` показывает неопределённую шкалу и счётчики текстом; ``COMPLETED`` —
    шкалу 0–100 со ста процентами, потому что там исчерпание источника подтверждено;
    терминальное состояние без подтверждённой доли полосу скрывает, чтобы оценка не
    выглядела фактом.
    """
    container = _build(tmp_path / "container")
    page = PcapAnalyzerPage(container.capture_controller)
    path = tmp_path / "capture.pcap"
    preparation = PcapPreparation(
        path=str(path),
        format=PcapFormat.PCAP,
        description="Ethernet",
        file_bytes=24,
        file_sha256="a" * 64,
    )
    try:
        page._render(PcapImportSnapshot(state=PcapImportState.IDLE))
        assert page._progress.isHidden() is True
        assert page._progress_text.text() == tr("import_progress_not_started")

        page._render(
            PcapImportSnapshot(
                state=PcapImportState.RUNNING,
                path=str(path),
                preparation=preparation,
                packets_processed=7,
            )
        )
        assert page._progress.isHidden() is False
        assert (page._progress.minimum(), page._progress.maximum()) == (0, 0)
        assert page._progress_text.text() == tr("import_progress_running", frames=7, file_bytes=24)

        page._render(
            PcapImportSnapshot(
                state=PcapImportState.COMPLETED,
                path=str(path),
                preparation=preparation,
                packets_processed=3,
                progress_kind=PcapProgressKind.PERCENT,
                progress_percent=100,
            )
        )
        assert page._progress.isHidden() is False
        assert (page._progress.minimum(), page._progress.maximum()) == (0, 100)
        assert page._progress.value() == 100
        assert page._progress_text.text() == tr("import_progress_complete")

        page._render(
            PcapImportSnapshot(
                state=PcapImportState.STOPPED,
                path=str(path),
                preparation=preparation,
                packets_processed=7,
            )
        )
        assert page._progress.isHidden() is True
        assert page._progress_text.text() == tr("import_progress_stopped", frames=7)
    finally:
        assert container.shutdown().successful


def test_pcap_page_exposes_forced_refresh_and_notifies_shell(
    tmp_path: Path, qapp: QApplication
) -> None:
    """A manual refresh re-reads persisted results and emits the app-level update signal."""
    container = _build(tmp_path / "container")
    page = PcapAnalyzerPage(container.capture_controller)
    updated: list[bool] = []
    page.data_updated.connect(lambda: updated.append(True))
    try:
        page._operation_finished(
            "pcap-results",
            CaptureOutcome(
                ok=True,
                error_message="",
                value=PcapResultsSummary("session-1", 2, 3, 4),
            ),
        )

        assert page._labels["flows"].text() == "2"
        assert page._labels["protocols"].text() == "3"
        assert page._labels["events"].text() == "4"
        assert updated == [True]
        page.refresh_data()
    finally:
        assert container.shutdown().successful
