"""PCAP/PCAPNG Analyzer page with truthful bounded import lifecycle."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapImportSnapshot,
    PcapImportState,
    PcapPreparation,
    PcapProgressKind,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.ui_primitives import PageHeader, Panel
from cybertraffic_analyzer.presentation.controllers.capture_controller import (
    CaptureController,
    CaptureOutcome,
    PcapResultsSummary,
)
from cybertraffic_analyzer.presentation.i18n import display_enum, tr


class PcapAnalyzerPage(QWidget):
    """Display PCAP lifecycle and read-boundary results without pipeline access."""

    REFRESH_INTERVAL_MS = 500

    section_requested = Signal(str)
    data_updated = Signal()

    def __init__(self, controller: CaptureController, parent: QWidget | None = None) -> None:
        """Build controls and bind all work to the injected controller."""
        super().__init__(parent)
        self.setObjectName("PcapAnalyzerPage")
        self._controller = controller
        self._selected_path: Path | None = None
        self._results_requested: str | None = None
        self._last_snapshot: PcapImportSnapshot | None = None
        self._labels: dict[str, QLabel] = {}

        self._status = QLabel(tr("pcap_ready"), self)
        self._status.setObjectName("MutedText")
        self._path = QLabel(f"{tr('file')}: не выбран", self)
        self._path.setWordWrap(True)
        self._format = QLabel(f"Формат: {tr('unavailable')}", self)
        self._sha256 = QLabel(f"SHA-256: {tr('unavailable')}", self)
        self._sha256.setObjectName("MonoValue")
        self._progress_text = QLabel(tr("progress_unknown_indeterminate"), self)
        self._progress = QProgressBar(self)
        self._progress.setObjectName("ImportProgress")
        self._progress.setRange(0, 0)
        self._progress.setTextVisible(False)

        self._choose_button = QPushButton(tr("choose_pcap"), self)
        self._start_button = QPushButton(tr("start_import"), self)
        self._stop_button = QPushButton(tr("stop_import"), self)
        self._choose_button.clicked.connect(self._choose_file)
        self._start_button.clicked.connect(self._start)
        self._stop_button.clicked.connect(self._stop)

        controls = QGridLayout()
        controls.addWidget(self._choose_button, 0, 0)
        controls.addWidget(self._start_button, 0, 1)
        controls.addWidget(self._stop_button, 0, 2)
        controls.addWidget(self._path, 1, 0, 1, 3)
        controls.addWidget(self._format, 2, 0, 1, 3)
        controls.addWidget(self._sha256, 3, 0, 1, 3)
        controls.addWidget(self._progress_text, 4, 0, 1, 3)
        controls.addWidget(self._progress, 5, 0, 1, 3)

        metrics = QGridLayout()
        for row, key, label in (
            (0, "state", tr("state")),
            (0, "session", tr("session_id")),
            (1, "packets", tr("processed_packets")),
            (1, "persistence", tr("persistence")),
            (2, "flows", tr("flow_result")),
            (2, "protocols", tr("protocol_result")),
            (3, "events", tr("events")),
            (3, "error", tr("last_error")),
        ):
            metrics.addWidget(QLabel(label, self), row, 0 if row % 2 == 0 else 2)
            value = QLabel(tr("unavailable"), self)
            value.setWordWrap(True)
            self._labels[key] = value
            metrics.addWidget(value, row, 1 if row % 2 == 0 else 3)

        routes = QGridLayout()
        flows_button = QPushButton(tr("open_connections"), self)
        protocols_button = QPushButton(tr("open_protocols"), self)
        events_button = QPushButton(tr("open_threats"), self)
        for button in (flows_button, protocols_button, events_button):
            button.setProperty("buttonRole", "ghost")
        flows_button.clicked.connect(lambda: self._request_section("03"))
        protocols_button.clicked.connect(lambda: self._request_section("04"))
        events_button.clicked.connect(lambda: self._request_section("05"))
        routes.addWidget(flows_button, 0, 0)
        routes.addWidget(protocols_button, 0, 1)
        routes.addWidget(events_button, 0, 2)

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Анализ PCAP",
                tr("pcap_hint"),
                self,
            )
        )
        source_panel = Panel(tr("capture_source"), self)
        source_panel.content_layout.addWidget(self._status)
        source_panel.content_layout.addLayout(controls)
        layout.addWidget(source_panel)
        results_panel = Panel(tr("persisted_analysis"), self)
        results_panel.content_layout.addLayout(metrics)
        layout.addWidget(results_panel)
        routes_panel = Panel(tr("continue_investigation"), self)
        routes_panel.content_layout.addLayout(routes)
        layout.addWidget(routes_panel)
        layout.addStretch(1)

        self._controller.refresh_coordinator.state_changed.connect(self._status_changed)
        self._controller.operation_finished.connect(self._operation_finished)
        self._timer = QTimer(self)
        self._timer.setInterval(self.REFRESH_INTERVAL_MS)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()
        self.refresh()

    @property
    def selected_path(self) -> Path | None:
        """Return the selected path for presentation-level tests."""
        return self._selected_path

    def set_path(self, path: Path | str) -> None:
        """Set a path and start asynchronous preparation without a file dialog."""
        selected = Path(path)
        self._selected_path = selected
        self._results_requested = None
        self._last_snapshot = None
        for key in ("flows", "protocols", "events"):
            self._labels[key].setText(tr("unavailable"))
        self._path.setText(f"{tr('file')}: {selected}")
        self._format.setText(f"{tr('format')}: подготовка…")
        self._progress.setVisible(True)
        self._progress.setRange(0, 0)
        self._progress_text.setText(tr("indeterminate_progress"))
        self._status.setText(tr("preparing_file"))
        self._controller.prepare(selected)

    def refresh(self) -> None:
        """Poll lifecycle status through the coalescing shared coordinator."""
        self._controller.refresh_status()

    def refresh_data(self) -> None:
        """Force a fresh status and persisted-result read for the selected session."""
        self._results_requested = None
        self._status.setText(tr("refreshing_data"))
        self.refresh()
        snapshot = self._last_snapshot
        if snapshot is not None and snapshot.persistence_confirmed and snapshot.session_id:
            self._request_results(snapshot.session_id)

    def _choose_file(self) -> None:
        """Open a platform file picker; actual validation stays off the GUI thread."""
        path, _filter = QFileDialog.getOpenFileName(
            self,
            "Выберите файл PCAP или PCAPNG",
            "",
            "Файлы захвата (*.pcap *.pcapng);;Все файлы (*)",
        )
        if path:
            self.set_path(path)

    def _start(self) -> None:
        """Submit import without blocking on hashing, parsing or pipeline work."""
        if self._selected_path is None:
            self._status.setText(tr("choose_file_first"))
            return
        self._status.setText(tr("starting_import"))
        self._controller.start(self._selected_path)

    def _stop(self) -> None:
        """Submit bounded stop; repeated stop remains an explicit outcome."""
        self._status.setText(tr("stopping_import"))
        self._controller.stop()

    def _request_section(self, section_id: str) -> None:
        """Route through the existing Shell when hosted there, while emitting a testable signal."""
        self.section_requested.emit(section_id)
        window = self.window()
        select_section = getattr(window, "select_section", None)
        if callable(select_section):
            select_section(section_id)

    def _status_changed(self, resource: str, value: object) -> None:
        """Render only the latest immutable status projection."""
        if resource != "pcap-status":
            return
        state = cast(PageState[object], value)
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("updating_import_state"))
            return
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.value is not None and isinstance(state.value, CaptureOutcome):
            outcome = cast(CaptureOutcome[PcapImportSnapshot], state.value)
            if outcome.ok and outcome.value is not None:
                self._render(outcome.value)
            else:
                self._status.setText(outcome.error_message)

    def _operation_finished(self, operation: str, value: object) -> None:
        """Apply typed preparation/start/stop/results outcomes on the GUI thread."""
        if operation == "pcap-prepare":
            prepare_outcome = cast(CaptureOutcome[PcapPreparation], value)
            if not prepare_outcome.ok or prepare_outcome.value is None:
                self._format.setText(f"{tr('format')}: {tr('unavailable')}")
                self._status.setText(prepare_outcome.error_message)
                return
            preparation = prepare_outcome.value
            self._format.setText(
                f"{tr('format')}: {display_enum(preparation.format)}; "
                f"размер: {preparation.file_bytes} байт"
            )
            self._sha256.setText(f"SHA-256: {preparation.file_sha256}")
            self._status.setText(tr("file_prepared"))
            return
        if operation == "pcap-start":
            start_outcome = cast(CaptureOutcome[SessionStartResult], value)
            if not start_outcome.ok or start_outcome.value is None:
                self._status.setText(start_outcome.error_message)
            elif start_outcome.value.ok:
                self._status.setText(tr("import_running"))
            else:
                self._status.setText(start_outcome.value.reason or tr("import_rejected"))
            self.refresh()
            return
        if operation == "pcap-stop":
            stop_outcome = cast(CaptureOutcome[ShutdownReport], value)
            self._status.setText(
                stop_outcome.error_message
                if not stop_outcome.ok or stop_outcome.value is None
                else stop_outcome.value.detail or stop_outcome.value.status.value
            )
            self.refresh()
            return
        if operation == "pcap-results":
            results_outcome = cast(CaptureOutcome[PcapResultsSummary], value)
            if not results_outcome.ok or results_outcome.value is None:
                self._labels["error"].setText(results_outcome.error_message)
                return
            summary = results_outcome.value
            self._labels["flows"].setText(str(summary.flows_count))
            self._labels["protocols"].setText(str(summary.protocols_count))
            self._labels["events"].setText(str(summary.events_count))
            self._status.setText(tr("data_refreshed"))
            self.data_updated.emit()

    def _render(self, snapshot: PcapImportSnapshot) -> None:
        """Render lifecycle, confirmed packet count and persistence availability."""
        self._last_snapshot = snapshot
        self._labels["state"].setText(display_enum(snapshot.state))
        self._labels["session"].setText(snapshot.session_id or tr("unavailable"))
        self._labels["packets"].setText(
            tr("unavailable")
            if snapshot.packets_processed is None
            else str(snapshot.packets_processed)
        )
        self._labels["persistence"].setText(
            tr("confirmed") if snapshot.persistence_confirmed else tr("not_confirmed")
        )
        self._labels["error"].setText(snapshot.error_message or tr("none"))
        if snapshot.preparation is not None:
            self._format.setText(
                f"{tr('format')}: {display_enum(snapshot.preparation.format)}; "
                f"размер: {snapshot.preparation.file_bytes} байт"
            )
            self._sha256.setText(f"SHA-256: {snapshot.preparation.file_sha256}")
        self._render_progress(snapshot)
        self._status.setText(display_enum(snapshot.state))
        if (
            snapshot.persistence_confirmed
            and snapshot.session_id is not None
            and self._results_requested != snapshot.session_id
        ):
            self._request_results(snapshot.session_id)

    def _render_progress(self, snapshot: PcapImportSnapshot) -> None:
        """Draw the bar only from data the lifecycle actually proved.

        An empty 0-of-1 scale reads as "0 %" and a busy scale reads as "still
        running", so an import whose fraction of the file was never measured
        shows counters as text instead of a scale nobody computed.
        """
        percent = snapshot.progress_percent
        if snapshot.progress_kind is PcapProgressKind.PERCENT and percent is not None:
            self._progress.setVisible(True)
            self._progress.setRange(0, 100)
            self._progress.setValue(percent)
            self._progress_text.setText(tr("import_progress_complete"))
            return
        frames = snapshot.packets_processed
        preparation = snapshot.preparation
        if snapshot.state in (PcapImportState.PREPARING, PcapImportState.RUNNING):
            self._progress.setVisible(True)
            self._progress.setRange(0, 0)
            if frames is None or preparation is None:
                self._progress_text.setText(tr("indeterminate_progress"))
            else:
                self._progress_text.setText(
                    tr(
                        "import_progress_running",
                        frames=frames,
                        file_bytes=preparation.file_bytes,
                    )
                )
            return
        self._progress.setVisible(False)
        if frames is None:
            self._progress_text.setText(tr("import_progress_not_started"))
        else:
            self._progress_text.setText(tr("import_progress_stopped", frames=frames))

    def _request_results(self, session_id: str) -> None:
        """Submit one bounded readback for a confirmed persisted session."""
        self._results_requested = session_id
        self._controller.query_results(session_id)
