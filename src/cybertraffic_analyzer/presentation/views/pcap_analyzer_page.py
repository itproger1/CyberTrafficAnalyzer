"""PCAP/PCAPNG Analyzer page with truthful bounded import lifecycle."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapImportSnapshot,
    PcapImportState,
    PcapPreparation,
    PcapProgressKind,
)
from cybertraffic_analyzer.application.dto.investigation_dto import (
    AttackInvestigationQuery,
    AttackInvestigationReport,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.ui_primitives import (
    PageHeader,
    Panel,
    StatusBadge,
)
from cybertraffic_analyzer.presentation.controllers.capture_controller import (
    CaptureController,
    CaptureOutcome,
    PcapResultsSummary,
)
from cybertraffic_analyzer.presentation.formatting import (
    format_bytes,
    format_count,
    format_timestamp_utc_us,
    parse_ioc_input,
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
        self._investigation_requested: str | None = None
        self._persisted_event_rule_ids: tuple[str, ...] = ()
        self._persisted_events_count = 0
        self._last_snapshot: PcapImportSnapshot | None = None
        self._labels: dict[str, QLabel] = {}
        self._investigation_labels: dict[str, QLabel] = {}
        self._fact_values: dict[str, QLabel] = {}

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
        self._error_banner = QLabel(self)
        self._error_banner.setObjectName("WarningBanner")
        self._error_banner.setWordWrap(True)
        self._error_banner.setVisible(False)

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
        controls.addWidget(self._progress_text, 1, 0, 1, 3)
        controls.addWidget(self._progress, 2, 0, 1, 3)

        metrics = QGridLayout()
        for row, key, label in (
            (0, "state", tr("state")),
            (0, "session", tr("session_id")),
            (1, "packets", tr("processed_packets")),
            (1, "persistence", tr("persistence")),
            (2, "flows", tr("flow_result")),
            (2, "protocols", tr("protocol_result")),
            (3, "events", tr("events")),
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
            button.setProperty("buttonRole", "secondary")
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
        source_panel.content_layout.addWidget(self._error_banner)
        results_panel = Panel(tr("persisted_analysis"), self)
        results_panel.content_layout.addLayout(metrics)
        results_panel.setVisible(False)
        routes_panel = Panel(tr("continue_investigation"), self)
        routes_panel.content_layout.addLayout(routes)

        file_summary = QFrame(self)
        file_summary.setProperty("cardKind", "analysis-summary")
        file_summary_layout = QVBoxLayout(file_summary)
        file_summary_layout.setContentsMargins(16, 12, 16, 12)
        self._file_summary = QLabel(
            "Файл не выбран — выберите PCAP, чтобы начать анализ.", file_summary
        )
        self._file_summary.setObjectName("AnalysisSummary")
        self._file_summary.setWordWrap(True)
        file_summary_layout.addWidget(self._file_summary)
        self._metadata_toggle = QToolButton(file_summary)
        self._metadata_toggle.setText("Показать метаданные файла и сессии")
        self._metadata_toggle.setCheckable(True)
        self._metadata_toggle.setProperty("buttonRole", "secondary")
        self._metadata_toggle.clicked.connect(self._toggle_metadata)
        file_summary_layout.addWidget(self._metadata_toggle)
        self._metadata_body = QFrame(file_summary)
        self._metadata_body.setProperty("cardKind", "analysis-details")
        metadata_layout = QGridLayout(self._metadata_body)
        metadata_layout.addWidget(QLabel("Файл", self._metadata_body), 0, 0)
        metadata_layout.addWidget(self._path, 0, 1)
        metadata_layout.addWidget(QLabel("Формат", self._metadata_body), 1, 0)
        metadata_layout.addWidget(self._format, 1, 1)
        metadata_layout.addWidget(QLabel("Сессия", self._metadata_body), 2, 0)
        self._metadata_session = QLabel("ID сессии: —", self._metadata_body)
        self._metadata_session.setObjectName("MonoValue")
        metadata_layout.addWidget(self._metadata_session, 2, 1)
        metadata_layout.addWidget(QLabel("Контрольная сумма", self._metadata_body), 3, 0)
        metadata_layout.addWidget(self._sha256, 3, 1)
        self._metadata_body.setVisible(False)
        file_summary_layout.addWidget(self._metadata_body)

        self._target_ip = QLineEdit("93.152.209.36", self)
        self._target_ip.setMinimumWidth(150)
        self._target_port = QLineEdit("443", self)
        self._target_port.setMaximumWidth(76)
        self._internal_network = QLineEdit("10.11.10.0/24", self)
        self._internal_network.setMinimumWidth(132)
        investigation_form = QHBoxLayout()
        investigation_form.setSpacing(8)
        investigation_form.addWidget(QLabel("Внешний IP / индикатор", self))
        investigation_form.addWidget(self._target_ip)
        investigation_form.addWidget(QLabel("Порт", self))
        investigation_form.addWidget(self._target_port)
        investigation_form.addWidget(QLabel("Внутренняя сеть", self))
        investigation_form.addWidget(self._internal_network)
        investigation_form.addStretch(1)
        investigate_button = QPushButton("Проверить индикатор", self)
        investigate_button.setProperty("buttonRole", "primary")
        investigate_button.clicked.connect(self._start_investigation)
        investigation_form.addWidget(investigate_button)

        incident_card = QFrame(self)
        incident_card.setProperty("cardKind", "incident-summary")
        self._incident_card = incident_card
        incident_layout = QVBoxLayout(incident_card)
        incident_layout.setContentsMargins(16, 14, 16, 14)
        incident_header = QHBoxLayout()
        self._verdict = StatusBadge("Вердикт", "ОЖИДАНИЕ", "unknown", incident_card)
        incident_header.addWidget(self._verdict)
        incident_header.addStretch(1)
        incident_layout.addLayout(incident_header)
        self._incident_summary = QLabel(
            "Импортируйте PCAP, чтобы проверить индикатор.", incident_card
        )
        self._incident_summary.setObjectName("IncidentSummary")
        self._incident_summary.setWordWrap(True)
        incident_layout.addWidget(self._incident_summary)
        self._incident_time = QLabel("Начало активности: —", incident_card)
        self._incident_time.setObjectName("IncidentTime")
        incident_layout.addWidget(self._incident_time)

        node_panel = Panel("Скомпрометированный узел", self)
        node_grid = QGridLayout()
        node_grid.setSpacing(10)

        def add_fact(key: str, title: str, row: int, column: int, span: int = 1) -> None:
            card = QFrame(node_panel)
            card.setProperty("cardKind", "investigation-fact")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(12, 10, 8, 10)
            card_layout.setSpacing(4)
            heading = QLabel(title, card)
            heading.setObjectName("InvestigationFactLabel")
            card_layout.addWidget(heading)
            value_row = QHBoxLayout()
            value = QLabel("—", card)
            value.setObjectName("InvestigationFactValue")
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setToolTip("Нажмите кнопку справа, чтобы скопировать значение")
            copy_button = QToolButton(card)
            copy_button.setObjectName("CopyFactButton")
            copy_button.setText("⧉")
            copy_button.setToolTip("Скопировать")
            copy_button.clicked.connect(
                lambda _checked=False, target=value: self._copy_fact_value(target)
            )
            value_row.addWidget(value, 1)
            value_row.addWidget(copy_button)
            card_layout.addLayout(value_row)
            node_grid.addWidget(card, row, column, 1, span)
            self._fact_values[key] = value

        add_fact("infected_ip", "Заражённый IP", 0, 0)
        add_fact("hostname", "Имя компьютера", 0, 1)
        add_fact("username", "Учётная запись", 0, 2)
        add_fact("mac", "MAC-адрес", 0, 3)
        add_fact("exe_sha256", "SHA-256 загруженного EXE", 1, 0, 4)
        node_panel.content_layout.addLayout(node_grid)

        details_panel = Panel("Технические детали", self)
        self._details_toggle = QToolButton(details_panel)
        self._details_toggle.setText("Показать сетевую активность и детали разбора (0)")
        self._details_toggle.setCheckable(True)
        self._details_toggle.setProperty("buttonRole", "secondary")
        self._details_toggle.clicked.connect(self._toggle_details)
        details_panel.content_layout.addWidget(self._details_toggle)
        self._details_body = QFrame(details_panel)
        self._details_body.setProperty("cardKind", "investigation-details")
        details_layout = QVBoxLayout(self._details_body)
        details_layout.setContentsMargins(12, 10, 12, 10)
        self._details_rules = QLabel("Правила: —", self._details_body)
        self._details_rules.setWordWrap(True)
        self._details_stats = QLabel("Статистика сессии: —", self._details_body)
        self._details_stats.setWordWrap(True)
        self._details_domains = QLabel("Связанные домены: —", self._details_body)
        self._details_domains.setWordWrap(True)
        details_layout.addWidget(self._details_rules)
        details_layout.addWidget(self._details_stats)
        details_layout.addWidget(self._details_domains)
        self._details_body.setVisible(False)
        details_panel.content_layout.addWidget(self._details_body)

        investigation_panel = Panel("Расследование атаки", self)
        subtitle = QLabel(
            "Проверка индикатора по исходному PCAP запускается автоматически после импорта.",
            self,
        )
        subtitle.setObjectName("PageSubtitle")
        investigation_panel.content_layout.addWidget(subtitle)
        investigation_panel.content_layout.addLayout(investigation_form)
        investigation_panel.content_layout.addWidget(incident_card)
        investigation_panel.content_layout.addWidget(node_panel)
        investigation_panel.content_layout.addWidget(details_panel)
        self._investigation_labels = {
            "ioc": self._incident_summary,
            "first_packet": self._incident_time,
            "infected_ip": self._fact_values["infected_ip"],
            "mac": self._fact_values["mac"],
            "hostname": self._fact_values["hostname"],
            "user": self._fact_values["username"],
            "exe_sha256": self._fact_values["exe_sha256"],
            "security": self._details_rules,
            "parser": self._details_stats,
        }
        self._set_investigation_empty()
        layout.addWidget(file_summary)
        layout.addWidget(investigation_panel)
        layout.addWidget(source_panel)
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
        self._investigation_requested = None
        self._persisted_event_rule_ids = ()
        self._persisted_events_count = 0
        self._last_snapshot = None
        for key in ("flows", "protocols", "events"):
            self._labels[key].setText(tr("unavailable"))
        self._path.setText(f"{tr('file')}: {selected}")
        self._format.setText(f"{tr('format')}: подготовка…")
        self._progress.setVisible(True)
        self._progress.setRange(0, 0)
        self._progress_text.setText(tr("indeterminate_progress"))
        self._status.setText(tr("preparing_file"))
        self._set_investigation_empty()
        self._file_summary.setText(f"Файл выбран: {selected.name} — подготовка анализа…")
        self._metadata_body.setVisible(False)
        self._metadata_toggle.setChecked(False)
        self._metadata_toggle.setText("Показать метаданные файла и сессии")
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
                self._error_banner.setText(results_outcome.error_message)
                self._error_banner.setVisible(True)
                return
            summary = results_outcome.value
            self._labels["flows"].setText(str(summary.flows_count))
            self._labels["protocols"].setText(str(summary.protocols_count))
            self._labels["events"].setText(str(summary.events_count))
            self._persisted_events_count = summary.events_count
            self._persisted_event_rule_ids = summary.event_rule_ids
            self._update_file_summary()
            self._status.setText(tr("data_refreshed"))
            self.data_updated.emit()
            if self._investigation_requested != str(self._selected_path):
                self._start_investigation(auto=True)
            return
        if operation == "pcap-investigation":
            investigation_outcome = cast(CaptureOutcome[AttackInvestigationReport], value)
            if not investigation_outcome.ok or investigation_outcome.value is None:
                self._details_stats.setText(
                    f"Статистика сессии: {investigation_outcome.error_message}"
                )
                return
            self._render_investigation(investigation_outcome.value)

    def _render(self, snapshot: PcapImportSnapshot) -> None:
        """Render lifecycle, confirmed packet count and persistence availability."""
        self._last_snapshot = snapshot
        self._labels["state"].setText(display_enum(snapshot.state))
        self._labels["session"].setText(snapshot.session_id or tr("unavailable"))
        self._metadata_session.setText(f"ID сессии: {snapshot.session_id or '—'}")
        self._labels["packets"].setText(
            tr("unavailable")
            if snapshot.packets_processed is None
            else str(snapshot.packets_processed)
        )
        self._labels["persistence"].setText(
            tr("confirmed") if snapshot.persistence_confirmed else tr("not_confirmed")
        )
        self._error_banner.setText(snapshot.error_message or "")
        self._error_banner.setVisible(bool(snapshot.error_message))
        self._update_file_summary()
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

    def _update_file_summary(self) -> None:
        """Keep the compact file banner focused on the confirmed user result."""
        snapshot = self._last_snapshot
        preparation = snapshot.preparation if snapshot is not None else None
        if preparation is None:
            return
        filename = Path(preparation.path).name
        if snapshot is not None and snapshot.persistence_confirmed:
            self._file_summary.setText(
                f"Файл проанализирован: {filename} ({format_bytes(preparation.file_bytes)}) "
                f"• Найдено событий: {format_count(self._persisted_events_count)}"
            )
        else:
            self._file_summary.setText(
                f"Файл выбран: {filename} ({format_bytes(preparation.file_bytes)}) "
                "• ожидается запуск анализа"
            )

    def _toggle_metadata(self, expanded: bool) -> None:
        """Reveal technical provenance only when the user asks for it."""
        self._metadata_body.setVisible(expanded)
        self._metadata_toggle.setText(
            "Скрыть метаданные файла и сессии" if expanded else "Показать метаданные файла и сессии"
        )

    def _start_investigation(self, *, auto: bool = False) -> None:
        """Submit the guided read-only investigation for the selected file."""
        if self._selected_path is None:
            if not auto:
                self._details_stats.setText(f"Статистика сессии: {tr('choose_file_first')}")
            return
        try:
            port_text = self._target_port.text().strip()
            default_port = int(port_text) if port_text else None
            target_ip, target_port = parse_ioc_input(self._target_ip.text(), default_port)
            query = AttackInvestigationQuery(
                target_ip=target_ip,
                target_port=target_port,
                internal_network=self._internal_network.text().strip(),
            )
            self._target_ip.setText(target_ip)
            self._target_port.setText(str(target_port) if target_port is not None else "")
        except (TypeError, ValueError) as error:
            self._details_stats.setText(f"Статистика сессии: {error}")
            return
        self._investigation_requested = str(self._selected_path)
        self._verdict.set_status("ПРОВЕРКА…", "info")
        self._incident_summary.setText("Читаю исходный PCAP и сопоставляю сетевые признаки…")
        self._details_stats.setText("Статистика сессии: выполняется разбор…")
        self._controller.investigate(self._selected_path, query)

    def _render_investigation(self, report: AttackInvestigationReport) -> None:
        """Render a concise incident card and keep protocol noise behind details."""
        if report.target_flow_found:
            self._verdict.set_status("ОБНАРУЖЕНА ПОДОЗРИТЕЛЬНАЯ АКТИВНОСТЬ", "critical")
            self._incident_card.setProperty("statusKind", "critical")
            self._refresh_card_style()
            self._incident_summary.setText(
                f"Зафиксировано {format_count(report.target_packet_count)} пакетов обмена "
                f"с вредоносным сервером {self._target_label(report)}."
            )
        else:
            self._verdict.set_status("УГРОЗ НЕ ОБНАРУЖЕНО", "ok")
            self._incident_card.setProperty("statusKind", "ok")
            self._refresh_card_style()
            self._incident_summary.setText(
                f"Совпадений с индикатором {self._target_label(report)} не найдено."
            )
        self._incident_time.setText(
            f"Начало активности: {format_timestamp_utc_us(report.first_packet_us)}"
        )
        hostname = report.hostname or next(iter(report.hostnames), None)
        username = report.username or next(iter(report.user_accounts), None)
        self._fact_values["infected_ip"].setText(report.infected_ip or "—")
        self._fact_values["hostname"].setText(hostname or "—")
        self._fact_values["username"].setText(username or "—")
        self._fact_values["mac"].setText(report.infected_macs[0] if report.infected_macs else "—")
        self._fact_values["exe_sha256"].setText(report.exe_sha256 or "—")

        rules = ", ".join(self._persisted_event_rule_ids)
        if rules:
            self._details_rules.setText(f"Правила безопасности: {rules}")
        else:
            self._details_rules.setText(
                "Правила безопасности: событий в сессии — "
                f"{format_count(self._persisted_events_count)}"
            )
        self._details_stats.setText(
            f"Статистика сессии: пакетов в PCAP — {format_count(report.packets_scanned)}; "
            f"пакетов индикатора — {format_count(report.target_packet_count)}; "
            f"статус разбора — {report.parser_status}."
        )
        domains = report.related_domains
        self._details_toggle.setText(
            f"Показать сетевую активность и детали разбора ({format_count(len(domains))})"
        )
        self._details_domains.setText(
            "Связанные домены: " + (", ".join(domains) if domains else "нет данных")
        )

    def _set_investigation_empty(self) -> None:
        """Reset the investigation card when a new source file is selected."""
        self._verdict.set_status("ОЖИДАНИЕ", "unknown")
        self._incident_card.setProperty("statusKind", "unknown")
        self._refresh_card_style()
        self._incident_summary.setText("Импортируйте PCAP, чтобы проверить индикатор.")
        self._incident_time.setText("Начало активности: —")
        for value in self._fact_values.values():
            value.setText("—")
        self._details_rules.setText("Правила безопасности: —")
        self._details_stats.setText("Статистика сессии: —")
        self._details_domains.setText("Связанные домены: —")
        self._details_toggle.setText("Показать сетевую активность и детали разбора (0)")
        self._details_toggle.setChecked(False)
        self._details_body.setVisible(False)

    def _toggle_details(self, expanded: bool) -> None:
        """Expand or collapse technical evidence on demand."""
        self._details_body.setVisible(expanded)
        self._details_toggle.setText(
            ("Скрыть" if expanded else "Показать")
            + self._details_toggle.text().removeprefix("Скрыть").removeprefix("Показать")
        )

    def _refresh_card_style(self) -> None:
        """Reapply the theme after changing the semantic incident state."""
        style = self._incident_card.style()
        style.unpolish(self._incident_card)
        style.polish(self._incident_card)

    @staticmethod
    def _copy_fact_value(value: QLabel) -> None:
        """Copy a visible incident fact without exposing hidden technical data."""
        text = value.text()
        if text and text != "—":
            QApplication.clipboard().setText(text)

    @staticmethod
    def _target_label(report: AttackInvestigationReport) -> str:
        """Format an IOC with an optional port without exposing a sentinel value."""
        return (
            f"{report.target_ip}:{report.target_port}"
            if report.target_port is not None
            else report.target_ip
        )
