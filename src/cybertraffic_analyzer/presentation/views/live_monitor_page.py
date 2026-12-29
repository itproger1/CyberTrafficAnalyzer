"""Truthful, bounded Live Monitor page for the M13 Shell."""

from __future__ import annotations

from typing import cast

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QGridLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.network_dto import LiveMonitorSnapshot
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.ui_primitives import PageHeader, Panel
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import (
    InterfaceRow,
    LiveInterfaceCapabilities,
    LiveMonitorController,
)
from cybertraffic_analyzer.presentation.formatting import humanize_capture_error
from cybertraffic_analyzer.presentation.i18n import display_enum, tr


class LiveMonitorPage(QWidget):
    """Display only immutable projections and invoke lifecycle asynchronously."""

    REFRESH_INTERVAL_MS = 500

    def __init__(self, controller: LiveMonitorController, parent: QWidget | None = None) -> None:
        """Build controls and bind them to one injected controller."""
        super().__init__(parent)
        self._controller = controller
        self._previous_snapshot: LiveMonitorSnapshot | None = None
        self._interfaces_loaded = False
        self._diagnostic: str | None = None
        self._labels: dict[str, QLabel] = {}

        title = PageHeader(
            "Мониторинг трафика",
            "Контролируйте фактический захват, счётчики обработки и доступность интерфейса.",
            self,
        )
        self._status = QLabel(tr("capture_loading"), self)
        self._status.setObjectName("MutedText")
        self._interface = QComboBox(self)
        self._capabilities = QLabel(f"Возможности: {tr('unavailable')}", self)
        self._capabilities.setWordWrap(True)
        start = QPushButton(tr("start_capture"), self)
        stop = QPushButton(tr("stop_capture"), self)
        start.clicked.connect(self._start)
        stop.clicked.connect(self._stop)

        controls = QGridLayout()
        controls.addWidget(QLabel(tr("interface"), self), 0, 0)
        controls.addWidget(self._interface, 0, 1)
        controls.addWidget(start, 0, 2)
        controls.addWidget(stop, 0, 3)
        controls.addWidget(self._capabilities, 1, 0, 1, 4)

        metrics = QGridLayout()
        for row, key, label in (
            (0, "capture_state", tr("capture_status")),
            (0, "session_id", tr("session_id")),
            (1, "frames_received", "Получено кадров"),
            (1, "frames_decoded", "Декодировано кадров"),
            (2, "frames_dropped", "Потеряно кадров"),
            (2, "bytes_received", tr("bytes")),
            (3, "flows", tr("opened_closed_flows")),
            (3, "events", tr("events")),
            (4, "queues", tr("queue_depth")),
            (4, "writer_health", tr("writer_state")),
            (5, "throughput", tr("throughput")),
            (5, "last_error", tr("last_error")),
        ):
            left_column = key in {
                "capture_state",
                "frames_received",
                "frames_dropped",
                "flows",
                "queues",
                "throughput",
            }
            metrics.addWidget(QLabel(label, self), row, 0 if left_column else 2)
            value = QLabel(tr("unavailable"), self)
            value.setTextInteractionFlags(value.textInteractionFlags())
            value.setWordWrap(True)
            self._labels[key] = value
            metrics.addWidget(value, row, 1 if left_column else 3)

        layout = QVBoxLayout(self)
        layout.addWidget(title)
        status_panel = Panel("Состояние и управление захватом", self)
        status_panel.content_layout.addWidget(self._status)
        status_panel.content_layout.addLayout(controls)
        layout.addWidget(status_panel)
        metrics_panel = Panel("Операционные показатели", self)
        metrics_panel.content_layout.addLayout(metrics)
        layout.addWidget(metrics_panel)
        layout.addStretch(1)

        self._interface.currentIndexChanged.connect(self._interface_changed)
        self._controller.refresh_coordinator.state_changed.connect(self._snapshot_state_changed)
        self._controller.operation_finished.connect(self._operation_finished)

        self._timer = QTimer(self)
        self._timer.setInterval(self.REFRESH_INTERVAL_MS)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()
        self.refresh()

    def refresh(self) -> None:
        """Coalesce interface and snapshot refreshes without blocking the GUI."""
        if not self._interfaces_loaded:
            self._interfaces_loaded = True
            self._controller.query_interfaces()
        self._controller.refresh()

    def _interface_changed(self, index: int) -> None:
        """Request capabilities for the selected interface off the GUI thread."""
        if index < 0:
            return
        interface_id = self._interface.itemData(index)
        if isinstance(interface_id, str):
            self._controller.query_capabilities(interface_id)

    def _set_status(self, text: str) -> None:
        """Показывает служебный статус, не перекрывая активную диагностику.

        Плановое обновление каждые ``REFRESH_INTERVAL_MS`` перерисовывает экран,
        поэтому обычное «Статус обновлён» не имеет права затирать причину отказа,
        которую пользователь ещё не видел.
        """
        if self._diagnostic is None:
            self._status.setText(text)

    def _set_diagnostic(self, text: str) -> None:
        """Показывает диагностику и держит её до следующего действия пользователя."""
        self._diagnostic = text
        self._status.setText(text)

    def _clear_diagnostic(self) -> None:
        """Снимает активную диагностику после действия пользователя."""
        self._diagnostic = None

    def _start(self) -> None:
        """Submit start without executing source or pipeline work on Qt."""
        self._clear_diagnostic()
        interface_id = self._interface.currentData()
        if not isinstance(interface_id, str) or not interface_id:
            self._set_diagnostic(tr("interface_not_selected"))
            return
        self._set_status(tr("capture_starting"))
        self._controller.start_capture(interface_id)

    def _stop(self) -> None:
        """Submit bounded stop without waiting in the GUI callback."""
        self._clear_diagnostic()
        self._set_status(tr("capture_stopping"))
        self._controller.stop_capture()

    def _snapshot_state_changed(self, resource: str, state: object) -> None:
        """Render the latest coordinator state on the GUI thread."""
        if resource != "live-monitor":
            return
        page_state = cast(PageState[object], state)
        if page_state.status in (PageStatus.LOADING,):
            self._set_status(tr("refresh_state"))
            return
        if page_state.status is PageStatus.ERROR:
            self._set_diagnostic(page_state.error_message)
            return
        if page_state.value is not None and isinstance(page_state.value, LiveMonitorSnapshot):
            self._render(page_state.value)
        if page_state.status is PageStatus.STALE:
            self._set_status(page_state.error_message or "Показано последнее состояние")

    def _operation_finished(self, operation: str, result: object) -> None:
        """Show lifecycle/capability outcomes emitted from executor workers."""
        if operation == "interfaces":
            if isinstance(result, Exception):
                self._set_diagnostic(tr("interfaces_unavailable", detail=result))
                return
            self._interface.clear()
            interfaces = cast(tuple[InterfaceRow, ...], result)
            for interface in interfaces:
                self._interface.addItem(f"{interface.name} — {interface.description}", interface.id)
            self._set_status(tr("no_interfaces") if not interfaces else tr("interface_ready"))
            return
        if operation == "capabilities":
            if isinstance(result, Exception):
                self._capabilities.setText(tr("capabilities_unavailable", detail=result))
            elif isinstance(result, LiveInterfaceCapabilities):
                capabilities = result
                self._capabilities.setText(
                    f"{tr('capabilities')}: "
                    f"тип={display_enum(capabilities.kind)}, "
                    f"потери драйвера={'да' if capabilities.reports_driver_drops else 'нет'}, "
                    f"темп={'да' if capabilities.supports_pacing else 'нет'}"
                )
            return
        if operation == "start":
            if isinstance(result, Exception):
                self._set_diagnostic(humanize_capture_error(result))
            else:
                outcome = cast(SessionStartResult, result)
                if outcome.ok:
                    self._set_status(tr("capture_started"))
                else:
                    self._set_diagnostic(
                        humanize_capture_error(outcome.reason or tr("capture_start_rejected"))
                    )
            return
        if operation == "stop":
            if isinstance(result, Exception):
                self._set_diagnostic(tr("capture_stop_failed", detail=result))
            else:
                stop_outcome = cast(ShutdownReport, result)
                if stop_outcome.detail:
                    self._set_diagnostic(stop_outcome.detail)
                else:
                    self._set_status(display_enum(stop_outcome.status))

    def _render(self, snapshot: LiveMonitorSnapshot) -> None:
        """Render immutable counters and truthful unavailable values."""
        counters = snapshot.counters
        previous = self._previous_snapshot
        throughput = self._controller.calculate_throughput(previous, snapshot)
        self._previous_snapshot = snapshot
        state = (
            display_enum(snapshot.session_state)
            if snapshot.session_state is not None
            else tr("unavailable")
        )
        self._labels["capture_state"].setText(state)
        self._labels["session_id"].setText(snapshot.session_id or tr("unavailable"))
        self._labels["frames_received"].setText(self._value(counters.frames_received))
        self._labels["frames_decoded"].setText(self._value(counters.frames_decoded))
        self._labels["frames_dropped"].setText(self._value(counters.frames_dropped))
        self._labels["bytes_received"].setText(self._value(counters.bytes_received))
        self._labels["flows"].setText(
            f"{self._value(counters.flows_open)} / {self._value(counters.flows_closed)}"
        )
        self._labels["events"].setText(self._value(counters.events_written))
        self._labels["queues"].setText(
            f"{self._value(counters.q1_depth)} / {self._value(counters.q2_depth)}"
        )
        self._labels["writer_health"].setText(
            display_enum(snapshot.health)
            if snapshot.writer_degraded is not None
            else tr("unavailable")
        )
        if throughput.frames_per_second is None:
            throughput_text = tr("unavailable")
        else:
            throughput_text = f"{throughput.frames_per_second:.2f} {tr('frames_per_second')}"
            if throughput.stalled:
                throughput_text += f" ({tr('stopped').lower()})"
        self._labels["throughput"].setText(throughput_text)
        self._labels["last_error"].setText(snapshot.last_error or tr("none"))
        self._set_status(tr("stale_snapshot") if snapshot.stale else tr("updated_status"))

    @staticmethod
    def _value(value: int | None) -> str:
        """Format an unavailable counter explicitly."""
        return tr("unavailable") if value is None else str(value)
