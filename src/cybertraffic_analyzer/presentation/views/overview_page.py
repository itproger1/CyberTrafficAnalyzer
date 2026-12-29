"""Overview page backed by DashboardSnapshot and optional live projection."""

from __future__ import annotations

from typing import cast

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    EventRecord,
    LiveMonitorSnapshot,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.paged_table_model import PagedTableModel
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.components.refresh_coordinator import RefreshCoordinator
from cybertraffic_analyzer.presentation.components.result_card import ResultCard
from cybertraffic_analyzer.presentation.components.ui_primitives import (
    EmptyState,
    PageHeader,
    Panel,
    ProtocolDonutChart,
    SectionHeading,
    StatusBadge,
)
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import (
    LiveMonitorController,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    DashboardView,
    NetworkController,
    NetworkOutcome,
)
from cybertraffic_analyzer.presentation.formatting import format_count, format_timestamp_us
from cybertraffic_analyzer.presentation.i18n import display_enum, tr
from cybertraffic_analyzer.presentation.styles.theme import SPACING


class OverviewPage(QWidget):
    """Display a dense operational dashboard without manufacturing metrics."""

    section_requested = Signal(str)
    operational_status_changed = Signal(str, str, str, str)

    def __init__(
        self,
        network_controller: NetworkController,
        live_monitor_controller: LiveMonitorController | None,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over existing controllers and one shared executor."""
        super().__init__(parent)
        self._network = network_controller
        self._live = live_monitor_controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._labels: dict[str, QLabel] = {}
        self._cards: dict[str, ResultCard] = {}
        self._protocol_chart = ProtocolDonutChart(self)
        self._protocol_chart.setVisible(False)
        self._protocol_legend = QVBoxLayout()
        self._protocol_legend.setContentsMargins(0, 0, 0, 0)
        self._protocol_legend.setSpacing(int(SPACING["sm"]))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(int(SPACING["lg"]))
        layout.addWidget(
            PageHeader(
                "Операционный обзор",
                "Единая сводка захвата, сетевого трафика и событий безопасности.",
                self,
            )
        )

        status_row = QHBoxLayout()
        status_row.setSpacing(int(SPACING["sm"]))
        self._status = QLabel("Загрузка сводки…", self)
        self._status.setObjectName("StatusText")
        self._status.setWordWrap(True)
        legacy_health = QLabel(tr("no_live_projection"), self)
        legacy_health.setVisible(False)
        self._labels["health"] = legacy_health
        status_row.addWidget(self._status, 1)
        self._capture_badge = StatusBadge("ЗАХВАТ", "НЕДОСТУПЕН", "unknown", self)
        self._pipeline_badge = StatusBadge("ОБРАБОТКА", "НЕДОСТУПНА", "unknown", self)
        self._capture_badge.setVisible(False)
        self._pipeline_badge.setVisible(False)
        status_row.addWidget(self._capture_badge)
        status_row.addWidget(self._pipeline_badge)
        layout.addLayout(status_row)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(int(SPACING["md"]))
        for key, title in (
            ("sessions", "Всего сессий"),
            ("active", "Активные сессии"),
            ("flows", "Сетевые потоки"),
            ("events", "События безопасности"),
            ("incidents", "Инциденты"),
        ):
            card = ResultCard(title, self)
            card.set_value("—")
            self._cards[key] = card
            self._labels[key] = card.value_label
            kpi_row.addWidget(card, 1)
        layout.addLayout(kpi_row)

        analytics_grid = QGridLayout()
        analytics_grid.setHorizontalSpacing(int(SPACING["md"]))
        analytics_grid.setVerticalSpacing(int(SPACING["md"]))
        protocol_panel = Panel(parent=self)
        protocol_panel.content_layout.addWidget(
            SectionHeading("Распределение протоколов", protocol_panel)
        )
        protocol_visual = QHBoxLayout()
        protocol_visual.setContentsMargins(0, 0, 0, 0)
        protocol_visual.addWidget(self._protocol_chart)
        protocol_visual.addLayout(self._protocol_legend, 1)
        protocol_panel.content_layout.addLayout(protocol_visual)
        self._protocol_empty = EmptyState(
            "Нет данных о протоколах",
            "После успешного сохранения захвата здесь появятся фактические объёмы трафика.",
            protocol_panel,
        )
        protocol_panel.content_layout.addWidget(self._protocol_empty)
        activity_panel = Panel(parent=self)
        activity_panel.content_layout.addWidget(
            SectionHeading("Сетевая активность", activity_panel)
        )
        activity_panel.content_layout.addWidget(
            EmptyState(
                "Временной ряд пока недоступен",
                "Источник сводки не предоставляет временные точки. Откройте раздел "
                "«Аналитика» после выбора сессии.",
                activity_panel,
            )
        )
        analytics_grid.addWidget(activity_panel, 0, 0)
        analytics_grid.addWidget(protocol_panel, 0, 1)
        analytics_grid.setColumnStretch(0, 1)
        analytics_grid.setColumnStretch(1, 1)
        layout.addLayout(analytics_grid)

        events_panel = Panel(parent=self)
        events_panel.setMaximumHeight(300)
        events_panel.content_layout.addWidget(
            SectionHeading("Последние события безопасности", events_panel)
        )
        self._recent_model = PagedTableModel(
            ("ID события", "Правило", "Критичность", "Обнаружено", "Статус"),
            self._map_event,
            self,
            severity_column=2,
        )
        self._recent_table = QTableView(events_panel)
        self._recent_table.setModel(self._recent_model)
        self._recent_table.setMinimumHeight(160)
        self._recent_table.setMaximumHeight(220)
        self._recent_table.setObjectName("OverviewEventsTable")
        self._recent_table.setVisible(False)
        events_panel.content_layout.addWidget(self._recent_table)
        self._recent_empty = EmptyState(
            "События не обнаружены",
            "Сейчас нет сохранённых записей безопасности; новые события появятся после "
            "подтверждённого захвата.",
            events_panel,
        )
        events_panel.content_layout.addWidget(self._recent_empty)
        system_panel = Panel(parent=self)
        system_panel.setMaximumHeight(300)
        system_panel.content_layout.addWidget(SectionHeading("Состояние системы", system_panel))
        self._system_source = QLabel("Источник данных: нет активной сессии", system_panel)
        self._system_source.setObjectName("StatusText")
        self._system_capture = StatusBadge("ЗАХВАТ", "НЕДОСТУПЕН", "unknown", system_panel)
        self._system_pipeline = StatusBadge("ОБРАБОТКА", "НЕДОСТУПНА", "unknown", system_panel)
        self._system_capture.setVisible(False)
        self._system_pipeline.setVisible(False)
        system_panel.content_layout.addWidget(self._system_source)
        system_panel.content_layout.addStretch(1)

        bottom_grid = QGridLayout()
        bottom_grid.setHorizontalSpacing(int(SPACING["md"]))
        bottom_grid.addWidget(events_panel, 0, 0)
        bottom_grid.addWidget(system_panel, 0, 1)
        bottom_grid.setColumnStretch(0, 3)
        bottom_grid.setColumnStretch(1, 1)
        layout.addLayout(bottom_grid)
        layout.addStretch(1)

        self._refresh.state_changed.connect(self._dashboard_state_changed)
        if self._live is not None:
            self._live.refresh_coordinator.state_changed.connect(self._live_state_changed)
        self._timer = QTimer(self)
        self._timer.setInterval(500)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()
        self.refresh()

    def refresh(self) -> None:
        """Request persisted dashboard and optional live projection asynchronously."""
        self._refresh.request(
            "overview-dashboard",
            lambda: self._network.query_dashboard(DashboardQuery(recent_events_limit=10)),
        )
        if self._live is not None:
            self._live.refresh()
        else:
            self._pipeline_badge.set_status("НЕДОСТУПЕН", "unknown")
            self._system_pipeline.set_status("НЕДОСТУПЕН", "unknown")
            self._labels["health"].setText(tr("no_live_projection"))
            self.operational_status_changed.emit("НЕДОСТУПЕН", "unknown", "НЕДОСТУПНА", "unknown")

    def _dashboard_state_changed(self, resource: str, value: object) -> None:
        """Render dashboard PageState including stale/error states."""
        if resource != "overview-dashboard":
            return
        state = cast(PageState[object], value)
        if state.status is PageStatus.LOADING:
            self._status.setText("Обновление сводки…")
            return
        if state.status is PageStatus.ERROR:
            self._status.setText(f"Ошибка загрузки сводки: {state.error_message}")
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        dashboard = cast(DashboardView, outcome.value)
        self._render_dashboard(dashboard)
        self._status.setText(
            "Показана последняя подтверждённая сводка"
            if state.status is PageStatus.STALE
            else "Сводка обновлена"
        )

    def _live_state_changed(self, resource: str, value: object) -> None:
        """Render the existing immutable live-monitor health projection only."""
        if resource != "live-monitor":
            return
        state = cast(PageState[object], value)
        if state.status is PageStatus.ERROR:
            self._labels["health"].setText(f"{tr('unavailable')}: {state.error_message}")
            self._capture_badge.set_status("ОШИБКА", "error")
            self._system_capture.set_status("ОШИБКА", "error")
            self.operational_status_changed.emit("ОШИБКА", "error", "ОШИБКА", "error")
            return
        if isinstance(state.value, LiveMonitorSnapshot):
            snapshot = state.value
            if not snapshot.available:
                self._labels["health"].setText(tr("idle_unavailable"))
                self._capture_badge.set_status("НЕДОСТУПЕН", "unknown")
                self._system_capture.set_status("НЕДОСТУПЕН", "unknown")
                self.operational_status_changed.emit(
                    "НЕДОСТУПЕН", "unknown", "НЕДОСТУПНА", "unknown"
                )
            else:
                suffix = f" ({tr('stale').lower()})" if snapshot.stale else ""
                self._labels["health"].setText(f"{display_enum(snapshot.health)}{suffix}")
                state_text = "УСТАРЕЛ" if snapshot.stale else "АКТИВЕН"
                state_kind = "warning" if snapshot.stale else "ok"
                self._capture_badge.set_status(state_text, state_kind)
                self._system_capture.set_status(state_text, state_kind)
                self._system_pipeline.set_status(
                    "ДЕГРАДАЦИЯ" if snapshot.writer_degraded else "ГОТОВ",
                    "warning" if snapshot.writer_degraded else "ok",
                )
                self.operational_status_changed.emit(
                    state_text,
                    state_kind,
                    "ДЕГРАДАЦИЯ" if snapshot.writer_degraded else "ГОТОВ",
                    "warning" if snapshot.writer_degraded else "ok",
                )

    def _render_dashboard(self, dashboard: DashboardView) -> None:
        """Render only values sourced from DashboardSnapshot projections."""
        for key, value in {
            "sessions": dashboard.sessions_total,
            "active": dashboard.sessions_active,
            "flows": dashboard.flows_total,
            "events": dashboard.events_total,
            "incidents": dashboard.incidents_total,
        }.items():
            self._labels[key].setText(format_count(value))
            if key in {"events", "incidents"}:
                alert = (
                    "critical"
                    if key == "incidents" and value > 0
                    else "warning"
                    if value > 0
                    else None
                )
                self._cards[key].set_alert(alert)
        if dashboard.pipeline is None:
            self._system_source.setText(tr("no_active_session"))
        else:
            self._system_source.setText(tr("active_session", session=dashboard.pipeline.session_id))
        self._render_protocols(dashboard)
        self._recent_model.set_rows(tuple(dashboard.recent_events))
        has_events = bool(dashboard.recent_events)
        self._recent_table.setVisible(has_events)
        self._recent_empty.setVisible(not has_events)

    def _render_protocols(self, dashboard: DashboardView) -> None:
        """Render bounded protocol totals as a real-data donut and legend."""
        while self._protocol_legend.count():
            item = self._protocol_legend.takeAt(0)
            if item is None:
                continue
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        totals = dashboard.protocol_totals
        self._protocol_empty.setVisible(not totals)
        self._protocol_chart.setVisible(bool(totals))
        if not totals:
            return
        visible_totals = totals[:6]
        self._protocol_chart.set_values(
            tuple((total.protocol, total.bytes) for total in visible_totals)
        )
        for index, total in enumerate(visible_totals):
            legend = QLabel(
                f"{total.protocol}  ·  {total.bytes:,} байт\n{total.packets:,} пакетов".replace(
                    ",", " "
                ),
                self,
            )
            legend.setObjectName("ChartLabel")
            legend.setProperty("chartIndex", index)
            self._protocol_legend.addWidget(legend)
        self._protocol_legend.addStretch(1)

    def _request_section(self, section_id: str) -> None:
        """Route through the existing Shell navigation boundary."""
        self.section_requested.emit(section_id)
        select_section = getattr(self.window(), "select_section", None)
        if callable(select_section):
            select_section(section_id)

    @staticmethod
    def _map_event(event: EventRecord) -> tuple[object, ...]:
        """Map one persisted recent event to display-only cells."""
        return (
            event.id,
            event.rule_id,
            display_enum(event.severity),
            format_timestamp_us(event.detected_at_us),
            display_enum(event.status),
        )
