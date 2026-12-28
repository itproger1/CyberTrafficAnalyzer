"""Bounded Analytics page backed by SQL aggregate projections."""

from __future__ import annotations

from collections.abc import Callable
from typing import cast

from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.network_dto import (
    AnalyticsQuery,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.paged_table_model import PagedTableModel
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.components.refresh_coordinator import RefreshCoordinator
from cybertraffic_analyzer.presentation.components.ui_primitives import (
    PageHeader,
    Panel,
    configure_table_view,
)
from cybertraffic_analyzer.presentation.controllers.analytics_controller import (
    AnalyticsController,
    AnalyticsIncidentView,
    AnalyticsOutcome,
    AnalyticsProtocolSeriesView,
    AnalyticsProtocolView,
    AnalyticsRuleView,
    AnalyticsSeriesView,
    AnalyticsSessionProtocolView,
    AnalyticsSessionView,
    AnalyticsSeverityView,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    NetworkController,
    NetworkOutcome,
)
from cybertraffic_analyzer.presentation.i18n import display_enum, tr

_Mapper = Callable[[object], tuple[object, ...]]


class AnalyticsPage(QWidget):
    """Display factual traffic and detection aggregates for an explicit range."""

    def __init__(
        self,
        analytics_controller: AnalyticsController,
        network_controller: NetworkController | None,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over one shared query executor."""
        super().__init__(parent)
        self._analytics = analytics_controller
        self._network = network_controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._session_ids: tuple[str, ...] = ()
        self._models: dict[str, PagedTableModel[object]] = {}

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._session_ids_input = QLineEdit(self)
        self._session_ids_input.setPlaceholderText(tr("optional_session_ids"))
        self._start = QLineEdit(self)
        self._start.setPlaceholderText(tr("start_us"))
        self._end = QLineEdit(self)
        self._end.setPlaceholderText(tr("end_us"))
        self._bucket = QLineEdit(self)
        self._bucket.setPlaceholderText(tr("bucket_us"))
        apply_button = QPushButton(tr("run_analytics"), self)
        apply_button.clicked.connect(self._request_analytics)

        form = QFormLayout()
        form.addRow(tr("session"), self._session)
        form.addRow(tr("compare_sessions"), self._session_ids_input)
        form.addRow(tr("start"), self._start)
        form.addRow(tr("end"), self._end)
        form.addRow(tr("interval"), self._bucket)
        form.addRow(apply_button)
        self._status = QLabel(tr("select_session_range"), self)
        self._status.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Аналитика",
                "Сравнивайте фактические потоки и события в выбранном диапазоне времени.",
                self,
            )
        )
        filter_panel = Panel("Параметры аналитического запроса", self)
        filter_panel.content_layout.addLayout(form)
        filter_panel.content_layout.addWidget(self._status)
        layout.addWidget(filter_panel)
        self._add_table(
            layout,
            "series",
            tr("traffic_buckets"),
            (tr("start"), tr("end"), tr("flows"), tr("packets"), tr("bytes"), tr("events")),
            cast(_Mapper, self._map_series),
        )
        self._add_table(
            layout,
            "protocol_series",
            tr("protocol_trends"),
            (tr("start"), tr("end"), tr("protocol"), tr("flows"), tr("packets"), tr("bytes")),
            cast(_Mapper, self._map_protocol_series),
        )
        self._add_table(
            layout,
            "protocols",
            tr("protocol_distribution"),
            (tr("protocol"), tr("flows"), tr("packets"), tr("bytes"), tr("share")),
            cast(_Mapper, self._map_protocol),
        )
        self._add_table(
            layout,
            "severities",
            tr("events_by_severity"),
            (tr("severity"), tr("events")),
            cast(_Mapper, self._map_severity),
            severity_column=0,
        )
        self._add_table(
            layout,
            "rules",
            tr("events_by_rule"),
            (tr("rule"), tr("events")),
            cast(_Mapper, self._map_rule),
        )
        self._add_table(
            layout,
            "incidents",
            tr("incidents_by_severity"),
            (tr("severity"), tr("incidents")),
            cast(_Mapper, self._map_incident),
            severity_column=0,
        )
        self._add_table(
            layout,
            "sessions",
            tr("session_comparison"),
            (tr("session"), tr("flows"), tr("packets"), tr("bytes"), tr("events"), tr("incidents")),
            cast(_Mapper, self._map_session),
        )
        self._add_table(
            layout,
            "session_protocols",
            tr("session_protocol_comparison"),
            (tr("session"), tr("protocol"), tr("flows"), tr("packets"), tr("bytes")),
            cast(_Mapper, self._map_session_protocol),
        )

        self._refresh.state_changed.connect(self._state_changed)
        if self._network is not None:
            self._load_sessions()

    def _add_table(
        self,
        layout: QVBoxLayout,
        key: str,
        title: str,
        headers: tuple[str, ...],
        mapper: _Mapper,
        *,
        severity_column: int | None = None,
    ) -> None:
        """Add one immutable bounded table to the analytics page."""
        table = QTableView(self)
        configure_table_view(table)
        model: PagedTableModel[object] = PagedTableModel(
            headers, mapper, self, severity_column=severity_column
        )
        table.setModel(model)
        self._models[key] = model
        panel = Panel(title, self)
        panel.content_layout.addWidget(table)
        layout.addWidget(panel)

    def refresh(self) -> None:
        """Refresh session choices without submitting an invalid time range."""
        if self._network is not None:
            self._load_sessions()

    def _load_sessions(self) -> None:
        """Load bounded session choices through the existing NetworkController."""
        network = self._network
        if network is None:
            return
        self._refresh.request(
            "analytics-sessions", lambda: network.query_capture_sessions(SessionQuery(limit=500))
        )

    def _session_changed(self, index: int) -> None:
        """Select one session and invalidate the next analytics generation."""
        value = self._session.itemData(index)
        self._session_ids = (value,) if isinstance(value, str) else ()

    def _request_analytics(self) -> None:
        """Validate range and submit a bounded SQL aggregate request."""
        try:
            session_ids = self._session_ids
            entered_ids = tuple(
                dict.fromkeys(
                    part.strip()
                    for part in self._session_ids_input.text().split(",")
                    if part.strip()
                )
            )
            if entered_ids:
                session_ids = entered_ids
            query = AnalyticsQuery(
                session_ids=session_ids,
                start_us=int(self._start.text()),
                end_us=int(self._end.text()),
                bucket_size_us=int(self._bucket.text()),
            )
        except (TypeError, ValueError) as error:
            self._status.setText(str(error) or tr("invalid_analytics_range"))
            return
        self._refresh.request("analytics", lambda: self._analytics.query(query))

    def _state_changed(self, resource: str, value: object) -> None:
        """Render sessions or analytics based on the current coordinator resource."""
        state = cast(PageState[object], value)
        if resource == "analytics-sessions":
            self._render_sessions(state)
        elif resource == "analytics":
            self._render_analytics(state)

    def _render_sessions(self, state: PageState[object]) -> None:
        """Populate the session selector with immutable session records."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING or not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        sessions = cast(tuple[SessionRecord, ...], outcome.value)
        self._session.blockSignals(True)
        self._session.clear()
        self._session.addItem("Все сессии", None)
        for session in sessions:
            self._session.addItem(session.id, session.id)
        self._session.blockSignals(False)
        self._session.setCurrentIndex(0)
        self._session_changed(0)
        if not sessions:
            self._status.setText(tr("no_saved_sessions_all_available"))

    def _render_analytics(self, state: PageState[object]) -> None:
        """Render factual rows and explicit empty state; no zero rows are invented."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("bounded_sql_running"))
            return
        if not isinstance(state.value, AnalyticsOutcome):
            return
        outcome = cast(AnalyticsOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        snapshot = outcome.value
        for key in self._models:
            rows = getattr(snapshot, key)
            self._models[key].set_rows(tuple(rows))
        self._status.setText(
            tr("no_aggregate_rows")
            if not any(getattr(snapshot, key) for key in self._models)
            else tr("analytics_ready")
        )

    @staticmethod
    def _map_series(row: AnalyticsSeriesView) -> tuple[object, ...]:
        return (
            row.bucket_start_us,
            row.bucket_end_us,
            row.flows,
            row.packets,
            row.bytes,
            row.events,
        )

    @staticmethod
    def _map_protocol(row: AnalyticsProtocolView) -> tuple[object, ...]:
        return (display_enum(row.protocol), row.flows, row.packets, row.bytes, f"{row.share:.2%}")

    @staticmethod
    def _map_protocol_series(row: AnalyticsProtocolSeriesView) -> tuple[object, ...]:
        return (
            row.bucket_start_us,
            row.bucket_end_us,
            display_enum(row.protocol),
            row.flows,
            row.packets,
            row.bytes,
        )

    @staticmethod
    def _map_severity(row: AnalyticsSeverityView) -> tuple[object, ...]:
        return (display_enum(row.severity), row.events)

    @staticmethod
    def _map_rule(row: AnalyticsRuleView) -> tuple[object, ...]:
        return (row.rule_id, row.events)

    @staticmethod
    def _map_incident(row: AnalyticsIncidentView) -> tuple[object, ...]:
        return (display_enum(row.severity), row.incidents)

    @staticmethod
    def _map_session(row: AnalyticsSessionView) -> tuple[object, ...]:
        return (row.session_id, row.flows, row.packets, row.bytes, row.events, row.incidents)

    @staticmethod
    def _map_session_protocol(row: AnalyticsSessionProtocolView) -> tuple[object, ...]:
        return (row.session_id, display_enum(row.protocol), row.flows, row.packets, row.bytes)
