"""Protocols page backed by SQL aggregates and bounded time-series queries."""

from __future__ import annotations

import time
from math import ceil
from typing import cast

from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QLabel,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.network_dto import (
    ProtocolSeriesQuery,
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
    ShareBarDelegate,
    configure_table_view,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    NetworkController,
    NetworkOutcome,
    ProtocolAggregateRow,
    ProtocolSeriesRow,
)
from cybertraffic_analyzer.presentation.formatting import format_timestamp_us
from cybertraffic_analyzer.presentation.i18n import tr


class ProtocolsPage(QWidget):
    """Display protocol totals and optional flow-last-seen series for one session."""

    def __init__(
        self,
        controller: NetworkController,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over the shared query executor."""
        super().__init__(parent)
        self._controller = controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._session_id: str | None = None
        self._sessions: dict[str, SessionRecord] = {}

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._time_range = QComboBox(self)
        self._time_range.addItem("Весь файл", "all")
        self._time_range.addItem("Последние 5 минут", 5 * 60 * 1_000_000)
        self._time_range.addItem("Последний час", 60 * 60 * 1_000_000)
        self._time_range.addItem("Последние 24 часа", 24 * 60 * 60 * 1_000_000)
        self._time_range.currentIndexChanged.connect(self._update_range_hint)
        series_button = QPushButton(tr("load_series"), self)
        series_button.clicked.connect(self._load_series)

        form = QFormLayout()
        form.addRow(tr("session"), self._session)
        form.addRow("Период", self._time_range)
        form.addRow(series_button)

        self._totals_model = PagedTableModel(
            (tr("protocol"), tr("flows"), tr("packets"), tr("bytes"), tr("share")),
            self._map_total,
            self,
        )
        self._totals_table = QTableView(self)
        self._totals_table.setModel(self._totals_model)
        configure_table_view(self._totals_table)
        self._totals_table.setItemDelegateForColumn(4, ShareBarDelegate(self._totals_table))
        self._series_model = PagedTableModel(
            (
                tr("bucket_start"),
                tr("bucket_end"),
                tr("protocol"),
                tr("flows"),
                tr("packets"),
                tr("bytes"),
            ),
            self._map_series,
            self,
        )
        self._series_table = QTableView(self)
        self._series_table.setModel(self._series_model)
        configure_table_view(self._series_table)
        self._status = QLabel(tr("loading_sessions"), self)
        self._status.setWordWrap(True)
        self._series_status = QLabel(
            "Выберите понятный период — приложение само подставит границы анализа.", self
        )
        self._series_status.setWordWrap(True)
        self._range_hint = QLabel("Выберите сессию и период.", self)
        self._range_hint.setObjectName("MutedText")

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Протоколы",
                "Изучайте распределение протоколов и фактическую динамику потоков.",
                self,
            )
        )
        filter_panel = Panel("Параметры протокольного запроса", self)
        filter_panel.content_layout.addLayout(form)
        filter_panel.content_layout.addWidget(self._status)
        layout.addWidget(filter_panel)
        totals_panel = Panel(tr("protocol_distribution"), self)
        totals_panel.content_layout.addWidget(self._totals_table)
        layout.addWidget(totals_panel, 1)
        series_panel = Panel(tr("protocol_trends"), self)
        series_panel.content_layout.addWidget(self._series_status)
        series_panel.content_layout.addWidget(self._range_hint)
        series_panel.content_layout.addWidget(self._series_table)
        layout.addWidget(series_panel, 1)

        self._refresh.state_changed.connect(self._state_changed)
        self._load_sessions()

    @property
    def totals_model(self) -> PagedTableModel[ProtocolAggregateRow]:
        """Expose the immutable aggregate model for presentation tests."""
        return self._totals_model

    def refresh(self) -> None:
        """Refresh the bounded session selector and current aggregate."""
        self._load_sessions()
        if self._session_id is not None:
            self._request_totals()

    def set_session_id(self, session_id: str) -> None:
        """Select a session by persisted identifier."""
        index = self._session.findData(session_id)
        if index >= 0:
            self._session.setCurrentIndex(index)
        else:
            self._session_id = session_id
            self._request_totals()

    def _load_sessions(self) -> None:
        """Load session choices through the shared coalescing coordinator."""
        self._refresh.request(
            "protocols-sessions",
            lambda: self._controller.query_capture_sessions(SessionQuery(limit=500)),
            empty_predicate=lambda outcome: (
                isinstance(outcome, NetworkOutcome) and outcome.ok and outcome.value == ()
            ),
        )

    def _session_changed(self, index: int) -> None:
        """Switch aggregate generation to the newly selected session."""
        value = self._session.itemData(index)
        self._session_id = value if isinstance(value, str) else None
        if self._session_id is not None:
            self._request_totals()
        self._update_range_hint()

    def _request_totals(self) -> None:
        """Request SQL aggregate rows; no full flow collection reaches the page."""
        if self._session_id is None:
            return
        self._refresh.request(
            "protocols-totals",
            lambda: self._controller.query_protocol_aggregates(self._session_id or ""),
            empty_predicate=lambda outcome: (
                isinstance(outcome, NetworkOutcome) and outcome.ok and outcome.value == ()
            ),
        )

    def _load_series(self) -> None:
        """Resolve a friendly period into a bounded SQL series query."""
        if self._session_id is None:
            self._series_status.setText(tr("select_session_first"))
            return
        session = self._sessions.get(self._session_id)
        if session is None:
            self._series_status.setText(tr("select_session_first"))
            return
        try:
            start_us, end_us, bucket_size_us = self._resolve_range(session)
            query = ProtocolSeriesQuery(
                session_id=self._session_id,
                start_us=start_us,
                end_us=end_us,
                bucket_size_us=bucket_size_us,
            )
        except (TypeError, ValueError) as error:
            self._series_status.setText(str(error) or tr("invalid_series_range"))
            return
        self._refresh.request(
            "protocols-series",
            lambda: self._controller.query_protocol_series(query),
            empty_predicate=lambda outcome: (
                isinstance(outcome, NetworkOutcome) and outcome.ok and outcome.value == ()
            ),
        )

    def _update_range_hint(self) -> None:
        """Explain the selected period without exposing raw microseconds."""
        if self._session_id is None or self._session_id not in self._sessions:
            self._range_hint.setText("Выберите сессию и период.")
            return
        start, end, bucket = self._resolve_range(self._sessions[self._session_id])
        self._range_hint.setText(
            f"{format_timestamp_us(start)} — {format_timestamp_us(end)} · "
            f"интервал {max(1, bucket // 60_000_000)} мин"
        )

    def _resolve_range(self, session: SessionRecord) -> tuple[int, int, int]:
        """Resolve a preset against the selected session boundaries."""
        end = session.finished_at_us or time.time_ns() // 1_000
        end = max(end, session.started_at_us + 1)
        selected = self._time_range.currentData()
        if selected == "all":
            start = session.started_at_us
        else:
            start = max(session.started_at_us, end - int(selected))
        span = max(1, end - start)
        bucket = max(60_000_000, ceil(span / 2048))
        return start, end, bucket

    def _state_changed(self, resource: str, value: object) -> None:
        """Render only the state belonging to the corresponding query resource."""
        state = cast(PageState[object], value)
        if resource == "protocols-sessions":
            self._render_sessions(state)
        elif resource == "protocols-totals":
            self._render_totals(state)
        elif resource == "protocols-series":
            self._render_series(state)

    def _render_sessions(self, state: PageState[object]) -> None:
        """Render session selector outcomes explicitly."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_sessions"))
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        sessions = cast(tuple[SessionRecord, ...], outcome.value)
        self._sessions = {session.id: session for session in sessions}
        self._session.blockSignals(True)
        self._session.clear()
        for session in sessions:
            self._session.addItem(
                f"{format_timestamp_us(session.started_at_us)} · {session.id[:8]}",
                session.id,
            )
        self._session.blockSignals(False)
        if sessions:
            self._session.setCurrentIndex(0)
            self._session_changed(0)
        else:
            self._session_id = None
            self._totals_model.set_rows(())
            self._status.setText(tr("no_sessions"))

    def _render_totals(self, state: PageState[object]) -> None:
        """Render aggregate rows and preserve the empty-session state."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_protocol_totals"))
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        rows = tuple(cast(tuple[ProtocolAggregateRow, ...], outcome.value))
        self._totals_model.set_rows(rows)
        self._status.setText(tr("no_protocols") if not rows else tr("protocol_totals_ready"))

    def _render_series(self, state: PageState[object]) -> None:
        """Render all bounded buckets, including explicit zero-valued buckets."""
        if state.status is PageStatus.ERROR:
            self._series_status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._series_status.setText(tr("loading_protocol_series"))
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._series_status.setText(outcome.error_message)
            return
        rows = tuple(cast(tuple[ProtocolSeriesRow, ...], outcome.value))
        self._series_model.set_rows(rows)
        self._series_status.setText(tr("no_buckets") if not rows else tr("series_ready"))

    @staticmethod
    def _map_total(row: ProtocolAggregateRow) -> tuple[object, ...]:
        """Map an immutable aggregate projection to scalar table cells."""
        return (row.protocol, row.flows, row.packets, row.bytes, f"{row.share:.2%}")

    @staticmethod
    def _map_series(row: ProtocolSeriesRow) -> tuple[object, ...]:
        """Map an immutable series projection to scalar table cells."""
        return (
            format_timestamp_us(row.bucket_start_us),
            format_timestamp_us(row.bucket_end_us),
            row.protocol,
            row.flows,
            row.packets,
            row.bytes,
        )
