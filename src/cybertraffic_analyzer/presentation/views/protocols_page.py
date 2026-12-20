"""Protocols page backed by SQL aggregates and bounded time-series queries."""

from __future__ import annotations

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
    configure_table_view,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    NetworkController,
    NetworkOutcome,
    ProtocolAggregateRow,
    ProtocolSeriesRow,
)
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

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._start = QLineEdit(self)
        self._start.setPlaceholderText(tr("start_us"))
        self._end = QLineEdit(self)
        self._end.setPlaceholderText(tr("end_us"))
        self._bucket = QLineEdit(self)
        self._bucket.setPlaceholderText(tr("bucket_us"))
        series_button = QPushButton(tr("load_series"), self)
        series_button.clicked.connect(self._load_series)

        form = QFormLayout()
        form.addRow(tr("session"), self._session)
        form.addRow(tr("start"), self._start)
        form.addRow(tr("end"), self._end)
        form.addRow(tr("interval"), self._bucket)
        form.addRow(series_button)

        self._totals_model = PagedTableModel(
            (tr("protocol"), tr("flows"), tr("packets"), tr("bytes"), tr("share")),
            self._map_total,
            self,
        )
        self._totals_table = QTableView(self)
        self._totals_table.setModel(self._totals_model)
        configure_table_view(self._totals_table)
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
            "Временной ряд доступен только для явно заданного диапазона [начало, конец).", self
        )
        self._series_status.setWordWrap(True)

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
        """Parse an explicit bounded half-open interval and request its SQL series."""
        if self._session_id is None:
            self._series_status.setText(tr("select_session_first"))
            return
        try:
            query = ProtocolSeriesQuery(
                session_id=self._session_id,
                start_us=int(self._start.text()),
                end_us=int(self._end.text()),
                bucket_size_us=int(self._bucket.text()),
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
        self._session.blockSignals(True)
        self._session.clear()
        for session in sessions:
            self._session.addItem(session.id, session.id)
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
            row.bucket_start_us,
            row.bucket_end_us,
            row.protocol,
            row.flows,
            row.packets,
            row.bytes,
        )
