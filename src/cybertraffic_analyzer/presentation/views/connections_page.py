"""Persisted Connections page backed by bounded asynchronous query projections."""

from __future__ import annotations

from typing import cast

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QGridLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.network_dto import (
    FlowDetailQuery,
    FlowQuery,
    FlowRecord,
    FlowSort,
    PageRequest,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowState
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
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
)
from cybertraffic_analyzer.presentation.formatting import format_timestamp_us
from cybertraffic_analyzer.presentation.i18n import display_enum, tr


class ConnectionsPage(QWidget):
    """Show one bounded, SQL-filtered flow page and its selected detail."""

    PAGE_SIZE = 50
    detail_requested = Signal(str, str)

    def __init__(
        self,
        controller: NetworkController,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over the shared application query executor."""
        super().__init__(parent)
        self.setObjectName("ConnectionsPage")
        self._controller = controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._offset = 0
        self._session_id: str | None = None
        self._rows: tuple[FlowRecord, ...] = ()

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._source = QLineEdit(self)
        self._source.setPlaceholderText(tr("source_contains"))
        self._destination = QLineEdit(self)
        self._destination.setPlaceholderText(tr("destination_contains"))
        self._protocol = QComboBox(self)
        self._protocol.addItem(tr("all"), None)
        for protocol in TransportProtocol:
            self._protocol.addItem(display_enum(protocol), protocol)
        self._state = QComboBox(self)
        self._state.addItem(tr("all"), None)
        for state in FlowState:
            self._state.addItem(display_enum(state), state)
        self._sort = QComboBox(self)
        for sort in FlowSort:
            self._sort.addItem(display_enum(sort), sort)
        apply_button = QPushButton(tr("apply"), self)
        apply_button.setProperty("buttonRole", "primary")
        apply_button.clicked.connect(self._apply_filters)

        filters = QGridLayout()
        fields = (
            (tr("session"), self._session),
            (tr("source"), self._source),
            (tr("destination"), self._destination),
            (tr("protocol"), self._protocol),
            (tr("state"), self._state),
            (tr("sort"), self._sort),
        )
        for index, (label, field) in enumerate(fields):
            column = index % 3
            row = (index // 3) * 2
            filters.addWidget(QLabel(label, self), row, column)
            filters.addWidget(field, row + 1, column)
            filters.setColumnStretch(column, 1)
        filters.addWidget(apply_button, 4, 0, 1, 3)

        self._model = PagedTableModel(
            (
                "ID",
                tr("source"),
                tr("destination"),
                tr("protocol"),
                tr("state"),
                tr("packets"),
                tr("bytes"),
                tr("first_seen"),
                tr("last_seen"),
            ),
            self._map_row,
            self,
        )
        self._table = QTableView(self)
        self._table.setObjectName("ConnectionsTable")
        self._table.setModel(self._model)
        configure_table_view(self._table)
        self._table.setColumnWidth(1, 220)
        self._table.setColumnWidth(2, 220)
        self._table.setColumnWidth(7, 168)
        self._table.setColumnWidth(8, 168)
        self._table.doubleClicked.connect(self._detail_selected)
        self._previous = QPushButton(tr("previous"), self)
        self._next = QPushButton(tr("next"), self)
        self._previous.setProperty("buttonRole", "ghost")
        self._next.setProperty("buttonRole", "ghost")
        self._previous.setEnabled(False)
        self._next.setEnabled(False)
        self._previous.clicked.connect(self._previous_page)
        self._next.clicked.connect(self._next_page)
        self._status = QLabel(tr("loading_sessions"), self)
        self._status.setWordWrap(True)
        self._detail = QLabel(tr("selected_flow_hint"), self)
        self._detail.setWordWrap(True)

        navigation = QGridLayout()
        navigation.addWidget(self._previous, 0, 0)
        navigation.addWidget(self._next, 0, 1)
        navigation.addWidget(self._status, 0, 2)

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Соединения",
                tr("connections_hint") + " " + tr("double_click_details"),
                self,
            )
        )
        filter_panel = Panel(tr("session_overview"), self)
        filter_panel.content_layout.addLayout(filters)
        layout.addWidget(filter_panel)
        table_panel = Panel(tr("saved_flows"), self)
        table_panel.content_layout.addWidget(self._table)
        table_panel.content_layout.addLayout(navigation)
        layout.addWidget(table_panel, 1)
        detail_panel = Panel(tr("selected_connection"), self)
        detail_panel.content_layout.addWidget(self._detail)
        layout.addWidget(detail_panel)

        self._refresh.state_changed.connect(self._state_changed)
        self._load_sessions()

    @property
    def model(self) -> PagedTableModel[FlowRecord]:
        """Expose the immutable page model for presentation tests."""
        return self._model

    def refresh(self) -> None:
        """Refresh sessions and the current bounded page."""
        self._load_sessions()
        if self._session_id is not None:
            self._request_flows()

    def set_session_id(self, session_id: str) -> None:
        """Select a session by id without touching persistence from the GUI."""
        index = self._session.findData(session_id)
        if index >= 0:
            self._session.setCurrentIndex(index)
        else:
            self._session_id = session_id
            self._offset = 0
            self._request_flows()

    def _load_sessions(self) -> None:
        """Load a bounded session selector through the shared coordinator."""
        self._refresh.request(
            "connections-sessions",
            lambda: self._controller.query_capture_sessions(SessionQuery(limit=500)),
            empty_predicate=lambda outcome: (
                isinstance(outcome, NetworkOutcome) and outcome.ok and outcome.value == ()
            ),
        )

    def _session_changed(self, index: int) -> None:
        """Invalidate the old flow generation when the session changes."""
        value = self._session.itemData(index)
        self._session_id = value if isinstance(value, str) else None
        self._offset = 0
        self._detail.setText(tr("selected_flow_hint"))
        if self._session_id is not None:
            self._request_flows()

    def _apply_filters(self) -> None:
        """Submit the current filter snapshot and reset to its first page."""
        self._offset = 0
        if self._session_id is not None:
            self._request_flows()

    def _request_flows(self) -> None:
        """Build one immutable query; SQL owns filters, sorting and pagination."""
        if self._session_id is None:
            return
        protocol_value = self._protocol.currentData()
        state_value = self._state.currentData()
        sort_value = self._sort.currentData()
        protocol = (
            None
            if protocol_value is None
            else (
                protocol_value
                if isinstance(protocol_value, TransportProtocol)
                else TransportProtocol(str(protocol_value))
            )
        )
        state = (
            None
            if state_value is None
            else state_value
            if isinstance(state_value, FlowState)
            else FlowState(str(state_value))
        )
        sort_by = sort_value if isinstance(sort_value, FlowSort) else FlowSort(str(sort_value))
        query = FlowQuery(
            session_id=self._session_id,
            states=() if state is None else (state,),
            protocols=() if protocol is None else (protocol,),
            src_endpoint=self._source.text() or None,
            dst_endpoint=self._destination.text() or None,
            sort_by=sort_by,
            limit=PageRequest(offset=self._offset, limit=self.PAGE_SIZE).limit,
            offset=PageRequest(offset=self._offset, limit=self.PAGE_SIZE).offset,
        )
        self._refresh.request(
            "connections-flows",
            lambda: self._controller.query_flows(query),
            empty_predicate=lambda outcome: (
                isinstance(outcome, NetworkOutcome) and outcome.ok and outcome.value == ()
            ),
        )

    def _detail_selected(self, index: object) -> None:
        """Request detail by immutable id and current session only."""
        row = getattr(index, "row", lambda: -1)()
        if not isinstance(row, int) or not 0 <= row < len(self._rows) or self._session_id is None:
            return
        flow = self._rows[row]
        query = FlowDetailQuery(session_id=self._session_id, flow_id=flow.id)
        self.detail_requested.emit(query.session_id, query.flow_id)
        self._refresh.request(
            "connections-detail",
            lambda: self._controller.query_flow_detail(query),
        )

    def _previous_page(self) -> None:
        """Move backwards by one bounded page."""
        self._offset = max(0, self._offset - self.PAGE_SIZE)
        self._request_flows()

    def _next_page(self) -> None:
        """Move forwards only after a full bounded page."""
        if len(self._rows) == self.PAGE_SIZE:
            self._offset += self.PAGE_SIZE
            self._request_flows()

    def _state_changed(self, resource: str, value: object) -> None:
        """Render coordinator states and reject stale generations by resource."""
        state = cast(PageState[object], value)
        if resource == "connections-sessions":
            self._render_sessions(state)
        elif resource == "connections-flows":
            self._render_flows(state)
        elif resource == "connections-detail":
            self._render_detail(state)

    def _render_sessions(self, state: PageState[object]) -> None:
        """Render session selector states without exposing persistence objects."""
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
        current = self._session_id
        self._session.blockSignals(True)
        self._session.clear()
        for session in sessions:
            self._session.addItem(session.id, session.id)
        self._session.blockSignals(False)
        if sessions:
            index = self._session.findData(current) if current is not None else 0
            self._session.setCurrentIndex(max(0, index))
            self._session_changed(self._session.currentIndex())
        else:
            self._session_id = None
            self._model.set_rows(())
            self._status.setText(tr("no_sessions"))

    def _render_flows(self, state: PageState[object]) -> None:
        """Render only the latest immutable flow page."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_connections"))
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        self._rows = tuple(cast(tuple[FlowRecord, ...], outcome.value))
        self._model.set_rows(self._rows)
        self._previous.setEnabled(self._offset > 0)
        self._next.setEnabled(len(self._rows) == self.PAGE_SIZE)
        self._status.setText(tr("no_flows") if not self._rows else f"Смещение: {self._offset}")

    def _render_detail(self, state: PageState[object]) -> None:
        """Render successful detail, not-found and stale/error states explicitly."""
        if state.status is PageStatus.LOADING:
            self._detail.setText(tr("flow_details_loading"))
            return
        if state.status is PageStatus.ERROR:
            self._detail.setText(state.error_message)
            return
        if not isinstance(state.value, NetworkOutcome):
            return
        outcome = cast(NetworkOutcome[object], state.value)
        if not outcome.ok:
            self._detail.setText(outcome.error_message)
            return
        flow = cast(FlowRecord | None, outcome.value)
        if flow is None:
            self._detail.setText(tr("flow_not_found"))
            return
        self._detail.setText(
            f"Поток {flow.id}: {flow.src_addr}:{flow.src_port} → "
            f"{flow.dst_addr}:{flow.dst_port}; {display_enum(flow.protocol)}; "
            f"{display_enum(flow.state)}; "
            f"первый пакет={format_timestamp_us(flow.first_seen_us)}; "
            f"{tr('packets').lower()}={flow.packets_up + flow.packets_down}; "
            f"{tr('bytes').lower()}={flow.bytes_up + flow.bytes_down}"
        )

    @staticmethod
    def _map_row(flow: FlowRecord) -> tuple[object, ...]:
        """Map an application projection to display-only scalar cells."""
        return (
            flow.id,
            f"{flow.src_addr}:{flow.src_port}",
            f"{flow.dst_addr}:{flow.dst_port}",
            display_enum(flow.protocol),
            display_enum(flow.state),
            flow.packets_up + flow.packets_down,
            flow.bytes_up + flow.bytes_down,
            format_timestamp_us(flow.first_seen_us),
            format_timestamp_us(flow.last_seen_us),
        )
