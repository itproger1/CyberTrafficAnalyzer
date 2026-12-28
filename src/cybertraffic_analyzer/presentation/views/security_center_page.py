"""Security Center page for incident projections and event moderation."""

from __future__ import annotations

from typing import cast

from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cybertraffic_analyzer.application.dto.detection_dto import ModerationGatewayOutcome
from cybertraffic_analyzer.application.dto.network_dto import (
    EventQuery,
    EventRecord,
    EventSort,
    IncidentQuery,
    IncidentRecord,
    IncidentSort,
    PageRequest,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.domain.security.entities.detection import EventStatus, Severity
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
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    ModerationOutcome,
    SecurityController,
    SecurityOutcome,
)
from cybertraffic_analyzer.presentation.i18n import display_enum, tr


class SecurityCenterPage(QWidget):
    """Display persisted incidents and moderate related events safely."""

    PAGE_SIZE = 50

    def __init__(
        self,
        security_controller: SecurityController,
        network_controller: NetworkController,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over read-only queries and the existing moderation gateway."""
        super().__init__(parent)
        self.setObjectName("SecurityCenterPage")
        self._security = security_controller
        self._network = network_controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._session_id: str | None = None
        self._offset = 0
        self._rows: tuple[IncidentRecord, ...] = ()
        self._related: tuple[EventRecord, ...] = ()
        self._moderation_read_only = False

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._severity = QComboBox(self)
        self._severity.addItem(tr("all"), None)
        for severity in Severity:
            self._severity.addItem(display_enum(severity), severity)
        self._status_filter = QComboBox(self)
        self._status_filter.addItem(tr("linked_event_status"), None)
        for status in EventStatus:
            self._status_filter.addItem(display_enum(status), status)
        self._sort = QComboBox(self)
        for sort in IncidentSort:
            self._sort.addItem(display_enum(sort), sort)
        apply_button = QPushButton(tr("apply"), self)
        apply_button.setProperty("buttonRole", "primary")
        apply_button.clicked.connect(self._apply_filters)

        form = QFormLayout()
        form.addRow(tr("session"), self._session)
        form.addRow(tr("severity"), self._severity)
        form.addRow(tr("status"), self._status_filter)
        form.addRow(tr("sort"), self._sort)
        form.addRow(apply_button)

        self._model = PagedTableModel(
            (
                tr("incident_id"),
                tr("session"),
                "Краткое описание",
                tr("max_severity"),
                tr("events"),
                tr("updated"),
            ),
            self._map_incident,
            self,
            severity_column=3,
        )
        self._table = QTableView(self)
        self._table.setObjectName("SecurityIncidentsTable")
        self._table.setModel(self._model)
        configure_table_view(self._table)
        self._table.doubleClicked.connect(self._incident_selected)
        self._previous = QPushButton(tr("previous"), self)
        self._next = QPushButton(tr("next"), self)
        self._previous.clicked.connect(self._previous_page)
        self._next.clicked.connect(self._next_page)
        self._status = QLabel(tr("loading_incidents"), self)
        self._detail = QLabel(
            tr("moderation_hint"),
            self,
        )
        self._detail.setWordWrap(True)
        self._event = QComboBox(self)
        self._acknowledge = QPushButton(tr("acknowledge_related"), self)
        self._close = QPushButton(tr("close_related"), self)
        self._acknowledge.setProperty("buttonRole", "secondary")
        self._close.setProperty("buttonRole", "secondary")
        self._acknowledge.setEnabled(False)
        self._close.setEnabled(False)
        self._acknowledge.clicked.connect(self._acknowledge_selected)
        self._close.clicked.connect(self._close_selected)
        self._moderation_status = QLabel(tr("admission_waiting"), self)
        self._moderation_status.setWordWrap(True)

        navigation = QGridLayout()
        navigation.addWidget(self._previous, 0, 0)
        navigation.addWidget(self._next, 0, 1)
        navigation.addWidget(self._status, 0, 2)
        moderation = QGridLayout()
        moderation.addWidget(self._event, 0, 0)
        moderation.addWidget(self._acknowledge, 0, 1)
        moderation.addWidget(self._close, 0, 2)
        moderation.addWidget(self._moderation_status, 1, 0, 1, 3)

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Центр безопасности",
                tr("security_center_hint"),
                self,
            )
        )
        filter_panel = Panel(tr("incident_explorer"), self)
        filter_panel.content_layout.addLayout(form)
        layout.addWidget(filter_panel)
        table_panel = Panel(tr("persisted_incidents"), self)
        table_panel.content_layout.addWidget(self._table)
        table_panel.content_layout.addLayout(navigation)
        layout.addWidget(table_panel, 1)
        detail_panel = Panel(tr("incident_detail"), self)
        detail_panel.content_layout.addWidget(self._detail)
        detail_panel.content_layout.addLayout(moderation)
        layout.addWidget(detail_panel)

        self._refresh.state_changed.connect(self._state_changed)
        self._load_sessions()

    @property
    def model(self) -> PagedTableModel[IncidentRecord]:
        """Expose the immutable incident page model for presentation tests."""
        return self._model

    def refresh(self) -> None:
        """Refresh sessions and the current bounded incident page."""
        self._load_sessions()
        if self._session_id is not None:
            self._request_incidents()

    def _load_sessions(self) -> None:
        """Load a bounded session selector through the network query boundary."""
        self._refresh.request(
            "security-sessions",
            lambda: self._network.query_capture_sessions(SessionQuery(limit=500)),
        )

    def _session_changed(self, index: int) -> None:
        """Reset pagination and query generation on session switching."""
        value = self._session.itemData(index)
        self._session_id = value if isinstance(value, str) else None
        self._offset = 0
        if self._session_id is not None:
            self._request_incidents()

    def _apply_filters(self) -> None:
        """Submit one immutable incident query snapshot."""
        self._offset = 0
        if self._session_id is not None:
            self._request_incidents()

    def _request_incidents(self) -> None:
        """Keep incident filters, stable ordering and pagination in Infrastructure SQL."""
        if self._session_id is None:
            return
        severity_value = self._severity.currentData()
        status_value = self._status_filter.currentData()
        sort_value = self._sort.currentData()
        severity = (
            None
            if severity_value is None
            else severity_value
            if isinstance(severity_value, Severity)
            else Severity(str(severity_value))
        )
        status = (
            None
            if status_value is None
            else status_value
            if isinstance(status_value, EventStatus)
            else EventStatus(str(status_value))
        )
        sort_by = (
            sort_value if isinstance(sort_value, IncidentSort) else IncidentSort(str(sort_value))
        )
        query = IncidentQuery(
            session_id=self._session_id,
            severities=() if severity is None else (severity,),
            statuses=() if status is None else (status,),
            sort_by=sort_by,
            limit=PageRequest(offset=self._offset, limit=self.PAGE_SIZE).limit,
            offset=self._offset,
        )
        self._refresh.request(
            "security-incidents",
            lambda: self._security.query_security_incidents(query),
        )

    def _incident_selected(self, index: object) -> None:
        """Load related persisted event IDs for the selected incident."""
        row = getattr(index, "row", lambda: -1)()
        if not isinstance(row, int) or not 0 <= row < len(self._rows):
            return
        incident = self._rows[row]
        self._detail.setText(
            f"Инцидент {incident.id}; описание: {incident.summary}; максимальный уровень: "
            f"{display_enum(incident.max_severity)}; событий: {incident.event_count}; "
            f"открыт: {incident.opened_at_us}; обновлён: {incident.updated_at_us}; "
            "история статусов недоступна (схема v2 не хранит переходы)"
        )
        self._refresh.request(
            "security-related-events",
            lambda: self._security.query_security_events(
                EventQuery(incident_id=incident.id, limit=500, sort_by=EventSort.DETECTED_ASC)
            ),
        )

    def _previous_page(self) -> None:
        """Move to the previous bounded incident page."""
        self._offset = max(0, self._offset - self.PAGE_SIZE)
        self._request_incidents()

    def _next_page(self) -> None:
        """Move forward only after receiving a full bounded page."""
        if len(self._rows) == self.PAGE_SIZE:
            self._offset += self.PAGE_SIZE
            self._request_incidents()

    def _state_changed(self, resource: str, value: object) -> None:
        """Render the latest generation for each security resource."""
        state = cast(PageState[object], value)
        if resource == "security-sessions":
            self._render_sessions(state)
        elif resource == "security-incidents":
            self._render_incidents(state)
        elif resource == "security-related-events":
            self._render_related_events(state)

    def _render_sessions(self, state: PageState[object]) -> None:
        """Render session selector results."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            return
        outcome = state.value
        if not isinstance(outcome, (SecurityOutcome, NetworkOutcome)):
            return
        if not outcome.ok or outcome.value is None:
            if isinstance(outcome, (SecurityOutcome, NetworkOutcome)):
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
            self._session.setCurrentIndex(max(index, 0))
            self._session_changed(self._session.currentIndex())
        else:
            self._session_id = None
            self._model.set_rows(())
            self._status.setText(tr("no_incidents"))

    def _render_incidents(self, state: PageState[object]) -> None:
        """Render bounded incident snapshots and explicit empty/error states."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_incidents"))
            return
        if not isinstance(state.value, SecurityOutcome):
            return
        outcome = cast(SecurityOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        self._rows = cast(tuple[IncidentRecord, ...], outcome.value)
        self._model.set_rows(self._rows)
        self._previous.setEnabled(self._offset > 0)
        self._next.setEnabled(len(self._rows) == self.PAGE_SIZE)
        self._status.setText(tr("no_incidents") if not self._rows else tr("incidents_ready"))

    def _render_related_events(self, state: PageState[object]) -> None:
        """Populate related event IDs without inventing incident associations."""
        if state.status is PageStatus.ERROR:
            self._moderation_status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._moderation_status.setText(tr("loading_related_events"))
            return
        if not isinstance(state.value, SecurityOutcome):
            return
        outcome = cast(SecurityOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._moderation_status.setText(outcome.error_message)
            return
        self._related = cast(tuple[EventRecord, ...], outcome.value)
        self._event.clear()
        for event in self._related:
            self._event.addItem(f"{event.id} ({display_enum(event.status)})", event.id)
        enabled = bool(self._related) and not self._moderation_read_only
        self._acknowledge.setEnabled(enabled)
        self._close.setEnabled(enabled)
        if not self._related:
            self._moderation_status.setText(tr("no_linked_events"))
        else:
            self._moderation_status.setText(tr("current_event_state"))

    def _acknowledge_selected(self) -> None:
        """Submit acknowledgement for the selected linked event."""
        event_id = self._event.currentData()
        if isinstance(event_id, str):
            self._apply_moderation(self._security.acknowledge_security_event(event_id))

    def _close_selected(self) -> None:
        """Submit close for the selected linked event."""
        event_id = self._event.currentData()
        if isinstance(event_id, str):
            self._apply_moderation(self._security.close_security_event(event_id))

    def _apply_moderation(self, outcome: ModerationOutcome) -> None:
        """Render admission status and enter read-only mode after unavailable outcome."""
        if not outcome.ok or outcome.outcome is None:
            self._moderation_status.setText(outcome.error_message or tr("moderation_unavailable"))
            return
        if outcome.outcome is ModerationGatewayOutcome.ACCEPTED:
            self._moderation_status.setText(tr("command_accepted"))
        elif outcome.outcome is ModerationGatewayOutcome.QUEUE_FULL:
            self._moderation_status.setText(tr("command_queue_full"))
        else:
            self._moderation_read_only = True
            self._acknowledge.setEnabled(False)
            self._close.setEnabled(False)
            self._moderation_status.setText(tr("read_only_after_shutdown"))

    @staticmethod
    def _map_incident(incident: IncidentRecord) -> tuple[object, ...]:
        """Map an immutable incident snapshot to scalar table cells."""
        return (
            incident.id,
            incident.session_id,
            incident.summary,
            display_enum(incident.max_severity),
            incident.event_count,
            incident.updated_at_us,
        )
