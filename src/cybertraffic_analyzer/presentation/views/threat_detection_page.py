"""Threat Detection page for persisted events and bounded moderation admission."""

from __future__ import annotations

from typing import TypeVar, cast

from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGridLayout,
    QLabel,
    QLineEdit,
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
from cybertraffic_analyzer.presentation.controllers.network_controller import NetworkController
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    DetectionRuleRow,
    ModerationOutcome,
    SecurityController,
    SecurityOutcome,
)
from cybertraffic_analyzer.presentation.i18n import display_enum, tr

_EnumT = TypeVar("_EnumT")


class ThreatDetectionPage(QWidget):
    """Render persisted detection events without invoking the Detection Engine."""

    PAGE_SIZE = 50

    def __init__(
        self,
        security_controller: SecurityController,
        network_controller: NetworkController,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build the page over shared query and moderation boundaries."""
        super().__init__(parent)
        self._security = security_controller
        self._network = network_controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._session_id: str | None = None
        self._offset = 0
        self._rows: tuple[EventRecord, ...] = ()
        self._rules: tuple[DetectionRuleRow, ...] = ()
        self._moderation_read_only = False

        self._session = QComboBox(self)
        self._session.currentIndexChanged.connect(self._session_changed)
        self._severity = QComboBox(self)
        self._severity.addItem(tr("all"), None)
        for severity in Severity:
            self._severity.addItem(display_enum(severity), severity)
        self._rule = QComboBox(self)
        self._rule.addItem(tr("all"), None)
        self._status_filter = QComboBox(self)
        self._status_filter.addItem(tr("all"), None)
        for status in EventStatus:
            self._status_filter.addItem(display_enum(status), status)
        self._start = QLineEdit(self)
        self._start.setPlaceholderText(tr("start_us"))
        self._end = QLineEdit(self)
        self._end.setPlaceholderText(tr("end_us"))
        self._sort = QComboBox(self)
        for sort in EventSort:
            self._sort.addItem(display_enum(sort), sort)
        apply_button = QPushButton(tr("apply"), self)
        apply_button.clicked.connect(self._apply_filters)

        filters = QFormLayout()
        filters.addRow(tr("session"), self._session)
        filters.addRow(tr("severity"), self._severity)
        filters.addRow(tr("rule"), self._rule)
        filters.addRow(tr("status"), self._status_filter)
        filters.addRow("Обнаружено от", self._start)
        filters.addRow("Обнаружено до", self._end)
        filters.addRow(tr("sort"), self._sort)
        filters.addRow(apply_button)

        self._model = PagedTableModel(
            (
                tr("event_id"),
                tr("rule"),
                tr("severity"),
                tr("status"),
                tr("detected"),
                tr("repeat"),
                tr("incident_id"),
            ),
            self._map_event,
            self,
            severity_column=2,
        )
        self._table = QTableView(self)
        self._table.setModel(self._model)
        configure_table_view(self._table)
        self._table.doubleClicked.connect(self._event_selected)
        self._previous = QPushButton(tr("previous"), self)
        self._next = QPushButton(tr("next"), self)
        self._previous.clicked.connect(self._previous_page)
        self._next.clicked.connect(self._next_page)
        self._status = QLabel(tr("loading_events"), self)
        self._detail = QLabel(tr("selected_event_hint"), self)
        self._detail.setWordWrap(True)
        self._acknowledge = QPushButton(tr("acknowledge"), self)
        self._close = QPushButton(tr("close"), self)
        self._acknowledge.clicked.connect(self._acknowledge_selected)
        self._close.clicked.connect(self._close_selected)
        self._moderation_status = QLabel("Действия доступны после выбора события", self)
        self._moderation_status.setWordWrap(True)

        navigation = QGridLayout()
        navigation.addWidget(self._previous, 0, 0)
        navigation.addWidget(self._next, 0, 1)
        navigation.addWidget(self._status, 0, 2)
        moderation = QGridLayout()
        moderation.addWidget(self._acknowledge, 0, 0)
        moderation.addWidget(self._close, 0, 1)
        moderation.addWidget(self._moderation_status, 0, 2)

        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.addWidget(
            PageHeader(
                "Детектирование угроз",
                tr("threat_hint"),
                self,
            )
        )
        filters_panel = Panel("Фильтры событий", self)
        filters_panel.content_layout.addLayout(filters)
        layout.addWidget(filters_panel)
        table_panel = Panel("События безопасности", self)
        table_panel.content_layout.addWidget(self._table)
        table_panel.content_layout.addLayout(navigation)
        layout.addWidget(table_panel, 1)
        detail_panel = Panel("Детали события и модерация", self)
        detail_panel.content_layout.addWidget(self._detail)
        detail_panel.content_layout.addLayout(moderation)
        layout.addWidget(detail_panel)

        self._refresh.state_changed.connect(self._state_changed)
        self._load_sessions()
        self._load_rules()

    @property
    def model(self) -> PagedTableModel[EventRecord]:
        """Expose the immutable event page model for presentation tests."""
        return self._model

    def refresh(self) -> None:
        """Refresh session/rule selectors and the current bounded event page."""
        self._load_sessions()
        self._load_rules()
        if self._session_id is not None:
            self._request_events()

    def _load_sessions(self) -> None:
        """Load a bounded session selector through NetworkController."""
        self._refresh.request(
            "threat-sessions",
            lambda: self._network.query_capture_sessions(SessionQuery(limit=500)),
        )

    def _load_rules(self) -> None:
        """Load rule labels from the existing detection-rule query path."""
        self._refresh.request("threat-rules", self._security.query_detection_rules)

    def _session_changed(self, index: int) -> None:
        """Invalidate the old event generation on session switch."""
        value = self._session.itemData(index)
        self._session_id = value if isinstance(value, str) else None
        self._offset = 0
        if self._session_id is not None:
            self._request_events()

    def _apply_filters(self) -> None:
        """Submit one immutable event query snapshot."""
        self._offset = 0
        if self._session_id is not None:
            self._request_events()

    def _request_events(self) -> None:
        """Keep filtering/sorting/pagination at the query boundary."""
        if self._session_id is None:
            return
        try:
            start_us = int(self._start.text()) if self._start.text() else None
            end_us = int(self._end.text()) if self._end.text() else None
            query = EventQuery(
                session_id=self._session_id,
                statuses=self._enum_filter(self._status_filter, EventStatus),
                severities=self._enum_filter(self._severity, Severity),
                rule_id=self._rule.currentData(),
                start_us=start_us,
                end_us=end_us,
                sort_by=cast(EventSort, self._sort.currentData()),
                limit=PageRequest(offset=self._offset, limit=self.PAGE_SIZE).limit,
                offset=self._offset,
            )
        except (TypeError, ValueError) as error:
            self._status.setText(str(error) or "Некорректный фильтр событий")
            return
        self._refresh.request(
            "threat-events",
            lambda: self._security.query_security_events(query),
        )

    @staticmethod
    def _enum_filter(combo: QComboBox, enum_type: type[_EnumT]) -> tuple[_EnumT, ...]:
        """Return either an empty filter or one selected enum value."""
        value = combo.currentData()
        return () if value is None else (cast(_EnumT, value),)

    def _event_selected(self, index: object) -> None:
        """Show an immutable event projection and enable bounded moderation."""
        row = getattr(index, "row", lambda: -1)()
        if not isinstance(row, int) or not 0 <= row < len(self._rows):
            return
        self._render_detail(self._rows[row])

    def _previous_page(self) -> None:
        """Move to the previous bounded page."""
        self._offset = max(0, self._offset - self.PAGE_SIZE)
        self._request_events()

    def _next_page(self) -> None:
        """Move forward only after receiving a full bounded page."""
        if len(self._rows) == self.PAGE_SIZE:
            self._offset += self.PAGE_SIZE
            self._request_events()

    def _state_changed(self, resource: str, value: object) -> None:
        """Render only the latest generation for its query resource."""
        state = cast(PageState[object], value)
        if resource == "threat-sessions":
            self._render_sessions(state)
        elif resource == "threat-rules":
            self._render_rules(state)
        elif resource == "threat-events":
            self._render_events(state)

    def _render_sessions(self, state: PageState[object]) -> None:
        """Render session selector results."""
        if state.status is PageStatus.ERROR or state.status is PageStatus.LOADING:
            if state.status is PageStatus.ERROR:
                self._status.setText(state.error_message)
            return
        outcome = cast(SecurityOutcome[object], state.value)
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
            self._session.setCurrentIndex(max(index, 0))
            self._session_changed(self._session.currentIndex())
        else:
            self._session_id = None
            self._model.set_rows(())
            self._status.setText("Сохранённых сессий безопасности нет")

    def _render_rules(self, state: PageState[object]) -> None:
        """Populate rule filter labels from immutable presentation rows."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING or not isinstance(state.value, SecurityOutcome):
            return
        outcome = cast(SecurityOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        self._rules = cast(tuple[DetectionRuleRow, ...], outcome.value)
        self._rule.blockSignals(True)
        self._rule.clear()
        self._rule.addItem(tr("all"), None)
        for rule in self._rules:
            self._rule.addItem(rule.rule_id, rule.rule_id)
        self._rule.blockSignals(False)

    def _render_events(self, state: PageState[object]) -> None:
        """Render bounded event rows and truthful empty/error states."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_events"))
            return
        if not isinstance(state.value, SecurityOutcome):
            return
        outcome = cast(SecurityOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message)
            return
        self._rows = cast(tuple[EventRecord, ...], outcome.value)
        self._model.set_rows(self._rows)
        self._previous.setEnabled(self._offset > 0)
        self._next.setEnabled(len(self._rows) == self.PAGE_SIZE)
        self._status.setText(tr("no_events") if not self._rows else tr("events_ready"))

    def _render_detail(self, event: EventRecord) -> None:
        """Display only persisted evidence/context and explicit unavailable values."""
        evidence = "; ".join(f"{item.label}={item.value}" for item in event.evidence)
        self._detail.setText(
            f"Событие {event.id}; правило={event.rule_id}; уровень={display_enum(event.severity)}; "
            f"обнаружено={event.detected_at_us}; повторов={event.repeat_count}; "
            f"инцидент={event.incident_id or tr('unavailable')}; "
            f"подавлено_до={event.suppressed_until_us or tr('unavailable')}; "
            f"контекст источника/назначения={tr('unavailable')}; "
            f"улики={evidence or tr('unavailable')}"
        )
        self._acknowledge.setEnabled(not self._moderation_read_only)
        self._close.setEnabled(not self._moderation_read_only)
        self._acknowledge.setProperty("event_id", event.id)
        self._close.setProperty("event_id", event.id)
        self._moderation_status.setText("Действия доступны; подтверждение сохранения недоступно")

    def _acknowledge_selected(self) -> None:
        """Submit acknowledgement through SecurityController only."""
        event_id = self._acknowledge.property("event_id")
        if isinstance(event_id, str):
            self._apply_moderation(self._security.acknowledge_security_event(event_id))

    def _close_selected(self) -> None:
        """Submit close through SecurityController only."""
        event_id = self._close.property("event_id")
        if isinstance(event_id, str):
            self._apply_moderation(self._security.close_security_event(event_id))

    def _apply_moderation(self, outcome: ModerationOutcome) -> None:
        """Distinguish admission from commit and enter read-only mode if unavailable."""
        if not outcome.ok or outcome.outcome is None:
            self._moderation_status.setText(outcome.error_message or tr("moderation_unavailable"))
            return
        status = outcome.outcome
        if status is ModerationGatewayOutcome.ACCEPTED:
            self._moderation_status.setText(tr("command_accepted"))
        elif status is ModerationGatewayOutcome.QUEUE_FULL:
            self._moderation_status.setText(tr("command_queue_full"))
        else:
            self._moderation_read_only = True
            self._acknowledge.setEnabled(False)
            self._close.setEnabled(False)
            self._moderation_status.setText(tr("read_only_after_shutdown"))

    @staticmethod
    def _map_event(event: EventRecord) -> tuple[object, ...]:
        """Map an immutable event projection to scalar table cells."""
        return (
            event.id,
            event.rule_id,
            display_enum(event.severity),
            display_enum(event.status),
            event.detected_at_us,
            event.repeat_count,
            event.incident_id or tr("unavailable"),
        )
