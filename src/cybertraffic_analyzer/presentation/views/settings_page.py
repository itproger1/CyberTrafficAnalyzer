"""Read-only Settings and Platform Diagnostics page."""

from __future__ import annotations

from typing import cast

from PySide6.QtWidgets import QLabel, QTableView, QVBoxLayout, QWidget

from cybertraffic_analyzer import __version__
from cybertraffic_analyzer.presentation.components.page_state import PageState, PageStatus
from cybertraffic_analyzer.presentation.components.paged_table_model import PagedTableModel
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.components.refresh_coordinator import RefreshCoordinator
from cybertraffic_analyzer.presentation.components.ui_primitives import (
    PageHeader,
    Panel,
    configure_table_view,
)
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsController,
    DiagnosticsOutcome,
    PlatformDiagnosticsView,
    PlatformInterfaceView,
    _state,
)
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    DetectionRuleRow,
    SecurityController,
    SecurityOutcome,
)
from cybertraffic_analyzer.presentation.i18n import display_enum, tr


class SettingsPage(QWidget):
    """Display real detection settings and best-effort platform diagnostics."""

    def __init__(
        self,
        diagnostics_controller: DiagnosticsController,
        security_controller: SecurityController,
        query_executor: QueryExecutor,
        parent: QWidget | None = None,
    ) -> None:
        """Build read-only models over the shared bounded query executor."""
        super().__init__(parent)
        self._diagnostics = diagnostics_controller
        self._security = security_controller
        self._refresh = RefreshCoordinator(query_executor, self)
        self._labels: dict[str, QLabel] = {}

        self._status = QLabel(tr("loading_diagnostics"), self)
        self._status.setWordWrap(True)
        read_only = QLabel(tr("read_only_settings"), self)
        read_only.setWordWrap(True)

        summary = QTableView(self)
        configure_table_view(summary)
        self._summary_model = PagedTableModel(("Показатель", "Значение"), self._map_pair, self)
        summary.setModel(self._summary_model)

        interfaces = QTableView(self)
        configure_table_view(interfaces)
        self._interfaces_model = PagedTableModel(
            ("ID", "Имя", "Сеть", "Захват", "Потери драйвера", "Темп", "Адреса", "Предупреждение"),
            self._map_interface,
            self,
        )
        interfaces.setModel(self._interfaces_model)

        defaults = QTableView(self)
        configure_table_view(defaults)
        self._defaults_model = PagedTableModel(("Параметр", "Значение"), self._map_pair, self)
        defaults.setModel(self._defaults_model)

        rules = QTableView(self)
        configure_table_view(rules)
        self._rules_model = PagedTableModel(
            ("Правило", "Название", "Уровень", "Включено", "Окно", "Порог", "Пауза", "Параметры"),
            self._map_rule,
            self,
            severity_column=2,
        )
        rules.setModel(self._rules_model)

        layout = QVBoxLayout(self)
        layout.addWidget(
            PageHeader(
                tr("settings_title"),
                "Проверяйте доступность платформы и фактические параметры конвейера.",
                self,
            )
        )
        layout.addWidget(self._status)
        layout.addWidget(read_only)
        platform_panel = Panel(tr("platform"), self)
        platform_panel.content_layout.addWidget(summary)
        layout.addWidget(platform_panel)
        interfaces_panel = Panel(tr("network_interfaces"), self)
        interfaces_panel.content_layout.addWidget(interfaces)
        layout.addWidget(interfaces_panel)
        defaults_panel = Panel(tr("capture_defaults"), self)
        defaults_panel.content_layout.addWidget(defaults)
        layout.addWidget(defaults_panel)
        rules_panel = Panel(tr("detection_rules"), self)
        rules_panel.content_layout.addWidget(rules)
        layout.addWidget(rules_panel)

        self._refresh.state_changed.connect(self._state_changed)
        self.refresh()

    def refresh(self) -> None:
        """Refresh diagnostics and existing detection-rule projections."""
        self._refresh.request("platform-diagnostics", self._diagnostics.query)
        self._refresh.request("settings-rules", self._security.query_detection_rules)

    def _state_changed(self, resource: str, value: object) -> None:
        """Render each bounded resource through its typed controller outcome."""
        state = cast(PageState[object], value)
        if resource == "platform-diagnostics":
            self._render_diagnostics(state)
        elif resource == "settings-rules":
            self._render_rules(state)

    def _render_diagnostics(self, state: PageState[object]) -> None:
        """Render partial/unavailable diagnostics without fabricating values."""
        if state.status is PageStatus.LOADING:
            self._status.setText(tr("loading_diagnostics"))
            return
        if state.status is PageStatus.EMPTY:
            self._summary_model.set_rows(())
            self._interfaces_model.set_rows(())
            self._defaults_model.set_rows(())
            self._status.setText(tr("no_diagnostics"))
            return
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if not isinstance(state.value, DiagnosticsOutcome):
            return
        outcome = cast(DiagnosticsOutcome[object], state.value)
        if not outcome.ok or not isinstance(outcome.value, PlatformDiagnosticsView):
            self._status.setText(outcome.error_message or tr("diagnostics_unavailable"))
            return
        view = outcome.value
        self._summary_model.set_rows(
            (
                (tr("platform"), view.platform),
                (tr("python"), view.python_version or tr("unavailable")),
                (
                    tr("driver"),
                    f"{display_enum(view.driver_name)}: "
                    f"{display_enum(_state(view.driver_available))}",
                ),
                (
                    tr("permissions"),
                    f"{display_enum(_state(view.permissions_granted))} — {view.permission_message}",
                ),
                (tr("capture_readiness"), display_enum(_state(view.capture_ready))),
                (tr("warnings"), " | ".join(view.warnings) or tr("none")),
                (tr("errors"), " | ".join(view.errors) or tr("none")),
                (tr("version"), __version__),
            )
        )
        self._interfaces_model.set_rows(view.interfaces)
        self._defaults_model.set_rows(view.capture_defaults)
        status_message = (
            tr("diagnostics_stale") if state.status is PageStatus.STALE else tr("diagnostics_ready")
        )
        self._status.setText(status_message)

    def _render_rules(self, state: PageState[object]) -> None:
        """Render rule configuration from the existing read-only query path."""
        if state.status is PageStatus.ERROR:
            self._status.setText(state.error_message)
            return
        if state.status is PageStatus.EMPTY:
            self._rules_model.set_rows(())
            self._status.setText(tr("no_rules"))
            return
        if state.status is PageStatus.LOADING or not isinstance(state.value, SecurityOutcome):
            return
        outcome = cast(SecurityOutcome[object], state.value)
        if not outcome.ok or outcome.value is None:
            self._status.setText(outcome.error_message or tr("rule_unavailable"))
            return
        self._rules_model.set_rows(cast(tuple[DetectionRuleRow, ...], outcome.value))

    @staticmethod
    def _map_pair(row: tuple[str, str]) -> tuple[object, ...]:
        """Map one immutable key/value row."""
        return row

    @staticmethod
    def _map_interface(row: PlatformInterfaceView) -> tuple[object, ...]:
        """Map one interface diagnostics projection."""
        return (
            row.id,
            row.name,
            tr("yes") if row.is_up else tr("no"),
            display_enum(_state(row.capture_ready)),
            display_enum(_state(row.reports_driver_drops)),
            display_enum(_state(row.supports_pacing)),
            ", ".join(row.addresses) or tr("unavailable"),
            row.warning or "",
        )

    @staticmethod
    def _map_rule(row: DetectionRuleRow) -> tuple[object, ...]:
        """Map existing rule read projections without exposing domain objects."""
        return (
            row.rule_id,
            row.title,
            row.severity,
            tr("yes") if row.enabled else tr("no"),
            row.window_ms,
            row.threshold,
            row.cooldown_ms,
            ", ".join(f"{key}={value}" for key, value in row.params) or tr("none"),
        )
