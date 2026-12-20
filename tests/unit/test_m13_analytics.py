"""Unit tests for M13 Step 6 immutable analytics/controller projections."""

from __future__ import annotations

import os
from typing import cast

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.network_dto import (
    AnalyticsIncidentTotal,
    AnalyticsProtocolSeriesPoint,
    AnalyticsProtocolTotal,
    AnalyticsQuery,
    AnalyticsRuleTotal,
    AnalyticsSeriesPoint,
    AnalyticsSessionComparison,
    AnalyticsSessionProtocolTotal,
    AnalyticsSeverityTotal,
    AnalyticsSnapshot,
    DashboardSnapshot,
)
from cybertraffic_analyzer.domain.security.entities.detection import Severity
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.controllers.analytics_controller import (
    AnalyticsController,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import (
    DashboardView,
    NetworkController,
)
from cybertraffic_analyzer.presentation.views.analytics_page import AnalyticsPage
from cybertraffic_analyzer.presentation.views.overview_page import OverviewPage

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for Overview/Analytics construction."""
    return QApplication.instance() or QApplication([])


class _UseCase:
    """Minimal injected application boundary for controller tests."""

    def __init__(self, value: object) -> None:
        self.value = value

    def execute(self, _query: AnalyticsQuery) -> object:
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def _snapshot() -> AnalyticsSnapshot:
    """Build one complete immutable analytics snapshot."""
    return AnalyticsSnapshot(
        series=(AnalyticsSeriesPoint(100, 200, 1, 2, 3, 4),),
        protocols=(AnalyticsProtocolTotal(TransportProtocol.TCP, 1, 2, 3, 1.0),),
        severities=(AnalyticsSeverityTotal(Severity.HIGH, 4),),
        rules=(AnalyticsRuleTotal("rule-a", 4),),
        incidents=(AnalyticsIncidentTotal(Severity.HIGH, 1),),
        sessions=(AnalyticsSessionComparison("s-1", 1, 2, 3, 4, 1),),
        protocol_series=(AnalyticsProtocolSeriesPoint(100, 200, TransportProtocol.TCP, 1, 2, 3),),
        session_protocols=(AnalyticsSessionProtocolTotal("s-1", TransportProtocol.TCP, 1, 2, 3),),
    )


def test_analytics_controller_maps_all_immutable_families() -> None:
    """Controller exposes labels and bounded rows without domain enums to GUI."""
    controller = AnalyticsController(cast(object, _UseCase(_snapshot())))
    outcome = controller.query(AnalyticsQuery((), 100, 200, 100))

    assert outcome.ok
    assert outcome.value is not None
    assert outcome.value.protocols[0].protocol == "tcp"
    assert outcome.value.severities[0].severity == "high"
    assert outcome.value.protocol_series[0].bytes == 3
    assert outcome.value.session_protocols[0].session_id == "s-1"


def test_analytics_controller_returns_explicit_error_outcome() -> None:
    """Application failures do not become fabricated empty analytics."""
    controller = AnalyticsController(cast(object, _UseCase(RuntimeError("query failed"))))
    outcome = controller.query(AnalyticsQuery((), 100, 200, 100))

    assert not outcome.ok
    assert outcome.value is None
    assert outcome.error_message == "query failed"


def test_overview_renders_real_empty_totals_and_unavailable_live_state(qapp: QApplication) -> None:
    """Overview keeps zero persisted totals and states absent live health explicitly."""
    dashboard = DashboardView(0, 0, 0, 0, 0, (), (), None)
    network = NetworkController(
        cast(object, _UseCase(())),
        cast(object, _UseCase(())),
        cast(object, _UseCase(())),
        cast(object, _UseCase(DashboardSnapshot(0, 0, 0, 0, 0, (), (), None))),
        cast(object, _UseCase(())),
    )
    executor = QueryExecutor()
    try:
        page = OverviewPage(network, None, executor)
        page._render_dashboard(dashboard)  # type: ignore[attr-defined]
        assert page._labels["sessions"].text() == "0"  # type: ignore[attr-defined]
        assert "Недоступно" in page._labels["health"].text()  # type: ignore[attr-defined]
    finally:
        assert executor.shutdown(1.0).status.value == "completed"


def test_analytics_page_exposes_bounded_projection_tables(qapp: QApplication) -> None:
    """Analytics page uses shared query infrastructure for all bounded row families."""
    executor = QueryExecutor()
    try:
        page = AnalyticsPage(
            AnalyticsController(cast(object, _UseCase(_snapshot()))),
            None,
            executor,
        )
        assert set(page._models) == {  # type: ignore[attr-defined]
            "series",
            "protocol_series",
            "protocols",
            "severities",
            "rules",
            "incidents",
            "sessions",
            "session_protocols",
        }
    finally:
        assert executor.shutdown(1.0).status.value == "completed"
