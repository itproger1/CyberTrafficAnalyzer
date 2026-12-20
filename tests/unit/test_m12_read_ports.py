"""Тесты M12 Step 1 для read-only query ports и repository scope."""

import inspect
from contextlib import nullcontext

from cybertraffic_analyzer.application import ports
from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    DashboardSnapshot,
    EventQuery,
    EventRecord,
    FlowQuery,
    FlowRecord,
    IncidentQuery,
    IncidentRecord,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.application.ports import (
    CaptureSessionQueryPort,
    DashboardQueryPort,
    DetectionRuleRepositoryPort,
    FlowRepositoryPort,
    QueryRepositoryFactoryPort,
    QueryRepositoryScopePort,
    SecurityEventRepositoryPort,
    SecurityIncidentQueryPort,
)


def parameter_names(protocol: type, method: str) -> list[str]:
    """Return protocol method parameter names, including ``self``."""
    return list(inspect.signature(getattr(protocol, method)).parameters)


class FullSessionQuery:
    """Structural double for the session query port."""

    def sessions(self, query: SessionQuery) -> tuple[SessionRecord, ...]:
        return ()


class FullIncidentQuery:
    """Structural double for the incident query port."""

    def incidents(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]:
        return ()


class FullDashboardQuery:
    """Structural double for the dashboard query port."""

    def snapshot(self, query: DashboardQuery) -> DashboardSnapshot:
        raise AssertionError("test double is not expected to execute")


class FullFlowQuery:
    """Structural double for the existing flow query port."""

    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        return ()

    def protocol_totals(self, session_id: str) -> tuple:
        return ()


class FullEventQuery:
    """Structural double for the existing event query port."""

    def events(self, query: EventQuery) -> tuple[EventRecord, ...]:
        return ()


class FullRuleQuery:
    """Structural double for the existing detection-rule port."""

    def load_all(self) -> tuple:
        return ()

    def save(self, config: object) -> None:
        return None


class Scope:
    """Structural read-query scope double."""

    sessions = FullSessionQuery()
    flows = FullFlowQuery()
    events = FullEventQuery()
    incidents = FullIncidentQuery()
    dashboard = FullDashboardQuery()
    rules: DetectionRuleRepositoryPort = FullRuleQuery()


class Factory:
    """Structural query factory double."""

    def query_repositories(self):  # type: ignore[no-untyped-def]
        return nullcontext(Scope())


class TestM12ReadPorts:
    """Signatures, structural typing and separation from writer ports."""

    def test_query_port_signatures_match_contract(self) -> None:
        assert parameter_names(CaptureSessionQueryPort, "sessions") == ["self", "query"]
        assert parameter_names(SecurityIncidentQueryPort, "incidents") == ["self", "query"]
        assert parameter_names(DashboardQueryPort, "snapshot") == ["self", "query"]
        assert parameter_names(QueryRepositoryFactoryPort, "query_repositories") == ["self"]

    def test_query_ports_are_runtime_checkable(self) -> None:
        assert isinstance(FullSessionQuery(), CaptureSessionQueryPort)
        assert isinstance(FullIncidentQuery(), SecurityIncidentQueryPort)
        assert isinstance(FullDashboardQuery(), DashboardQueryPort)
        assert isinstance(Factory(), QueryRepositoryFactoryPort)
        with Factory().query_repositories() as scope:
            assert isinstance(scope, QueryRepositoryScopePort)

    def test_query_ports_do_not_extend_writer_incident_port(self) -> None:
        assert "upsert" not in vars(SecurityIncidentQueryPort)
        assert "incidents" in vars(SecurityIncidentQueryPort)
        assert ports.SecurityIncidentRepositoryPort is not SecurityIncidentQueryPort

    def test_existing_query_contracts_remain_reusable(self) -> None:
        assert parameter_names(FlowRepositoryPort, "flows") == ["self", "query"]
        assert parameter_names(FlowRepositoryPort, "protocol_totals") == ["self", "session_id"]
        assert parameter_names(SecurityEventRepositoryPort, "events") == ["self", "query"]
        assert FlowQuery.__name__ == "FlowQuery"
        assert EventQuery.__name__ == "EventQuery"
        assert FlowRecord.__name__ == "FlowRecord"
        assert EventRecord.__name__ == "EventRecord"
