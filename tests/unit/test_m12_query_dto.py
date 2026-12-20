"""Тесты M12 Step 1 для query DTO и immutable read projections."""

import dataclasses

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    DashboardQuery,
    DashboardSnapshot,
    EventRecord,
    IncidentQuery,
    IncidentRecord,
    PipelineSnapshot,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import ProtocolTotal
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol

START_US = 1_700_000_000_000_000


def make_session_record(**overrides: object) -> SessionRecord:
    """Build a valid session projection with point overrides."""
    values: dict[str, object] = {
        "id": "session-1",
        "source_kind": CaptureKind.FILE,
        "source_ref": "sample.pcap",
        "state": SessionState.OPEN,
        "started_at_us": START_US,
        "finished_at_us": None,
        "frames_received": 10,
        "frames_dropped": 1,
        "decode_errors": 0,
        "last_error": None,
    }
    values.update(overrides)
    return SessionRecord(**values)  # type: ignore[arg-type]


def make_incident_record(**overrides: object) -> IncidentRecord:
    """Build a valid incident projection with point overrides."""
    values: dict[str, object] = {
        "id": "incident-1",
        "session_id": "session-1",
        "summary": "Port scan",
        "opened_at_us": START_US,
        "updated_at_us": START_US,
        "event_count": 1,
        "max_severity": Severity.HIGH,
    }
    values.update(overrides)
    return IncidentRecord(**values)  # type: ignore[arg-type]


def make_event_record() -> EventRecord:
    """Build one valid event projection for dashboard tests."""
    return EventRecord(
        id="event-1",
        session_id="session-1",
        rule_id="port_scan",
        incident_id="incident-1",
        severity=Severity.HIGH,
        title="Port scan",
        evidence=(EvidenceItem(label="port", value="22"),),
        detected_at_us=START_US,
        repeat_count=1,
        suppressed_until_us=None,
        status=EventStatus.NEW,
    )


def make_pipeline_snapshot() -> PipelineSnapshot:
    """Build a valid immutable pipeline snapshot."""
    return PipelineSnapshot(
        session_id="session-1",
        session_state=SessionState.OPEN,
        statistics=CaptureStatistics(),
    )


class TestQueryDtos:
    """Query DTO validation and defaults."""

    def test_queries_are_frozen_and_slotted(self) -> None:
        values = (
            SessionQuery(),
            IncidentQuery(),
            DashboardQuery(),
        )
        for value in values:
            assert dataclasses.is_dataclass(value)
            assert "__dict__" not in dir(value)
            field_name = dataclasses.fields(value)[0].name
            with pytest.raises(dataclasses.FrozenInstanceError):
                setattr(value, field_name, getattr(value, field_name))

    def test_session_query_accepts_filters_and_boundaries(self) -> None:
        query = SessionQuery(
            states=(SessionState.CLOSED,),
            source_kind=CaptureKind.FILE,
            limit=1,
        )
        assert query.states == (SessionState.CLOSED,)
        assert query.limit == 1

    @pytest.mark.parametrize("bad_limit", [0, -1])
    def test_session_query_rejects_non_positive_limit(self, bad_limit: int) -> None:
        with pytest.raises(ValueError, match="Ограничение выборки"):
            SessionQuery(limit=bad_limit)

    def test_session_query_rejects_mutable_or_foreign_filters(self) -> None:
        with pytest.raises(ValueError, match="кортежем"):
            SessionQuery(states=[SessionState.OPEN])  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="SessionState"):
            SessionQuery(states=(EventStatus.NEW,))  # type: ignore[arg-type]

    def test_incident_query_accepts_optional_session_and_severity(self) -> None:
        query = IncidentQuery(session_id="session-1", severities=(Severity.CRITICAL,), limit=1)
        assert query.session_id == "session-1"
        assert query.severities == (Severity.CRITICAL,)

    def test_incident_query_rejects_empty_session_and_foreign_severity(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор сессии"):
            IncidentQuery(session_id="")
        with pytest.raises(ValueError, match="Severity"):
            IncidentQuery(severities=(EventStatus.NEW,))  # type: ignore[arg-type]

    def test_dashboard_query_allows_zero_recent_events(self) -> None:
        query = DashboardQuery(recent_events_limit=0)
        assert query.recent_events_limit == 0

    @pytest.mark.parametrize("bad_limit", [-1])
    def test_dashboard_query_rejects_negative_recent_events(self, bad_limit: int) -> None:
        with pytest.raises(ValueError, match="Лимит последних событий"):
            DashboardQuery(recent_events_limit=bad_limit)


class TestReadRecords:
    """Read projections validate schema lifecycle and aggregate invariants."""

    def test_session_record_accepts_open_and_closed_boundaries(self) -> None:
        assert make_session_record().finished_at_us is None
        closed = make_session_record(
            state=SessionState.CLOSED,
            finished_at_us=START_US,
        )
        assert closed.finished_at_us == START_US

    @pytest.mark.parametrize(
        "overrides",
        [
            {"id": ""},
            {"started_at_us": 0},
            {"frames_received": -1},
            {"state": SessionState.CLOSED, "finished_at_us": None},
            {"state": SessionState.OPEN, "finished_at_us": START_US},
        ],
    )
    def test_session_record_rejects_invalid_values(self, overrides: dict[str, object]) -> None:
        with pytest.raises(ValueError):
            make_session_record(**overrides)

    def test_incident_record_is_frozen_and_validates_time_and_count(self) -> None:
        record = make_incident_record()
        assert record.max_severity is Severity.HIGH
        with pytest.raises(dataclasses.FrozenInstanceError):
            record.event_count = 2  # type: ignore[misc]
        with pytest.raises(ValueError, match="раньше открытия"):
            make_incident_record(updated_at_us=START_US - 1)
        with pytest.raises(ValueError, match="не меньше одного"):
            make_incident_record(event_count=0)

    def test_dashboard_snapshot_keeps_immutable_nested_projections(self) -> None:
        snapshot = DashboardSnapshot(
            sessions_total=2,
            sessions_active=1,
            flows_total=3,
            events_total=4,
            incidents_total=1,
            protocol_totals=(ProtocolTotal(TransportProtocol.TCP, 3, 120),),
            recent_events=(make_event_record(),),
            pipeline=make_pipeline_snapshot(),
        )
        assert snapshot.pipeline is not None
        assert snapshot.recent_events[0].id == "event-1"
        with pytest.raises(dataclasses.FrozenInstanceError):
            snapshot.events_total = 5  # type: ignore[misc]

    def test_dashboard_snapshot_rejects_mutable_collections_and_bad_totals(self) -> None:
        values: dict[str, object] = {
            "sessions_total": 1,
            "sessions_active": 0,
            "flows_total": 0,
            "events_total": 0,
            "incidents_total": 0,
            "protocol_totals": [],
            "recent_events": (),
            "pipeline": None,
        }
        with pytest.raises(ValueError, match="protocol_totals"):
            DashboardSnapshot(**values)  # type: ignore[arg-type]
        values["protocol_totals"] = ()
        values["sessions_active"] = 2
        with pytest.raises(ValueError, match="Активных сессий"):
            DashboardSnapshot(**values)  # type: ignore[arg-type]
