"""Юнит-тесты DTO репозиториев и конвейера (M10 Шаг 1, CONTRACT §12).

Проверяются: создание корректных DTO, отклонение некорректных данных,
неизменяемость, корректность ``Optional``-полей и семантика ``WriteCommand``.
Файл автономен: общих фикстур нет (``conftest.py`` запрещён контрактом).
"""

import dataclasses

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    EventIncidentCommand,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    EventQuery,
    EventRecord,
    FlowBatchCommand,
    FlowQuery,
    FlowRecord,
    PipelineConfig,
    PipelineSnapshot,
    SessionFailCommand,
    SessionFinishCommand,
    SessionProgressCommand,
    WriteCommand,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowKey,
    FlowState,
    NetworkFlow,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    MAX_PORT,
    TransportProtocol,
)

START_US = 1_700_000_000_000_000


def make_flow(flow_id: str = "f-1") -> NetworkFlow:
    """Поток-пример для команд записи."""
    return NetworkFlow(
        id=flow_id,
        session_id="s-1",
        key=FlowKey(
            src_addr="10.0.0.1",
            dst_addr="10.0.0.2",
            protocol=TransportProtocol.TCP,
            src_port=1000,
            dst_port=80,
        ),
        state=FlowState.OPEN,
        first_seen_us=START_US,
        last_seen_us=START_US + 5,
        packets_up=2,
        packets_down=1,
        bytes_up=120,
        bytes_down=60,
        syn_count=1,
        synack_seen=True,
        dns_queries=0,
        initiator_addr="10.0.0.1",
        initiator_by_syn=True,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def make_event(event_id: str = "e-1") -> SecurityEvent:
    """Событие-пример для команды записи."""
    return SecurityEvent(
        id=event_id,
        session_id="s-1",
        rule_id="port-scan",
        severity=Severity.HIGH,
        title="Сканирование портов",
        detected_at_us=START_US,
        evidence=(EvidenceItem(label="порт", value="22"),),
        suppression_key="s-1:port-scan:10.0.0.1",
        repeat_count=1,
        status=EventStatus.NEW,
    )


def make_session(state: SessionState = SessionState.OPEN) -> CaptureSession:
    """Сессия-пример для терминальных команд."""
    finished = START_US + 100 if state in (SessionState.CLOSED, SessionState.FAILED) else None
    return CaptureSession(
        id="s-1",
        kind=CaptureKind.FILE,
        source_ref="sample.pcap",
        state=state,
        started_at_us=START_US,
        finished_at_us=finished,
        statistics=CaptureStatistics(),
    )


def make_flow_record(**overrides: object) -> FlowRecord:
    """Корректная строка FLOW с точечными переопределениями."""
    base: dict[str, object] = {
        "id": "f-1",
        "session_id": "s-1",
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "src_port": 1000,
        "dst_port": 80,
        "protocol": TransportProtocol.TCP,
        "first_seen_us": START_US,
        "last_seen_us": START_US + 5,
        "packets_up": 2,
        "packets_down": 1,
        "bytes_up": 120,
        "bytes_down": 60,
        "state": FlowState.OPEN,
    }
    base.update(overrides)
    return FlowRecord(**base)  # type: ignore[arg-type]


def make_event_record(**overrides: object) -> EventRecord:
    """Корректная строка SECURITY_EVENT с точечными переопределениями."""
    base: dict[str, object] = {
        "id": "e-1",
        "session_id": "s-1",
        "rule_id": "port-scan",
        "incident_id": None,
        "severity": Severity.HIGH,
        "title": "Сканирование портов",
        "evidence": (EvidenceItem(label="порт", value="22"),),
        "detected_at_us": START_US,
        "repeat_count": 1,
        "suppressed_until_us": None,
        "status": EventStatus.NEW,
    }
    base.update(overrides)
    return EventRecord(**base)  # type: ignore[arg-type]


class TestFlowQuery:
    """Запрос потоков: валидация и значения по умолчанию."""

    def test_accepts_minimal_session_id(self) -> None:
        query = FlowQuery(session_id="s-1")
        assert query.states == ()
        assert query.limit is None

    def test_accepts_states_and_limit(self) -> None:
        query = FlowQuery(
            session_id="s-1",
            states=(FlowState.OPEN, FlowState.CLOSED),
            limit=10,
        )
        assert query.limit == 10

    @pytest.mark.parametrize("session_id", [""])
    def test_rejects_empty_session_id(self, session_id: str) -> None:
        with pytest.raises(ValueError, match="Идентификатор сессии"):
            FlowQuery(session_id=session_id)

    def test_rejects_foreign_state_element(self) -> None:
        with pytest.raises(ValueError, match="FlowState"):
            FlowQuery(session_id="s-1", states=(EventStatus.NEW,))  # type: ignore[arg-type]

    @pytest.mark.parametrize("limit", [0, -1])
    def test_rejects_non_positive_limit(self, limit: int) -> None:
        with pytest.raises(ValueError, match="Ограничение выборки"):
            FlowQuery(session_id="s-1", limit=limit)

    def test_is_frozen(self) -> None:
        query = FlowQuery(session_id="s-1")
        with pytest.raises(dataclasses.FrozenInstanceError):
            query.limit = 5  # type: ignore[misc]


class TestEventQuery:
    """Запрос событий: Optional-сессия, фильтры, лимит."""

    def test_defaults_cover_all_sessions(self) -> None:
        query = EventQuery()
        assert query.session_id is None
        assert query.statuses == ()
        assert query.severities == ()
        assert query.limit is None

    def test_accepts_filters(self) -> None:
        query = EventQuery(
            session_id="s-1",
            statuses=(EventStatus.NEW,),
            severities=(Severity.CRITICAL,),
            limit=5,
        )
        assert query.session_id == "s-1"

    def test_rejects_empty_session_string(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор сессии"):
            EventQuery(session_id="")

    def test_rejects_foreign_status_element(self) -> None:
        with pytest.raises(ValueError, match="EventStatus"):
            EventQuery(statuses=(FlowState.OPEN,))  # type: ignore[arg-type]

    def test_rejects_foreign_severity_element(self) -> None:
        with pytest.raises(ValueError, match="Severity"):
            EventQuery(severities=("high",))  # type: ignore[arg-type]

    def test_rejects_non_positive_limit(self) -> None:
        with pytest.raises(ValueError, match="Ограничение выборки"):
            EventQuery(limit=0)

    def test_is_frozen(self) -> None:
        query = EventQuery()
        with pytest.raises(dataclasses.FrozenInstanceError):
            query.session_id = "s-2"  # type: ignore[misc]


class TestFlowRecord:
    """Строка FLOW: валидация идентификаторов, портов, времени и счётчиков."""

    def test_accepts_valid_row(self) -> None:
        record = make_flow_record()
        assert record.id == "f-1"

    def test_accepts_boundary_ports(self) -> None:
        record = make_flow_record(src_port=0, dst_port=MAX_PORT)
        assert record.dst_port == MAX_PORT

    @pytest.mark.parametrize("field_name", ["id", "session_id"])
    def test_rejects_empty_identifiers(self, field_name: str) -> None:
        with pytest.raises(ValueError, match="не может быть пустым"):
            make_flow_record(**{field_name: ""})

    @pytest.mark.parametrize("port", [-1, MAX_PORT + 1])
    def test_rejects_out_of_range_ports(self, port: int) -> None:
        with pytest.raises(ValueError, match="вне диапазона"):
            make_flow_record(src_port=port)

    def test_rejects_non_positive_first_seen(self) -> None:
        with pytest.raises(ValueError, match="first_seen_us"):
            make_flow_record(first_seen_us=0)

    def test_rejects_last_seen_before_first_seen(self) -> None:
        with pytest.raises(ValueError, match="last_seen_us"):
            make_flow_record(first_seen_us=START_US, last_seen_us=START_US - 1)

    @pytest.mark.parametrize(
        "counter",
        ["packets_up", "packets_down", "bytes_up", "bytes_down"],
    )
    def test_rejects_negative_counters(self, counter: str) -> None:
        with pytest.raises(ValueError, match="не может быть отрицательным"):
            make_flow_record(**{counter: -1})

    def test_is_frozen(self) -> None:
        record = make_flow_record()
        with pytest.raises(dataclasses.FrozenInstanceError):
            record.packets_up = 99  # type: ignore[misc]


class TestEventRecord:
    """Строка SECURITY_EVENT: валидация улик, повторов и подавления."""

    def test_accepts_valid_row(self) -> None:
        record = make_event_record()
        assert record.ack_comment == ""
        assert record.incident_id is None

    def test_accepts_optional_fields(self) -> None:
        record = make_event_record(
            incident_id="i-1",
            suppressed_until_us=START_US + 1000,
            ack_comment="Проверено",
        )
        assert record.incident_id == "i-1"
        assert record.suppressed_until_us == START_US + 1000

    @pytest.mark.parametrize("field_name", ["id", "session_id", "rule_id", "title"])
    def test_rejects_empty_required_text(self, field_name: str) -> None:
        with pytest.raises(ValueError, match="не может быть пустым"):
            make_event_record(**{field_name: ""})

    def test_rejects_empty_evidence(self) -> None:
        with pytest.raises(ValueError, match="без улик"):
            make_event_record(evidence=())

    def test_rejects_foreign_evidence_element(self) -> None:
        with pytest.raises(ValueError, match="EvidenceItem"):
            make_event_record(evidence=("порт=22",))  # type: ignore[arg-type]

    def test_rejects_non_positive_detected_at(self) -> None:
        with pytest.raises(ValueError, match="положительным"):
            make_event_record(detected_at_us=0)

    def test_rejects_zero_repeat_count(self) -> None:
        with pytest.raises(ValueError, match="не меньше одного"):
            make_event_record(repeat_count=0)

    def test_rejects_suppression_before_detection(self) -> None:
        with pytest.raises(ValueError, match="раньше момента обнаружения"):
            make_event_record(suppressed_until_us=START_US - 1)

    def test_is_frozen(self) -> None:
        record = make_event_record()
        with pytest.raises(dataclasses.FrozenInstanceError):
            record.status = EventStatus.CLOSED  # type: ignore[misc]


class TestPipelineConfig:
    """Конфигурация конвейера: дефолты CTA_* и границы плана §13.3."""

    def test_defaults_match_contract(self) -> None:
        config = PipelineConfig()
        assert config.queue_maxsize == 50_000
        assert config.event_queue_maxsize == 10_000
        assert config.read_batch_frames == 256
        assert config.read_timeout_ms == 100
        assert config.sweep_interval_ms == 1_000
        assert config.commit_interval_ms == 250
        assert config.commit_batch_rows == 500
        assert config.retention_days == 90
        assert config.retention_sessions == 200
        assert config.db_max_mb == 500
        assert config.busy_timeout_ms == 5_000
        assert config.shutdown_timeout_ms == 5_000
        assert config.data_dir == "data"

    @pytest.mark.parametrize(
        ("field_name", "low", "high"),
        [
            ("queue_maxsize", 1000, 200_000),
            ("event_queue_maxsize", 100, 100_000),
            ("read_batch_frames", 16, 4096),
            ("read_timeout_ms", 10, 250),
            ("commit_interval_ms", 50, 5000),
            ("commit_batch_rows", 50, 5000),
        ],
    )
    def test_accepts_range_boundaries(self, field_name: str, low: int, high: int) -> None:
        assert getattr(PipelineConfig(**{field_name: low}), field_name) == low  # type: ignore[arg-type]
        assert getattr(PipelineConfig(**{field_name: high}), field_name) == high  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("field_name", "value"),
        [
            ("queue_maxsize", 999),
            ("queue_maxsize", 200_001),
            ("event_queue_maxsize", 99),
            ("read_batch_frames", 15),
            ("read_timeout_ms", 251),
            ("commit_interval_ms", 49),
            ("commit_batch_rows", 5001),
        ],
    )
    def test_rejects_out_of_range(self, field_name: str, value: int) -> None:
        with pytest.raises(ValueError, match=field_name):
            PipelineConfig(**{field_name: value})  # type: ignore[arg-type]

    def test_rejects_non_positive_sweep_interval(self) -> None:
        with pytest.raises(ValueError, match="sweep_interval_ms"):
            PipelineConfig(sweep_interval_ms=0)

    @pytest.mark.parametrize("value", [-1])
    def test_rejects_negative_retention(self, value: int) -> None:
        with pytest.raises(ValueError, match="retention_days"):
            PipelineConfig(retention_days=value)
        with pytest.raises(ValueError, match="retention_sessions"):
            PipelineConfig(retention_sessions=value)

    def test_allows_zero_retention_as_disabled(self) -> None:
        config = PipelineConfig(retention_days=0, retention_sessions=0)
        assert config.retention_days == 0

    def test_rejects_non_positive_db_max_mb(self) -> None:
        with pytest.raises(ValueError, match="db_max_mb"):
            PipelineConfig(db_max_mb=0)

    def test_allows_zero_busy_timeout(self) -> None:
        assert PipelineConfig(busy_timeout_ms=0).busy_timeout_ms == 0

    def test_rejects_non_positive_shutdown_timeout(self) -> None:
        with pytest.raises(ValueError, match="shutdown_timeout_ms"):
            PipelineConfig(shutdown_timeout_ms=0)

    def test_rejects_empty_data_dir(self) -> None:
        with pytest.raises(ValueError, match="data_dir"):
            PipelineConfig(data_dir="")

    def test_is_frozen(self) -> None:
        config = PipelineConfig()
        with pytest.raises(dataclasses.FrozenInstanceError):
            config.db_max_mb = 1  # type: ignore[misc]


class TestPipelineSnapshot:
    """Снимок конвейера: счётчики AD-6 и Optional-текст ошибки."""

    def test_accepts_defaults(self) -> None:
        snapshot = PipelineSnapshot(
            session_id="s-1",
            session_state=SessionState.OPEN,
            statistics=CaptureStatistics(frames_received=10, decode_errors=1),
        )
        assert snapshot.last_error is None
        assert snapshot.writer_degraded is False
        assert snapshot.statistics.decode_errors == 1

    def test_accepts_full_snapshot(self) -> None:
        snapshot = PipelineSnapshot(
            session_id="s-1",
            session_state=SessionState.CLOSED,
            statistics=CaptureStatistics(frames_received=100),
            flows_open=2,
            flows_closed=8,
            events_written=3,
            events_not_written=1,
            writer_degraded=True,
            last_error="отказ диска",
            frames_read=100,
            frames_decoded=99,
            frames_not_decoded=1,
            flows_not_persisted=4,
            q1_depth=0,
            q2_depth=2,
        )
        assert snapshot.q1_depth == 0
        assert snapshot.q2_depth == 2

    def test_rejects_empty_session_id(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор сессии снимка"):
            PipelineSnapshot(
                session_id="",
                session_state=SessionState.OPEN,
                statistics=CaptureStatistics(),
            )

    @pytest.mark.parametrize(
        "counter",
        [
            "flows_open",
            "flows_closed",
            "events_written",
            "events_not_written",
            "frames_read",
            "frames_decoded",
            "frames_not_decoded",
            "flows_not_persisted",
            "q1_depth",
            "q2_depth",
        ],
    )
    def test_rejects_negative_counters(self, counter: str) -> None:
        with pytest.raises(ValueError, match=counter):
            PipelineSnapshot(
                session_id="s-1",
                session_state=SessionState.OPEN,
                statistics=CaptureStatistics(),
                **{counter: -1},  # type: ignore[arg-type]
            )

    def test_rejects_empty_last_error(self) -> None:
        with pytest.raises(ValueError, match="last_error"):
            PipelineSnapshot(
                session_id="s-1",
                session_state=SessionState.OPEN,
                statistics=CaptureStatistics(),
                last_error="",
            )

    def test_is_frozen(self) -> None:
        snapshot = PipelineSnapshot(
            session_id="s-1",
            session_state=SessionState.OPEN,
            statistics=CaptureStatistics(),
        )
        with pytest.raises(dataclasses.FrozenInstanceError):
            snapshot.frames_read = 1  # type: ignore[misc]


class TestWriteCommands:
    """Команды Q2: валидация, принадлежность объединению, стабильные идентификаторы."""

    def test_flow_batch_carries_flows_unchanged(self) -> None:
        flows = (make_flow("f-1"), make_flow("f-2"))
        command = FlowBatchCommand(flows=flows)
        assert command.flows == flows
        assert command.flows[0].id == "f-1"

    def test_flow_batch_rejects_empty(self) -> None:
        with pytest.raises(ValueError, match="пустой пачкой"):
            FlowBatchCommand(flows=())

    def test_event_command_carries_event_unchanged(self) -> None:
        event = make_event()
        command = EventCommand(event=event)
        assert command.event is event
        assert command.event.id == "e-1"

    def test_progress_command_carries_absolute_stats(self) -> None:
        stats = CaptureStatistics(frames_received=42)
        command = SessionProgressCommand(stats=stats)
        assert command.stats is stats

    def test_finish_command_accepts_valid_moment(self) -> None:
        session = make_session()
        command = SessionFinishCommand(session=session, finished_at_us=START_US + 100)
        assert command.finished_at_us == START_US + 100

    def test_finish_command_rejects_non_positive_moment(self) -> None:
        with pytest.raises(ValueError, match="положительным"):
            SessionFinishCommand(session=make_session(), finished_at_us=0)

    def test_finish_command_rejects_moment_before_start(self) -> None:
        with pytest.raises(ValueError, match="раньше начала сессии"):
            SessionFinishCommand(session=make_session(), finished_at_us=START_US - 1)

    def test_fail_command_accepts_valid_cause(self) -> None:
        command = SessionFailCommand(
            session=make_session(),
            finished_at_us=START_US + 100,
            error_message="отказ источника",
        )
        assert command.error_message == "отказ источника"

    def test_fail_command_rejects_empty_cause(self) -> None:
        with pytest.raises(ValueError, match="причины отказа"):
            SessionFailCommand(
                session=make_session(),
                finished_at_us=START_US + 100,
                error_message="",
            )

    def test_fail_command_rejects_non_positive_moment(self) -> None:
        with pytest.raises(ValueError, match="положительным"):
            SessionFailCommand(
                session=make_session(),
                finished_at_us=0,
                error_message="отказ",
            )

    def test_fail_command_rejects_moment_before_start(self) -> None:
        with pytest.raises(ValueError, match="раньше начала сессии"):
            SessionFailCommand(
                session=make_session(),
                finished_at_us=START_US - 1,
                error_message="отказ",
            )

    @pytest.mark.parametrize(
        "command",
        [
            FlowBatchCommand(flows=(make_flow(),)),
            EventCommand(event=make_event()),
            AcknowledgeEventCommand(event_id="e-1", comment="reviewed"),
            CloseEventCommand(event_id="e-1"),
            SessionProgressCommand(stats=CaptureStatistics()),
            SessionFinishCommand(session=make_session(), finished_at_us=START_US + 100),
            SessionFailCommand(
                session=make_session(),
                finished_at_us=START_US + 100,
                error_message="отказ",
            ),
            RepeatUpdateCommand(
                event_id="e-1",
                repeat_count=2,
                evidence=(EvidenceItem(label="field", value="value"),),
                severity=Severity.HIGH,
            ),
        ],
    )
    def test_commands_belong_to_write_command_union(self, command: object) -> None:
        assert isinstance(command, WriteCommand)

    def test_write_command_union_is_closed(self) -> None:
        assert WriteCommand.__args__ == (
            FlowBatchCommand,
            EventCommand,
            EventIncidentCommand,
            AcknowledgeEventCommand,
            CloseEventCommand,
            SessionProgressCommand,
            SessionFinishCommand,
            SessionFailCommand,
            RepeatUpdateCommand,
            RepeatIncidentCommand,
        )

    @pytest.mark.parametrize(
        ("command", "field_name"),
        [
            (FlowBatchCommand(flows=(make_flow(),)), "flows"),
            (EventCommand(event=make_event()), "event"),
            (AcknowledgeEventCommand(event_id="e-1"), "event_id"),
            (CloseEventCommand(event_id="e-1"), "event_id"),
            (SessionProgressCommand(stats=CaptureStatistics()), "stats"),
            (
                SessionFinishCommand(session=make_session(), finished_at_us=START_US + 100),
                "finished_at_us",
            ),
            (
                SessionFailCommand(
                    session=make_session(),
                    finished_at_us=START_US + 100,
                    error_message="отказ",
                ),
                "error_message",
            ),
        ],
    )
    def test_commands_are_frozen(self, command: object, field_name: str) -> None:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(command, field_name, None)
