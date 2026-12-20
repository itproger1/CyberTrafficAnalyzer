"""Юнит-тесты DTO движка детектирования (M11.2, контракт M11.1.1/M11.1.2).

Проверяются: создание корректных фактов и команд, отклонение некорректных
значений, неизменяемость, замкнутость ``RepeatApplyOutcome`` и централизованность
порядка ``Severity``. Файл автономен: общих фикстур нет (``conftest.py``
запрещён контрактом).
"""

import dataclasses

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionBatch,
    FlowUpdateFact,
    NewFlowFact,
    PacketFact,
    RepeatApplyOutcome,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    SEVERITY_ORDER,
    EvidenceItem,
    Severity,
    severity_rank,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import MAX_PORT

START_US = 1_700_000_000_000_000


def make_fact(**overrides: object) -> PacketFact:
    """Корректный факт пакета с точечными переопределениями полей."""
    values: dict[str, object] = {
        "captured_at_us": START_US,
        "src_addr": "10.0.0.1",
        "dst_addr": "10.0.0.2",
        "dst_port": 443,
        "byte_count": 54,
        "dns_query_name": None,
    }
    values.update(overrides)
    return PacketFact(**values)  # type: ignore[arg-type]


def make_new_flow(**overrides: object) -> NewFlowFact:
    """Корректный факт нового потока с точечными переопределениями полей."""
    values: dict[str, object] = {
        "flow_id": "f-1",
        "session_id": "s-1",
        "subject_addr": "10.0.0.1",
        "first_is_syn": True,
        "captured_at_us": START_US,
    }
    values.update(overrides)
    return NewFlowFact(**values)  # type: ignore[arg-type]


def make_flow_update(**overrides: object) -> FlowUpdateFact:
    """Корректный факт перехода synack_seen с переопределениями полей."""
    values: dict[str, object] = {
        "flow_id": "f-1",
        "synack_seen": True,
        "captured_at_us": START_US + 1000,
    }
    values.update(overrides)
    return FlowUpdateFact(**values)  # type: ignore[arg-type]


def make_evidence() -> tuple[EvidenceItem, ...]:
    """Непустой кортеж улик для команды свёртки."""
    return (EvidenceItem(label="syn_flows", value="100"),)


def make_repeat_command(**overrides: object) -> RepeatUpdateCommand:
    """Корректная команда свёртки повтора с точечными переопределениями."""
    values: dict[str, object] = {
        "event_id": "e-1",
        "repeat_count": 2,
        "evidence": make_evidence(),
        "severity": Severity.HIGH,
    }
    values.update(overrides)
    return RepeatUpdateCommand(**values)  # type: ignore[arg-type]


class TestPacketFact:
    """Факт пакета: инварианты времени, адресов, порта, байтов и DNS-имени."""

    def test_accepts_valid_fact(self) -> None:
        fact = make_fact()
        assert fact.captured_at_us == START_US
        assert fact.dst_port == 443
        assert fact.byte_count == 54

    def test_allows_absent_port_and_dns_name(self) -> None:
        fact = make_fact(dst_port=None, dns_query_name=None)
        assert fact.dst_port is None
        assert fact.dns_query_name is None

    @pytest.mark.parametrize("port", [0, MAX_PORT])
    def test_accepts_port_range_boundaries(self, port: int) -> None:
        assert make_fact(dst_port=port).dst_port == port

    def test_accepts_ipv6_addresses(self) -> None:
        fact = make_fact(src_addr="2001:db8::1", dst_addr="::1")
        assert fact.src_addr == "2001:db8::1"

    def test_is_frozen(self) -> None:
        fact = make_fact()
        with pytest.raises(dataclasses.FrozenInstanceError):
            fact.byte_count = 1

    def test_has_slots(self) -> None:
        assert not hasattr(make_fact(), "__dict__")

    @pytest.mark.parametrize("moment", [0, -1])
    def test_rejects_non_positive_moment(self, moment: int) -> None:
        with pytest.raises(ValueError, match="положительным"):
            make_fact(captured_at_us=moment)

    @pytest.mark.parametrize("addr", ["", "10.0.0.256", "abc", "010.0.0.1"])
    def test_rejects_invalid_src_addr(self, addr: str) -> None:
        with pytest.raises(ValueError, match="Адрес источника"):
            make_fact(src_addr=addr)

    @pytest.mark.parametrize("addr", ["", "10.0.0.256", "abc"])
    def test_rejects_invalid_dst_addr(self, addr: str) -> None:
        with pytest.raises(ValueError, match="Адрес назначения"):
            make_fact(dst_addr=addr)

    @pytest.mark.parametrize("port", [-1, MAX_PORT + 1])
    def test_rejects_port_out_of_range(self, port: int) -> None:
        with pytest.raises(ValueError, match="диапазоне"):
            make_fact(dst_port=port)

    def test_rejects_negative_byte_count(self) -> None:
        with pytest.raises(ValueError, match="отрицательным"):
            make_fact(byte_count=-1)

    def test_allows_zero_byte_count(self) -> None:
        assert make_fact(byte_count=0).byte_count == 0

    def test_rejects_empty_dns_name(self) -> None:
        with pytest.raises(ValueError, match="Имя DNS-запроса"):
            make_fact(dns_query_name="")

    def test_accepts_non_empty_dns_name(self) -> None:
        assert make_fact(dns_query_name="example.com").dns_query_name == "example.com"


class TestNewFlowFact:
    """Факт нового потока: идентификаторы, адрес субъекта, время, отсутствие протокола."""

    def test_accepts_valid_fact(self) -> None:
        fact = make_new_flow()
        assert fact.flow_id == "f-1"
        assert fact.first_is_syn is True

    def test_is_frozen(self) -> None:
        with pytest.raises(dataclasses.FrozenInstanceError):
            make_new_flow().first_is_syn = False

    def test_has_slots(self) -> None:
        assert not hasattr(make_new_flow(), "__dict__")

    def test_has_no_protocol_field(self) -> None:
        assert "protocol" not in NewFlowFact.__dataclass_fields__

    def test_rejects_empty_flow_id(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор потока"):
            make_new_flow(flow_id="")

    def test_rejects_empty_session_id(self) -> None:
        with pytest.raises(ValueError, match="Сессия"):
            make_new_flow(session_id="")

    def test_rejects_invalid_subject_addr(self) -> None:
        with pytest.raises(ValueError, match="Адрес субъекта"):
            make_new_flow(subject_addr="host-a")

    @pytest.mark.parametrize("moment", [0, -5])
    def test_rejects_non_positive_moment(self, moment: int) -> None:
        with pytest.raises(ValueError, match="положительным"):
            make_new_flow(captured_at_us=moment)


class TestFlowUpdateFact:
    """Факт перехода synack_seen: идентификатор и время."""

    def test_accepts_valid_fact(self) -> None:
        fact = make_flow_update()
        assert fact.synack_seen is True
        assert fact.captured_at_us == START_US + 1000

    def test_is_frozen(self) -> None:
        with pytest.raises(dataclasses.FrozenInstanceError):
            make_flow_update().synack_seen = False

    def test_has_slots(self) -> None:
        assert not hasattr(make_flow_update(), "__dict__")

    def test_rejects_empty_flow_id(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор потока"):
            make_flow_update(flow_id="")

    def test_rejects_non_positive_moment(self) -> None:
        with pytest.raises(ValueError, match="положительным"):
            make_flow_update(captured_at_us=0)


class TestDetectionBatch:
    """Батч правил: пустой батч корректен, содержимое носится без изменений."""

    def test_accepts_empty_batch(self) -> None:
        batch = DetectionBatch(packets=(), new_flows=(), flow_updates=())
        assert batch.packets == ()
        assert batch.new_flows == ()
        assert batch.flow_updates == ()

    def test_carries_facts_unchanged(self) -> None:
        packets = (make_fact(),)
        new_flows = (make_new_flow(),)
        updates = (make_flow_update(),)
        batch = DetectionBatch(packets=packets, new_flows=new_flows, flow_updates=updates)
        assert batch.packets == packets
        assert batch.new_flows == new_flows
        assert batch.flow_updates == updates

    def test_is_frozen(self) -> None:
        batch = DetectionBatch(packets=(), new_flows=(), flow_updates=())
        with pytest.raises(dataclasses.FrozenInstanceError):
            batch.packets = (make_fact(),)

    def test_has_slots(self) -> None:
        batch = DetectionBatch(packets=(), new_flows=(), flow_updates=())
        assert not hasattr(batch, "__dict__")


class TestRepeatApplyOutcome:
    """Исход свёртки повтора: ровно четыре значения (поправка D6)."""

    def test_has_exactly_four_outcomes(self) -> None:
        assert {member.value for member in RepeatApplyOutcome} == {
            "applied",
            "already_applied",
            "event_absent",
            "conflict",
        }

    def test_members_are_named_by_values(self) -> None:
        assert RepeatApplyOutcome.APPLIED == "applied"
        assert RepeatApplyOutcome.ALREADY_APPLIED == "already_applied"
        assert RepeatApplyOutcome.EVENT_ABSENT == "event_absent"
        assert RepeatApplyOutcome.CONFLICT == "conflict"


class TestRepeatUpdateCommand:
    """Команда свёртки повтора: абсолютные значения, улики, значимость."""

    def test_accepts_valid_command(self) -> None:
        command = make_repeat_command()
        assert command.event_id == "e-1"
        assert command.repeat_count == 2
        assert command.severity is Severity.HIGH

    def test_is_frozen(self) -> None:
        with pytest.raises(dataclasses.FrozenInstanceError):
            make_repeat_command().repeat_count = 3

    def test_has_slots(self) -> None:
        assert not hasattr(make_repeat_command(), "__dict__")

    def test_rejects_empty_event_id(self) -> None:
        with pytest.raises(ValueError, match="Идентификатор события"):
            make_repeat_command(event_id="")

    @pytest.mark.parametrize("count", [-3, 0, 1])
    def test_rejects_repeat_count_below_minimum(self, count: int) -> None:
        with pytest.raises(ValueError, match="не меньше 2"):
            make_repeat_command(repeat_count=count)

    def test_rejects_empty_evidence(self) -> None:
        with pytest.raises(ValueError, match="без улик"):
            make_repeat_command(evidence=())

    def test_rejects_non_evidence_item_entry(self) -> None:
        with pytest.raises(ValueError, match="EvidenceItem"):
            make_repeat_command(evidence=("syn_flows=100",))

    @pytest.mark.parametrize("severity", list(SEVERITY_ORDER))
    def test_accepts_every_severity_member(self, severity: Severity) -> None:
        assert make_repeat_command(severity=severity).severity is severity

    def test_rejects_plain_string_severity(self) -> None:
        with pytest.raises(ValueError, match="Severity"):
            make_repeat_command(severity="high")


def test_severity_order_is_centralized_in_domain() -> None:
    """Порядок значимости задаёт только домен; строковое сравнение обманчиво."""
    assert [severity_rank(item) for item in SEVERITY_ORDER] == [0, 1, 2, 3]
    assert severity_rank(Severity.LOW) < severity_rank(Severity.HIGH)
    assert "high" < "medium"
