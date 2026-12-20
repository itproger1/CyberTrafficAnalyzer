"""Целевые тесты composite persistence commands и Q2 accounting M11.4 Step 5."""

from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionEmission,
    EventIncidentCommand,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import EventCommand
from cybertraffic_analyzer.application.pipeline.queueing import (
    CommandCounts,
    command_counts,
    create_command_queue,
    deliver_command,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    SecurityIncident,
    Severity,
)


def make_event(*, session_id: str = "s-1", repeat_count: int = 1) -> SecurityEvent:
    """Build a valid immutable event command payload."""
    return SecurityEvent(
        id="event-1",
        session_id=session_id,
        rule_id="port_scan",
        severity=Severity.HIGH,
        title="Port scan",
        detected_at_us=1_000,
        evidence=(EvidenceItem(label="target", value="10.0.0.2:80"),),
        suppression_key="port_scan:10.0.0.1",
        repeat_count=repeat_count,
        status=EventStatus.NEW,
    )


def make_incident(*, session_id: str = "s-1") -> SecurityIncident:
    """Build a valid immutable incident command payload."""
    return SecurityIncident(
        id="incident-1",
        session_id=session_id,
        summary="Port scan",
        opened_at_us=1_000,
        updated_at_us=1_000,
        event_count=1,
        max_severity=Severity.HIGH,
    )


def make_repeat() -> RepeatUpdateCommand:
    """Build an absolute repeat update payload."""
    return RepeatUpdateCommand(
        event_id="event-1",
        repeat_count=2,
        evidence=(EvidenceItem(label="target", value="10.0.0.2:80"),),
        severity=Severity.HIGH,
    )


def test_detection_emission_converts_to_composite_commands() -> None:
    """New and repeat emissions select the correct immutable command."""
    incident = make_incident()
    new = DetectionEmission("port_scan", make_event(), incident, False)
    repeat = DetectionEmission("port_scan", make_event(repeat_count=2), incident, True)

    new_command = new.to_command()
    repeat_command = repeat.to_command()

    assert isinstance(new_command, EventIncidentCommand)
    assert new_command.event.id == "event-1"
    assert isinstance(repeat_command, RepeatIncidentCommand)
    assert repeat_command.repeat.repeat_count == 2
    assert repeat_command.incident.id == incident.id


def test_composite_commands_are_immutable_and_validate_session() -> None:
    """Composite commands are frozen/slots and reject cross-session event links."""
    command = EventIncidentCommand(make_event(), make_incident())
    repeat_command = RepeatIncidentCommand(make_repeat(), make_incident())

    assert hasattr(command, "__slots__")
    assert hasattr(repeat_command, "__slots__")
    with pytest.raises(FrozenInstanceError):
        command.event = make_event()  # type: ignore[misc]
    with pytest.raises(ValueError, match="разным сессиям"):
        EventIncidentCommand(make_event(), make_incident(session_id="s-2"))


def test_command_counts_keep_event_and_repeat_accounting_separate() -> None:
    """Composite event is one event row; composite repeat is one repeat update."""
    event_command = EventIncidentCommand(make_event(), make_incident())
    repeat_command = RepeatIncidentCommand(make_repeat(), make_incident())

    assert command_counts(EventCommand(make_event())).events == 1
    assert command_counts(event_command) == CommandCounts(commands=1, events=1)
    assert command_counts(repeat_command) == CommandCounts(commands=1, repeat_updates=1)


def test_q2_fifo_accepts_composites_and_preserves_bounded_overflow() -> None:
    """Composite commands use FIFO and a full queue remains backpressured."""
    queue = create_command_queue(1)
    first = EventIncidentCommand(make_event(), make_incident())
    second = RepeatIncidentCommand(make_repeat(), make_incident())
    queue.put_nowait(first)

    attempts = 0

    def keep_going() -> bool:
        nonlocal attempts
        attempts += 1
        return attempts <= 1

    assert not deliver_command(
        second,
        queue,
        timeout_s=0.001,
        keep_going=keep_going,
    )
    assert queue.get_nowait() is first
    ledger = queue.accounting_snapshot()
    assert ledger.not_written.commands == 1
    assert ledger.repeat_updates_not_written == 1
    assert queue.maxsize == 1


def test_q2_repeat_commit_and_not_written_counters_are_separate() -> None:
    """Repeat updates never increase event counters in committed/not-written buckets."""
    queue = create_command_queue(2)
    committed = RepeatIncidentCommand(make_repeat(), make_incident())
    not_written = RepeatIncidentCommand(make_repeat(), make_incident())
    queue.put_nowait(committed)
    queue.put_nowait(not_written)
    queue.take_into([])
    queue.take_into([])

    queue.mark_committing(command_counts(committed))
    queue.mark_committed(command_counts(committed))
    queue.mark_not_written(command_counts(not_written))
    ledger = queue.accounting_snapshot()

    assert ledger.repeat_updates_written == 1
    assert ledger.repeat_updates_not_written == 1
    assert ledger.committed.events == 0
    assert ledger.not_written.events == 0
