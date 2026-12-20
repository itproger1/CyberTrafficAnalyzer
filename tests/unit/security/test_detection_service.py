"""Тесты сервисов контекста Security — ключи подавления, cooldown, эскалация, статусы."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError, InvalidEventStateError
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    SecurityIncident,
    Severity,
)
from cybertraffic_analyzer.domain.security.services.detection_service import (
    NO_PREVIOUS_EVENT,
    advance_event_status,
    build_suppression_key,
    bump_repeat,
    escalate_incident,
    should_suppress,
)

_MS: int = 1000
"""Микросекунд в миллисекунде — для границ окна подавления."""


def make_evidence(label="портов", value="25"):
    return EvidenceItem(label=label, value=value)


def make_event(**overrides):
    params = {
        "id": "e-1",
        "session_id": "s-1",
        "rule_id": "r-1",
        "severity": Severity.HIGH,
        "title": "Сканирование портов",
        "detected_at_us": 1_000_000,
        "evidence": (make_evidence(),),
        "suppression_key": "r-1:10.0.0.1",
        "repeat_count": 1,
        "status": EventStatus.NEW,
    }
    params.update(overrides)
    return SecurityEvent(**params)


def make_incident(**overrides):
    params = {
        "id": "i-1",
        "session_id": "s-1",
        "summary": "Разведка сети",
        "opened_at_us": 1_000_000,
        "updated_at_us": 1_000_000,
        "event_count": 1,
        "max_severity": Severity.LOW,
    }
    params.update(overrides)
    return SecurityIncident(**params)


def test_build_suppression_key_is_deterministic():
    first = build_suppression_key("r-1", "10.0.0.1")
    second = build_suppression_key("r-1", "10.0.0.1")
    assert first == second == "r-1:10.0.0.1"


def test_build_suppression_key_separates_subjects_and_rules():
    assert build_suppression_key("r-1", "a") != build_suppression_key("r-1", "b")
    assert build_suppression_key("r-1", "a") != build_suppression_key("r-2", "a")


def test_build_suppression_key_rejects_empty_inputs():
    with pytest.raises(DomainError):
        build_suppression_key("", "10.0.0.1")
    with pytest.raises(DomainError):
        build_suppression_key("r-1", "")


def test_should_suppress_without_previous_event_never_suppresses():
    assert not should_suppress(NO_PREVIOUS_EVENT, 9_000_000_000, 60_000)


def test_should_suppress_inside_cooldown():
    last = 1_000_000
    assert should_suppress(last, last + 500 * _MS, 60_000)


def test_should_suppress_on_cooldown_boundary_is_suppressed():
    last = 1_000_000
    assert should_suppress(last, last + 60_000 * _MS, 60_000)


def test_should_suppress_after_cooldown_creates_new_event():
    last = 1_000_000
    assert not should_suppress(last, last + 60_001 * _MS, 60_000)


def test_should_suppress_zero_cooldown_only_covers_same_millisecond():
    last = 2_000_000
    assert should_suppress(last, last + 999, 0)
    assert not should_suppress(last, last + 1_000, 0)


def test_should_suppress_same_moment_is_suppressed():
    assert should_suppress(3_000_000, 3_000_000, 0)


@pytest.mark.parametrize("bad", [-1, -1_000])
def test_should_suppress_rejects_negative_moments(bad):
    with pytest.raises(DomainError):
        should_suppress(bad, 5_000_000, 10)
    with pytest.raises(DomainError):
        should_suppress(1_000_000, bad, 10)


def test_should_suppress_rejects_negative_cooldown():
    with pytest.raises(DomainError):
        should_suppress(1_000_000, 2_000_000, -1)


def test_should_suppress_rejects_time_going_backwards():
    with pytest.raises(DomainError):
        should_suppress(5_000_000, 4_000_000, 10)


def test_bump_repeat_increments_count_and_keeps_first_detection_time():
    event = make_event(repeat_count=3)
    bumped = bump_repeat(event)
    assert bumped.repeat_count == 4
    assert bumped.detected_at_us == event.detected_at_us


def test_bump_repeat_replaces_evidence_snapshot():
    event = make_event()
    snapshot = (make_evidence(label="портов", value="80"),)
    bumped = bump_repeat(event, snapshot)
    assert bumped.evidence == snapshot


def test_bump_repeat_without_snapshot_keeps_evidence():
    bumped = bump_repeat(make_event())
    assert bumped.evidence == (make_evidence(),)


def test_bump_repeat_does_not_mutate_source_event():
    event = make_event()
    bump_repeat(event)
    assert event.repeat_count == 1


def test_bump_repeat_rejects_empty_evidence_snapshot():
    with pytest.raises(DomainError):
        bump_repeat(make_event(), ())


def test_escalate_incident_increments_count_and_updates_time():
    incident = make_incident()
    escalated = escalate_incident(incident, make_event(detected_at_us=2_500_000))
    assert escalated.event_count == 2
    assert escalated.updated_at_us == 2_500_000


def test_escalate_incident_keeps_higher_existing_severity():
    incident = make_incident(max_severity=Severity.CRITICAL)
    escalated = escalate_incident(incident, make_event(severity=Severity.LOW))
    assert escalated.max_severity is Severity.CRITICAL


def test_escalate_incident_raises_severity_from_event():
    incident = make_incident(max_severity=Severity.LOW)
    escalated = escalate_incident(incident, make_event(severity=Severity.HIGH))
    assert escalated.max_severity is Severity.HIGH


def test_escalate_incident_rejects_foreign_session():
    with pytest.raises(DomainError):
        escalate_incident(make_incident(), make_event(session_id="s-2"))


def test_escalate_incident_rejects_event_older_than_incident_open():
    with pytest.raises(DomainError):
        escalate_incident(
            make_incident(opened_at_us=5_000_000), make_event(detected_at_us=1_000_000)
        )


def test_escalate_incident_does_not_mutate_source_incident():
    incident = make_incident()
    escalate_incident(incident, make_event())
    assert incident.event_count == 1


def test_advance_event_status_forward_along_chain():
    event = make_event()
    acknowledged = advance_event_status(event, EventStatus.ACKNOWLEDGED)
    closed = advance_event_status(acknowledged, EventStatus.CLOSED)
    assert acknowledged.status is EventStatus.ACKNOWLEDGED
    assert closed.status is EventStatus.CLOSED


def test_advance_event_status_allows_skipping_acknowledged():
    closed = advance_event_status(make_event(), EventStatus.CLOSED)
    assert closed.status is EventStatus.CLOSED


def test_advance_event_status_does_not_mutate_source_event():
    event = make_event()
    advance_event_status(event, EventStatus.CLOSED)
    assert event.status is EventStatus.NEW


@pytest.mark.parametrize("target", [EventStatus.NEW])
def test_advance_event_status_rejects_same_status(target):
    with pytest.raises(InvalidEventStateError) as exc_info:
        advance_event_status(make_event(status=EventStatus.NEW), target)
    assert exc_info.value.current == "new"
    assert exc_info.value.target == "new"


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (EventStatus.ACKNOWLEDGED, EventStatus.NEW),
        (EventStatus.CLOSED, EventStatus.NEW),
        (EventStatus.CLOSED, EventStatus.ACKNOWLEDGED),
    ],
)
def test_advance_event_status_rejects_backward_transition(current, target):
    with pytest.raises(InvalidEventStateError) as exc_info:
        advance_event_status(make_event(status=current), target)
    assert exc_info.value.current == str(current)
    assert exc_info.value.target == str(target)
