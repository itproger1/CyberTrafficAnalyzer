"""Тесты сущностей контекста Security — значимость, правила, события, инциденты."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.security.entities.detection import (
    EVENT_STATUS_ORDER,
    SEVERITY_ORDER,
    DetectionResult,
    DetectionRule,
    EventStatus,
    EvidenceItem,
    RuleConfig,
    SecurityEvent,
    SecurityIncident,
    Severity,
    max_severity,
    severity_rank,
)


def make_config(**overrides):
    params = {
        "rule_id": "r-1",
        "enabled": True,
        "window_ms": 60_000,
        "threshold": 10,
        "cooldown_ms": 30_000,
        "params": {"scope": "src"},
    }
    params.update(overrides)
    return RuleConfig(**params)


def make_rule(**overrides):
    params = {
        "rule_id": "r-1",
        "title": "Сканирование портов",
        "severity": Severity.MEDIUM,
        "config": make_config(),
    }
    params.update(overrides)
    return DetectionRule(**params)


def make_event(**overrides):
    params = {
        "id": "e-1",
        "session_id": "s-1",
        "rule_id": "r-1",
        "severity": Severity.HIGH,
        "title": "Сканирование портов",
        "detected_at_us": 1_000_000,
        "evidence": (EvidenceItem(label="портов", value="25"),),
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


def test_severity_order_is_semantic_not_alphabetical():
    expected = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    assert expected == SEVERITY_ORDER


def test_severity_rank_strictly_increases_along_order():
    ranks = tuple(severity_rank(sev) for sev in SEVERITY_ORDER)
    assert ranks == (0, 1, 2, 3)


def test_event_status_order_is_new_acknowledged_closed():
    expected = (EventStatus.NEW, EventStatus.ACKNOWLEDGED, EventStatus.CLOSED)
    assert expected == EVENT_STATUS_ORDER


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (Severity.LOW, Severity.CRITICAL, Severity.CRITICAL),
        (Severity.HIGH, Severity.MEDIUM, Severity.HIGH),
        (Severity.MEDIUM, Severity.MEDIUM, Severity.MEDIUM),
    ],
)
def test_max_severity_picks_higher_and_first_on_tie(first, second, expected):
    assert expected == max_severity(first, second)


def test_evidence_item_accepts_empty_value():
    assert EvidenceItem(label="x", value="").value == ""


def test_evidence_item_rejects_empty_label():
    with pytest.raises(DomainError):
        EvidenceItem(label="", value="1")


def test_rule_config_accepts_zero_cooldown_and_unknown_params_key():
    config = make_config(cooldown_ms=0, params={"unknown": 5, "режим": "strict"})
    assert config.cooldown_ms == 0


def test_rule_config_rejects_empty_rule_id():
    with pytest.raises(DomainError):
        make_config(rule_id="")


@pytest.mark.parametrize("bad", [0, -1])
def test_rule_config_rejects_non_positive_window(bad):
    with pytest.raises(DomainError):
        make_config(window_ms=bad)


@pytest.mark.parametrize("bad", [0, -3])
def test_rule_config_rejects_non_positive_threshold(bad):
    with pytest.raises(DomainError):
        make_config(threshold=bad)


def test_rule_config_rejects_negative_cooldown():
    with pytest.raises(DomainError):
        make_config(cooldown_ms=-1)


def test_rule_config_rejects_empty_param_key():
    with pytest.raises(DomainError):
        make_config(params={"": 1})


@pytest.mark.parametrize("bad", [1.5, None, ["a"]])
def test_rule_config_rejects_non_int_non_str_param_value(bad):
    with pytest.raises(DomainError):
        make_config(params={"p": bad})


def test_rule_accepts_matching_config():
    rule = make_rule()
    assert rule.config.rule_id == rule.rule_id


def test_rule_rejects_empty_rule_id():
    with pytest.raises(DomainError):
        make_rule(rule_id="")


@pytest.mark.parametrize("bad", ["", "   ", "\t"])
def test_rule_rejects_blank_title(bad):
    with pytest.raises(DomainError):
        make_rule(title=bad)


def test_rule_rejects_foreign_config():
    with pytest.raises(DomainError):
        make_rule(config=make_config(rule_id="r-other"))


def test_event_accepts_valid_construction():
    event = make_event()
    assert event.repeat_count == 1
    assert event.status is EventStatus.NEW


@pytest.mark.parametrize(
    "field",
    ["id", "session_id", "rule_id", "suppression_key"],
)
def test_event_rejects_empty_identifiers(field):
    with pytest.raises(DomainError):
        make_event(**{field: ""})


@pytest.mark.parametrize("bad", ["", "  "])
def test_event_rejects_blank_title(bad):
    with pytest.raises(DomainError):
        make_event(title=bad)


@pytest.mark.parametrize("bad", [0, -5])
def test_event_rejects_non_positive_detected_at(bad):
    with pytest.raises(DomainError):
        make_event(detected_at_us=bad)


def test_event_rejects_empty_evidence():
    with pytest.raises(DomainError):
        make_event(evidence=())


def test_event_rejects_non_evidence_item_entries():
    with pytest.raises(DomainError):
        make_event(evidence=("портов=25",))


@pytest.mark.parametrize("bad", [0, -2])
def test_event_rejects_repeat_count_below_one(bad):
    with pytest.raises(DomainError):
        make_event(repeat_count=bad)


def test_incident_accepts_valid_construction():
    assert make_incident().event_count == 1


@pytest.mark.parametrize("field", ["id", "session_id"])
def test_incident_rejects_empty_identifiers(field):
    with pytest.raises(DomainError):
        make_incident(**{field: ""})


@pytest.mark.parametrize("bad", ["", " \n"])
def test_incident_rejects_blank_summary(bad):
    with pytest.raises(DomainError):
        make_incident(summary=bad)


@pytest.mark.parametrize("bad", [0, -1])
def test_incident_rejects_non_positive_opened_at(bad):
    with pytest.raises(DomainError):
        make_incident(opened_at_us=bad, updated_at_us=bad)


def test_incident_rejects_update_before_open():
    with pytest.raises(DomainError):
        make_incident(opened_at_us=2_000_000, updated_at_us=1_000_000)


@pytest.mark.parametrize("bad", [0, -1])
def test_incident_rejects_event_count_below_one(bad):
    with pytest.raises(DomainError):
        make_incident(event_count=bad)


def test_result_accepts_not_triggered_without_output():
    result = DetectionResult(rule_id="r-1", triggered=False, events=(), suppressed_count=0)
    assert not result.triggered


def test_result_accepts_suppression_only():
    result = DetectionResult(rule_id="r-1", triggered=True, events=(), suppressed_count=2)
    assert result.triggered


def test_result_rejects_empty_rule_id():
    with pytest.raises(DomainError):
        DetectionResult(rule_id="", triggered=False, events=(), suppressed_count=0)


def test_result_rejects_negative_suppressed_count():
    with pytest.raises(DomainError):
        DetectionResult(rule_id="r-1", triggered=True, events=(), suppressed_count=-1)


def test_result_rejects_triggered_without_output():
    with pytest.raises(DomainError):
        DetectionResult(rule_id="r-1", triggered=True, events=(), suppressed_count=0)


def test_result_rejects_not_triggered_with_events():
    with pytest.raises(DomainError):
        DetectionResult(
            rule_id="r-1",
            triggered=False,
            events=(make_event(),),
            suppressed_count=0,
        )


def test_result_rejects_not_triggered_with_suppression():
    with pytest.raises(DomainError):
        DetectionResult(rule_id="r-1", triggered=False, events=(), suppressed_count=3)
