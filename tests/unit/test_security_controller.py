"""Unit tests for the M12 Security Center presentation controller."""

from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import cast

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import ModerationGatewayOutcome
from cybertraffic_analyzer.application.dto.network_dto import EventQuery, IncidentQuery
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    DetectionRuleRow,
    ModerationOutcome,
    SecurityController,
    SecurityOutcome,
)


class _UseCase:
    def __init__(self, value: object = (), error: Exception | None = None) -> None:
        self.value = value
        self.error = error
        self.calls: list[tuple[object, ...]] = []

    def execute(self, *args: object) -> object:
        self.calls.append(args)
        if self.error is not None:
            raise self.error
        return self.value


def _controller(**values: object) -> tuple[SecurityController, dict[str, _UseCase]]:
    uses = {
        name: _UseCase(value=values.get(name, ()))
        for name in ("events", "incidents", "rules", "acknowledge", "close")
    }
    return (
        SecurityController(
            cast(object, uses["events"]),
            cast(object, uses["incidents"]),
            cast(object, uses["rules"]),
            cast(object, uses["acknowledge"]),
            cast(object, uses["close"]),
        ),
        uses,
    )


def test_queries_forward_parameters_and_allow_empty_results() -> None:
    event_query = EventQuery(session_id="s1")
    incident_query = IncidentQuery(session_id="s1")
    controller, uses = _controller(events=(), incidents=())

    events = controller.query_security_events(event_query)
    incidents = controller.query_security_incidents(incident_query)

    assert events == SecurityOutcome(ok=True, error_message="", value=())
    assert incidents.value == ()
    assert uses["events"].calls == [(event_query,)]
    assert uses["incidents"].calls == [(incident_query,)]


def test_rules_are_sorted_and_projected_without_domain_entities() -> None:
    config = SimpleNamespace(
        enabled=True,
        window_ms=1000,
        threshold=4,
        cooldown_ms=500,
        params={"z": "last", "a": 1},
    )
    rule = SimpleNamespace(
        rule_id="port_scan",
        title="Port scan",
        severity=SimpleNamespace(value="high"),
        config=config,
    )
    controller, _ = _controller(rules=(rule,))

    result = controller.query_detection_rules()

    assert result.value == (
        DetectionRuleRow(
            rule_id="port_scan",
            title="Port scan",
            severity="high",
            enabled=True,
            window_ms=1000,
            threshold=4,
            cooldown_ms=500,
            params=(("a", 1), ("z", "last")),
        ),
    )


@pytest.mark.parametrize("status", list(ModerationGatewayOutcome))
def test_moderation_statuses_are_preserved(status: ModerationGatewayOutcome) -> None:
    controller, uses = _controller(acknowledge=status, close=status)

    acknowledged = controller.acknowledge_security_event("e1", "reviewed")
    closed = controller.close_security_event("e1")

    assert acknowledged == ModerationOutcome(ok=True, error_message="", outcome=status)
    assert closed.outcome is status
    assert acknowledged.status is status
    assert uses["acknowledge"].calls == [("e1", "reviewed")]
    assert uses["close"].calls == [("e1",)]


def test_query_and_moderation_errors_are_reported_without_raising() -> None:
    controller, uses = _controller(events=(), acknowledge=ModerationGatewayOutcome.ACCEPTED)
    uses["events"].error = RuntimeError("query failed")
    uses["acknowledge"].error = RuntimeError("writer unavailable")

    query_result = controller.query_security_events(EventQuery())
    moderation_result = controller.acknowledge_security_event("e1")

    assert query_result.ok is False
    assert query_result.error_message == "query failed"
    assert moderation_result.ok is False
    assert moderation_result.outcome is None
    assert moderation_result.error_message == "writer unavailable"
    with pytest.raises(FrozenInstanceError):
        query_result.ok = True  # type: ignore[misc]
