"""Presentation controller for Security Center queries and moderation."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar, cast

from cybertraffic_analyzer.application.dto.detection_dto import ModerationGatewayOutcome
from cybertraffic_analyzer.application.dto.network_dto import (
    EventQuery,
    EventRecord,
    IncidentQuery,
    IncidentRecord,
)
from cybertraffic_analyzer.application.use_cases.acknowledge_security_event import (
    AcknowledgeSecurityEventUseCase,
)
from cybertraffic_analyzer.application.use_cases.close_security_event import (
    CloseSecurityEventUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_detection_rules import (
    QueryDetectionRulesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_events import (
    QuerySecurityEventsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_incidents import (
    QuerySecurityIncidentsUseCase,
)

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class SecurityOutcome(Generic[_T]):
    """Immutable result returned by a Security Center query."""

    ok: bool
    error_message: str
    value: _T | None = None


@dataclass(frozen=True, slots=True)
class ModerationOutcome:
    """Immediate moderation admission result; it does not mean COMMIT."""

    ok: bool
    error_message: str
    outcome: ModerationGatewayOutcome | None = None

    @property
    def status(self) -> ModerationGatewayOutcome | None:
        """Expose the gateway status under the terminology used by the GUI."""
        return self.outcome


@dataclass(frozen=True, slots=True)
class DetectionRuleRow:
    """Presentation-safe detection-rule row."""

    rule_id: str
    title: str
    severity: str
    enabled: bool
    window_ms: int
    threshold: int
    cooldown_ms: int
    params: tuple[tuple[str, int | str], ...]


class _RuleConfigLike(Protocol):
    enabled: bool
    window_ms: int
    threshold: int
    cooldown_ms: int
    params: dict[str, int | str]


class _RuleLike(Protocol):
    rule_id: str
    title: str
    severity: object
    config: _RuleConfigLike


def _error_message(error: Exception) -> str:
    """Return a non-empty user-facing error while retaining exception context."""
    return str(error) or type(error).__name__


def _run(operation: Callable[[], _T]) -> SecurityOutcome[_T]:
    """Execute an application operation at the presentation boundary."""
    try:
        return SecurityOutcome(ok=True, error_message="", value=operation())
    except Exception as error:
        return SecurityOutcome(ok=False, error_message=_error_message(error))


def _label(value: object) -> str:
    """Format enum-like values without exposing them to the view."""
    raw = getattr(value, "value", value)
    return str(raw)


class SecurityController:
    """Adapt Security Center application use cases to immutable view values."""

    def __init__(
        self,
        query_security_events: QuerySecurityEventsUseCase,
        query_security_incidents: QuerySecurityIncidentsUseCase,
        query_detection_rules: QueryDetectionRulesUseCase,
        acknowledge_security_event: AcknowledgeSecurityEventUseCase,
        close_security_event: CloseSecurityEventUseCase,
    ) -> None:
        """Store injected use cases without accessing persistence directly."""
        self._query_security_events = query_security_events
        self._query_security_incidents = query_security_incidents
        self._query_detection_rules = query_detection_rules
        self._acknowledge_security_event = acknowledge_security_event
        self._close_security_event = close_security_event

    def query_security_events(self, query: EventQuery) -> SecurityOutcome[tuple[EventRecord, ...]]:
        """Return security-event records, including an empty successful result."""
        return _run(lambda: tuple(self._query_security_events.execute(query)))

    def query_security_incidents(
        self, query: IncidentQuery
    ) -> SecurityOutcome[tuple[IncidentRecord, ...]]:
        """Return incident records, including an empty successful result."""
        return _run(lambda: tuple(self._query_security_incidents.execute(query)))

    def query_detection_rules(self) -> SecurityOutcome[tuple[DetectionRuleRow, ...]]:
        """Return configured rules as presentation rows, not domain entities."""

        def operation() -> tuple[DetectionRuleRow, ...]:
            rules = cast(tuple[_RuleLike, ...], self._query_detection_rules.execute())
            return tuple(
                DetectionRuleRow(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=_label(rule.severity),
                    enabled=rule.config.enabled,
                    window_ms=rule.config.window_ms,
                    threshold=rule.config.threshold,
                    cooldown_ms=rule.config.cooldown_ms,
                    params=tuple(sorted(rule.config.params.items())),
                )
                for rule in rules
            )

        return _run(operation)

    def acknowledge_security_event(self, event_id: str, comment: str = "") -> ModerationOutcome:
        """Submit acknowledgement and return only the immediate queue outcome."""
        try:
            outcome = self._acknowledge_security_event.execute(event_id, comment)
            return ModerationOutcome(ok=True, error_message="", outcome=outcome)
        except Exception as error:
            return ModerationOutcome(ok=False, error_message=_error_message(error))

    def close_security_event(self, event_id: str) -> ModerationOutcome:
        """Submit close and return only the immediate queue outcome."""
        try:
            outcome = self._close_security_event.execute(event_id)
            return ModerationOutcome(ok=True, error_message="", outcome=outcome)
        except Exception as error:
            return ModerationOutcome(ok=False, error_message=_error_message(error))
