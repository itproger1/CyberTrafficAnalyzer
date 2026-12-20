"""Immutable inputs shared by the pure security-rule evaluators."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeAlias

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket


@dataclass(frozen=True, slots=True)
class CompletedTrafficWindow:
    """One completed fixed-duration traffic window used by Traffic Spike."""

    started_at_us: int
    ended_at_us: int
    bytes_total: int

    def __post_init__(self) -> None:
        """Validate the immutable historical traffic window."""
        if self.started_at_us <= 0:
            raise DomainError("Момент начала traffic window должен быть положительным")
        if self.ended_at_us <= self.started_at_us:
            raise DomainError("Окончание traffic window должно быть позже начала")
        if self.bytes_total < 0:
            raise DomainError("Число байтов traffic window не может быть отрицательным")

    @property
    def duration_us(self) -> int:
        """Return the fixed duration of this completed window."""
        return self.ended_at_us - self.started_at_us

    @property
    def rate_bytes_per_s(self) -> int:
        """Return the deterministic floor bytes-per-second rate."""
        return (self.bytes_total * 1_000_000) // self.duration_us


@dataclass(frozen=True, slots=True)
class RuleWindow:
    """Immutable, rule-neutral snapshot supplied to one pure evaluator.

    ``flows`` and ``packets`` are already normalized domain entities. Traffic
    Spike additionally receives immutable completed-window history and the
    caller-owned streak/baseline snapshot; the evaluator itself owns no state.
    """

    session_id: str
    subject_key: str
    now_us: int
    flows: tuple[NetworkFlow, ...] = ()
    packets: tuple[NetworkPacket, ...] = ()
    previous_traffic_windows: tuple[CompletedTrafficWindow, ...] = ()
    baseline_rate_bytes_per_s: int | None = None
    traffic_exceeding_windows: int = 0

    def __post_init__(self) -> None:
        """Validate identity, time and caller-owned Traffic Spike state."""
        if not self.session_id:
            raise DomainError("Сессия окна правила не может быть пустой")
        if not self.subject_key:
            raise DomainError("Субъект окна правила не может быть пустым")
        if self.now_us <= 0:
            raise DomainError("Момент окна правила должен быть положительным")
        if not isinstance(self.flows, tuple) or not isinstance(self.packets, tuple):
            raise DomainError("Потоки и пакеты окна правила должны быть кортежами")
        if not isinstance(self.previous_traffic_windows, tuple):
            raise DomainError("История traffic windows должна быть кортежем")
        if self.baseline_rate_bytes_per_s is not None and self.baseline_rate_bytes_per_s < 0:
            raise DomainError("Базовая скорость окна не может быть отрицательной")
        if self.traffic_exceeding_windows < 0:
            raise DomainError("Счётчик превышающих окон не может быть отрицательным")


Evaluator: TypeAlias = Callable[[DetectionRule, RuleWindow], DetectionResult]
"""Pure evaluator signature consumed by the Application Detection Engine."""
