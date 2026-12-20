"""Registry for the configured M11 detection rules.

This Application registry combines persisted :class:`RuleConfig` values with
the immutable metadata and pure evaluator factories of the five rules.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from cybertraffic_analyzer.application.ports import DetectionRuleRepositoryPort
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionRule,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.connection_burst import (
    build_connection_burst_evaluator,
)
from cybertraffic_analyzer.domain.security.rules.dns_burst import build_dns_burst_evaluator
from cybertraffic_analyzer.domain.security.rules.models import Evaluator
from cybertraffic_analyzer.domain.security.rules.port_scan import build_port_scan_evaluator
from cybertraffic_analyzer.domain.security.rules.syn_flood import build_syn_flood_evaluator
from cybertraffic_analyzer.domain.security.rules.traffic_spike import (
    build_traffic_spike_evaluator,
)

EvaluatorFactory = Callable[[], Evaluator]
"""Factory for one stateless Domain evaluator."""


class RuleRegistryError(ValueError):
    """Raised when the configured rule set cannot form a valid registry."""


@dataclass(frozen=True, slots=True)
class RuleDescriptor:
    """Immutable metadata for one supported detection rule."""

    rule_id: str
    title: str
    severity: Severity
    default_config: RuleConfig
    evaluator_factory: EvaluatorFactory

    def __post_init__(self) -> None:
        """Validate descriptor identity and its default configuration."""
        if not self.rule_id:
            raise RuleRegistryError("Идентификатор descriptor правила не может быть пустым")
        if self.default_config.rule_id != self.rule_id:
            raise RuleRegistryError(
                f"Конфигурация {self.default_config.rule_id} не соответствует descriptor "
                f"{self.rule_id}"
            )


def _config(
    rule_id: str,
    *,
    window_ms: int,
    threshold: int,
    cooldown_ms: int,
    params: dict[str, int | str] | None = None,
) -> RuleConfig:
    """Build one default configuration without involving persistence."""
    return RuleConfig(
        rule_id=rule_id,
        enabled=True,
        window_ms=window_ms,
        threshold=threshold,
        cooldown_ms=cooldown_ms,
        params={} if params is None else params,
    )


DEFAULT_RULE_DESCRIPTORS: tuple[RuleDescriptor, ...] = (
    RuleDescriptor(
        rule_id="port_scan",
        title="Сканирование портов",
        severity=Severity.MEDIUM,
        default_config=_config(
            "port_scan",
            window_ms=5_000,
            threshold=15,
            cooldown_ms=30_000,
        ),
        evaluator_factory=build_port_scan_evaluator,
    ),
    RuleDescriptor(
        rule_id="syn_flood",
        title="Признак SYN-флуда",
        severity=Severity.HIGH,
        default_config=_config(
            "syn_flood",
            window_ms=2_000,
            threshold=100,
            cooldown_ms=60_000,
        ),
        evaluator_factory=build_syn_flood_evaluator,
    ),
    RuleDescriptor(
        rule_id="dns_burst",
        title="Всплеск DNS-запросов",
        severity=Severity.LOW,
        default_config=_config(
            "dns_burst",
            window_ms=10_000,
            threshold=60,
            cooldown_ms=60_000,
            params={"unique_names": 30},
        ),
        evaluator_factory=build_dns_burst_evaluator,
    ),
    RuleDescriptor(
        rule_id="connection_burst",
        title="Всплеск новых соединений",
        severity=Severity.MEDIUM,
        default_config=_config(
            "connection_burst",
            window_ms=10_000,
            threshold=50,
            cooldown_ms=30_000,
        ),
        evaluator_factory=build_connection_burst_evaluator,
    ),
    RuleDescriptor(
        rule_id="traffic_spike",
        title="Всплеск объёма трафика",
        severity=Severity.LOW,
        default_config=_config(
            "traffic_spike",
            window_ms=5_000,
            threshold=3,
            cooldown_ms=120_000,
            params={"factor": 5, "min_rate": 1_000_000},
        ),
        evaluator_factory=build_traffic_spike_evaluator,
    ),
)
"""The five immutable rule descriptors defined by DETECTION_ENGINE.md."""


DEFAULT_RULE_CONFIGS: tuple[RuleConfig, ...] = tuple(
    descriptor.default_config for descriptor in DEFAULT_RULE_DESCRIPTORS
)
"""Default configurations used by the infrastructure seed."""


class DetectionRuleRegistry:
    """Combine persisted configurations with the static rule descriptors."""

    def __init__(
        self,
        repository: DetectionRuleRepositoryPort,
        descriptors: Sequence[RuleDescriptor] = DEFAULT_RULE_DESCRIPTORS,
    ) -> None:
        """Store the repository and validate the descriptor set."""
        self._repository = repository
        self._descriptors = tuple(descriptors)
        self._by_id = self._index_descriptors(self._descriptors)

    @staticmethod
    def _index_descriptors(
        descriptors: tuple[RuleDescriptor, ...],
    ) -> dict[str, RuleDescriptor]:
        """Index descriptors and reject duplicate identifiers."""
        indexed: dict[str, RuleDescriptor] = {}
        for descriptor in descriptors:
            if descriptor.rule_id in indexed:
                raise RuleRegistryError(f"Дублирующийся идентификатор правила {descriptor.rule_id}")
            indexed[descriptor.rule_id] = descriptor
        return indexed

    def load(self) -> tuple[DetectionRule, ...]:
        """Build all known rules, preserving descriptor order.

        Missing configurations use their descriptor defaults. Persisted values
        are used unchanged. Unknown or duplicate persisted identifiers are
        explicit configuration errors.
        """
        persisted = self._repository.load_all()
        configs: dict[str, RuleConfig] = {}
        for config in persisted:
            if config.rule_id not in self._by_id:
                raise RuleRegistryError(f"Неизвестный идентификатор правила {config.rule_id}")
            if config.rule_id in configs:
                raise RuleRegistryError(f"Дублирующаяся конфигурация правила {config.rule_id}")
            configs[config.rule_id] = config

        return tuple(
            DetectionRule(
                rule_id=descriptor.rule_id,
                title=descriptor.title,
                severity=descriptor.severity,
                config=configs.get(descriptor.rule_id, descriptor.default_config),
            )
            for descriptor in self._descriptors
        )

    def load_evaluators(self) -> dict[str, Evaluator]:
        """Instantiate the immutable mapping of known rule evaluators."""
        return {
            descriptor.rule_id: descriptor.evaluator_factory() for descriptor in self._descriptors
        }
