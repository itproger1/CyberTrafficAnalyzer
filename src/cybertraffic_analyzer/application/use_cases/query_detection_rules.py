"""Application query use case for the configured detection-rule registry."""

from cybertraffic_analyzer.application.detection.registry import DetectionRuleRegistry
from cybertraffic_analyzer.domain.security.entities.detection import DetectionRule


class QueryDetectionRulesUseCase:
    """Expose one already-composed registry without creating a second one."""

    def __init__(self, registry: DetectionRuleRegistry) -> None:
        """Store the Bootstrap-composed detection-rule registry."""
        self._registry = registry

    def execute(self) -> tuple[DetectionRule, ...]:
        """Load configured rules, preserving registry order and errors."""
        return self._registry.load()
