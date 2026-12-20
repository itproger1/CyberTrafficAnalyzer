"""Application use case for acknowledging a security event."""

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    ModerationGatewayOutcome,
)
from cybertraffic_analyzer.application.ports import SecurityModerationCommandGatewayPort


class AcknowledgeSecurityEventUseCase:
    """Submit acknowledgement to the active pipeline command gateway."""

    def __init__(self, gateway: SecurityModerationCommandGatewayPort) -> None:
        """Store the application gateway without accessing persistence directly."""
        self._gateway = gateway

    def execute(self, event_id: str, comment: str = "") -> ModerationGatewayOutcome:
        """Return only the immediate Q2 admission outcome."""
        return self._gateway.acknowledge(AcknowledgeEventCommand(event_id, comment))
