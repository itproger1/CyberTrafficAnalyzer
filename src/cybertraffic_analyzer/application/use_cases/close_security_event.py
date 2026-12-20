"""Application use case for closing a security event."""

from cybertraffic_analyzer.application.dto.detection_dto import (
    CloseEventCommand,
    ModerationGatewayOutcome,
)
from cybertraffic_analyzer.application.ports import SecurityModerationCommandGatewayPort


class CloseSecurityEventUseCase:
    """Submit close to the active pipeline command gateway."""

    def __init__(self, gateway: SecurityModerationCommandGatewayPort) -> None:
        """Store the application gateway without accessing persistence directly."""
        self._gateway = gateway

    def execute(self, event_id: str) -> ModerationGatewayOutcome:
        """Return only the immediate Q2 admission outcome."""
        return self._gateway.close(CloseEventCommand(event_id))
