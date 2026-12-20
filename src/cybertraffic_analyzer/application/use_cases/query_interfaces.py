"""Application query use case for platform-provided network interfaces.

Concrete OS enumeration is supplied by Bootstrap as an injected factory. This
module deliberately contains no platform, Scapy or operating-system access.
"""

from collections.abc import Callable

from cybertraffic_analyzer.domain.network.entities.capture import NetworkInterface

InterfaceFactory = Callable[[], tuple[NetworkInterface, ...]]
"""Injected Infrastructure factory for immutable interface projections."""


class QueryInterfacesUseCase:
    """Return interfaces from the injected platform adapter."""

    def __init__(self, factory: InterfaceFactory) -> None:
        """Store the Bootstrap-provided interface factory."""
        self._factory = factory

    def execute(self) -> tuple[NetworkInterface, ...]:
        """Return interfaces or propagate the adapter's platform error."""
        return tuple(self._factory())
