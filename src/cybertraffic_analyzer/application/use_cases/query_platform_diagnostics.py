"""Application query for read-only platform and capture diagnostics."""

from cybertraffic_analyzer.application.dto.network_dto import PlatformDiagnosticsSnapshot
from cybertraffic_analyzer.application.ports import PlatformProbePort


class QueryPlatformDiagnosticsUseCase:
    """Return the injected platform probe projection without OS knowledge."""

    def __init__(self, probe: PlatformProbePort) -> None:
        """Store the typed probe boundary."""
        self._probe = probe

    def execute(self) -> PlatformDiagnosticsSnapshot:
        """Run one read-only best-effort diagnostic probe."""
        return self._probe.probe()
