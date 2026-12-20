"""Shared unavailable-platform diagnostics adapter for composition fallback."""

from __future__ import annotations

from cybertraffic_analyzer.application.dto.network_dto import (
    PlatformDiagnosticsSnapshot,
)
from cybertraffic_analyzer.infrastructure.config.settings import Settings


class UnavailablePlatformProbe:
    """Return explicit unavailable state for unsupported operating systems."""

    def __init__(self, settings: Settings, platform_name: str) -> None:
        """Retain the platform label and existing capture defaults."""
        self._settings = settings
        self._platform_name = platform_name or "unknown"

    def probe(self) -> PlatformDiagnosticsSnapshot:
        """Return no fabricated driver, permission or interface availability."""
        return PlatformDiagnosticsSnapshot(
            platform=self._platform_name,
            python_version=None,
            driver_name="unavailable",
            driver_available=None,
            permissions_granted=None,
            permission_message="Permissions unavailable on unsupported platform",
            interfaces=(),
            capture_ready=None,
            warnings=("No platform probe is implemented for this operating system",),
            errors=(),
            capture_defaults=self._settings.pipeline_config(),
        )
