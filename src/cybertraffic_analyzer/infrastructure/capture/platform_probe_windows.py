"""Read-only Windows/Npcap platform diagnostics adapter."""

from __future__ import annotations

import ctypes
import platform
import sys

from cybertraffic_analyzer.application.dto.network_dto import (
    PipelineConfig,
    PlatformDiagnosticsSnapshot,
    PlatformInterfaceDiagnostics,
)
from cybertraffic_analyzer.domain.network.entities.capture import NetworkInterface
from cybertraffic_analyzer.infrastructure.capture import live_source_windows
from cybertraffic_analyzer.infrastructure.config.settings import Settings

_NPCAP_UNAVAILABLE = "Npcap unavailable: wpcap.dll could not be loaded"
_PERMISSION_UNCONFIRMED = (
    "Windows capture permission could not be confirmed without opening capture"
)


def _probe_npcap() -> tuple[bool, str]:
    """Load-check wpcap.dll without opening an interface or capture socket."""
    if sys.platform != "win32":
        return False, f"Windows probe is unavailable on {sys.platform}"
    try:
        loader = ctypes.WinDLL
        loader("wpcap.dll")
    except (AttributeError, OSError):
        return False, _NPCAP_UNAVAILABLE
    return True, "Npcap wpcap.dll is available"


def _probe_permissions() -> tuple[bool | None, str]:
    """Best-effort administrator diagnostic; it never requests elevation."""
    try:
        windll = ctypes.windll
        is_admin = windll.shell32.IsUserAnAdmin
        is_admin.restype = ctypes.c_bool
        return bool(is_admin()), "Windows administrator check completed"
    except (AttributeError, OSError):
        return None, _PERMISSION_UNCONFIRMED


def _interfaces() -> tuple[NetworkInterface, ...]:
    """Reuse the existing truthful interface enumeration adapter."""
    return live_source_windows.available_interfaces()


def _defaults(settings: Settings) -> PipelineConfig:
    """Expose only the existing immutable capture configuration contract."""
    return settings.pipeline_config()


def _interface_projection(
    interface: NetworkInterface,
    driver_available: bool,
    permissions_granted: bool | None,
) -> PlatformInterfaceDiagnostics:
    """Map one domain interface to a truthful diagnostic row."""
    ready: bool | None
    warning: str | None = None
    if not driver_available:
        ready = False
        warning = _NPCAP_UNAVAILABLE
    elif permissions_granted is False:
        ready = False
        warning = "Windows capture permission denied"
    elif permissions_granted is None:
        ready = None
        warning = _PERMISSION_UNCONFIRMED
    else:
        ready = interface.is_up
        if not ready:
            warning = "Interface is not reported as up"
    return PlatformInterfaceDiagnostics(
        id=interface.id,
        name=interface.name,
        description=interface.description,
        is_up=interface.is_up,
        is_loopback=interface.is_loopback,
        addresses=interface.addresses,
        reports_driver_drops=driver_available,
        supports_pacing=False,
        capture_ready=ready,
        warning=warning,
    )


class WindowsPlatformProbe:
    """Probe Npcap, permissions and interfaces without starting capture."""

    def __init__(self, settings: Settings) -> None:
        """Retain immutable startup settings for the diagnostics projection."""
        self._settings = settings

    def probe(self) -> PlatformDiagnosticsSnapshot:
        """Return a partial snapshot when one platform subsystem is unavailable."""
        driver_available, driver_message = _probe_npcap()
        permissions_granted, permission_message = _probe_permissions()
        warnings: list[str] = []
        errors: list[str] = []
        if not driver_available:
            warnings.append(driver_message)
        try:
            interfaces = _interfaces()
        except Exception as error:
            interfaces = ()
            errors.append(f"Interface discovery failed: {error}")
        rows = tuple(
            _interface_projection(interface, driver_available, permissions_granted)
            for interface in interfaces
        )
        warnings.extend(row.warning for row in rows if row.warning is not None)
        if not rows:
            warnings.append("No network interfaces were discovered")
        if not driver_available or permissions_granted is False:
            capture_ready: bool | None = False
        elif permissions_granted is None:
            capture_ready = None
        else:
            capture_ready = any(row.capture_ready is True for row in rows)
        return PlatformDiagnosticsSnapshot(
            platform=sys.platform,
            python_version=platform.python_version(),
            driver_name="Npcap (wpcap.dll)",
            driver_available=driver_available,
            permissions_granted=permissions_granted,
            permission_message=permission_message,
            interfaces=rows,
            capture_ready=capture_ready,
            warnings=tuple(dict.fromkeys(warnings)),
            errors=tuple(dict.fromkeys(errors)),
            capture_defaults=_defaults(self._settings),
        )
