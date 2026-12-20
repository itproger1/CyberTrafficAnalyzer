"""Read-only Linux/libpcap platform diagnostics adapter."""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from collections.abc import Callable
from ctypes.util import find_library
from pathlib import Path
from typing import cast

from cybertraffic_analyzer.application.dto.network_dto import (
    PipelineConfig,
    PlatformDiagnosticsSnapshot,
    PlatformInterfaceDiagnostics,
)
from cybertraffic_analyzer.domain.network.entities.capture import NetworkInterface
from cybertraffic_analyzer.infrastructure.capture import live_source_linux
from cybertraffic_analyzer.infrastructure.config.settings import Settings

_LIBPCAP_UNAVAILABLE = "libpcap unavailable: libpcap.so could not be loaded"
_PERMISSION_DENIED = "Required Linux capture permissions are not confirmed"


def _posix_call(name: str) -> object | None:
    """Call an optional POSIX os function on cross-platform imports."""
    function = cast(Callable[[], object] | None, os.__dict__.get(name))
    return function() if callable(function) else None


def _probe_libpcap() -> tuple[bool, str]:
    """Load-check libpcap without opening an interface or capture socket."""
    library = find_library("pcap")
    if not library:
        return False, _LIBPCAP_UNAVAILABLE
    try:
        ctypes.CDLL(library)
    except OSError:
        return False, _LIBPCAP_UNAVAILABLE
    return True, f"libpcap is available ({library})"


def _effective_capabilities() -> int | None:
    """Read the process effective capability mask without changing privileges."""
    try:
        for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    except (OSError, ValueError, IndexError):
        return None
    return None


def _probe_permissions() -> tuple[bool | None, str]:
    """Check root/capability/group evidence without requesting elevation."""
    effective_uid = _posix_call("geteuid")
    if effective_uid == 0:
        return True, (
            "Process has root capture permissions; project policy still forbids root launch"
        )
    capabilities = _effective_capabilities()
    if capabilities is not None:
        cap_net_raw = bool(capabilities & (1 << 13))
        cap_net_admin = bool(capabilities & (1 << 12))
        if cap_net_raw and cap_net_admin:
            return True, "CAP_NET_RAW and CAP_NET_ADMIN are effective"
    try:
        import grp

        pcap_gid = grp.getgrnam("pcap").gr_gid  # type: ignore[attr-defined]
        groups = _posix_call("getgroups")
        effective_gid = _posix_call("getegid")
        if (
            isinstance(groups, list)
            and isinstance(effective_gid, int)
            and pcap_gid
            in (
                *groups,
                effective_gid,
            )
        ):
            return True, "Process belongs to the pcap group"
    except (ImportError, KeyError, OSError):
        pass
    if os.access("/proc/net/dev", os.R_OK):
        return False, _PERMISSION_DENIED
    return None, "Linux capture permission could not be determined"


def _interfaces() -> tuple[NetworkInterface, ...]:
    """Reuse the existing truthful interface enumeration adapter."""
    return live_source_linux.available_interfaces()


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
        warning = _LIBPCAP_UNAVAILABLE
    elif permissions_granted is False:
        ready = False
        warning = _PERMISSION_DENIED
    elif permissions_granted is None:
        ready = None
        warning = "Linux capture permission could not be confirmed"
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


class LinuxPlatformProbe:
    """Probe libpcap, permissions and interfaces without starting capture."""

    def __init__(self, settings: Settings) -> None:
        """Retain immutable startup settings for the diagnostics projection."""
        self._settings = settings

    def probe(self) -> PlatformDiagnosticsSnapshot:
        """Return a partial snapshot when one platform subsystem is unavailable."""
        driver_available, driver_message = _probe_libpcap()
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
            driver_name="libpcap",
            driver_available=driver_available,
            permissions_granted=permissions_granted,
            permission_message=permission_message,
            interfaces=rows,
            capture_ready=capture_ready,
            warnings=tuple(dict.fromkeys(warnings)),
            errors=tuple(dict.fromkeys(errors)),
            capture_defaults=_defaults(self._settings),
        )
