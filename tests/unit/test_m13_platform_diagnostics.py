"""Unit tests for M13 Step 7 platform probes and read-only projections."""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path
from typing import cast

import pytest

from cybertraffic_analyzer.application.dto.network_dto import (
    PipelineConfig,
    PlatformDiagnosticsSnapshot,
    PlatformInterfaceDiagnostics,
)
from cybertraffic_analyzer.application.ports import PlatformProbePort
from cybertraffic_analyzer.domain.network.entities.capture import NetworkInterface
from cybertraffic_analyzer.infrastructure.capture import (
    platform_probe_linux,
    platform_probe_windows,
)
from cybertraffic_analyzer.infrastructure.capture.platform_probe import UnavailablePlatformProbe
from cybertraffic_analyzer.infrastructure.config.settings import Settings
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsController,
)


def _settings() -> Settings:
    """Return deterministic valid application settings for adapter tests."""
    return Settings.from_env({})


def _interfaces() -> tuple[NetworkInterface, ...]:
    """Return one up and one partial interface fixture."""
    return (
        NetworkInterface("eth0", "Ethernet", "primary", False, True, ("10.0.0.1",)),
        NetworkInterface("lo", "Loopback", "loopback", True, False, ("127.0.0.1",)),
    )


def test_windows_probe_reports_available_npcap_and_partial_interface(monkeypatch) -> None:
    """Windows adapter maps driver, permissions and interface capabilities."""
    monkeypatch.setattr(platform_probe_windows, "_probe_npcap", lambda: (True, "ok"))
    monkeypatch.setattr(platform_probe_windows, "_probe_permissions", lambda: (True, "ok"))
    monkeypatch.setattr(platform_probe_windows, "_interfaces", _interfaces)

    snapshot = platform_probe_windows.WindowsPlatformProbe(_settings()).probe()

    assert snapshot.driver_available is True
    assert snapshot.permissions_granted is True
    assert snapshot.capture_ready is True
    assert snapshot.interfaces[0].capture_ready is True
    assert snapshot.interfaces[1].capture_ready is False


def test_windows_probe_reports_missing_npcap_and_no_interfaces(monkeypatch) -> None:
    """Missing Npcap is unavailable, never silently treated as ready."""
    monkeypatch.setattr(
        platform_probe_windows,
        "_probe_npcap",
        lambda: (False, "Npcap missing"),
    )
    monkeypatch.setattr(platform_probe_windows, "_probe_permissions", lambda: (False, "denied"))
    monkeypatch.setattr(platform_probe_windows, "_interfaces", lambda: ())

    snapshot = platform_probe_windows.WindowsPlatformProbe(_settings()).probe()

    assert snapshot.driver_available is False
    assert snapshot.capture_ready is False
    assert snapshot.interfaces == ()
    assert any("Npcap missing" in warning for warning in snapshot.warnings)


def test_windows_probe_preserves_interfaces_when_npcap_is_missing(monkeypatch) -> None:
    """System discovery remains visible while capture readiness stays false."""
    monkeypatch.setattr(
        platform_probe_windows,
        "_probe_npcap",
        lambda: (False, "Npcap missing"),
    )
    monkeypatch.setattr(platform_probe_windows, "_probe_permissions", lambda: (False, "denied"))
    monkeypatch.setattr(platform_probe_windows, "_interfaces", _interfaces)

    snapshot = platform_probe_windows.WindowsPlatformProbe(_settings()).probe()

    assert len(snapshot.interfaces) == 2
    assert snapshot.capture_ready is False
    assert all(row.capture_ready is False for row in snapshot.interfaces)
    assert all(row.reports_driver_drops is False for row in snapshot.interfaces)


def test_linux_probe_reports_libpcap_and_permission_denied(monkeypatch) -> None:
    """Linux adapter preserves a denied permission result and interface rows."""
    monkeypatch.setattr(platform_probe_linux, "_probe_libpcap", lambda: (True, "ok"))
    monkeypatch.setattr(platform_probe_linux, "_probe_permissions", lambda: (False, "denied"))
    monkeypatch.setattr(platform_probe_linux, "_interfaces", _interfaces)

    snapshot = platform_probe_linux.LinuxPlatformProbe(_settings()).probe()

    assert snapshot.driver_available is True
    assert snapshot.permissions_granted is False
    assert snapshot.capture_ready is False
    assert all(row.capture_ready is False for row in snapshot.interfaces)


def test_linux_probe_reports_missing_libpcap_and_os_api_failure(monkeypatch) -> None:
    """Missing driver and interface API failure remain explicit diagnostics."""
    monkeypatch.setattr(
        platform_probe_linux,
        "_probe_libpcap",
        lambda: (False, "libpcap missing"),
    )
    monkeypatch.setattr(platform_probe_linux, "_probe_permissions", lambda: (None, "unknown"))

    def fail() -> tuple[NetworkInterface, ...]:
        raise OSError("interface API failed")

    monkeypatch.setattr(platform_probe_linux, "_interfaces", fail)
    snapshot = platform_probe_linux.LinuxPlatformProbe(_settings()).probe()

    assert snapshot.driver_available is False
    assert snapshot.capture_ready is False
    assert snapshot.interfaces == ()
    assert snapshot.errors == ("Interface discovery failed: interface API failed",)


def test_unknown_platform_is_explicitly_unavailable() -> None:
    """Unsupported systems expose no fabricated driver or interface state."""
    snapshot = UnavailablePlatformProbe(_settings(), "haiku").probe()

    assert snapshot.platform == "haiku"
    assert snapshot.driver_available is None
    assert snapshot.permissions_granted is None
    assert snapshot.capture_ready is None
    assert snapshot.interfaces == ()


def test_repeated_probe_calls_are_read_only_and_repeatable(monkeypatch) -> None:
    """Repeated diagnostics perform bounded fresh probes without retained handles."""
    calls = 0

    def probe_driver() -> tuple[bool, str]:
        nonlocal calls
        calls += 1
        return True, "ok"

    monkeypatch.setattr(platform_probe_windows, "_probe_npcap", probe_driver)
    monkeypatch.setattr(platform_probe_windows, "_probe_permissions", lambda: (True, "ok"))
    monkeypatch.setattr(platform_probe_windows, "_interfaces", lambda: _interfaces()[:1])
    adapter = platform_probe_windows.WindowsPlatformProbe(_settings())

    first = adapter.probe()
    second = adapter.probe()

    assert calls == 2
    assert first == second


def test_diagnostics_projection_is_immutable_and_port_is_typed() -> None:
    """The Application projection is frozen and the use case maps through the port."""
    row = PlatformInterfaceDiagnostics(
        "eth0", "Ethernet", "primary", True, False, (), True, False, True
    )
    snapshot = PlatformDiagnosticsSnapshot(
        "linux",
        "3.11",
        "libpcap",
        True,
        True,
        "ok",
        (row,),
        True,
        (),
        (),
        PipelineConfig(),
    )

    class _Probe:
        def probe(self) -> PlatformDiagnosticsSnapshot:
            return snapshot

    assert isinstance(_Probe(), PlatformProbePort)
    use_case = type("UseCase", (), {"execute": lambda _self: snapshot})()
    outcome = DiagnosticsController(cast(object, use_case)).query()
    assert outcome.ok
    assert outcome.value is not None
    assert outcome.value.interfaces[0].id == "eth0"
    with pytest.raises(dataclasses.FrozenInstanceError):
        snapshot.capture_ready = False  # type: ignore[misc]


def test_application_and_presentation_do_not_import_platform_or_scapy_apis() -> None:
    """Architecture audit rejects OS/Scapy imports in Application and Presentation."""
    root = Path("src/cybertraffic_analyzer")
    forbidden = {"scapy", "sqlite3", "ctypes", "os", "platform"}
    violations: list[str] = []
    for layer in ("application", "presentation"):
        for path in (root / layer).rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [(node.module or "").split(".")[0]]
                else:
                    continue
                for name in names:
                    if name in forbidden:
                        violations.append(f"{path}: {name}")
    assert violations == []
