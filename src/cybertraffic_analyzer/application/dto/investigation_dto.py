"""Application DTOs for guided PCAP attack investigation."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AttackInvestigationQuery:
    """Immutable search parameters for a known malicious connection."""

    target_ip: str = "93.152.209.36"
    target_port: int | None = 443
    internal_network: str = "10.11.10.0/24"
    excluded_ips: tuple[str, ...] = ("10.11.10.1", "10.11.10.10")
    domain_controller_ip: str | None = "10.11.10.10"

    def __post_init__(self) -> None:
        """Validate addresses and keep malformed searches out of adapters."""
        ipaddress.ip_address(self.target_ip)
        ipaddress.ip_network(self.internal_network, strict=False)
        for address in self.excluded_ips:
            ipaddress.ip_address(address)
        if self.domain_controller_ip is not None:
            ipaddress.ip_address(self.domain_controller_ip)
        if self.target_port is not None and not 1 <= self.target_port <= 65535:
            raise ValueError("Порт цели должен быть в диапазоне 1–65535")


@dataclass(frozen=True, slots=True)
class AttackInvestigationReport:
    """Evidence collected from the original capture file."""

    target_ip: str
    target_port: int | None
    target_flow_found: bool
    target_packet_count: int
    first_packet_us: int | None
    infected_ip: str | None
    infected_macs: tuple[str, ...]
    hostnames: tuple[str, ...]
    user_accounts: tuple[str, ...]
    security_evidence: tuple[str, ...]
    packets_scanned: int
    parser_status: str
    notes: tuple[str, ...] = ()
    hostname: str | None = None
    username: str | None = None
    related_domains: tuple[str, ...] = ()
