"""Tests for the guided PCAP investigation adapter."""

from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from cybertraffic_analyzer.application.dto.investigation_dto import AttackInvestigationQuery
from cybertraffic_analyzer.infrastructure.capture.pcap_investigator import PcapInvestigator


def test_investigation_connects_ioc_to_mac_and_ad_identity(tmp_path: Path) -> None:
    """The report exposes the evidence needed for the guided NetSupport workflow."""
    malicious = (
        Ether(src="02:00:00:00:00:25", dst="02:00:00:00:00:01")
        / IP(src="10.11.10.25", dst="93.152.209.36")
        / TCP(sport=51000, dport=443)
    )
    identity = (
        Ether(src="02:00:00:00:00:25", dst="02:00:00:00:00:10")
        / IP(src="10.11.10.25", dst="10.11.10.10")
        / TCP(sport=51001, dport=445)
        / Raw(load=b"THELUCKYTURKEY\\alice COMPUTERNAME=CLIENT-07")
    )
    malicious.time = 1_700_000_000.123
    identity.time = 1_700_000_001.456
    path = tmp_path / "netsupport.pcap"
    wrpcap(str(path), [malicious, identity])

    report = PcapInvestigator().investigate(path, AttackInvestigationQuery())

    assert report.target_flow_found is True
    assert report.target_packet_count == 1
    assert report.first_packet_us == 1_700_000_000_123_000
    assert report.infected_ip == "10.11.10.25"
    assert report.infected_macs == ("02:00:00:00:00:25",)
    assert report.hostnames == ("CLIENT-07",)
    assert report.user_accounts == ("alice",)
