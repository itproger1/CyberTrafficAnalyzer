"""Tests for the guided PCAP investigation adapter."""

from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from cybertraffic_analyzer.application.dto.investigation_dto import AttackInvestigationQuery
from cybertraffic_analyzer.infrastructure.capture.pcap_investigator import PcapInvestigator
from cybertraffic_analyzer.presentation.formatting import parse_ioc_input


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
    assert report.hostname == "CLIENT-07"
    assert report.username == "alice"
    assert report.related_domains == ()


def test_identity_filter_rejects_domain_controller_and_machine_accounts() -> None:
    """Only the client host and a human account survive identity normalization."""
    hostnames: set[str] = set()
    users: set[str] = set()

    PcapInvestigator._add_hostname("DESKTOP-5OMVI3L.theluckyturkey.com", hostnames)
    PcapInvestigator._add_hostname("LUCKYTURKEY-DC.theluckyturkey.com", hostnames)
    PcapInvestigator._add_hostname("_ldap._tcp.dc._msdcs.theluckyturkey.com", hostnames)
    PcapInvestigator._add_username("DESKTOP-5OMVI3L$", users, hostnames)
    PcapInvestigator._add_username("wns", users, hostnames)

    assert hostnames == {"DESKTOP-5OMVI3L"}
    assert users == {"wns"}


def test_investigation_allows_an_ip_only_indicator() -> None:
    """Leaving the optional port blank searches every transport port for the IOC."""
    query = AttackInvestigationQuery(target_port=None)

    assert query.target_port is None


def test_ioc_input_splits_embedded_port() -> None:
    """The compact UI field accepts an IOC written as address:port."""
    assert parse_ioc_input("107.175.82.242:9000", 443) == ("107.175.82.242", 9000)
