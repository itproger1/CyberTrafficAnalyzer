"""Regression checks for the supplied traffic-analysis exercise capture."""

from pathlib import Path

import pytest

from cybertraffic_analyzer.application.dto.investigation_dto import AttackInvestigationQuery
from cybertraffic_analyzer.infrastructure.capture.pcap_investigator import PcapInvestigator


def test_traffic_analysis_exercise_exposes_clean_incident_identity() -> None:
    """The real exercise keeps the client identity and hides AD/DNS noise."""
    path = (
        Path(__file__).parents[2]
        / "data"
        / "samples"
        / "2026-11-10-traffic-analysis-exercise"
        / "2026-11-10-traffic-analysis-exercise.pcap"
    )
    if not path.exists():
        pytest.skip("The local exercise PCAP is not checked into this checkout")

    report = PcapInvestigator().investigate(path, AttackInvestigationQuery())

    assert report.target_packet_count == 256
    assert report.first_packet_us == 1_794_334_927_509_531
    assert report.infected_ip == "10.11.10.147"
    assert report.infected_macs == ("00:12:f0:e5:17:43",)
    assert report.hostname == "DESKTOP-5OMVI3L"
    assert report.username == "wns"
    assert report.user_accounts == ("wns",)
    assert any(domain == "accounts.google.com" for domain in report.related_domains)
    assert not any(
        name.startswith("_") or name.lower().endswith("-dc") for name in report.hostnames
    )


def test_natureforce_exercise_extracts_identity_and_downloaded_exe() -> None:
    """The second domain is parsed without any theluckyturkey-specific defaults."""
    path = (
        Path(__file__).parents[2]
        / "data"
        / "samples"
        / "2026-10-01-traffic-analysis-exercise"
        / "2026-10-01-traffic-analysis-exercise.pcap"
    )
    if not path.exists():
        pytest.skip("The local exercise PCAP is not checked into this checkout")

    report = PcapInvestigator().investigate(
        path,
        AttackInvestigationQuery(
            target_ip="107.175.82.242",
            target_port=9000,
            internal_network="10.10.1.0/24",
        ),
    )

    assert report.target_packet_count == 1833
    assert report.infected_ip == "10.10.1.128"
    assert report.infected_macs == ("00:22:fb:ec:7e:e7",)
    assert report.hostname == "DESKTOP-4VGYQX7"
    assert report.username == "bdiaz"
    assert report.user_accounts == ("bdiaz",)
    assert report.exe_sha256 == "b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061"
