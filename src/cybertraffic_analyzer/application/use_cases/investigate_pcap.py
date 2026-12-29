"""Application use case for the guided attack investigation report."""

from pathlib import Path

from cybertraffic_analyzer.application.dto.investigation_dto import (
    AttackInvestigationQuery,
    AttackInvestigationReport,
)
from cybertraffic_analyzer.application.ports import PcapInvestigationPort


class InvestigatePcapUseCase:
    """Run one read-only investigation through the injected PCAP adapter."""

    def __init__(self, investigator: PcapInvestigationPort) -> None:
        """Store the infrastructure boundary without importing Scapy."""
        self._investigator = investigator

    def execute(
        self, path: Path | str, query: AttackInvestigationQuery
    ) -> AttackInvestigationReport:
        """Return evidence from ``path`` for the supplied IOC search."""
        return self._investigator.investigate(Path(path), query)
