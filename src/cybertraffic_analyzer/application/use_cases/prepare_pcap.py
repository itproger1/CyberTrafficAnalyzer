"""Application preparation use case for PCAP/PCAPNG source validation."""

from pathlib import Path

from cybertraffic_analyzer.application.dto.capture_dto import PcapFormat, PcapPreparation
from cybertraffic_analyzer.application.ports import PcapSourceFactoryPort


class PreparePcapUseCase:
    """Open one injected file source only long enough to confirm metadata."""

    def __init__(self, source_factory: PcapSourceFactoryPort) -> None:
        """Store the Application source factory; no infrastructure is imported."""
        self._source_factory = source_factory

    def execute(self, path: Path | str) -> PcapPreparation:
        """Validate the file header and return confirmed metadata."""
        source_path = Path(path)
        source = self._source_factory(source_path)
        try:
            metadata = source.open()
            description_upper = metadata.description.upper()
            if description_upper.startswith("PCAPNG"):
                file_format = PcapFormat.PCAPNG
            elif description_upper.startswith("PCAP"):
                file_format = PcapFormat.PCAP
            else:
                file_format = PcapFormat.UNKNOWN
            return PcapPreparation(
                path=str(source_path),
                format=file_format,
                description=metadata.description,
                file_bytes=metadata.file_bytes,
                file_sha256=metadata.file_sha256,
            )
        finally:
            source.close()
