"""Integration checks for M12 capture commands over real PCAP adapters."""

import struct
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.ports import (
    CapturePipelineFactoryPort,
    CapturePipelinePort,
    PacketDecoderFactoryPort,
    PacketDecoderPort,
    PcapSourceFactoryPort,
)
from cybertraffic_analyzer.application.use_cases.import_pcap import ImportPcapUseCase
from cybertraffic_analyzer.application.use_cases.stop_capture import StopCaptureUseCase
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource


def pcap_header() -> bytes:
    """Return a minimal little-endian microsecond PCAP header."""
    return b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65_535, 1)


def pcapng_header() -> bytes:
    """Return a minimal valid PCAPNG section and Ethernet interface."""
    shb_body = b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)
    shb_length = 8 + len(shb_body) + 4
    shb = struct.pack("<II", 0x0A0D0D0A, shb_length) + shb_body + struct.pack("<I", shb_length)
    idb_body = struct.pack("<HHI", 1, 0, 65_535) + struct.pack("<HH", 0, 0)
    idb_length = 8 + len(idb_body) + 4
    idb = struct.pack("<II", 1, idb_length) + idb_body + struct.pack("<I", idb_length)
    return shb + idb


class FakeDecoder:
    """Integration decoder double; real source parsing is still exercised."""

    def decode(self, frame: object) -> None:
        del frame
        return


class RecordingPipeline:
    """Pipeline double used to keep integration focused on command wiring."""

    def __init__(self) -> None:
        self.sessions: list[object] = []
        self.stopped = False
        self.shutdown_calls: list[float | None] = []
        self.report = ShutdownReport(ShutdownStatus.COMPLETED)

    def start(self, session: object) -> SessionStartResult:
        self.sessions.append(session)
        return SessionStartResult()

    def stop(self) -> None:
        self.stopped = True

    def shutdown(self, timeout_s: float | None = None) -> ShutdownReport:
        self.shutdown_calls.append(timeout_s)
        return self.report

    def is_running(self) -> bool:
        return False


@pytest.mark.parametrize(
    ("name", "payload"),
    [("capture.pcap", pcap_header()), ("capture.pcapng", pcapng_header())],
)
def test_import_accepts_pcap_and_pcapng_without_live_capture(
    tmp_path: Path,
    name: str,
    payload: bytes,
) -> None:
    path = tmp_path / name
    path.write_bytes(payload)
    source: PcapFileSource | None = None
    pipeline = RecordingPipeline()

    def source_factory(source_path: Path) -> PcapFileSource:
        nonlocal source
        source = PcapFileSource(source_path)
        return source

    def pipeline_factory(
        source_port: object,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
    ) -> RecordingPipeline:
        del source_port, decoder, clock
        return pipeline

    result = ImportPcapUseCase(
        cast(PcapSourceFactoryPort, source_factory),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, pipeline_factory),
        lambda: 4_000,
    ).execute(path, f"session-{name}")

    assert result.ok
    assert len(pipeline.sessions) == 1
    assert source is not None
    source.close()


def test_import_rejects_malformed_file_before_decoder_or_pipeline(tmp_path: Path) -> None:
    path = tmp_path / "broken.pcap"
    path.write_bytes(b"not a capture")
    pipeline = RecordingPipeline()
    decoder_calls: list[str] = []

    def decoder_factory(session_id: str) -> FakeDecoder:
        decoder_calls.append(session_id)
        return FakeDecoder()

    result = ImportPcapUseCase(
        cast(PcapSourceFactoryPort, lambda source_path: PcapFileSource(source_path)),
        cast(PacketDecoderFactoryPort, decoder_factory),
        cast(
            CapturePipelineFactoryPort,
            lambda source, decoder, *, clock: pipeline,
        ),
        lambda: 4_000,
    ).execute(path, "broken-session")

    assert not result.ok
    assert "запустить" in (result.reason or "")
    assert not decoder_calls
    assert not pipeline.sessions


def test_import_reports_missing_file_and_stop_uses_existing_pipeline(tmp_path: Path) -> None:
    pipeline = RecordingPipeline()
    result = ImportPcapUseCase(
        cast(PcapSourceFactoryPort, lambda source_path: PcapFileSource(source_path)),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, lambda source, decoder, *, clock: pipeline),
        lambda: 4_000,
    ).execute(tmp_path / "missing.pcap", "missing-session")

    assert not result.ok
    assert "недоступен" in (result.reason or "")

    report = StopCaptureUseCase(cast(CapturePipelinePort, pipeline)).execute(timeout_s=0.5)
    assert report.status is ShutdownStatus.COMPLETED
    assert pipeline.stopped
    assert pipeline.shutdown_calls == [0.5]
