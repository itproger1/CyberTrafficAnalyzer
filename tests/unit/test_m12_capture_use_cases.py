"""Unit tests for M12 capture command use cases."""

from collections.abc import Callable
from pathlib import Path
from typing import cast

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
    PacketSourcePort,
    PcapSourceFactoryPort,
)
from cybertraffic_analyzer.application.use_cases.import_pcap import ImportPcapUseCase
from cybertraffic_analyzer.application.use_cases.start_capture import StartCaptureUseCase
from cybertraffic_analyzer.application.use_cases.stop_capture import StopCaptureUseCase
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    SessionState,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)


def session(kind: CaptureKind = CaptureKind.FILE) -> CaptureSession:
    """Build a valid open session for use-case tests."""
    return CaptureSession(
        id="session-1",
        kind=kind,
        source_ref="capture.pcap" if kind is CaptureKind.FILE else "Ethernet",
        state=SessionState.OPEN,
        started_at_us=1_000,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def metadata(kind: SourceKind = SourceKind.FILE) -> SourceMetadata:
    """Build valid source metadata for the fake source."""
    is_file = kind is SourceKind.FILE
    return SourceMetadata(
        kind=kind,
        source_ref="capture.pcap" if is_file else "Ethernet",
        link_layer=LinkLayer.ETHERNET,
        description="fake source",
        file_name="capture.pcap" if is_file else "",
        file_bytes=10 if is_file else 0,
        file_sha256="a" * 64 if is_file else "",
    )


class FakeSource:
    """Small source double with observable lifecycle calls."""

    def __init__(
        self,
        kind: SourceKind = SourceKind.FILE,
        *,
        open_error: Exception | None = None,
    ) -> None:
        self.kind = kind
        self.open_error = open_error
        self.calls: list[str] = []
        self.closed = False

    def capabilities(self) -> SourceCapabilities:
        self.calls.append("capabilities")
        return (
            SourceCapabilities.for_file()
            if self.kind is SourceKind.FILE
            else SourceCapabilities.for_live()
        )

    def open(self) -> SourceMetadata:
        self.calls.append("open")
        if self.open_error is not None:
            raise self.open_error
        return metadata(self.kind)

    def close(self) -> None:
        self.calls.append("close")
        self.closed = True


class FakeDecoder:
    """Decoder double; decoding is owned by the existing pipeline."""

    def decode(self, frame: object) -> None:
        del frame
        return


class FakePipeline:
    """Pipeline double exposing the unchanged lifecycle boundary."""

    def __init__(self, result: SessionStartResult | None = None) -> None:
        self.start_result = result or SessionStartResult()
        self.calls: list[object] = []
        self.shutdown_report = ShutdownReport(ShutdownStatus.COMPLETED)

    def start(self, capture_session: CaptureSession) -> SessionStartResult:
        self.calls.append(("start", capture_session))
        return self.start_result

    def stop(self) -> None:
        self.calls.append("stop")

    def shutdown(self, timeout_s: float | None = None) -> ShutdownReport:
        self.calls.append(("shutdown", timeout_s))
        return self.shutdown_report

    def is_running(self) -> bool:
        return False


class FakePipelineFactory:
    """Factory double recording DI order and arguments."""

    def __init__(self, pipeline: FakePipeline) -> None:
        self.pipeline = pipeline
        self.calls: list[tuple[PacketSourcePort, PacketDecoderPort, Callable[[], int]]] = []

    def __call__(
        self,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
    ) -> FakePipeline:
        self.calls.append((source, decoder, clock))
        return self.pipeline


def test_start_opens_source_before_decoder_and_pipeline() -> None:
    source = FakeSource()
    pipeline = FakePipeline()
    factory = FakePipelineFactory(pipeline)
    decoder_ids: list[str] = []

    def decoder_factory(session_id: str) -> FakeDecoder:
        decoder_ids.append(session_id)
        return FakeDecoder()

    use_case = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, decoder_factory),
        cast(CapturePipelineFactoryPort, factory),
        lambda: 2_000,
    )

    result = use_case.execute(session())

    assert result == SessionStartResult()
    assert source.calls == ["capabilities", "open"]
    assert decoder_ids == ["session-1"]
    assert factory.calls[0][0] is source
    assert pipeline.calls[0][0] == "start"
    assert use_case.pipeline is pipeline
    assert not source.closed


def test_start_returns_source_failure_without_creating_pipeline() -> None:
    source = FakeSource(open_error=OSError("unreadable"))
    factory = FakePipelineFactory(FakePipeline())
    decoder_called = False

    def decoder_factory(session_id: str) -> FakeDecoder:
        nonlocal decoder_called
        del session_id
        decoder_called = True
        return FakeDecoder()

    result = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, decoder_factory),
        cast(CapturePipelineFactoryPort, factory),
        lambda: 2_000,
    ).execute(session())

    assert not result.ok
    assert "unreadable" in (result.reason or "")
    assert source.closed
    assert not decoder_called
    assert not factory.calls


def test_start_rejects_mismatched_capability_without_opening() -> None:
    source = FakeSource(SourceKind.LIVE)
    factory = FakePipelineFactory(FakePipeline())

    result = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, factory),
        lambda: 2_000,
    ).execute(session(CaptureKind.FILE))

    assert not result.ok
    assert source.calls == ["capabilities"]
    assert not factory.calls


def test_start_closes_source_when_pipeline_rejects_start() -> None:
    source = FakeSource()
    pipeline = FakePipeline(SessionStartResult(ok=False, reason="database unavailable"))

    result = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, FakePipelineFactory(pipeline)),
        lambda: 2_000,
    ).execute(session())

    assert result == pipeline.start_result
    assert source.closed


def test_start_closes_source_when_decoder_creation_fails() -> None:
    source = FakeSource()
    factory = FakePipelineFactory(FakePipeline())

    def decoder_factory(session_id: str) -> FakeDecoder:
        del session_id
        raise RuntimeError("decoder unavailable")

    result = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, decoder_factory),
        cast(CapturePipelineFactoryPort, factory),
        lambda: 2_000,
    ).execute(session())

    assert not result.ok
    assert "decoder unavailable" in (result.reason or "")
    assert source.closed
    assert not factory.calls


def test_start_is_not_repeatable_after_success() -> None:
    source = FakeSource()
    factory = FakePipelineFactory(FakePipeline())
    use_case = StartCaptureUseCase(
        cast(PacketSourcePort, source),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, factory),
        lambda: 2_000,
    )

    assert use_case.execute(session()).ok
    result = use_case.execute(session())

    assert not result.ok
    assert len(factory.calls) == 1


def test_stop_returns_pipeline_report_and_preserves_timeout() -> None:
    pipeline = FakePipeline()
    report = StopCaptureUseCase(
        cast(CapturePipelinePort, pipeline), default_timeout_s=1.25
    ).execute()

    assert report == pipeline.shutdown_report
    assert pipeline.calls == ["stop", ("shutdown", 1.25)]


def test_stop_is_typed_when_pipeline_is_unavailable_or_timeout_invalid() -> None:
    unavailable = StopCaptureUseCase().execute()
    invalid = StopCaptureUseCase(default_timeout_s=-1).execute(
        cast(CapturePipelinePort, FakePipeline())
    )

    assert unavailable.status is ShutdownStatus.FAILED
    assert invalid.status is ShutdownStatus.FAILED


def test_stop_propagates_timeout_report_and_is_repeatable() -> None:
    pipeline = FakePipeline()
    pipeline.shutdown_report = ShutdownReport(
        ShutdownStatus.INCOMPLETE_TIMEOUT,
        detail="writer still running",
    )
    use_case = StopCaptureUseCase(cast(CapturePipelinePort, pipeline))

    first = use_case.execute(timeout_s=0.1)
    second = use_case.execute(timeout_s=0.1)

    assert first == pipeline.shutdown_report
    assert second == pipeline.shutdown_report
    assert pipeline.calls == [
        "stop",
        ("shutdown", 0.1),
        "stop",
        ("shutdown", 0.1),
    ]


def test_import_creates_file_session_and_never_needs_live_source() -> None:
    source = FakeSource()
    source_paths: list[Path] = []
    pipeline = FakePipeline()

    def source_factory(path: Path) -> FakeSource:
        source_paths.append(path)
        return source

    use_case = ImportPcapUseCase(
        cast(PcapSourceFactoryPort, source_factory),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, FakePipelineFactory(pipeline)),
        lambda: 3_000,
    )

    result = use_case.execute("capture.pcap", "file-session")

    assert result.ok
    assert source_paths == [Path("capture.pcap")]
    started = pipeline.calls[0][1]
    assert isinstance(started, CaptureSession)
    assert started.id == "file-session"
    assert started.kind is CaptureKind.FILE
    assert started.source_ref == "capture.pcap"
    assert started.started_at_us == 3_000


def test_import_reports_factory_and_session_errors_without_pipeline() -> None:
    pipeline_factory = FakePipelineFactory(FakePipeline())

    def source_factory(path: Path) -> PacketSourcePort:
        raise FileNotFoundError(path)

    use_case = ImportPcapUseCase(
        cast(PcapSourceFactoryPort, source_factory),
        cast(PacketDecoderFactoryPort, lambda _: FakeDecoder()),
        cast(CapturePipelineFactoryPort, pipeline_factory),
        lambda: 3_000,
    )

    missing = use_case.execute("missing.pcap", "file-session")
    invalid_session = use_case.execute("capture.pcap", "")

    assert not missing.ok
    assert "missing.pcap" in (missing.reason or "")
    assert not invalid_session.ok
    assert not pipeline_factory.calls


def test_application_use_cases_do_not_import_infrastructure() -> None:
    for path in (
        Path(__file__).parents[2]
        / "src"
        / "cybertraffic_analyzer"
        / "application"
        / "use_cases"
        / "start_capture.py",
        Path(__file__).parents[2]
        / "src"
        / "cybertraffic_analyzer"
        / "application"
        / "use_cases"
        / "stop_capture.py",
        Path(__file__).parents[2]
        / "src"
        / "cybertraffic_analyzer"
        / "application"
        / "use_cases"
        / "import_pcap.py",
    ):
        text = path.read_text(encoding="utf-8").lower()
        assert "infrastructure" not in text
        assert "sqlite" not in text
        assert "scapy" not in text
