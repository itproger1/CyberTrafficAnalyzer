"""Application use case for starting an injected PCAP/PCAPNG import."""

from collections.abc import Callable
from pathlib import Path

from cybertraffic_analyzer.application.pipeline.pipeline_errors import SessionStartResult
from cybertraffic_analyzer.application.ports import (
    CapturePipelineFactoryPort,
    CapturePipelinePort,
    PacketDecoderFactoryPort,
    PcapSourceFactoryPort,
)
from cybertraffic_analyzer.application.use_cases.start_capture import StartCaptureUseCase
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)


class ImportPcapUseCase:
    """Create a file source through DI and reuse the normal start lifecycle."""

    def __init__(
        self,
        source_factory: PcapSourceFactoryPort,
        decoder_factory: PacketDecoderFactoryPort,
        pipeline_factory: CapturePipelineFactoryPort,
        clock: Callable[[], int],
    ) -> None:
        """Store factories and a clock; no live-capture dependency is needed."""
        self._source_factory = source_factory
        self._decoder_factory = decoder_factory
        self._pipeline_factory = pipeline_factory
        self._clock = clock
        self._start: StartCaptureUseCase | None = None

    @property
    def pipeline(self) -> CapturePipelinePort | None:
        """Return the imported capture's started pipeline, if successful."""
        return self._start.pipeline if self._start is not None else None

    def execute(self, path: Path | str, session_id: str) -> SessionStartResult:
        """Validate the session, create the file source, and start import."""
        if self._start is not None and self._start.pipeline is not None:
            return SessionStartResult(
                ok=False,
                reason="Импорт уже был запущен этим сценарием",
            )

        try:
            source_path = Path(path)
            session = CaptureSession(
                id=session_id,
                kind=CaptureKind.FILE,
                source_ref=str(source_path),
                state=SessionState.OPEN,
                started_at_us=self._clock(),
                finished_at_us=None,
                statistics=CaptureStatistics(),
            )
            source = self._source_factory(source_path)
        except Exception as exc:
            return SessionStartResult(
                ok=False,
                reason=f"Не удалось подготовить импорт PCAP: {self._reason(exc)}",
            )

        start = StartCaptureUseCase(
            source,
            self._decoder_factory,
            self._pipeline_factory,
            self._clock,
        )
        result = start.execute(session)
        if result.ok:
            self._start = start
        return result

    @staticmethod
    def _reason(exc: Exception) -> str:
        """Return a non-empty source-independent exception description."""
        return str(exc) or type(exc).__name__
