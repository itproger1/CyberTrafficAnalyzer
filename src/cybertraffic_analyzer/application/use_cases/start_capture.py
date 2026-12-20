"""Application use case for starting one injected capture pipeline."""

from collections.abc import Callable
from contextlib import suppress

from cybertraffic_analyzer.application.pipeline.pipeline_errors import SessionStartResult
from cybertraffic_analyzer.application.ports import (
    CapturePipelineFactoryPort,
    CapturePipelinePort,
    PacketDecoderFactoryPort,
    PacketSourcePort,
)
from cybertraffic_analyzer.domain.network.entities.capture import CaptureSession


class StartCaptureUseCase:
    """Open a source, compose the existing pipeline, and start it."""

    def __init__(
        self,
        source: PacketSourcePort,
        decoder_factory: PacketDecoderFactoryPort,
        pipeline_factory: CapturePipelineFactoryPort,
        clock: Callable[[], int],
    ) -> None:
        """Store only application ports and the injected clock."""
        self._source = source
        self._decoder_factory = decoder_factory
        self._pipeline_factory = pipeline_factory
        self._clock = clock
        self._pipeline: CapturePipelinePort | None = None

    @property
    def pipeline(self) -> CapturePipelinePort | None:
        """Return the successfully started pipeline, if there is one."""
        return self._pipeline

    def execute(self, session: CaptureSession) -> SessionStartResult:
        """Validate, open, and start the source and its existing pipeline.

        Source opening deliberately precedes decoder creation and pipeline
        startup.  This keeps malformed PCAP files from creating a persisted
        session and leaves all thread ownership with ``CapturePipeline``.
        """
        if self._pipeline is not None:
            return self._failure("Конвейер уже был запущен этим сценарием")

        try:
            capabilities = self._source.capabilities()
            if capabilities.kind.value != session.kind.value:
                return self._failure(
                    "Тип источника не соответствует типу сессии "
                    f"({capabilities.kind.value} != {session.kind.value})"
                )
            metadata = self._source.open()
            if metadata.kind.value != session.kind.value:
                self._source.close()
                return self._failure(
                    "Открытый источник не соответствует типу сессии "
                    f"({metadata.kind.value} != {session.kind.value})"
                )
            decoder = self._decoder_factory(session.id)
            pipeline = self._pipeline_factory(
                self._source,
                decoder,
                clock=self._clock,
            )
            result = pipeline.start(session)
        except Exception as exc:
            self._close_after_failure()
            return self._failure(f"Не удалось запустить захват: {self._reason(exc)}")

        if not result.ok:
            self._close_after_failure()
            return result
        self._pipeline = pipeline
        return result

    def _close_after_failure(self) -> None:
        """Release a source opened by this use case after a failed start."""
        with suppress(Exception):
            self._source.close()

    @staticmethod
    def _failure(reason: str) -> SessionStartResult:
        """Build the common typed startup failure result."""
        return SessionStartResult(ok=False, reason=reason)

    @staticmethod
    def _reason(exc: Exception) -> str:
        """Return a non-empty adapter-independent exception description."""
        return str(exc) or type(exc).__name__
