"""Application use case for bounded capture-pipeline shutdown."""

from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.ports import CapturePipelinePort


class StopCaptureUseCase:
    """Request cancellation and return the existing pipeline's final report."""

    def __init__(
        self,
        pipeline: CapturePipelinePort | None = None,
        *,
        default_timeout_s: float | None = None,
    ) -> None:
        """Store an optional pipeline and the default bounded shutdown budget."""
        self._pipeline = pipeline
        self._default_timeout_s = default_timeout_s

    def execute(
        self,
        pipeline: CapturePipelinePort | None = None,
        *,
        timeout_s: float | None = None,
    ) -> ShutdownReport:
        """Stop the selected pipeline and return its typed shutdown outcome."""
        selected = pipeline if pipeline is not None else self._pipeline
        if selected is None:
            return ShutdownReport(ShutdownStatus.FAILED, detail="Конвейер недоступен")

        budget = self._default_timeout_s if timeout_s is None else timeout_s
        if budget is not None and budget < 0:
            return ShutdownReport(
                ShutdownStatus.FAILED,
                detail="Таймаут остановки не может быть отрицательным",
            )
        try:
            selected.stop()
            return selected.shutdown(timeout_s=budget)
        except Exception as exc:
            detail = str(exc) or type(exc).__name__
            return ShutdownReport(
                ShutdownStatus.FAILED,
                detail=f"Не удалось остановить захват: {detail}",
            )
