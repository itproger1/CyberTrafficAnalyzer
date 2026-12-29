"""Composition root приложения (ТЗ §11, контракт §8).

Модуль — единственное место, где собираются конкретные адаптеры инфраструктуры и
вручаются сценариям использования через конструкторы. Бизнес-логики здесь нет:
только создание зависимостей и их связи. Глобального реестра нет тоже —
Service Locator запрещён, зависимость приходит только аргументом конструктора.
"""

from __future__ import annotations

import inspect
import platform
import sys
import time
import uuid
from _thread import LockType
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Lock, RLock, get_ident
from typing import cast

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.detection.registry import (
    DEFAULT_RULE_DESCRIPTORS,
    DetectionRuleRegistry,
    RuleDescriptor,
)
from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapImportSnapshot,
    PcapImportState,
    PcapPreparation,
    PcapProgressKind,
)
from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    ModerationGatewayOutcome,
)
from cybertraffic_analyzer.application.dto.network_dto import PipelineSnapshot
from cybertraffic_analyzer.application.operation_history import OperationHistory
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.pipeline.session_pipeline import CapturePipeline
from cybertraffic_analyzer.application.pipeline.worker import (
    DetectionEngineFactory,
    DetectionWindowFactory,
)
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    CapturePipelineFactoryPort,
    DetectionRuleRepositoryPort,
    LiveCaptureLifecyclePort,
    MlModelStatusPort,
    PacketDecoderFactoryPort,
    PacketDecoderPort,
    PacketSourcePort,
    PcapImportLifecyclePort,
    PcapSourceFactoryPort,
    PipelineSnapshotQueryPort,
    PlatformProbePort,
    QueryRepositoryFactoryPort,
    ResultsExporter,
    SecurityModerationCommandGatewayPort,
)
from cybertraffic_analyzer.application.use_cases.acknowledge_security_event import (
    AcknowledgeSecurityEventUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.close_security_event import (
    CloseSecurityEventUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.application.use_cases.import_pcap import ImportPcapUseCase
from cybertraffic_analyzer.application.use_cases.investigate_pcap import InvestigatePcapUseCase
from cybertraffic_analyzer.application.use_cases.prepare_pcap import PreparePcapUseCase
from cybertraffic_analyzer.application.use_cases.query_analytics import QueryAnalyticsUseCase
from cybertraffic_analyzer.application.use_cases.query_capture_sessions import (
    QueryCaptureSessionsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_dashboard import QueryDashboardUseCase
from cybertraffic_analyzer.application.use_cases.query_detection_rules import (
    QueryDetectionRulesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_flow_detail import QueryFlowDetailUseCase
from cybertraffic_analyzer.application.use_cases.query_flows import QueryFlowsUseCase
from cybertraffic_analyzer.application.use_cases.query_interfaces import (
    InterfaceFactory,
    QueryInterfacesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_live_monitor import QueryLiveMonitorUseCase
from cybertraffic_analyzer.application.use_cases.query_ml_model_status import (
    QueryMlModelStatusUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_platform_diagnostics import (
    QueryPlatformDiagnosticsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_aggregates import (
    QueryProtocolAggregatesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_series import (
    QueryProtocolSeriesUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_protocol_totals import (
    QueryProtocolTotalsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_events import (
    QuerySecurityEventsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_incidents import (
    QuerySecurityIncidentsUseCase,
)
from cybertraffic_analyzer.application.use_cases.start_capture import StartCaptureUseCase
from cybertraffic_analyzer.application.use_cases.stop_capture import StopCaptureUseCase
from cybertraffic_analyzer.bootstrap.shutdown_coordinator import ShutdownCoordinator, ShutdownState
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    NetworkInterface,
    SourceCapabilities,
)
from cybertraffic_analyzer.domain.network.services.capture_service import open_session
from cybertraffic_analyzer.domain.security.entities.detection import DetectionRule, RuleConfig
from cybertraffic_analyzer.infrastructure.capture.pcap_investigator import PcapInvestigator
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource
from cybertraffic_analyzer.infrastructure.capture.platform_probe import UnavailablePlatformProbe
from cybertraffic_analyzer.infrastructure.capture.platform_probe_linux import LinuxPlatformProbe
from cybertraffic_analyzer.infrastructure.capture.platform_probe_windows import WindowsPlatformProbe
from cybertraffic_analyzer.infrastructure.config.settings import (
    DETECTION_MODE_ML_ONLY,
    DETECTION_MODE_RULE_BASED,
    Settings,
)
from cybertraffic_analyzer.infrastructure.exporters.csv_exporter import CsvResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.json_exporter import JsonResultsExporter
from cybertraffic_analyzer.infrastructure.logging.logger import (
    StandardLogger,
    configure_logging,
    get_logger,
    shutdown_logging,
)
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.persistence_factory import (
    SqlitePersistenceFactory,
)
from cybertraffic_analyzer.presentation.app import (
    WindowSpec,
    run_gui,
    run_shell,
)
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryExecutor,
    QueryShutdownStatus,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.controllers.analytics_controller import AnalyticsController
from cybertraffic_analyzer.presentation.controllers.capture_controller import CaptureController
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsController,
)
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import (
    LiveMonitorController,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import NetworkController
from cybertraffic_analyzer.presentation.controllers.security_controller import SecurityController
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SectionRegistry,
    build_default_section_registry,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShutdownPort

#: Имя логгера приложения; события сценариев идут в него.
LOGGER_NAME = "cybertraffic_analyzer"


def _clock_us() -> int:
    """Return the application wall-clock timestamp required by capture sessions."""
    return time.time_ns() // 1_000


def _decoder_factory(session_id: str) -> PacketDecoderPort:
    """Create the infrastructure decoder for one session through its port."""
    from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

    return ScapyPacketDecoder(session_id)


def _pcap_source_factory(path: Path) -> PacketSourcePort:
    """Create a file source without opening it or reading it."""
    return PcapFileSource(path)


def _live_source_factory(device: str) -> PacketSourcePort:
    """Create the platform live source lazily after the user selects an interface."""
    if platform.system().lower() == "windows":
        from cybertraffic_analyzer.infrastructure.capture.live_source_windows import (
            WindowsLiveSource,
        )

        return WindowsLiveSource(device)
    from cybertraffic_analyzer.infrastructure.capture.live_source_linux import LinuxLiveSource

    return LinuxLiveSource(device)


def _interface_factory() -> tuple[NetworkInterface, ...]:
    """Enumerate interfaces through the platform adapter without OS access in Application."""
    if platform.system().lower() == "windows":
        from cybertraffic_analyzer.infrastructure.capture.live_source_windows import (
            available_interfaces,
        )
    else:
        from cybertraffic_analyzer.infrastructure.capture.live_source_linux import (
            available_interfaces,
        )
    return available_interfaces()


class _QueryDetectionRuleRepository:
    """Adapt one read-only query scope to the registry's repository contract."""

    def __init__(self, factory: QueryRepositoryFactoryPort) -> None:
        """Store the factory; no SQLite connection escapes the query scope."""
        self._factory = factory

    def load_all(self) -> tuple[RuleConfig, ...]:
        """Load configurations from a short-lived read-only scope."""
        with self._factory.query_repositories() as scope:
            return scope.rules.load_all()


class _KnownRulesOnlyRepository:
    """Показывает реестру только правила, известные текущему режиму работы.

    Строка правила может остаться в базе после переключения режима
    (например ``ML_RF`` после перехода hybrid → rule_based). Реестр считает
    сохранённый идентификатор без descriptor ошибкой конфигурации, поэтому
    bootstrap фильтрует чужие строки, а запись прозрачно передаёт адаптеру.
    """

    def __init__(
        self,
        inner: DetectionRuleRepositoryPort,
        descriptors: Sequence[RuleDescriptor],
    ) -> None:
        """Сохраняет оборачиваемый репозиторий и известные текущему режиму id."""
        self._inner = inner
        self._known_rule_ids = frozenset(descriptor.rule_id for descriptor in descriptors)

    def load_all(self) -> tuple[RuleConfig, ...]:
        """Возвращает сохранённые конфигурации, отфильтрованные по известным id."""
        return tuple(
            config for config in self._inner.load_all() if config.rule_id in self._known_rule_ids
        )

    def save(self, config: RuleConfig) -> None:
        """Передаёт сохранение оборачиваемому репозиторию без изменений."""
        self._inner.save(config)


@dataclass(frozen=True, slots=True)
class _ContainerModerationGateway(SecurityModerationCommandGatewayPort):
    """Delegate moderation to the active session's existing CapturePipeline."""

    lifecycle: _ContainerLifecycle

    def acknowledge(self, command: AcknowledgeEventCommand) -> ModerationGatewayOutcome:
        """Submit acknowledgement to the active pipeline or report unavailability."""
        pipeline = self._active_pipeline()
        return (
            pipeline.acknowledge(command)
            if pipeline is not None
            else ModerationGatewayOutcome.WRITER_UNAVAILABLE
        )

    def close(self, command: CloseEventCommand) -> ModerationGatewayOutcome:
        """Submit close to the active pipeline or report unavailability."""
        pipeline = self._active_pipeline()
        return (
            pipeline.close(command)
            if pipeline is not None
            else ModerationGatewayOutcome.WRITER_UNAVAILABLE
        )

    def _active_pipeline(self) -> CapturePipeline | None:
        """Read the current pipeline and require its writer to be running."""
        with self.lifecycle.lock:
            pipeline = self.lifecycle.pipeline
        if pipeline is None:
            return None
        try:
            return pipeline if pipeline.is_running() else None
        except Exception:
            return None


@dataclass(frozen=True, slots=True)
class _ContainerPipelineSnapshotQuery(PipelineSnapshotQueryPort):
    """Expose only the active pipeline's immutable snapshot to Application."""

    lifecycle: _ContainerLifecycle

    def current_snapshot(self) -> PipelineSnapshot | None:
        """Return a snapshot only while the registered pipeline is running."""
        with self.lifecycle.lock:
            pipeline = self.lifecycle.pipeline
        if pipeline is None:
            return None
        try:
            if not pipeline.is_running():
                return None
            return pipeline.current_snapshot()
        except Exception:
            return None


@dataclass(frozen=True, slots=True)
class _ContainerLiveCaptureLifecycle(LiveCaptureLifecyclePort):
    """Compose live capture with the existing M12 lifecycle use cases."""

    lifecycle: _ContainerLifecycle
    live_source_factory: Callable[[str], PacketSourcePort]
    decoder_factory: PacketDecoderFactoryPort
    pipeline_factory: CapturePipelineFactoryPort
    clock: Callable[[], int]

    def capabilities(self, interface_id: str) -> SourceCapabilities:
        """Read source capabilities without opening the source."""
        if not interface_id:
            raise ValueError("Идентификатор интерфейса не может быть пустым")
        return self.live_source_factory(interface_id).capabilities()

    def start(self, interface_id: str) -> SessionStartResult:
        """Create one live session and delegate start to M12."""
        if not interface_id:
            return SessionStartResult(ok=False, reason="Интерфейс не выбран")
        with self.lifecycle.lock:
            pipeline = self.lifecycle.pipeline
        if pipeline is not None:
            try:
                if pipeline.is_running():
                    return SessionStartResult(ok=False, reason="Захват уже запущен")
            except Exception:
                return SessionStartResult(ok=False, reason="Состояние захвата недоступно")
        source = self.live_source_factory(interface_id)
        session = open_session(
            f"live-{uuid.uuid4().hex}",
            CaptureKind.LIVE,
            interface_id,
            self.clock(),
        )
        start = StartCaptureUseCase(
            source,
            self.decoder_factory,
            self.pipeline_factory,
            self.clock,
        )
        return start.execute(session)

    def stop(self) -> ShutdownReport:
        """Delegate bounded stop to the existing pipeline instance."""
        with self.lifecycle.lock:
            pipeline = self.lifecycle.pipeline
        return StopCaptureUseCase().execute(pipeline)


@dataclass(slots=True)
class _ContainerPcapImportLifecycle(PcapImportLifecyclePort):
    """Own PCAP lifecycle state while reusing the single registered pipeline."""

    lifecycle: _ContainerLifecycle
    prepare_use_case: PreparePcapUseCase
    import_use_case: ImportPcapUseCase
    stop_use_case: StopCaptureUseCase
    clock: Callable[[], int]
    _lock: RLock = field(default_factory=RLock, repr=False)
    _state: PcapImportState = PcapImportState.IDLE
    _path: str | None = None
    _session_id: str | None = None
    _preparation: PcapPreparation | None = None
    _packets_processed: int | None = None
    _persistence_confirmed: bool = False
    _error_message: str | None = None

    def prepare(self, path: Path | str) -> PcapPreparation:
        """Confirm source metadata and release the preparation file handle."""
        with self._lock:
            if self._state in (PcapImportState.PREPARING, PcapImportState.RUNNING):
                raise RuntimeError("Импорт уже выполняется")
            self._state = PcapImportState.PREPARING
            self._path = str(Path(path))
            self._preparation = None
            self._session_id = None
            self._packets_processed = None
            self._persistence_confirmed = False
            self._error_message = None
            try:
                preparation = self.prepare_use_case.execute(path)
            except Exception as error:
                self._state = PcapImportState.FAILED
                self._error_message = self._error_text(error)
                raise
            self._path = preparation.path
            self._preparation = preparation
            self._state = PcapImportState.READY
            return preparation

    def start(self, path: Path | str) -> SessionStartResult:
        """Start the existing ImportPcapUseCase after preparation."""
        with self._lock:
            if self._state in (PcapImportState.PREPARING, PcapImportState.RUNNING):
                return SessionStartResult(ok=False, reason="Импорт уже выполняется")
            path_text = str(Path(path))
            if self._preparation is None or self._path != path_text:
                try:
                    self.prepare(path)
                except Exception as error:
                    return SessionStartResult(
                        ok=False,
                        reason=f"Не удалось подготовить импорт PCAP: {self._error_text(error)}",
                    )
            session_id = f"pcap-{uuid.uuid4().hex}"
            result = self.import_use_case.execute(path_text, session_id)
            self._path = path_text
            self._session_id = session_id if result.ok else None
            self._state = PcapImportState.RUNNING if result.ok else PcapImportState.FAILED
            self._error_message = None if result.ok else result.reason
            self._persistence_confirmed = False
            return result

    def stop(self) -> ShutdownReport:
        """Stop only this PCAP import and preserve bounded report semantics."""
        with self._lock:
            if self._session_id is None:
                return ShutdownReport(ShutdownStatus.FAILED, detail="Импорт недоступен")
            with self.lifecycle.lock:
                pipeline = self.lifecycle.pipeline
            report = self.stop_use_case.execute(pipeline)
            self._apply_report(report)
            return report

    def status(self) -> PcapImportSnapshot:
        """Return status and confirm natural EOF persistence when possible."""
        with self._lock:
            pipeline = None
            if self._state is PcapImportState.RUNNING:
                with self.lifecycle.lock:
                    pipeline = self.lifecycle.pipeline
                if pipeline is None:
                    self._state = PcapImportState.FAILED
                    self._error_message = "Pipeline недоступен во время импорта"
                else:
                    try:
                        pipeline_snapshot = pipeline.current_snapshot()
                        self._packets_processed = pipeline_snapshot.statistics.frames_received
                        if not pipeline.is_running():
                            report = self.stop_use_case.execute(pipeline)
                            self._apply_report(report)
                    except Exception as error:
                        self._state = PcapImportState.FAILED
                        self._error_message = self._error_text(error)
            # Доля файла подтверждена только у COMPLETED: по своему определению
            # это «источник исчерпан, drain выполнен, финальный COMMIT
            # подтверждён», то есть прочитан весь файл. Остальные исходы
            # исчерпания не доказывают, а оценка в процентах была бы показом
            # статистики, которую никто не считал.
            percent = 100 if self._state is PcapImportState.COMPLETED else None
            kind = (
                PcapProgressKind.PERCENT if percent is not None else PcapProgressKind.INDETERMINATE
            )
            return PcapImportSnapshot(
                state=self._state,
                path=self._path,
                session_id=self._session_id,
                preparation=self._preparation,
                packets_processed=self._packets_processed,
                progress_kind=kind,
                progress_percent=percent,
                persistence_confirmed=self._persistence_confirmed,
                error_message=self._error_message,
            )

    def _apply_report(self, report: ShutdownReport) -> None:
        """Translate a bounded shutdown report into truthful import state."""
        if report.status is ShutdownStatus.COMPLETED:
            self._state = PcapImportState.COMPLETED
            self._persistence_confirmed = True
            self._error_message = self._loss_text(report, "Импорт завершён с потерями")
        elif report.status is ShutdownStatus.CANCELLED:
            self._state = PcapImportState.STOPPED
            self._persistence_confirmed = True
            self._error_message = self._loss_text(report, "Импорт остановлен с потерями")
        else:
            self._state = PcapImportState.FAILED
            self._persistence_confirmed = False
            self._error_message = report.detail or report.status.value

    @staticmethod
    def _loss_text(report: ShutdownReport, prefix: str) -> str | None:
        """Возвращает русское сообщение о потерях или ``None``, если потерь нет.

        ``COMPLETED`` подтверждает лишь что стадии завершились и финальный COMMIT
        принят писателем, а не что данные рассчитаны: счётчики терминала AD-6
        обязаны дойти до интерфейса, иначе импорт, в котором не декодировался ни
        один кадр, выглядит успешным с пустыми таблицами.
        """
        losses: list[str] = []
        if report.frames_not_delivered:
            losses.append(f"не передано кадров: {report.frames_not_delivered}")
        if report.frames_not_decoded:
            losses.append(f"не декодировано кадров: {report.frames_not_decoded}")
        if report.flows_not_persisted:
            losses.append(f"не записано потоков: {report.flows_not_persisted}")
        if report.events_not_written:
            losses.append(f"не записано событий: {report.events_not_written}")
        if not losses:
            return report.detail
        message = f"{prefix}: {'; '.join(losses)}"
        if report.detail:
            message = f"{message}. {report.detail}"
        return message

    @staticmethod
    def _error_text(error: Exception) -> str:
        """Return a non-empty adapter-independent error description."""
        return str(error) or type(error).__name__


def _register_pipeline(
    lifecycle: _ContainerLifecycle,
    *,
    persistence_factory: SqlitePersistenceFactory,
    settings: Settings,
    logger: AnalysisLogger,
    source: PacketSourcePort,
    decoder: PacketDecoderPort,
    clock: Callable[[], int],
    detection_engine: DetectionEngine | None,
    detection_engine_factory: DetectionEngineFactory | None,
    detection_window_factory: DetectionWindowFactory | None,
) -> CapturePipeline:
    """Create and register one pipeline while preserving the owner lifecycle."""
    with lifecycle.lock:
        if (
            lifecycle.admission_closed
            or lifecycle.shutdown_started
            or lifecycle.shutdown_result is not None
        ):
            raise RuntimeError("Нельзя создать CapturePipeline после начала shutdown")
        if lifecycle.pipeline is not None:
            raise RuntimeError("CapturePipeline уже зарегистрирован в AppContainer")
        if not isinstance(source, PacketSourcePort):
            raise TypeError("source должен реализовывать PacketSourcePort")
        if not isinstance(decoder, PacketDecoderPort):
            raise TypeError("decoder должен реализовывать PacketDecoderPort")
        if not callable(clock):
            raise TypeError("clock должен быть вызываемым объектом")
        pipeline = CapturePipeline(
            source=source,
            decoder=decoder,
            persistence=persistence_factory,
            config=settings.pipeline_config(),
            logger=logger,
            clock=clock,
            detection_engine=detection_engine,
            detection_engine_factory=detection_engine_factory,
            detection_window_factory=detection_window_factory,
        )
        lifecycle.pipeline = pipeline
        return pipeline


@dataclass(frozen=True, slots=True)
class _RegisteredCapturePipelineFactory(CapturePipelineFactoryPort):
    """Typed factory used by capture use cases for the existing pipeline."""

    lifecycle: _ContainerLifecycle
    persistence_factory: SqlitePersistenceFactory
    settings: Settings
    logger: AnalysisLogger
    detection_engine_factory: DetectionEngineFactory | None
    detection_window_factory: DetectionWindowFactory | None

    def __call__(
        self,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
    ) -> CapturePipeline:
        """Create the one registered pipeline without starting its threads."""
        return _register_pipeline(
            self.lifecycle,
            persistence_factory=self.persistence_factory,
            settings=self.settings,
            logger=self.logger,
            source=source,
            decoder=decoder,
            clock=clock,
            detection_engine=None,
            detection_engine_factory=self.detection_engine_factory,
            detection_window_factory=self.detection_window_factory,
        )


@dataclass(frozen=True, slots=True)
class ContainerShutdownResult:
    """Bootstrap-level outcome; preserves an optional pipeline report."""

    pipeline_report: ShutdownReport | None = None
    resources_closed: bool = True
    error: Exception | None = None

    @property
    def successful(self) -> bool:
        """Whether the pipeline outcome and all owned resource cleanup succeeded."""
        if not self.resources_closed or self.error is not None:
            return False
        return self.pipeline_report is None or self.pipeline_report.status in {
            ShutdownStatus.COMPLETED,
            ShutdownStatus.CANCELLED,
        }


@dataclass(slots=True)
class _ContainerLifecycle:
    """Minimal mutable lifecycle state held by the otherwise frozen container."""

    owner_thread_id: int = field(default_factory=get_ident)
    lock: LockType = field(default_factory=Lock, repr=False)
    pipeline: CapturePipeline | None = None
    shutdown_started: bool = False
    admission_closed: bool = False
    shutdown_result: ContainerShutdownResult | None = None
    shutdown_coordinator: ShutdownCoordinator | None = field(default=None, repr=False)


def _default_exporters() -> dict[ExportFormat, ResultsExporter]:
    """Создаёт экспортёры по умолчанию для всех поддерживаемых форматов.

    Returns:
        Экспортёры, сопоставленные форматам файла.
    """
    return {ExportFormat.CSV: CsvResultsExporter(), ExportFormat.JSON: JsonResultsExporter()}


@dataclass(frozen=True, slots=True)
class AppContainer:
    """Готовый граф зависимостей одного запуска приложения."""

    settings: Settings
    logger: AnalysisLogger
    database: Database
    persistence_factory: SqlitePersistenceFactory
    history: OperationHistory
    exporters: Mapping[ExportFormat, ResultsExporter]
    analyze_1d: AnalyzeOneDimensionalArrayUseCase
    analyze_2d: AnalyzeTwoDimensionalArrayUseCase
    analyze_string: AnalyzeStringUseCase
    export: ExportAnalysisUseCase
    controller: AnalysisController
    window: WindowSpec
    query_repository_factory: QueryRepositoryFactoryPort
    detection_registry: DetectionRuleRegistry
    query_capture_sessions: QueryCaptureSessionsUseCase
    query_analytics: QueryAnalyticsUseCase
    query_flows: QueryFlowsUseCase
    query_flow_detail: QueryFlowDetailUseCase
    query_protocol_totals: QueryProtocolTotalsUseCase
    query_protocol_aggregates: QueryProtocolAggregatesUseCase
    query_protocol_series: QueryProtocolSeriesUseCase
    query_security_events: QuerySecurityEventsUseCase
    query_security_incidents: QuerySecurityIncidentsUseCase
    query_detection_rules: QueryDetectionRulesUseCase
    query_dashboard: QueryDashboardUseCase
    query_interfaces: QueryInterfacesUseCase
    query_live_monitor: QueryLiveMonitorUseCase
    query_platform_diagnostics: QueryPlatformDiagnosticsUseCase
    query_ml_model_status: QueryMlModelStatusUseCase
    network_controller: NetworkController
    analytics_controller: AnalyticsController
    diagnostics_controller: DiagnosticsController
    live_monitor_controller: LiveMonitorController
    security_controller: SecurityController
    moderation_gateway: SecurityModerationCommandGatewayPort
    shell_registry: SectionRegistry
    decoder_factory: PacketDecoderFactoryPort
    pcap_source_factory: PcapSourceFactoryPort
    live_source_factory: Callable[[str], PacketSourcePort]
    capture_pipeline_factory: CapturePipelineFactoryPort
    start_capture_factory: Callable[[PacketSourcePort], StartCaptureUseCase]
    stop_capture: StopCaptureUseCase
    import_pcap: ImportPcapUseCase
    investigate_pcap: InvestigatePcapUseCase
    prepare_pcap: PreparePcapUseCase
    capture_controller: CaptureController
    query_executor: QueryExecutor
    live_capture_lifecycle: LiveCaptureLifecyclePort
    pcap_lifecycle: PcapImportLifecyclePort
    detection_engine_factory: DetectionEngineFactory | None = None
    detection_window_factory: DetectionWindowFactory | None = None
    _lifecycle: _ContainerLifecycle = field(
        default_factory=_ContainerLifecycle,
        repr=False,
        compare=False,
    )

    def run(self) -> int:
        """Запускает графический интерфейс текущего графа зависимостей.

        Returns:
            Код завершения событийного кольца Qt.
        """
        if "shutdown_coordinator" not in inspect.signature(run_gui).parameters:
            return run_gui(self.controller, self.window)
        coordinator = self._get_shutdown_coordinator()
        return run_gui(
            self.controller,
            self.window,
            shutdown_coordinator=cast(ShutdownPort, coordinator),
        )

    def run_shell(self) -> int:
        """Запускает M12 Shell с уже собранным registry."""
        coordinator = self._get_shutdown_coordinator()
        return run_shell(
            self.controller,
            self.window,
            self.shell_registry,
            shutdown_coordinator=cast(ShutdownPort, coordinator),
        )

    def _get_shutdown_coordinator(self) -> ShutdownCoordinator:
        """Create exactly one owner-thread shutdown coordinator for this container."""
        lifecycle = self._lifecycle
        with lifecycle.lock:
            if lifecycle.shutdown_coordinator is None:
                if get_ident() != lifecycle.owner_thread_id:
                    raise RuntimeError("Shutdown coordinator создаётся только owner thread")
                lifecycle.shutdown_coordinator = ShutdownCoordinator(
                    self.query_executor,
                    self._registered_pipeline,
                    self.database,
                    self._close_shutdown_admission,
                )
            return lifecycle.shutdown_coordinator

    def _close_shutdown_admission(self) -> None:
        """Prevent new pipeline registration from the GUI owner thread."""
        with self._lifecycle.lock:
            self._lifecycle.admission_closed = True
            self._lifecycle.shutdown_started = True

    def _registered_pipeline(self) -> CapturePipeline | None:
        """Read the registered pipeline reference under its lifecycle lock."""
        with self._lifecycle.lock:
            return self._lifecycle.pipeline

    def create_capture_pipeline(
        self,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
        detection_engine: DetectionEngine | None = None,
        detection_engine_factory: DetectionEngineFactory | None = None,
        detection_window_factory: DetectionWindowFactory | None = None,
    ) -> CapturePipeline:
        """Create and register one session-bound pipeline without starting it."""
        lifecycle = self._lifecycle
        configured_engine_factory = (
            detection_engine_factory
            if detection_engine_factory is not None
            else self.detection_engine_factory
        )
        configured_window_factory = (
            detection_window_factory
            if detection_window_factory is not None
            else self.detection_window_factory
        )
        return _register_pipeline(
            lifecycle,
            persistence_factory=self.persistence_factory,
            settings=self.settings,
            logger=self.logger,
            source=source,
            decoder=decoder,
            clock=clock,
            detection_engine=detection_engine,
            detection_engine_factory=configured_engine_factory,
            detection_window_factory=configured_window_factory,
        )

    def create_start_capture(self, source: PacketSourcePort) -> StartCaptureUseCase:
        """Create a start use case bound to the existing typed pipeline factory."""
        return StartCaptureUseCase(
            source,
            self.decoder_factory,
            self.capture_pipeline_factory,
            _clock_us,
        )

    def shutdown(self) -> ContainerShutdownResult:
        """Shut down an optional pipeline, then Database and logging, within its budget.

        A timeout preserves the immutable Pipeline report and leaves Database and
        logging open. The method never closes a Writer connection itself.
        """
        lifecycle = self._lifecycle
        with lifecycle.lock:
            coordinator = lifecycle.shutdown_coordinator
        if coordinator is not None:
            coordinator_result = coordinator.result()
            if coordinator_result is None:
                if get_ident() == lifecycle.owner_thread_id:
                    coordinator.request_shutdown()
                return ContainerShutdownResult(
                    resources_closed=False,
                    error=RuntimeError("Асинхронное завершение ещё не подтверждено"),
                )
            if coordinator_result.state is ShutdownState.COMPLETED:
                return ContainerShutdownResult(
                    pipeline_report=coordinator_result.pipeline_report,
                    resources_closed=(
                        coordinator_result.database_closed and coordinator_result.logging_closed
                    ),
                )
            return ContainerShutdownResult(
                pipeline_report=coordinator_result.pipeline_report,
                resources_closed=False,
                error=RuntimeError(coordinator_result.error or coordinator_result.state.value),
            )
        with lifecycle.lock:
            if lifecycle.shutdown_result is not None:
                return lifecycle.shutdown_result
            if get_ident() != lifecycle.owner_thread_id:
                return ContainerShutdownResult(
                    resources_closed=False,
                    error=RuntimeError("AppContainer.shutdown() вызван не потоком-владельцем"),
                )
            if lifecycle.shutdown_started:
                return ContainerShutdownResult(
                    resources_closed=False,
                    error=RuntimeError("AppContainer.shutdown() уже выполняется"),
                )
            lifecycle.shutdown_started = True
            pipeline = lifecycle.pipeline

        pipeline_report: ShutdownReport | None = None
        shutdown_error: Exception | None = None
        try:
            query_shutdown = self.query_executor.shutdown(1.0)
        except Exception as exc:
            result = ContainerShutdownResult(resources_closed=False, error=exc)
            with lifecycle.lock:
                lifecycle.shutdown_result = result
            return result
        if query_shutdown.status is not QueryShutdownStatus.COMPLETED:
            result = ContainerShutdownResult(
                resources_closed=False,
                error=RuntimeError("M13 QueryExecutor не завершился в bounded budget"),
            )
            with lifecycle.lock:
                lifecycle.shutdown_result = result
            return result

        if pipeline is not None:
            try:
                pipeline_report = pipeline.shutdown()
            except Exception as exc:
                shutdown_error = exc
            try:
                pipeline_running = pipeline.is_running()
            except Exception as exc:
                shutdown_error = shutdown_error or exc
                pipeline_running = True

            if pipeline_running or (
                pipeline_report is not None
                and pipeline_report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
            ):
                result = ContainerShutdownResult(
                    pipeline_report=pipeline_report,
                    resources_closed=False,
                    error=shutdown_error,
                )
                with lifecycle.lock:
                    lifecycle.shutdown_result = result
                return result

        try:
            self.database.close()
        except Exception as exc:
            result = ContainerShutdownResult(
                pipeline_report=pipeline_report,
                resources_closed=False,
                error=shutdown_error or exc,
            )
            with lifecycle.lock:
                lifecycle.shutdown_result = result
            return result

        try:
            shutdown_logging()
        except Exception as exc:
            result = ContainerShutdownResult(
                pipeline_report=pipeline_report,
                resources_closed=False,
                error=shutdown_error or exc,
            )
            with lifecycle.lock:
                lifecycle.shutdown_result = result
            return result

        result = ContainerShutdownResult(
            pipeline_report=pipeline_report,
            resources_closed=True,
            error=shutdown_error,
        )
        with lifecycle.lock:
            lifecycle.shutdown_result = result
        return result


def _disable_rules_except(
    rules: tuple[DetectionRule, ...], anchor_rule_id: str
) -> tuple[DetectionRule, ...]:
    """Возвращает копию набора правил, где включено только правило-якорь.

    Используется режимом ``ml_only``: пять эвристических правил отключаются,
    ML_RF остаётся включённым.

    Args:
        rules: собранные из реестра правила.
        anchor_rule_id: идентификатор правила, которое остаётся включённым.

    Returns:
        Новый кортеж правил; исходные объекты не изменяются.
    """
    adjusted: list[DetectionRule] = []
    for rule in rules:
        if rule.rule_id == anchor_rule_id or not rule.config.enabled:
            adjusted.append(rule)
        else:
            adjusted.append(replace(rule, config=replace(rule.config, enabled=False)))
    return tuple(adjusted)


def _build_detection(
    settings: Settings,
    rule_repository: DetectionRuleRepositoryPort,
    logger: AnalysisLogger,
) -> tuple[
    DetectionRuleRegistry,
    DetectionEngineFactory,
    DetectionWindowFactory,
    MlModelStatusPort,
    tuple[RuleConfig, ...],
]:
    """Собирает реестр правил и фабрики Detection Engine по настройкам.

    Режим ``rule_based`` даёт только пять эвристических правил. В ``hybrid``
    и ``ml_only`` к реестру добавляется правило ``ML_RF`` с evaluator поверх
    Random Forest-модели; если модель не загрузилась, ``ml_only`` печатает
    предупреждение и продолжается на правилах (приложение не падает).

    Репозиторий правил оборачивается фильтром по идентификаторам descriptor
    текущего режима: строка ``ML_RF`` может остаться в базе после переключения
    режима, а реестр считает неизвестный сохранённый идентификатор ошибкой.

    Args:
        settings: настройки текущего запуска (режим, путь модели, порог).
        rule_repository: репозиторий сохранённых конфигураций правил.
        logger: адаптер журналирования для предупреждений о модели.

    Returns:
        Реестр правил, фабрики Engine и окон правил для конвейера захвата,
        адаптер статуса ML-модели для панели «Лаборатории алгоритмов» и
        конфигурации правил по умолчанию — их bootstrap дозаписывает в базу,
        чтобы внешний ключ ``SECURITY_EVENT.rule_id`` выполнялся.
    """
    from cybertraffic_analyzer.infrastructure.detection.ml_rule import (
        ML_RF_RULE_ID,
        build_ml_rf_evaluator,
        ml_rf_descriptor,
    )
    from cybertraffic_analyzer.infrastructure.detection.ml_status_reader import (
        MlModelStatusReader,
    )
    from cybertraffic_analyzer.infrastructure.detection.production import (
        ProductionDetectionFactory,
    )

    mode = settings.detection_mode
    descriptors = DEFAULT_RULE_DESCRIPTORS
    detector = None
    if mode != DETECTION_MODE_RULE_BASED and settings.ml_enabled:
        try:
            from cybertraffic_analyzer.infrastructure.detection.ml_detector import (
                MLAttackDetector,
            )

            detector = MLAttackDetector.try_load(Path(settings.ml_model_path), logger)
        except Exception as exc:  # отказ адаптера не роняет сборку
            logger.warning(f"ML-модель не инициализирована: {exc}")
        if detector is None and mode == DETECTION_MODE_ML_ONLY:
            logger.warning(
                "ML-модель недоступна в режиме ml_only — детектирование продолжается правилами"
            )
            mode = DETECTION_MODE_RULE_BASED
        if detector is not None:
            evaluator = build_ml_rf_evaluator(detector, settings.ml_threshold_percent)
            descriptors = (*descriptors, ml_rf_descriptor(settings.ml_threshold_percent, evaluator))

    scoped_repository = _KnownRulesOnlyRepository(rule_repository, descriptors)
    registry = DetectionRuleRegistry(scoped_repository, descriptors)
    rules = registry.load()
    if mode == DETECTION_MODE_ML_ONLY:
        rules = _disable_rules_except(rules, ML_RF_RULE_ID)
    evaluators = registry.load_evaluators()
    factory = ProductionDetectionFactory(rules, evaluators)
    ml_status = MlModelStatusReader(
        Path(settings.ml_model_path),
        detection_mode=mode,
        threshold_percent=settings.ml_threshold_percent,
        model_loaded=detector is not None,
    )
    seed_configs = tuple(descriptor.default_config for descriptor in descriptors)
    return registry, factory.engine_factory, factory.window_factory, ml_status, seed_configs


def build_container(
    env: Mapping[str, str] | None = None,
    *,
    logger: AnalysisLogger | None = None,
    exporters: Mapping[ExportFormat, ResultsExporter] | None = None,
    history: OperationHistory | None = None,
    detection_engine_factory: DetectionEngineFactory | None = None,
    detection_window_factory: DetectionWindowFactory | None = None,
) -> AppContainer:
    """Собирает настройки, инфраструктуру и сценарии в один граф зависимостей.

    Настройки читаются из `env` (по умолчанию — окружение процесса), логирование
    настраивается один раз на сборку; повторный вызов не дублирует обработчики,
    потому что `configure_logging` идемпотентен.

    Args:
        env: переменные окружения; `None` берёт `os.environ`.
        logger: подмена адаптера журналирования (нужна тестам); по умолчанию
            `StandardLogger` поверх стандартного `logging`.
        exporters: подмена набора экспортёров; по умолчанию CSV и JSON.
        history: подмена истории сессии; по умолчанию новая пустая история.
        detection_engine_factory: явная фабрика session-bound Detection Engine
            (подмена для тестов); по умолчанию ``None`` — фабрика строится
            сборкой ``_build_detection`` по режиму из настроек.
        detection_window_factory: явная фабрика immutable окон правил для
            Worker; используется вместе с ``detection_engine_factory`` и тоже
            имеет сборку по настройкам по умолчанию.

    Returns:
        Контейнер с готовыми к работе сценариями использования.

    Raises:
        OSError: если файл журнала недоступен для записи.
    """
    settings = Settings.from_env(env)
    database: Database | None = None
    database_open = False
    logging_may_be_configured = True
    try:
        configure_logging(settings)
        resolved_logger: AnalysisLogger = (
            logger if logger is not None else StandardLogger(get_logger(LOGGER_NAME))
        )
        resolved_history = history if history is not None else OperationHistory()
        resolved_exporters = exporters if exporters is not None else _default_exporters()

        analyze_1d = AnalyzeOneDimensionalArrayUseCase(resolved_logger, resolved_history)
        analyze_2d = AnalyzeTwoDimensionalArrayUseCase(resolved_logger, resolved_history)
        analyze_string = AnalyzeStringUseCase(resolved_logger, resolved_history)
        export = ExportAnalysisUseCase(resolved_exporters, resolved_logger)

        database = Database(
            data_dir=settings.data_dir,
            db_max_mb=settings.db_max_mb,
            busy_timeout_ms=settings.busy_timeout_ms,
            logger=resolved_logger,
        )
        # Database.open() owns cleanup of failures during its own startup.
        database.open()
        database_open = True
        persistence_factory = SqlitePersistenceFactory(database)

        lifecycle = _ContainerLifecycle()
        query_repository_factory: QueryRepositoryFactoryPort = persistence_factory
        detection_rule_repository = cast(
            DetectionRuleRepositoryPort,
            _QueryDetectionRuleRepository(query_repository_factory),
        )
        (
            detection_registry,
            built_engine_factory,
            built_window_factory,
            built_ml_status,
            detection_seed_configs,
        ) = _build_detection(settings, detection_rule_repository, resolved_logger)
        # SECURITY_EVENT.rule_id связан внешним ключом с DETECTION_RULE, поэтому
        # строки правил должны появиться в базе до первого события. Дозапись
        # идемпотентна: существующие строки (возможно, изменённые пользователем)
        # не перезаписываются.
        with persistence_factory.writer_repositories() as rule_scope:
            existing_rule_ids = {config.rule_id for config in rule_scope.rules.load_all()}
            for seed_config in detection_seed_configs:
                if seed_config.rule_id not in existing_rule_ids:
                    rule_scope.rules.save(seed_config)
            rule_scope.commit()
        query_capture_sessions = QueryCaptureSessionsUseCase(query_repository_factory)
        query_analytics = QueryAnalyticsUseCase(query_repository_factory)
        query_flows = QueryFlowsUseCase(query_repository_factory)
        query_flow_detail = QueryFlowDetailUseCase(query_repository_factory)
        query_protocol_totals = QueryProtocolTotalsUseCase(query_repository_factory)
        query_protocol_aggregates = QueryProtocolAggregatesUseCase(query_repository_factory)
        query_protocol_series = QueryProtocolSeriesUseCase(query_repository_factory)
        query_security_events = QuerySecurityEventsUseCase(query_repository_factory)
        query_security_incidents = QuerySecurityIncidentsUseCase(query_repository_factory)
        query_detection_rules = QueryDetectionRulesUseCase(detection_registry)
        query_dashboard = QueryDashboardUseCase(query_repository_factory)
        interface_factory: InterfaceFactory = _interface_factory
        query_interfaces = QueryInterfacesUseCase(interface_factory)
        system_name = platform.system().lower()
        if system_name == "windows":
            platform_probe: PlatformProbePort = WindowsPlatformProbe(settings)
        elif system_name == "linux":
            platform_probe = LinuxPlatformProbe(settings)
        else:
            platform_probe = UnavailablePlatformProbe(settings, system_name or sys.platform)
        query_platform_diagnostics = QueryPlatformDiagnosticsUseCase(platform_probe)
        query_ml_model_status = QueryMlModelStatusUseCase(built_ml_status)
        pipeline_snapshot_query: PipelineSnapshotQueryPort = _ContainerPipelineSnapshotQuery(
            lifecycle
        )
        query_live_monitor = QueryLiveMonitorUseCase(pipeline_snapshot_query, _clock_us)

        analysis_controller = AnalysisController(
            analyze_1d=analyze_1d,
            analyze_2d=analyze_2d,
            analyze_string=analyze_string,
            export=export,
            history=resolved_history,
            export_dir=settings.export_dir,
            default_export_format=settings.default_export_format,
        )
        moderation_gateway = _ContainerModerationGateway(lifecycle)
        acknowledge_security_event = AcknowledgeSecurityEventUseCase(moderation_gateway)
        close_security_event = CloseSecurityEventUseCase(moderation_gateway)
        network_controller = NetworkController(
            query_capture_sessions,
            query_flows,
            query_protocol_totals,
            query_dashboard,
            query_interfaces,
            query_flow_detail,
            query_protocol_aggregates,
            query_protocol_series,
        )
        security_controller = SecurityController(
            query_security_events,
            query_security_incidents,
            query_detection_rules,
            acknowledge_security_event,
            close_security_event,
        )
        analytics_controller = AnalyticsController(query_analytics)
        diagnostics_controller = DiagnosticsController(query_platform_diagnostics)

        decoder_factory: PacketDecoderFactoryPort = _decoder_factory
        pcap_source_factory: PcapSourceFactoryPort = _pcap_source_factory
        capture_pipeline_factory: CapturePipelineFactoryPort = _RegisteredCapturePipelineFactory(
            lifecycle=lifecycle,
            persistence_factory=persistence_factory,
            settings=settings,
            logger=resolved_logger,
            detection_engine_factory=detection_engine_factory or built_engine_factory,
            detection_window_factory=detection_window_factory or built_window_factory,
        )

        def start_capture_factory(source: PacketSourcePort) -> StartCaptureUseCase:
            """Create a source-bound live capture use case from the typed graph."""
            return StartCaptureUseCase(
                source,
                decoder_factory,
                capture_pipeline_factory,
                _clock_us,
            )

        live_capture_lifecycle: LiveCaptureLifecyclePort = _ContainerLiveCaptureLifecycle(
            lifecycle=lifecycle,
            live_source_factory=_live_source_factory,
            decoder_factory=decoder_factory,
            pipeline_factory=capture_pipeline_factory,
            clock=_clock_us,
        )
        query_executor = QueryExecutor()
        live_monitor_controller = LiveMonitorController(
            query_live_monitor,
            query_interfaces,
            live_capture_lifecycle,
            query_executor,
            diagnostics_controller,
        )

        stop_capture = StopCaptureUseCase()
        import_pcap = ImportPcapUseCase(
            pcap_source_factory,
            decoder_factory,
            capture_pipeline_factory,
            _clock_us,
        )
        prepare_pcap = PreparePcapUseCase(pcap_source_factory)
        investigate_pcap = InvestigatePcapUseCase(PcapInvestigator())
        pcap_lifecycle: PcapImportLifecyclePort = _ContainerPcapImportLifecycle(
            lifecycle=lifecycle,
            prepare_use_case=prepare_pcap,
            import_use_case=import_pcap,
            stop_use_case=stop_capture,
            clock=_clock_us,
        )
        capture_controller = CaptureController(
            pcap_lifecycle,
            query_flows,
            query_protocol_totals,
            query_security_events,
            query_executor,
            investigate_pcap,
        )

        return AppContainer(
            settings=settings,
            logger=resolved_logger,
            database=database,
            persistence_factory=persistence_factory,
            history=resolved_history,
            exporters=resolved_exporters,
            analyze_1d=analyze_1d,
            analyze_2d=analyze_2d,
            analyze_string=analyze_string,
            export=export,
            controller=analysis_controller,
            window=WindowSpec(
                title=settings.window_title,
                width=settings.window_width,
                height=settings.window_height,
            ),
            query_repository_factory=query_repository_factory,
            detection_registry=detection_registry,
            query_capture_sessions=query_capture_sessions,
            query_analytics=query_analytics,
            query_flows=query_flows,
            query_flow_detail=query_flow_detail,
            query_protocol_totals=query_protocol_totals,
            query_protocol_aggregates=query_protocol_aggregates,
            query_protocol_series=query_protocol_series,
            query_security_events=query_security_events,
            query_security_incidents=query_security_incidents,
            query_detection_rules=query_detection_rules,
            query_dashboard=query_dashboard,
            query_interfaces=query_interfaces,
            query_live_monitor=query_live_monitor,
            query_platform_diagnostics=query_platform_diagnostics,
            query_ml_model_status=query_ml_model_status,
            network_controller=network_controller,
            analytics_controller=analytics_controller,
            diagnostics_controller=diagnostics_controller,
            live_monitor_controller=live_monitor_controller,
            security_controller=security_controller,
            moderation_gateway=moderation_gateway,
            shell_registry=build_default_section_registry(
                analysis_controller,
                live_monitor_controller,
                capture_controller,
                network_controller,
                query_executor,
                security_controller,
                analytics_controller,
                diagnostics_controller,
                ml_status_query=query_ml_model_status,
            ),
            decoder_factory=decoder_factory,
            pcap_source_factory=pcap_source_factory,
            live_source_factory=_live_source_factory,
            capture_pipeline_factory=capture_pipeline_factory,
            start_capture_factory=start_capture_factory,
            stop_capture=stop_capture,
            import_pcap=import_pcap,
            investigate_pcap=investigate_pcap,
            prepare_pcap=prepare_pcap,
            capture_controller=capture_controller,
            query_executor=query_executor,
            live_capture_lifecycle=live_capture_lifecycle,
            pcap_lifecycle=pcap_lifecycle,
            _lifecycle=lifecycle,
            detection_engine_factory=detection_engine_factory or built_engine_factory,
            detection_window_factory=detection_window_factory or built_window_factory,
        )
    except BaseException as exc:
        if database is not None and database_open:
            try:
                database.close()
            except BaseException as cleanup_exc:
                exc.add_note(f"Ошибка закрытия Database во время cleanup сборки: {cleanup_exc}")
        if logging_may_be_configured:
            try:
                shutdown_logging()
            except BaseException as cleanup_exc:
                exc.add_note(f"Ошибка закрытия logging во время cleanup сборки: {cleanup_exc}")
        raise
