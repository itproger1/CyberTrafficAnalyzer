"""Порты прикладного слоя (Ports & Adapters, ТЗ §3.3).

Порт создаётся только там, где у приложения есть реальный внешний механизм.
Абстракций «ради количества классов» ТЗ §3.3 запрещает, поэтому список замкнут
на перечне CONTRACT.md §12. Laboratory-механизмы: экспорт результата в файл и
запись события в журнал. Платформенные механизмы захвата (этап M9): источник
кадров и декодер кадра. Порты персистентности конвейера (этап M10): потоки,
события, правила и сессии. Остальные порты CONTRACT §12 добавляются этапами
M11–M14 вместе с внешними механизмами, которым они соответствуют.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Protocol, runtime_checkable

from cybertraffic_analyzer.application.dto.analysis_dto import ExportSubject
from cybertraffic_analyzer.application.dto.capture_dto import (
    PcapImportSnapshot,
    PcapPreparation,
)
from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    ModerationGatewayOutcome,
    RepeatApplyOutcome,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.investigation_dto import (
    AttackInvestigationQuery,
    AttackInvestigationReport,
)
from cybertraffic_analyzer.application.dto.ml_dto import MlModelStatus
from cybertraffic_analyzer.application.dto.network_dto import (
    AnalyticsQuery,
    AnalyticsSnapshot,
    DashboardQuery,
    DashboardSnapshot,
    EventQuery,
    EventRecord,
    FlowDetailQuery,
    FlowQuery,
    FlowRecord,
    IncidentQuery,
    IncidentRecord,
    PipelineSnapshot,
    PlatformDiagnosticsSnapshot,
    ProtocolAggregate,
    ProtocolSeriesPoint,
    ProtocolSeriesQuery,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureSession,
    CaptureStatistics,
    RawFrame,
    SourceCapabilities,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    RuleConfig,
    SecurityEvent,
    SecurityIncident,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow, ProtocolTotal
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket


@runtime_checkable
class ResultsExporter(Protocol):
    """Запись результата анализа в файл конкретного формата."""

    def export(self, subject: ExportSubject, path: Path) -> Path:
        """Записывает результат анализа в файл.

        Args:
            subject: результат анализа любого типа.
            path: целевой путь.

        Returns:
            Фактический путь записанного файла.

        Raises:
            ExportError: если файловая операция не удалась.
        """
        ...


@runtime_checkable
class AnalysisLogger(Protocol):
    """Журналирование событий сценариев использования."""

    def info(self, message: str, /, **fields: object) -> None:
        """Пишет информационное событие.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        ...

    def warning(self, message: str, /, **fields: object) -> None:
        """Пишет предупреждающее событие.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        ...

    def error(self, message: str, /, **fields: object) -> None:
        """Пишет событие об ошибке.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        ...


@runtime_checkable
class PacketSourcePort(Protocol):
    """Источник сырых кадров захвата: файл PCAP/PCAPNG или живой интерфейс.

    Единый порт для файла и живого захвата (M7.1 ADOPTED-1): различия
    источников выражаются через ``SourceCapabilities``, ``SourceMetadata``
    и флаг ``eof`` результата чтения, а не через разные порты. Методы
    ``open``, ``read_batch`` и ``close`` принадлежат потоку-читателю;
    ``capabilities`` и ``statistics`` потокобезопасны.
    """

    def capabilities(self) -> SourceCapabilities:
        """Возвращает возможности источника.

        Доступно до открытия. Результат неизменен за время жизни источника.

        Returns:
            Декларация возможностей источника (живой/файл, статистики драйвера).
        """
        ...

    def open(self) -> SourceMetadata:
        """Открывает источник и возвращает его метаданные.

        Повторный вызов без ``close`` означает рассинхронизацию жизненного
        цикла и трактуется как рабочий отказ.

        Returns:
            Метаданные открытого источника (вид, файл, контрольная сумма).

        Raises:
            CaptureError: источник уже открыт или недоступен.
            PcapFormatError: файл не является корректным PCAP/PCAPNG.
            PlatformCapabilityError: платформа не поддерживает захват.
        """
        ...

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        """Читает следующую партию кадров.

        Кадры нумеруются строго возрастающе начиная с нуля. При живом
        захвате метод ждёт кадры не дольше ``timeout_s`` и возвращает
        партию меньшего размера либо пустую. Для файла ``eof`` означает
        конец файла, для живого источника — остановку источника.

        Args:
            max_frames: максимальное число кадров в партии, >= 1.
            timeout_s: максимальное ожидание, > 0.

        Returns:
            Партия кадров с признаком конца потока.

        Raises:
            DomainError: недопустимые аргументы (``max_frames < 1``
                или ``timeout_s <= 0``).
            CaptureError: источник не открыт или рабочий отказ.
        """
        ...

    def statistics(self) -> CaptureStatistics:
        """Возвращает накопленную статистику источника.

        Доступно в любой момент, в том числе до открытия и после закрытия.

        Returns:
            Счётчики принятых, отброшенных и ошибочных кадров.
        """
        ...

    def close(self) -> None:
        """Закрывает источник. Идемпотентен: повторный вызов безопасен.

        Ожидующий в это время ``read_batch`` обязан вернуться не позднее
        чем через ``timeout_s`` без исключения.

        Raises:
            CaptureError: освобождение ресурсов источника не удалось.
        """
        ...


@runtime_checkable
class PacketDecoderPort(Protocol):
    """Декодер сырого кадра в доменный пакет.

    Декодер не имеет состояния между вызовами: один и тот же кадр даёт
    одинаковый результат в любой момент времени. Битый кадр — рабочее
    значение, а не исключение: декодер возвращает ``None``, счётчик
    ошибок ведёт вызывающая сторона.
    """

    def decode(self, frame: RawFrame) -> NetworkPacket | None:
        """Декодирует кадр в доменный пакет.

        Args:
            frame: сырой кадр из источника захвата.

        Returns:
            Доменный пакет либо ``None``, если кадр не поддаётся разбору.
        """
        ...


@runtime_checkable
class PacketDecoderFactoryPort(Protocol):
    """Application factory for a decoder bound to one capture session."""

    def __call__(self, session_id: str, /) -> PacketDecoderPort:
        """Create the decoder that will process the given session."""
        ...


@runtime_checkable
class PcapSourceFactoryPort(Protocol):
    """Application factory for an injected PCAP/PCAPNG source adapter."""

    def __call__(self, path: Path, /) -> PacketSourcePort:
        """Create a file source without opening it or reading the file."""
        ...


@runtime_checkable
class PcapInvestigationPort(Protocol):
    """Read-only infrastructure boundary for guided PCAP investigations."""

    def investigate(self, path: Path, query: AttackInvestigationQuery) -> AttackInvestigationReport:
        """Scan the original capture and return immutable evidence."""
        ...


@runtime_checkable
class CapturePipelinePort(Protocol):
    """Lifecycle boundary for the existing single capture pipeline."""

    def start(self, session: CaptureSession, /) -> SessionStartResult:
        """Persist the session and start the existing bounded pipeline."""
        ...

    def stop(self) -> None:
        """Request cancellation without waiting for worker threads."""
        ...

    def shutdown(self, timeout_s: float | None = None) -> ShutdownReport:
        """Drain and stop the pipeline within the supplied time budget."""
        ...

    def is_running(self) -> bool:
        """Report whether one of the pipeline stages is still alive."""
        ...


@runtime_checkable
class CapturePipelineFactoryPort(Protocol):
    """Application factory for the existing pipeline composition."""

    def __call__(
        self,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
    ) -> CapturePipelinePort:
        """Compose a pipeline; ownership remains with the composition root."""
        ...


@runtime_checkable
class PipelineSnapshotQueryPort(Protocol):
    """Read-only status boundary for the one active capture pipeline."""

    def current_snapshot(self) -> PipelineSnapshot | None:
        """Return an immutable snapshot, or ``None`` when no pipeline is active."""
        ...


@runtime_checkable
class LiveCaptureLifecyclePort(Protocol):
    """Application boundary for live-interface capabilities and lifecycle."""

    def capabilities(self, interface_id: str) -> SourceCapabilities:
        """Return truthful source capabilities before opening the interface."""
        ...

    def start(self, interface_id: str) -> SessionStartResult:
        """Start live capture through the existing StartCaptureUseCase."""
        ...

    def stop(self) -> ShutdownReport:
        """Stop the active pipeline through the existing bounded stop use case."""
        ...


@runtime_checkable
class PcapImportLifecyclePort(Protocol):
    """Application boundary for one file-import lifecycle owner."""

    def prepare(self, path: Path | str) -> PcapPreparation:
        """Confirm file metadata without starting a pipeline."""
        ...

    def start(self, path: Path | str) -> SessionStartResult:
        """Start the existing pipeline through the existing import use case."""
        ...

    def stop(self) -> ShutdownReport:
        """Request bounded shutdown of this import, if one is active."""
        ...

    def status(self) -> PcapImportSnapshot:
        """Return immutable lifecycle and persistence status."""
        ...


@runtime_checkable
class FlowRepositoryPort(Protocol):
    """Хранение потоков: идемпотентная запись пачки и защищённые выборки.

    Метод записи ``upsert_flows`` принадлежит только потоку-писателю (M10,
    CONTRACT §12); запросы читают через отдельное соединение только для чтения
    (``file:...?mode=ro``, M7.1 §4) и безопасны из потока интерфейса.
    Идемпотентность записи — ``ON CONFLICT(id) DO UPDATE`` абсолютными
    значениями (план §13.4): повтор пачки после сбоя не удваивает данные.
    """

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        """Вставляет пачку потоков или обновляет существующие по идентификатору.

        Только поток-писатель. Значения счётчиков абсолютные — повтор команды
        безопасен.

        Args:
            flows: потоки пачки; идентификаторы стабильны между повторами.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        """Возвращает строки потоков по запросу."""
        ...

    def protocol_totals(self, session_id: str) -> tuple[ProtocolTotal, ...]:
        """Возвращает совместимую M12 сводку по протоколам за сессию."""
        ...


@runtime_checkable
class FlowDetailQueryPort(Protocol):
    """Read-only session-scoped detail projection for one persisted flow."""

    def flow_detail(self, query: FlowDetailQuery) -> FlowRecord | None:
        """Return one flow projection or ``None`` when it is not found."""
        ...


@runtime_checkable
class ProtocolAggregateQueryPort(Protocol):
    """Read-only SQL aggregate projection with flow count and byte share."""

    def protocol_aggregates(self, session_id: str) -> tuple[ProtocolAggregate, ...]:
        """Return one SQL-computed distribution row per protocol."""
        ...


@runtime_checkable
class ProtocolSeriesQueryPort(Protocol):
    """Read-only time-series aggregate over persisted flow timestamps."""

    def protocol_series(self, query: ProtocolSeriesQuery) -> tuple[ProtocolSeriesPoint, ...]:
        """Return non-empty SQL aggregate buckets in deterministic order."""
        ...


@runtime_checkable
class AnalyticsQueryPort(Protocol):
    """Read-only bounded SQL aggregate surface for Overview Analytics."""

    def analytics(self, query: AnalyticsQuery) -> AnalyticsSnapshot:
        """Return traffic, protocol and detection aggregates for one range."""
        ...


@runtime_checkable
class PlatformProbePort(Protocol):
    """Read-only boundary for platform and capture-environment diagnostics."""

    def probe(self) -> PlatformDiagnosticsSnapshot:
        """Return a best-effort immutable diagnostics projection."""
        ...


@runtime_checkable
class SecurityEventRepositoryPort(Protocol):
    """Хранение событий безопасности: запись, выборки, подтверждение.

    Методы записи ``add_event`` и ``acknowledge`` принадлежат только
    потоку-писателю (M10, CONTRACT §12); ``events`` читает через соединение
    только для чтения. Повторная доставка события с тем же ``id`` — no-op
    (``ON CONFLICT DO NOTHING``, план §13.4).
    """

    def add_event(self, event: SecurityEvent) -> str:
        """Сохраняет событие безопасности.

        Только поток-писатель. Сворачивание повтора правила
        (``repeat_count``, ``suppressed_until_us``) выполняет писатель до
        формирования команды; порт лишь сохраняет строку.

        Args:
            event: событие; идентификатор стабилен между повторами доставки.

        Returns:
            Идентификатор сохранённого (или уже существовавшего) события.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def add_event_with_incident(self, event: SecurityEvent, incident_id: str) -> str:
        """Сохраняет событие с атомарной ссылкой на инцидент.

        Метод вызывается только writer-потоком внутри общей транзакции с
        ``SecurityIncidentRepositoryPort.upsert``. Повторная доставка события
        с тем же идентификатором идемпотентна.
        """
        ...

    def update_repeat(self, command: RepeatUpdateCommand) -> RepeatApplyOutcome:
        """Применяет абсолютный snapshot повтора идемпотентно.

        Только writer-поток. Результат операции является штатным исходом и
        различает применение, повторную доставку, отсутствие события и
        конфликт с более новым значением.
        """
        ...

    def events(self, query: EventQuery) -> tuple[EventRecord, ...]:
        """Возвращает строки событий по запросу.

        Args:
            query: фильтр по сессии (``None`` — все сессии), статусам,
                значимостям и ограничению.

        Returns:
            Строки событий в порядке убывания момента обнаружения.

        Raises:
            PersistenceError: хранилище недоступно для чтения.
        """
        ...

    def acknowledge(self, event_id: str, comment: str) -> None:
        """Подтверждает событие с комментарием разбора.

        Только поток-писатель: единственная точка изменения строк событий.

        Args:
            event_id: идентификатор события.
            comment: комментарий подтверждения; пустой разрешён.

        Raises:
            PersistenceError: операция с хранилищем не удалась или событие
                не найдено.
        """
        ...

    def close(self, event_id: str) -> None:
        """Closes an event idempotently on the writer connection."""
        ...


@runtime_checkable
class SecurityIncidentRepositoryPort(Protocol):
    """Хранение snapshots инцидентов на writer-соединении."""

    def upsert(self, incident: SecurityIncident) -> None:
        """Идемпотентно сохраняет актуальный snapshot инцидента."""
        ...


@runtime_checkable
class CaptureSessionQueryPort(Protocol):
    """Read-only выборка проекций сессий захвата для Presentation."""

    def sessions(self, query: SessionQuery) -> tuple[SessionRecord, ...]:
        """Возвращает сессии по immutable query без writer-операций."""
        ...


@runtime_checkable
class SecurityIncidentQueryPort(Protocol):
    """Read-only выборка проекций инцидентов безопасности."""

    def incidents(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]:
        """Возвращает инциденты по immutable query без upsert."""
        ...


@runtime_checkable
class DashboardQueryPort(Protocol):
    """Read-only aggregate query boundary для dashboard snapshot."""

    def snapshot(self, query: DashboardQuery) -> DashboardSnapshot:
        """Возвращает SQL-backed immutable dashboard snapshot."""
        ...


@runtime_checkable
class QueryRepositoryScopePort(Protocol):
    """Набор read-query портов в одном закрываемом application scope."""

    @property
    def sessions(self) -> CaptureSessionQueryPort:
        """Read-only порт сессий текущего scope."""
        ...

    @property
    def flows(self) -> FlowRepositoryPort:
        """Существующий порт потоков, используемый только query-методами."""
        ...

    @property
    def events(self) -> SecurityEventRepositoryPort:
        """Существующий порт событий, используемый только query-методами."""
        ...

    @property
    def incidents(self) -> SecurityIncidentQueryPort:
        """Read-only порт инцидентов текущего scope."""
        ...

    @property
    def dashboard(self) -> DashboardQueryPort:
        """Read-only aggregate порт dashboard текущего scope."""
        ...

    @property
    def rules(self) -> DetectionRuleRepositoryPort:
        """Существующий порт правил, используемый только методом ``load_all``."""
        ...


class M13QueryRepositoryScopePort(Protocol):
    """Additive M13 read surfaces kept outside the accepted M12 scope shape."""

    @property
    def flow_details(self) -> FlowDetailQueryPort:
        """Read-only flow-detail projection port."""
        ...

    @property
    def protocol_aggregates(self) -> ProtocolAggregateQueryPort:
        """SQL-backed protocol distribution port."""
        ...

    @property
    def protocol_series(self) -> ProtocolSeriesQueryPort:
        """SQL-backed protocol series port."""
        ...

    @property
    def analytics(self) -> AnalyticsQueryPort:
        """SQL-backed bounded analytics aggregate port."""
        ...


@runtime_checkable
class QueryRepositoryFactoryPort(Protocol):
    """Открывает read-only query scope и закрывает его после использования."""

    def query_repositories(self) -> AbstractContextManager[QueryRepositoryScopePort]:
        """Возвращает context manager без передачи SQLite connection наружу."""
        ...


@runtime_checkable
class DetectionRuleRepositoryPort(Protocol):
    """Хранение конфигурации правил обнаружения (этап M10 — чтение и сохранение).

    Правила — конфигурация инсталляции, а не поток данных: методы вызываются
    из потока интерфейса вне конвейера; изменение правил живым потоком
    обработки не предусмотрено (M10, план §4.4).
    """

    def load_all(self) -> tuple[RuleConfig, ...]:
        """Возвращает сохранённую конфигурацию всех правил.

        Returns:
            Конфигурации правил; при пустом хранилище — значения по умолчанию
            обеспечивает адаптер.

        Raises:
            PersistenceError: хранилище недоступно для чтения.
        """
        ...

    def save(self, config: RuleConfig) -> None:
        """Сохраняет конфигурацию одного правила (upsert по идентификатору).

        Args:
            config: конфигурация правила.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...


@runtime_checkable
class SessionRepositoryPort(Protocol):
    """Хранение сессий захвата: жизненный цикл и защита от осиротевших строк.

    ``create`` вызывается в коротком startup context до запуска потоков;
    ``update_progress``/``finish``/``fail`` принадлежат writer-потоку.
    Финализации терминальные — повтор не перезаписывает терминальную строку
    (WHERE-охранка адаптера, план §13.4). Моменты завершения приходят
    аргументами: системное время в домен не входит (CONTRACT §13.11).
    """

    def create(self, session: CaptureSession) -> None:
        """Создаёт строку сессии.

        Вызывается в startup repository context, соединение которого закрывается
        до запуска reader/worker/writer.

        Args:
            session: сессия в состоянии запуска.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def update_progress(self, session_id: str, stats: CaptureStatistics) -> None:
        """Обновляет счётчики прогресса незавершённой сессии.

        Только поток-писатель. Значения абсолютные; столбцы времени жизни
        сессии адаптер обновляет по максимуму (план §13.4).

        Args:
            session_id: идентификатор сессии.
            stats: абсолютные счётчики на момент команды.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def finish(self, session: CaptureSession, finished_at_us: int) -> None:
        """Штатно завершает сессию.

        Только поток-писатель; терминальная команда. Повтор после терминальной
        строки — no-op.

        Args:
            session: сессия финализации.
            finished_at_us: момент закрытия, мкс UNIX (UTC).

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def fail(self, session: CaptureSession, finished_at_us: int, error_message: str) -> None:
        """Аварийно завершает сессию с русским текстом причины.

        Только поток-писатель; терминальная команда. Повтор после терминальной
        строки — no-op.

        Args:
            session: сессия финализации.
            finished_at_us: момент отказа, мкс UNIX (UTC).
            error_message: причина отказа; непустой текст.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...

    def sweep_orphans(self, finished_at_us: int) -> int:
        """Отметит осиротевшие незавершённые сессии проваленными.

        Вызывается один раз при старте приложения до создания конвейера:
        сессии, оставшиеся незавершёнными после аварийного завершения
        предыдущего запуска, получают статус отказа.

        Args:
            finished_at_us: момент отметки, мкс UNIX (UTC).

        Returns:
            Число отмеченных сессий.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        ...


@runtime_checkable
class WriterRepositoriesPort(Protocol):
    """Набор репозиториев, связанных с одним writer-соединением."""

    @property
    def sessions(self) -> SessionRepositoryPort:
        """Доступ к репозиторию сессий этого соединения."""
        ...

    @property
    def flows(self) -> FlowRepositoryPort:
        """Доступ к репозиторию потоков этого соединения."""
        ...

    @property
    def events(self) -> SecurityEventRepositoryPort:
        """Доступ к репозиторию событий этого соединения."""
        ...

    @property
    def incidents(self) -> SecurityIncidentRepositoryPort:
        """Доступ к репозиторию инцидентов этого соединения."""
        ...

    @property
    def rules(self) -> DetectionRuleRepositoryPort:
        """Доступ к репозиторию правил этого соединения."""
        ...

    def commit(self) -> None:
        """Подтверждает текущую атомарную пачку записей."""
        ...

    def rollback(self) -> None:
        """Откатывает текущую незафиксированную пачку."""
        ...

    def checkpoint(self) -> bool:
        """Выполняет checkpoint после подтверждённой финализации."""
        ...

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        """Удаляет только terminal-сессии и их строки по принятым retention-порогам."""
        ...

    def within_size_limit(self) -> bool:
        """Проверяет размер базы вместе с WAL относительно конфигурационного лимита."""
        ...


@runtime_checkable
class PersistenceFactoryPort(Protocol):
    """Создаёт изолированные startup- и writer-контексты persistence."""

    def startup_repository(self) -> AbstractContextManager[SessionRepositoryPort]:
        """Открывает короткоживущий scope для записи новой сессии."""
        ...

    def writer_repositories(self) -> AbstractContextManager[WriterRepositoriesPort]:
        """Открывает writer scope в потоке SQLiteWriter."""
        ...


@runtime_checkable
class SecurityModerationCommandGatewayPort(Protocol):
    """Immediate command boundary backed by the active pipeline's Q2."""

    def acknowledge(self, command: AcknowledgeEventCommand) -> ModerationGatewayOutcome:
        """Queue an acknowledgement without waiting for the writer commit."""
        ...

    def close(self, command: CloseEventCommand) -> ModerationGatewayOutcome:
        """Queue a close command without waiting for the writer commit."""
        ...


@runtime_checkable
class AttackModelPort(Protocol):
    """Порт ML-модели обнаружения атак для движка детектирования.

    Инфраструктурный адаптер загружает обученную модель с диска, проверяет
    совместимость вектора признаков и возвращает вероятность класса «атака».
    Прикладной слой знает только этот протокол: библиотека обучения в
    application не импортируется.
    """

    @property
    def is_available(self) -> bool:
        """Загружена ли модель и готова ли к инференсу."""
        ...

    @property
    def model_version(self) -> str:
        """Версия загруженной модели (идентификатор артефакта обучения)."""
        ...

    def probability(self, features: tuple[float, ...]) -> float:
        """Вероятность класса «атака» для вектора признаков окна правила.

        Args:
            features: вектор признаков в каноническом порядке обучения.

        Returns:
            Вероятность в диапазоне от 0.0 до 1.0.

        Raises:
            ValueError: длина вектора не совпадает с ожидаемой моделью либо
                содержит неконечное значение.
        """
        ...


@runtime_checkable
class MlModelStatusPort(Protocol):
    """Порт статуса ML-модели для панели «Лаборатории алгоритмов».

    Инфраструктурный адаптер читает sidecar-журнал метаданных обучения с
    диска; прикладной слой видит только протокол и не выполняет файловый
    ввод-вывод.
    """

    def status(self) -> MlModelStatus:
        """Текущий статус модели и метаданные обучения.

        Returns:
            Носитель статуса; при отсутствующем или испорченном журнале
            метрики остаются ``None`` — выдуманных чисел порт не возвращает.
        """
        ...
