"""DTO репозиториев и конвейера (CONTRACT §12, план M10 §4.3).

Прикладной слой: носители запросов к репозиториям, строк-результатов,
конфигурации и снимка конвейера, а также команд записи очереди Q2.
Механизмов здесь нет: ни очередей, ни потоков, ни ``sqlite3`` — они появляются
следующими шагами M10 в ``application/pipeline/**`` и
``infrastructure/persistence/**``. Импорты — только ``domain`` и stdlib
(CONTRACT §11).

Неизменяемость: все датаклассы ``frozen=True, slots=True``. Идемпотентность
команд записи (план §13.4, ADR-4) обеспечивает хранилище по стабильным
идентификаторам доменных сущностей; роль DTO — нести эти идентификаторы
неизменными, поэтому команды хранят сами сущности, а не их проекции.

Ошибки валидации — ``ValueError`` с русским сообщением: недопустимый DTO —
предусловие сценария (как разбор ввода в ``parsing.py``), а не нарушение
доменного инварианта (CONTRACT §13.10).
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    EventIncidentCommand,
    RepeatIncidentCommand,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowState,
    NetworkFlow,
    ProtocolTotal,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import MAX_PORT, TransportProtocol

_LIMIT_MIN: Final = 1
_OFFSET_MIN: Final = 0
_DEFAULT_PAGE_SIZE: Final = 50
_MAX_PAGE_SIZE: Final = 500
_MAX_SERIES_BUCKETS: Final = 10_000
_MAX_ANALYTICS_ROWS: Final = 500

_QUEUE_MAXSIZE_MIN: Final = 1000
_QUEUE_MAXSIZE_MAX: Final = 200_000
_EVENT_QUEUE_MAXSIZE_MIN: Final = 100
_EVENT_QUEUE_MAXSIZE_MAX: Final = 100_000
_READ_BATCH_FRAMES_MIN: Final = 16
_READ_BATCH_FRAMES_MAX: Final = 4096
_READ_TIMEOUT_MS_MIN: Final = 10
_READ_TIMEOUT_MS_MAX: Final = 250
_COMMIT_INTERVAL_MS_MIN: Final = 50
_COMMIT_INTERVAL_MS_MAX: Final = 5000
_COMMIT_BATCH_ROWS_MIN: Final = 50
_COMMIT_BATCH_ROWS_MAX: Final = 5000


def _check_limit(limit: int | None) -> None:
    """Проверяет ограничение выборки.

    Args:
        limit: проверяемое ограничение; ``None`` — без ограничения.

    Raises:
        ValueError: ограничение задано и меньше 1.
    """
    if limit is not None and limit < _LIMIT_MIN:
        msg = f"Ограничение выборки должно быть не меньше {_LIMIT_MIN} или отсутствовать"
        raise ValueError(msg)


def _check_offset(offset: int) -> None:
    """Проверяет неотрицательное смещение страницы."""
    if offset < _OFFSET_MIN:
        raise ValueError(f"Смещение выборки не может быть отрицательным, получено {offset}")


def _check_time_range(start_us: int | None, end_us: int | None, name: str) -> None:
    """Validate optional half-open timestamp boundaries."""
    if start_us is not None and start_us < 0:
        raise ValueError(f"Начало диапазона {name} не может быть отрицательным")
    if end_us is not None and end_us < 0:
        raise ValueError(f"Конец диапазона {name} не может быть отрицательным")
    if start_us is not None and end_us is not None and end_us <= start_us:
        raise ValueError(f"Конец диапазона {name} обязан быть позже начала")


def _check_text(value: str, name: str) -> None:
    """Проверяет непустоту обязательного текста.

    Args:
        value: проверяемая строка.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: строка пуста.
    """
    if not value:
        raise ValueError(f"{name} не может быть пустым")


def _check_enums(values: tuple[object, ...], enum_type: type, name: str) -> None:
    """Проверяет, что все элементы — члены ожидаемого перечисления.

    Args:
        values: проверяемые элементы.
        enum_type: ожидаемый тип перечисления.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: хотя бы один элемент другого типа.
    """
    for item in values:
        if not isinstance(item, enum_type):
            msg = (
                f"Элемент поля {name} обязан быть {enum_type.__name__}, "
                f"получен {type(item).__name__}"
            )
            raise ValueError(msg)


def _check_non_negative(value: int, name: str) -> None:
    """Проверяет неотрицательность счётчика.

    Args:
        value: проверяемое значение.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: значение отрицательное.
    """
    if value < 0:
        raise ValueError(f"{name} не может быть отрицательным, получено {value}")


@dataclass(frozen=True, slots=True)
class PageRequest:
    """Immutable request for one bounded result page.

    Existing M12 query DTOs retain their ``limit=None`` meaning.  This DTO is
    the explicit M13 page contract and always has a finite positive limit.
    """

    offset: int = 0
    limit: int = _DEFAULT_PAGE_SIZE

    def __post_init__(self) -> None:
        """Validate page boundaries without normalising caller input."""
        _check_offset(self.offset)
        if self.limit < _LIMIT_MIN:
            raise ValueError("Размер страницы должен быть не меньше 1")
        if self.limit > _MAX_PAGE_SIZE:
            raise ValueError(f"Размер страницы не может превышать {_MAX_PAGE_SIZE}")


class FlowSort(StrEnum):
    """Stable SQL sort choices for the Connections page."""

    LAST_SEEN_DESC = "last_seen_desc"
    LAST_SEEN_ASC = "last_seen_asc"
    FIRST_SEEN_DESC = "first_seen_desc"
    FIRST_SEEN_ASC = "first_seen_asc"
    PACKETS_DESC = "packets_desc"
    BYTES_DESC = "bytes_desc"
    ID_ASC = "id_asc"


class EventSort(StrEnum):
    """Stable SQL sort choices for persisted security events."""

    DETECTED_DESC = "detected_desc"
    DETECTED_ASC = "detected_asc"
    SEVERITY_DESC = "severity_desc"
    ID_ASC = "id_asc"


class IncidentSort(StrEnum):
    """Stable SQL sort choices for persisted incident snapshots."""

    UPDATED_DESC = "updated_desc"
    UPDATED_ASC = "updated_asc"
    SEVERITY_DESC = "severity_desc"
    ID_ASC = "id_asc"


@dataclass(frozen=True, slots=True)
class FlowQuery:
    """Запрос потоков сессии к ``FlowRepositoryPort.flows``.

    Пустой ``states`` означает «любое состояние» — фильтр по состоянию
    дополнительно не накладывается.

    Attributes:
        session_id: идентификатор сессии; непустой — потоки вне сессии не
            запрашиваются.
        states: разрешённые состояния потока; пустой кортеж — все.
        limit: максимум строк в ответе; ``None`` — без ограничения.
    """

    session_id: str
    states: tuple[FlowState, ...] = ()
    limit: int | None = None
    offset: int = 0
    src_endpoint: str | None = None
    dst_endpoint: str | None = None
    protocols: tuple[TransportProtocol, ...] = ()
    sort_by: FlowSort = FlowSort.LAST_SEEN_DESC

    def __post_init__(self) -> None:
        """Проверяет сессию, состояния и ограничение.

        Raises:
            ValueError: ``session_id`` пуст, элемент ``states`` не ``FlowState``
                либо ``limit`` задан и меньше 1.
        """
        _check_text(self.session_id, "Идентификатор сессии запроса потоков")
        _check_enums(self.states, FlowState, "states")
        _check_enums(self.protocols, TransportProtocol, "protocols")
        _check_limit(self.limit)
        _check_offset(self.offset)
        for value, name in (
            (self.src_endpoint, "src_endpoint"),
            (self.dst_endpoint, "dst_endpoint"),
        ):
            if value is not None and not value.strip():
                raise ValueError(f"Фильтр {name} не может быть пустым")
        _check_enums((self.sort_by,), FlowSort, "sort_by")


@dataclass(frozen=True, slots=True)
class FlowDetailQuery:
    """Read-only identity query for one flow inside one capture session."""

    session_id: str
    flow_id: str

    def __post_init__(self) -> None:
        """Require both parts of the session-scoped flow identity."""
        _check_text(self.session_id, "Идентификатор сессии деталей потока")
        _check_text(self.flow_id, "Идентификатор деталей потока")


@dataclass(frozen=True, slots=True)
class ProtocolAggregate:
    """SQL-computed protocol distribution row for one session."""

    protocol: TransportProtocol
    flows: int
    packets: int
    bytes: int
    share: float

    def __post_init__(self) -> None:
        """Validate aggregate counters and the bounded percentage value."""
        _check_enums((self.protocol,), TransportProtocol, "protocol")
        for name in ("flows", "packets", "bytes"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} aggregate")
        if not 0.0 <= self.share <= 1.0:
            raise ValueError("Доля протокола обязана быть в диапазоне 0..1")


@dataclass(frozen=True, slots=True)
class ProtocolSeriesQuery:
    """Half-open flow-last-seen series query over persisted FLOW timestamps."""

    session_id: str
    start_us: int
    end_us: int
    bucket_size_us: int
    protocol: TransportProtocol | None = None
    max_buckets: int = _MAX_SERIES_BUCKETS

    def __post_init__(self) -> None:
        """Validate range, bucket size and the bounded result cardinality."""
        _check_text(self.session_id, "Идентификатор сессии series")
        if self.start_us < 0:
            raise ValueError("Начало series не может быть отрицательным")
        if self.end_us <= self.start_us:
            raise ValueError("Конец series обязан быть позже начала")
        if self.bucket_size_us < 1:
            raise ValueError("Размер bucket series обязан быть положительным")
        if self.max_buckets < 1 or self.max_buckets > _MAX_SERIES_BUCKETS:
            raise ValueError(
                f"Лимит bucket series обязан быть в диапазоне 1..{_MAX_SERIES_BUCKETS}"
            )
        if self.protocol is not None:
            _check_enums((self.protocol,), TransportProtocol, "protocol")
        bucket_count = (
            self.end_us - self.start_us + self.bucket_size_us - 1
        ) // self.bucket_size_us
        if bucket_count > self.max_buckets:
            raise ValueError("Интервал series превышает максимальное число bucket")


@dataclass(frozen=True, slots=True)
class ProtocolSeriesPoint:
    """One deterministic series bucket; zero-valued empty buckets are included."""

    bucket_start_us: int
    bucket_end_us: int
    protocol: TransportProtocol | None
    flows: int
    packets: int
    bytes: int

    def __post_init__(self) -> None:
        """Validate bucket boundaries and aggregate counters."""
        if self.bucket_start_us < 0 or self.bucket_end_us <= self.bucket_start_us:
            raise ValueError("Границы bucket series недопустимы")
        if self.protocol is not None:
            _check_enums((self.protocol,), TransportProtocol, "protocol")
        for name in ("flows", "packets", "bytes"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} series")


@dataclass(frozen=True, slots=True)
class AnalyticsQuery:
    """Bounded analytics request over persisted flow/event timestamps."""

    session_ids: tuple[str, ...]
    start_us: int
    end_us: int
    bucket_size_us: int
    max_buckets: int = _MAX_SERIES_BUCKETS
    max_breakdown_rows: int = _MAX_ANALYTICS_ROWS

    def __post_init__(self) -> None:
        """Validate range, cardinality and optional session comparison scope."""
        if not isinstance(self.session_ids, tuple):
            raise ValueError("session_ids analytics обязан быть кортежем")
        for session_id in self.session_ids:
            _check_text(session_id, "Идентификатор session analytics")
        _check_time_range(self.start_us, self.end_us, "analytics")
        if self.bucket_size_us < 1:
            raise ValueError("Размер bucket analytics обязан быть положительным")
        if self.max_buckets < 1 or self.max_buckets > _MAX_SERIES_BUCKETS:
            raise ValueError(
                f"Лимит bucket analytics обязан быть в диапазоне 1..{_MAX_SERIES_BUCKETS}"
            )
        if self.max_breakdown_rows < 1 or self.max_breakdown_rows > _MAX_ANALYTICS_ROWS:
            raise ValueError(
                f"Лимит breakdown analytics обязан быть в диапазоне 1..{_MAX_ANALYTICS_ROWS}"
            )
        bucket_count = (
            self.end_us - self.start_us + self.bucket_size_us - 1
        ) // self.bucket_size_us
        if bucket_count > self.max_buckets:
            raise ValueError("Интервал analytics превышает максимальное число bucket")


@dataclass(frozen=True, slots=True)
class AnalyticsSeriesPoint:
    """One factual non-empty bucket across traffic and detection aggregates."""

    bucket_start_us: int
    bucket_end_us: int
    flows: int
    packets: int
    bytes: int
    events: int

    def __post_init__(self) -> None:
        """Validate bucket boundaries and aggregate counters."""
        if self.bucket_start_us < 0 or self.bucket_end_us <= self.bucket_start_us:
            raise ValueError("Границы bucket analytics недопустимы")
        for name in ("flows", "packets", "bytes", "events"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} analytics")


@dataclass(frozen=True, slots=True)
class AnalyticsProtocolSeriesPoint:
    """Protocol traffic aggregate for one factual time bucket."""

    bucket_start_us: int
    bucket_end_us: int
    protocol: TransportProtocol
    flows: int
    packets: int
    bytes: int

    def __post_init__(self) -> None:
        """Validate protocol bucket boundaries and counters."""
        if self.bucket_start_us < 0 or self.bucket_end_us <= self.bucket_start_us:
            raise ValueError("Границы protocol bucket analytics недопустимы")
        _check_enums((self.protocol,), TransportProtocol, "protocol analytics")
        for name in ("flows", "packets", "bytes"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} protocol analytics")


@dataclass(frozen=True, slots=True)
class AnalyticsProtocolTotal:
    """Protocol distribution aggregate within the selected analytics range."""

    protocol: TransportProtocol
    flows: int
    packets: int
    bytes: int
    share: float


@dataclass(frozen=True, slots=True)
class AnalyticsSeverityTotal:
    """Detection event count grouped by persisted severity."""

    severity: Severity
    events: int


@dataclass(frozen=True, slots=True)
class AnalyticsRuleTotal:
    """Detection event count grouped by persisted rule identifier."""

    rule_id: str
    events: int


@dataclass(frozen=True, slots=True)
class AnalyticsIncidentTotal:
    """Incident count grouped by persisted maximum severity."""

    severity: Severity
    incidents: int


@dataclass(frozen=True, slots=True)
class AnalyticsSessionComparison:
    """Traffic comparison row for a selected session with persisted flow data."""

    session_id: str
    flows: int
    packets: int
    bytes: int
    events: int
    incidents: int


@dataclass(frozen=True, slots=True)
class AnalyticsSessionProtocolTotal:
    """Protocol distribution row scoped to one selected session."""

    session_id: str
    protocol: TransportProtocol
    flows: int
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class AnalyticsSnapshot:
    """Immutable bounded analytics result; empty tuples mean no factual rows."""

    series: tuple[AnalyticsSeriesPoint, ...]
    protocols: tuple[AnalyticsProtocolTotal, ...]
    severities: tuple[AnalyticsSeverityTotal, ...]
    rules: tuple[AnalyticsRuleTotal, ...]
    incidents: tuple[AnalyticsIncidentTotal, ...]
    sessions: tuple[AnalyticsSessionComparison, ...]
    protocol_series: tuple[AnalyticsProtocolSeriesPoint, ...] = ()
    session_protocols: tuple[AnalyticsSessionProtocolTotal, ...] = ()

    def __post_init__(self) -> None:
        """Reject mutable or malformed aggregate collections."""
        values = (
            ("series", self.series, AnalyticsSeriesPoint),
            ("protocols", self.protocols, AnalyticsProtocolTotal),
            ("severities", self.severities, AnalyticsSeverityTotal),
            ("rules", self.rules, AnalyticsRuleTotal),
            ("incidents", self.incidents, AnalyticsIncidentTotal),
            ("sessions", self.sessions, AnalyticsSessionComparison),
            ("protocol_series", self.protocol_series, AnalyticsProtocolSeriesPoint),
            ("session_protocols", self.session_protocols, AnalyticsSessionProtocolTotal),
        )
        for name, rows, row_type in values:
            if not isinstance(rows, tuple):
                raise ValueError(f"{name} analytics обязан быть кортежем")
            if any(not isinstance(row, row_type) for row in rows):
                raise ValueError(f"{name} analytics содержит недопустимую строку")


@dataclass(frozen=True, slots=True)
class EventQuery:
    """Запрос событий безопасности к ``SecurityEventRepositoryPort.events``.

    ``session_id=None`` — события всех сессий (раздел Security Center показывает
    историю между сессиями). Пустые ``statuses``/``severities`` — фильтры по
    статусу и значимости не накладываются.

    Attributes:
        session_id: фильтр по сессии; ``None`` — все сессии.
        statuses: разрешённые статусы; пустой кортеж — все.
        severities: разрешённые значимости; пустой кортеж — все.
        limit: максимум строк в ответе; ``None`` — без ограничения.
    """

    session_id: str | None = None
    statuses: tuple[EventStatus, ...] = ()
    severities: tuple[Severity, ...] = ()
    limit: int | None = None
    offset: int = 0
    rule_id: str | None = None
    incident_id: str | None = None
    event_id: str | None = None
    start_us: int | None = None
    end_us: int | None = None
    sort_by: EventSort = EventSort.DETECTED_DESC

    def __post_init__(self) -> None:
        """Проверяет сессию, статусы, значимости и ограничение.

        Raises:
            ValueError: ``session_id`` — пустая строка (``None`` допустим),
                элемент ``statuses``/``severities`` не принадлежит ожидаемому
                перечислению либо ``limit`` задан и меньше 1.
        """
        if self.session_id is not None:
            _check_text(self.session_id, "Идентификатор сессии запроса событий")
        _check_enums(self.statuses, EventStatus, "statuses")
        _check_enums(self.severities, Severity, "severities")
        _check_limit(self.limit)
        _check_offset(self.offset)
        for value, name in (
            (self.rule_id, "rule_id"),
            (self.incident_id, "incident_id"),
            (self.event_id, "event_id"),
        ):
            if value is not None:
                _check_text(value, f"Фильтр {name} событий")
        _check_time_range(self.start_us, self.end_us, "событий")
        _check_enums((self.sort_by,), EventSort, "sort_by")


@dataclass(frozen=True, slots=True)
class SessionQuery:
    """Запрос read-only проекций сессий захвата."""

    states: tuple[SessionState, ...] = ()
    source_kind: CaptureKind | None = None
    limit: int | None = None
    offset: int = 0

    def __post_init__(self) -> None:
        """Проверяет фильтры состояний, рода источника и ограничение."""
        if not isinstance(self.states, tuple):
            raise ValueError("Фильтр states обязан быть кортежем")
        _check_enums(self.states, SessionState, "states")
        if self.source_kind is not None:
            _check_enums((self.source_kind,), CaptureKind, "source_kind")
        _check_limit(self.limit)
        _check_offset(self.offset)


@dataclass(frozen=True, slots=True)
class IncidentQuery:
    """Запрос read-only проекций инцидентов безопасности."""

    session_id: str | None = None
    severities: tuple[Severity, ...] = ()
    limit: int | None = None
    offset: int = 0
    statuses: tuple[EventStatus, ...] = ()
    sort_by: IncidentSort = IncidentSort.UPDATED_DESC

    def __post_init__(self) -> None:
        """Проверяет session filter, значимости и ограничение выборки."""
        if self.session_id is not None:
            _check_text(self.session_id, "Идентификатор сессии запроса инцидентов")
        if not isinstance(self.severities, tuple):
            raise ValueError("Фильтр severities обязан быть кортежем")
        _check_enums(self.severities, Severity, "severities")
        _check_enums(self.statuses, EventStatus, "statuses")
        _check_limit(self.limit)
        _check_offset(self.offset)
        _check_enums((self.sort_by,), IncidentSort, "sort_by")


@dataclass(frozen=True, slots=True)
class DashboardQuery:
    """Запрос агрегированного dashboard snapshot."""

    session_id: str | None = None
    recent_events_limit: int = 10

    def __post_init__(self) -> None:
        """Проверяет сессию и неотрицательный лимит последних событий."""
        if self.session_id is not None:
            _check_text(self.session_id, "Идентификатор сессии dashboard")
        _check_non_negative(self.recent_events_limit, "Лимит последних событий dashboard")


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """Строка таблицы FLOW для GUI и запросов (план §4.3, схема — CONTRACT §14).

    Плоская проекция строки: скалярные колонки плюс перечисления
    ``TransportProtocol``/``FlowState``; доменные сущности здесь не
    восстанавливаются — потребителю запроса достаточно значений.

    Attributes:
        id: идентификатор потока (PK).
        session_id: сессия захвата (FK).
        src_addr: канонический адрес источника.
        dst_addr: канонический адрес получателя.
        src_port: порт источника; 0 для icmp/other.
        dst_port: порт получателя; 0 для icmp/other.
        protocol: транспортный протокол.
        first_seen_us: момент первого пакета, мкс UNIX (UTC).
        last_seen_us: момент последнего пакета; ≥ ``first_seen_us``.
        packets_up: пакетов от канонического источника.
        packets_down: пакетов от канонического получателя.
        bytes_up: байт на канале от источника.
        bytes_down: байт на канале от получателя.
        state: состояние потока.
    """

    id: str
    session_id: str
    src_addr: str
    dst_addr: str
    src_port: int
    dst_port: int
    protocol: TransportProtocol
    first_seen_us: int
    last_seen_us: int
    packets_up: int
    packets_down: int
    bytes_up: int
    bytes_down: int
    state: FlowState

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, порты, время и счётчики строки.

        Raises:
            ValueError: ``id``/``session_id`` пусты, порт вне диапазона
                0–``MAX_PORT``, время не положительно, ``last_seen_us`` меньше
                ``first_seen_us`` либо любой счётчик отрицателен.
        """
        _check_text(self.id, "Идентификатор записи потока")
        _check_text(self.session_id, "Идентификатор сессии записи потока")
        for name, port in (("источника", self.src_port), ("получателя", self.dst_port)):
            if not 0 <= port <= MAX_PORT:
                msg = f"Порт {name} записи потока {self.id} вне диапазона 0–{MAX_PORT}"
                raise ValueError(msg)
        if self.first_seen_us <= 0:
            msg = f"Момент first_seen_us записи потока {self.id} должен быть положительным"
            raise ValueError(msg)
        if self.last_seen_us < self.first_seen_us:
            msg = (
                f"Момент last_seen_us записи потока {self.id} {self.last_seen_us} меньше "
                f"момента first_seen_us {self.first_seen_us}"
            )
            raise ValueError(msg)
        for name in ("packets_up", "packets_down", "bytes_up", "bytes_down"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} записи потока {self.id}")


@dataclass(frozen=True, slots=True)
class EventRecord:
    """Строка таблицы SECURITY_EVENT для запросов (план §4.3, CONTRACT §14).

    Улики — типизированный кортеж ``EvidenceItem``: разбор ``evidence_json`` —
    ответственность infrastructure-адаптера, прикладному слою ``json``
    недоступен (CONTRACT §3.2).

    Attributes:
        id: идентификатор события (PK).
        session_id: сессия захвата (FK).
        rule_id: идентификатор правила (FK).
        incident_id: идентификатор инцидента; ``None`` — не группировано.
        severity: значимость события.
        title: название события; непустое.
        evidence: улики; непустой кортеж.
        detected_at_us: момент обнаружения, мкс UNIX (UTC).
        repeat_count: число свёрнутых срабатываний; ≥ 1.
        suppressed_until_us: конец подавления повторов; ``None`` — не задано.
        status: статус разбора события.
        ack_comment: комментарий подтверждения; пустой, если подтверждения не было.
    """

    id: str
    session_id: str
    rule_id: str
    incident_id: str | None
    severity: Severity
    title: str
    evidence: tuple[EvidenceItem, ...]
    detected_at_us: int
    repeat_count: int
    suppressed_until_us: int | None
    status: EventStatus
    ack_comment: str = ""

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, время, улики, счётчик и подавление.

        Raises:
            ValueError: ``id``/``session_id``/``rule_id``/``title`` пусты, улик
                нет либо улика не ``EvidenceItem``, ``detected_at_us`` не
                положителен, ``repeat_count`` меньше 1 либо
                ``suppressed_until_us`` раньше ``detected_at_us``.
        """
        _check_text(self.id, "Идентификатор записи события")
        _check_text(self.session_id, "Идентификатор сессии записи события")
        _check_text(self.rule_id, "Идентификатор правила записи события")
        _check_text(self.title, "Название записи события")
        if not self.evidence:
            msg = f"Запись события {self.id} без улик запрещена"
            raise ValueError(msg)
        _check_enums(self.evidence, EvidenceItem, "evidence")
        if self.detected_at_us <= 0:
            msg = f"Момент обнаружения записи события {self.id} должен быть положительным"
            raise ValueError(msg)
        if self.repeat_count < 1:
            msg = (
                f"Число повторов записи события {self.id} обязано быть не меньше одного, "
                f"получено {self.repeat_count}"
            )
            raise ValueError(msg)
        if self.suppressed_until_us is not None and self.suppressed_until_us < self.detected_at_us:
            msg = (
                f"Момент конца подавления записи события {self.id} "
                f"{self.suppressed_until_us} раньше момента обнаружения "
                f"{self.detected_at_us}"
            )
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Read-only schema projection of one capture session."""

    id: str
    source_kind: CaptureKind
    source_ref: str
    state: SessionState
    started_at_us: int
    finished_at_us: int | None
    frames_received: int
    frames_dropped: int
    decode_errors: int
    last_error: str | None = None

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, lifecycle, timestamps и counters."""
        _check_text(self.id, "Идентификатор записи сессии")
        _check_text(self.source_ref, "Ссылка на источник записи сессии")
        _check_enums((self.source_kind,), CaptureKind, "source_kind")
        _check_enums((self.state,), SessionState, "state")
        if self.started_at_us <= 0:
            raise ValueError("Момент открытия записи сессии должен быть положительным")
        terminal = self.state in (SessionState.CLOSED, SessionState.FAILED)
        if terminal and self.finished_at_us is None:
            raise ValueError("Терминальная запись сессии обязана иметь момент закрытия")
        if not terminal and self.finished_at_us is not None:
            raise ValueError("Нетеминальная запись сессии не может иметь момент закрытия")
        if self.finished_at_us is not None:
            if self.finished_at_us <= 0:
                raise ValueError("Момент закрытия записи сессии должен быть положительным")
            if self.finished_at_us < self.started_at_us:
                raise ValueError("Момент закрытия записи сессии раньше момента открытия")
        for name in ("frames_received", "frames_dropped", "decode_errors"):
            _check_non_negative(getattr(self, name), f"Счётчик {name} записи сессии")
        if self.last_error is not None:
            _check_text(self.last_error, "Текст ошибки записи сессии")


@dataclass(frozen=True, slots=True)
class IncidentRecord:
    """Read-only schema projection of one security incident."""

    id: str
    session_id: str
    summary: str
    opened_at_us: int
    updated_at_us: int
    event_count: int
    max_severity: Severity

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, timestamps, count и severity."""
        _check_text(self.id, "Идентификатор записи инцидента")
        _check_text(self.session_id, "Идентификатор сессии записи инцидента")
        _check_text(self.summary, "Описание записи инцидента")
        _check_enums((self.max_severity,), Severity, "max_severity")
        if self.opened_at_us <= 0:
            raise ValueError("Момент открытия записи инцидента должен быть положительным")
        if self.updated_at_us < self.opened_at_us:
            raise ValueError("Момент обновления записи инцидента раньше открытия")
        if self.event_count < 1:
            raise ValueError("Число событий записи инцидента должно быть не меньше одного")


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    """Конфигурация конвейера: примитивы из ``Settings`` (план §4.3, §5.2).

    Значения по умолчанию совпадают с дефолтами ``CTA_*``; bootstrap строит
    конфигурацию из ``Settings`` и передаёт в конструктор конвейера — ни
    presentation, ни application ``Settings`` не видят. Границы — план §13.3
    (AD-3); толерантный разбор переменных остаётся в ``settings.py``.

    Attributes:
        queue_maxsize: глубина Q1 кадров; 1000–200000.
        event_queue_maxsize: глубина Q2 команд; 100–100000.
        read_batch_frames: кадров в партии чтения; 16–4096.
        read_timeout_ms: ожидание партии, мс; 10–250.
        sweep_interval_ms: период sweep осиротевших сессий, мс; > 0.
        commit_interval_ms: период коммита писателя, мс; 50–5000.
        commit_batch_rows: порог строк коммита; 50–5000.
        retention_days: срок хранения сессий, дней; ≥ 0 (0 — отключить).
        retention_sessions: число хранимых сессий; ≥ 0 (0 — отключить).
        db_max_mb: порог размера БД, МиБ; > 0.
        busy_timeout_ms: ``busy_timeout`` писателя, мс; ≥ 0.
        shutdown_timeout_ms: таймаут drain при остановке, мс; > 0.
        data_dir: каталог БД и ``app.lock``; непустой.
    """

    queue_maxsize: int = 50_000
    event_queue_maxsize: int = 10_000
    read_batch_frames: int = 256
    read_timeout_ms: int = 100
    sweep_interval_ms: int = 1_000
    commit_interval_ms: int = 250
    commit_batch_rows: int = 500
    retention_days: int = 90
    retention_sessions: int = 200
    db_max_mb: int = 500
    busy_timeout_ms: int = 5_000
    shutdown_timeout_ms: int = 5_000
    data_dir: str = "data"

    def __post_init__(self) -> None:
        """Проверяет границы параметров из плана §13.3 и §5.2.

        Raises:
            ValueError: любой параметр вне допустимого диапазона либо
                ``data_dir`` пуст.
        """
        for name, value, low, high in (
            ("queue_maxsize", self.queue_maxsize, _QUEUE_MAXSIZE_MIN, _QUEUE_MAXSIZE_MAX),
            (
                "event_queue_maxsize",
                self.event_queue_maxsize,
                _EVENT_QUEUE_MAXSIZE_MIN,
                _EVENT_QUEUE_MAXSIZE_MAX,
            ),
            (
                "read_batch_frames",
                self.read_batch_frames,
                _READ_BATCH_FRAMES_MIN,
                _READ_BATCH_FRAMES_MAX,
            ),
            ("read_timeout_ms", self.read_timeout_ms, _READ_TIMEOUT_MS_MIN, _READ_TIMEOUT_MS_MAX),
            (
                "commit_interval_ms",
                self.commit_interval_ms,
                _COMMIT_INTERVAL_MS_MIN,
                _COMMIT_INTERVAL_MS_MAX,
            ),
            (
                "commit_batch_rows",
                self.commit_batch_rows,
                _COMMIT_BATCH_ROWS_MIN,
                _COMMIT_BATCH_ROWS_MAX,
            ),
        ):
            if not low <= value <= high:
                msg = f"Параметр {name} обязан быть в диапазоне {low}–{high}, получено {value}"
                raise ValueError(msg)
        if self.sweep_interval_ms <= 0:
            raise ValueError("Параметр sweep_interval_ms должен быть положительным")
        _check_non_negative(self.retention_days, "Параметр retention_days")
        _check_non_negative(self.retention_sessions, "Параметр retention_sessions")
        if self.db_max_mb <= 0:
            raise ValueError("Параметр db_max_mb должен быть положительным")
        _check_non_negative(self.busy_timeout_ms, "Параметр busy_timeout_ms")
        if self.shutdown_timeout_ms <= 0:
            raise ValueError("Параметр shutdown_timeout_ms должен быть положительным")
        _check_text(self.data_dir, "Каталог данных data_dir")


@dataclass(frozen=True, slots=True)
class PlatformInterfaceDiagnostics:
    """Immutable diagnostic projection for one discovered network interface."""

    id: str
    name: str
    description: str
    is_up: bool
    is_loopback: bool
    addresses: tuple[str, ...]
    reports_driver_drops: bool | None
    supports_pacing: bool | None
    capture_ready: bool | None
    warning: str | None = None

    def __post_init__(self) -> None:
        """Reject mutable collections and empty interface identifiers."""
        _check_text(self.id, "Идентификатор диагностического интерфейса")
        _check_text(self.name, "Имя диагностического интерфейса")
        if not isinstance(self.addresses, tuple):
            raise ValueError("Адреса диагностического интерфейса обязаны быть кортежем")
        if self.warning is not None and not self.warning:
            raise ValueError("Предупреждение диагностического интерфейса не может быть пустым")


@dataclass(frozen=True, slots=True)
class PlatformDiagnosticsSnapshot:
    """Best-effort immutable platform/capture capability projection."""

    platform: str
    python_version: str | None
    driver_name: str
    driver_available: bool | None
    permissions_granted: bool | None
    permission_message: str
    interfaces: tuple[PlatformInterfaceDiagnostics, ...]
    capture_ready: bool | None
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    capture_defaults: PipelineConfig

    def __post_init__(self) -> None:
        """Validate explicit unavailable states and immutable diagnostics rows."""
        _check_text(self.platform, "Платформа diagnostics")
        _check_text(self.driver_name, "Драйвер diagnostics")
        if not self.permission_message:
            raise ValueError("Описание permission diagnostics не может быть пустым")
        for name, values in (
            ("interfaces", self.interfaces),
            ("warnings", self.warnings),
            ("errors", self.errors),
        ):
            if not isinstance(values, tuple):
                raise ValueError(f"Поле {name} diagnostics обязано быть кортежем")
        if any(not isinstance(item, PlatformInterfaceDiagnostics) for item in self.interfaces):
            raise ValueError("interfaces diagnostics содержит недопустимую строку")
        if any(not isinstance(item, str) or not item for item in (*self.warnings, *self.errors)):
            raise ValueError("warnings/errors diagnostics обязаны быть непустыми строками")
        if not isinstance(self.capture_defaults, PipelineConfig):
            raise ValueError("capture_defaults diagnostics обязан быть PipelineConfig")


@dataclass(frozen=True, slots=True)
class PipelineSnapshot:
    """Снимок конвейера для защищённого слота (план §4.3, §13.2, AD-6 §13.6).

    Публикуется целиком готовым frozen-объектом — «полуснимка» наблюдатель не
    видит (CONTRACT §13.8). Счётчики уровня конвейера (``frames_read``,
    ``frames_decoded``, ``frames_not_decoded``, ``flows_not_persisted``,
    ``events_not_written``) — поля снимка, а не доменного ``CaptureStatistics``:
    домен описывает сессию, деградация инсталляции конвейера в домен не входит.
    ``decode_errors`` несёт вложенный ``statistics``.

    Attributes:
        session_id: идентификатор сессии; непустой.
        session_state: состояние сессии на момент снимка.
        statistics: накопительные счётчики сессии (включая ``decode_errors``).
        flows_open: открытых потоков.
        flows_closed: закрытых потоков.
        events_written: записанных событий.
        events_not_written: событий, не дошедших до COMMIT (терминал AD-6).
        writer_degraded: флаг деградации писателя (отказ персистентности).
        last_error: текст последней деградации; ``None`` — отказов не было.
        frames_read: кадров прочитано (состояние S1, AD-6).
        frames_decoded: кадров декодировано (S3).
        frames_not_decoded: остаток Q1 на момент отказа/таймаута (терминал).
        flows_not_persisted: flow-данные вне COMMIT (терминал).
        q1_depth: глубина очереди кадров Q1 на момент снимка.
        q2_depth: глубина очереди команд Q2 на момент снимка.
    """

    session_id: str
    session_state: SessionState
    statistics: CaptureStatistics
    flows_open: int = 0
    flows_closed: int = 0
    events_written: int = 0
    events_not_written: int = 0
    writer_degraded: bool = False
    last_error: str | None = None
    frames_read: int = 0
    frames_decoded: int = 0
    frames_not_decoded: int = 0
    flows_not_persisted: int = 0
    q1_depth: int = 0
    q2_depth: int = 0

    def __post_init__(self) -> None:
        """Проверяет сессию, неотрицательность счётчиков и текст ошибки.

        Raises:
            ValueError: ``session_id`` пуст, любой числовой счётчик/глубина
                отрицательны либо ``last_error`` — пустая строка (``None``
                допустим).
        """
        _check_text(self.session_id, "Идентификатор сессии снимка")
        for name in (
            "flows_open",
            "flows_closed",
            "events_written",
            "events_not_written",
            "frames_read",
            "frames_decoded",
            "frames_not_decoded",
            "flows_not_persisted",
            "q1_depth",
            "q2_depth",
        ):
            _check_non_negative(getattr(self, name), f"Счётчик {name} снимка")
        if self.last_error is not None:
            _check_text(self.last_error, "Текст last_error снимка")


class LiveMonitorHealth(StrEnum):
    """Truthful health state derived from one immutable pipeline projection."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    STALE = "stale"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class LiveMonitorCounters:
    """Immutable counters exposed by the live-monitor projection.

    ``None`` means that the current pipeline boundary does not expose the
    counter. In particular, the M10 snapshot has no byte counter, so bytes are
    deliberately unavailable rather than inferred from packet data.
    """

    frames_received: int | None = None
    frames_decoded: int | None = None
    frames_dropped: int | None = None
    decode_errors: int | None = None
    bytes_received: int | None = None
    flows_open: int | None = None
    flows_closed: int | None = None
    events_written: int | None = None
    q1_depth: int | None = None
    q2_depth: int | None = None

    def __post_init__(self) -> None:
        """Reject negative values while retaining explicit unavailable values."""
        for name in (
            "frames_received",
            "frames_decoded",
            "frames_dropped",
            "decode_errors",
            "bytes_received",
            "flows_open",
            "flows_closed",
            "events_written",
            "q1_depth",
            "q2_depth",
        ):
            value = getattr(self, name)
            if value is not None:
                _check_non_negative(value, f"Счётчик live monitor {name}")

    @classmethod
    def unavailable(cls) -> "LiveMonitorCounters":
        """Return counters for the no-active-pipeline state."""
        return cls()

    @classmethod
    def from_pipeline(cls, snapshot: PipelineSnapshot) -> "LiveMonitorCounters":
        """Map each available counter explicitly from ``PipelineSnapshot``."""
        statistics = snapshot.statistics
        return cls(
            frames_received=statistics.frames_received,
            frames_decoded=snapshot.frames_decoded,
            frames_dropped=(statistics.frames_dropped_driver + statistics.frames_dropped_queue),
            decode_errors=statistics.decode_errors,
            # PipelineSnapshot and CaptureStatistics intentionally expose no bytes.
            bytes_received=None,
            flows_open=snapshot.flows_open,
            flows_closed=snapshot.flows_closed,
            events_written=snapshot.events_written,
            q1_depth=snapshot.q1_depth,
            q2_depth=snapshot.q2_depth,
        )


@dataclass(frozen=True, slots=True)
class LiveMonitorSnapshot:
    """Immutable Application projection for the Live Monitor.

    Source mapping is intentionally explicit: identity, lifecycle, health and
    counters originate from the active ``PipelineSnapshot``; the timestamp is
    the injected Application clock at publication; ``stale`` is calculated by
    the use case from repeated immutable snapshots and the refresh-age policy.
    No pipeline, worker, writer or queue crosses this boundary.
    """

    session_id: str | None
    captured_at_us: int
    counters: LiveMonitorCounters
    session_state: SessionState | None
    writer_degraded: bool | None
    last_error: str | None
    health: LiveMonitorHealth
    available: bool
    stale: bool

    def __post_init__(self) -> None:
        """Validate projection timestamps, status and unavailable semantics."""
        if self.captured_at_us <= 0:
            raise ValueError("Момент публикации live monitor должен быть положительным")
        if not isinstance(self.counters, LiveMonitorCounters):
            raise ValueError("counters live monitor обязан быть LiveMonitorCounters")
        if not isinstance(self.health, LiveMonitorHealth):
            raise ValueError("health live monitor обязан быть LiveMonitorHealth")
        if not self.available:
            if self.session_id is not None or self.session_state is not None:
                raise ValueError("Недоступный live monitor не может иметь активную сессию")
            if self.writer_degraded is not None:
                raise ValueError("Недоступный live monitor не может иметь health writer")
            if self.health is not LiveMonitorHealth.UNAVAILABLE:
                raise ValueError("Недоступный live monitor обязан иметь health unavailable")
        else:
            if not self.session_id or self.session_state is None:
                raise ValueError("Доступный live monitor обязан иметь session identity и state")
            if self.writer_degraded is None:
                raise ValueError("Доступный live monitor обязан иметь health writer")
            if self.health is LiveMonitorHealth.UNAVAILABLE:
                raise ValueError("Доступный live monitor не может иметь health unavailable")
        if self.last_error is not None:
            _check_text(self.last_error, "Текст last_error live monitor")

    @property
    def frames_received(self) -> int | None:
        """Expose the mapped frame counter without duplicating storage."""
        return self.counters.frames_received

    @property
    def frames_decoded(self) -> int | None:
        """Expose the mapped decoded-frame counter."""
        return self.counters.frames_decoded

    @property
    def frames_dropped(self) -> int | None:
        """Expose the mapped aggregate dropped-frame counter."""
        return self.counters.frames_dropped

    @property
    def bytes_received(self) -> int | None:
        """Expose bytes, or ``None`` when the source contract has no byte count."""
        return self.counters.bytes_received

    @property
    def is_stale(self) -> bool:
        """Provide a semantic alias for the stale indicator."""
        return self.stale


@dataclass(frozen=True, slots=True)
class DashboardSnapshot:
    """Immutable aggregate snapshot for the Application Shell dashboard."""

    sessions_total: int
    sessions_active: int
    flows_total: int
    events_total: int
    incidents_total: int
    protocol_totals: tuple[ProtocolTotal, ...]
    recent_events: tuple[EventRecord, ...]
    pipeline: PipelineSnapshot | None

    def __post_init__(self) -> None:
        """Проверяет totals и неизменяемые вложенные read projections."""
        for name in (
            "sessions_total",
            "sessions_active",
            "flows_total",
            "events_total",
            "incidents_total",
        ):
            _check_non_negative(getattr(self, name), f"Счётчик {name} dashboard")
        if self.sessions_active > self.sessions_total:
            raise ValueError("Активных сессий dashboard больше общего числа сессий")
        if not isinstance(self.protocol_totals, tuple):
            raise ValueError("protocol_totals dashboard обязан быть кортежем")
        if not isinstance(self.recent_events, tuple):
            raise ValueError("recent_events dashboard обязан быть кортежем")
        for total in self.protocol_totals:
            if not isinstance(total, ProtocolTotal):
                raise ValueError("protocol_totals dashboard содержит не ProtocolTotal")
        protocols = tuple(total.protocol for total in self.protocol_totals)
        if len(protocols) != len(set(protocols)):
            raise ValueError("protocol_totals dashboard не должен содержать дубликаты")
        for event in self.recent_events:
            if not isinstance(event, EventRecord):
                raise ValueError("recent_events dashboard содержит не EventRecord")
        if self.pipeline is not None and not isinstance(self.pipeline, PipelineSnapshot):
            raise ValueError("pipeline dashboard обязан быть PipelineSnapshot или None")


@dataclass(frozen=True, slots=True)
class FlowBatchCommand:
    """Команда Q2: пачка потоков в ``FlowRepositoryPort.upsert_flows``.

    Идемпотентность — на стороне хранилища: ``ON CONFLICT(id) DO UPDATE``
    абсолютными значениями счётчиков (план §13.4). Повтор пачки после сбоя не
    удваивает данные; идентификаторы потоков несются неизменными.

    Attributes:
        flows: потоки пачки; непустой кортеж — пустую пачку слать бессмысленно.
    """

    flows: tuple[NetworkFlow, ...]

    def __post_init__(self) -> None:
        """Проверяет непустоту пачки.

        Raises:
            ValueError: пачка пуста.
        """
        if not self.flows:
            raise ValueError("Команда записи потоков не может быть пустой пачкой")


@dataclass(frozen=True, slots=True)
class EventCommand:
    """Команда Q2: событие безопасности в ``SecurityEventRepositoryPort``.

    Идемпотентность: ``id`` события уникален, повтор — ``ON CONFLICT DO NOTHING``
    (no-op), поэтому повторная доставка команды безопасна (план §13.4).

    Attributes:
        event: событие; идентификатор несётся неизменным.
    """

    event: SecurityEvent


@dataclass(frozen=True, slots=True)
class SessionProgressCommand:
    """Команда Q2: прогресс сессии в ``SessionRepositoryPort.update_progress``.

    Значения абсолютные: хранилище применяет их вместе с MAX по столбцам
    (план §13.4), повтор команды не искажает счётчики.

    Attributes:
        stats: абсолютные счётчики сессии на момент команды.
    """

    stats: CaptureStatistics


@dataclass(frozen=True, slots=True)
class SessionFinishCommand:
    """Команда Q2: штатная финализация сессии (``SessionRepositoryPort.finish``).

    Терминальная команда: идёт последним ``WriteCommand`` перед ``_CLOSE``
    (FIFO-гарантия Q2, план §13.4); терминальная строка не перезаписывается
    (WHERE-охранка хранилища).

    Attributes:
        session: сессия финализации; идентификатор несётся неизменным.
        finished_at_us: момент закрытия, мкс UNIX (UTC); приходит аргументом —
            системное время в домен не входит (CONTRACT §13.11).
    """

    session: CaptureSession
    finished_at_us: int

    def __post_init__(self) -> None:
        """Проверяет момент закрытия.

        Raises:
            ValueError: ``finished_at_us`` не положителен либо раньше начала
                сессии.
        """
        if self.finished_at_us <= 0:
            raise ValueError("Момент закрытия команды финализации должен быть положительным")
        if self.finished_at_us < self.session.started_at_us:
            msg = (
                f"Момент закрытия {self.finished_at_us} раньше начала сессии "
                f"{self.session.started_at_us}"
            )
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class SessionFailCommand:
    """Команда Q2: аварийная финализация сессии (``SessionRepositoryPort.fail``).

    Терминальная команда — как :class:`SessionFinishCommand`; дополнительно
    несёт русский текст причины для строки сессии (план §13.4).

    Attributes:
        session: сессия финализации; идентификатор несётся неизменным.
        finished_at_us: момент отказа, мкс UNIX (UTC).
        error_message: причина отказа; непустой.
    """

    session: CaptureSession
    finished_at_us: int
    error_message: str

    def __post_init__(self) -> None:
        """Проверяет момент отказа и текст причины.

        Raises:
            ValueError: ``finished_at_us`` не положителен либо раньше начала
                сессии, или ``error_message`` пуст.
        """
        if self.finished_at_us <= 0:
            raise ValueError("Момент отказа команды провала должен быть положительным")
        if self.finished_at_us < self.session.started_at_us:
            msg = (
                f"Момент отказа {self.finished_at_us} раньше начала сессии "
                f"{self.session.started_at_us}"
            )
            raise ValueError(msg)
        _check_text(self.error_message, "Текст причины отказа")


WriteCommand = (
    FlowBatchCommand
    | EventCommand
    | EventIncidentCommand
    | AcknowledgeEventCommand
    | CloseEventCommand
    | SessionProgressCommand
    | SessionFinishCommand
    | SessionFailCommand
    | RepeatUpdateCommand
    | RepeatIncidentCommand
)
"""Замкнутое объединение команд записи очереди Q2 (CONTRACT §13.9, ADR-2).

Очередь писателя передаёт команды, а не «голые» данные: финализация сессии
идёт тем же упорядоченным FIFO-каналом, что и потоки и события, — терминальная
команда гарантированно оказывается последней перед ``_CLOSE`` (план §13.4).

:class:`RepeatUpdateCommand` — команда записи, а не новое событие: она
обновляет уже записанное событие (свёртка повтора, M11.1.2), поэтому идёт
этим же каналом, но нового события в очередь не вносит.
"""
