# Платформенная архитектура CyberTraffic Analyzer

Документ этапа **M7 (Architecture Evolution & System Design)**. Описывает целевую
архитектуру расширения проекта из учебного анализатора данных в кроссплатформенную
систему анализа сетевого трафика и мониторинга кибербезопасности.

Документ **не меняет** принятые контракты M1–M6: [`CONTRACT.md`](CONTRACT.md) §1–§10,
[`ARCHITECTURE.md`](ARCHITECTURE.md), [`ALGORITHMS.md`](ALGORITHMS.md) остаются
источником истины для существующего кода. Реализация начинается с этапа M8
после подтверждения заказчиком (см. [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md)).

Сопутствующие документы: [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md) — домены и сущности,
[`PROCESSING_PIPELINE.md`](PROCESSING_PIPELINE.md) — конвейер обработки,
[`DETECTION_ENGINE.md`](DETECTION_ENGINE.md) — движок детектирования.

---

## 1. Результаты аудита фактического кода

Аудит выполнен чтением исходного кода (50 модулей `src/`), а не только документации.

### 1.1 Что переиспользуется без изменений

| Актив | Подтверждение в коде | Как переиспользуется |
|---|---|---|
| Паттерн порта: `@runtime_checkable Protocol` в `application/ports.py` | `ResultsExporter`, `AnalysisLogger` | Шаблон для всех новых портов |
| Паттерн сценария: `execute(request) -> Result`, запись в `OperationHistory`, `logger.info` | `use_cases/*.py` | Шаблон для сетевых use cases |
| Паттерн `Outcome` (`ok`, данные, `error_message`) и перехват исключений в контроллере | `controllers/analysis_controller.py` (5 Outcome-датаклассов, 21 метод) | Шаблон для новых контроллеров |
| Контракт вьюхи: `View(controller, parent=None)` + `refresh()` | `views/*.py`, `MainWindow._show_section` | Каждый новый раздел — та же контрактная форма |
| Навигация: `SECTIONS: tuple[tuple[str, str], ...]` + `Sidebar.section_changed` + `QStackedWidget` | `components/sidebar.py`, `windows/main_window.py` | Точка расширения Application Shell — добавить идентификаторы разделов |
| Composition root: `build_container(env, *, logger, exporters, history)` — именованные подмены адаптеров | `bootstrap/container.py` | Точка подмены Scapy/SQLite-адаптеров в тестах |
| Настройки `CTA_*` со снисходительной валидацией | `infrastructure/config/settings.py` | Новые переменные добавляются в тот же паттерн |
| Экспорт CSV/JSON через порт `ResultsExporter` + `serialization.result_to_mapping` | `infrastructure/exporters/*` | Расширяется новыми `ExportSubject`-вариантами, формат-адаптеры не трогаются |
| История операций `OperationHistory` | `application/operation_history.py` | Новые `OperationKind` для сетевых операций |
| Тема `theme.py` (pure-string, без PySide6) | `presentation/styles/theme.py` | Общая дизайн-система Shell без правок |

### 1.2 Что расширяется (с сохранением принятых контрактов)

1. **Domain-исключения.** `DomainError` — общая база; сетевые ошибки добавляются
   подтипами (`CaptureError`, `PcapFormatError`, `PlatformCapabilityError`), иерархия
   и существующие классы не меняются.
2. **`ExportSubject`** — union результатов: добавляются результаты трафика/событий;
   `serialization` получает ветки для новых типов, старые ветки (array/matrix/string)
   не трогаются.
3. **`OperationKind`** — добавляются значения (`CAPTURE_START`, `PCAP_IMPORT`,
   `DETECTION_RUN`, …), существующие сохраняются.
4. **Навигация** — `SECTIONS`/`SECTION_BADGES` расширяются до 10 разделов Shell;
   существующие пять идентификаторов (`dashboard`, `array-1d`, `array-2d`, `string`,
   `history`) сохраняют имена и порядок внутри группы Algorithm Laboratory.
5. **`AppContainer`/`build_container`** — добавляются поля новых адаптеров и
   контроллеров; frozen+slots и порядок сборки сохраняются.

### 1.3 Что должно остаться независимым (зафиксировано аудитором)

1. **Algorithm Laboratory (весь текущий стек M1–M6)** — не переписывается: домен
   `transformation/array_analysis/string_analysis`, use cases, parsing, экспортёры,
   контроллер, вьюхи и все 506 тестов остаются как есть. Бизнес-логика лабораторий
   (формула `f(x)`, подсчёты) не переносится в сетевые домены.
2. **Домен остаётся чистым**: разрешённые импорты — `dataclasses`, `enum`, `typing`,
   `collections.abc`. Следствие для сетевого домена: **метки времени в доменных
   сущностях — целые микросекунды epoch UTC (`int`)**, не `datetime` (этот импорт
   домену запрещён; `datetime` живёт в application/infrastructure). Уточнение M7.1
   (противоречие C1 закрыто в [`M7_1_ARCHITECTURE_CLARIFICATIONS.md`](M7_1_ARCHITECTURE_CLARIFICATIONS.md) §6):
   `float` epoch seconds заменён на `int` микросекунды — тот же порядок, что
   `started_at_us`/`timestamp_us` в схеме §6 и таймстампах PCAP, без ошибок
   накопления float при суммировании длительностей.
3. **Scapy импортируется только в `infrastructure`** (адаптеры-источники и декодер).
   `application` и `presentation` не видят Scapy — иначе библиотека «протечёт» в
   бизнес-правила и тесты домена.
4. **`presentation` не импортирует `infrastructure`** (матрица CONTRACT §3.2):
   диагностика платформы (Npcap/libpcap/права) приходит в GUI через порт
   `PlatformProbePort` → контроллер, а не импортом `Settings`/пробщика.
5. **GUI-поток не блокируется**: ни один use case не выполняет блокирующий захват
   в потоке Qt (см. PROCESSING_PIPELINE.md).

### 1.4 Выявленные риски циклов (и как они сняты проектом)

| Риск | Источник | Снятие |
|---|---|---|
| Shell → домены напрямую | соблазн отдать Qt-виджетам сущности напрямую | только через контроллеры и DTO (паттерн уже доказан: `AnalysisController` — единственная точка касания) |
| `MainWindow` → спек окна → `app.py` → `MainWindow` | уже случался в M5 | доказанный приём: параметры примитивами; для Shell — реестр секций передаётся конструктором |
| Traffic ↔ Security | события ссылаются на flows, flow «знает» о детектах | односторонняя зависимость Security → Traffic; flow не хранит ссылки на события, только id |
| Network → Traffic | `CaptureSession` хочет статистику flows | Network не знает Traffic; статистика считается в Traffic по id сессии |
| Scapy в domain/application | «удобный» импорт | матрица импортов + тест-аудит (в проекте уже есть исполняемый тест-аудитор матрицы зависимостей) |
| SQLite в application | use case открывает соединение | только через порты репозиториев; `sqlite3` — исключительно `infrastructure` |

---

## 2. Целевая архитектура: дерево будущих модулей

Правило: **один bounded context — одна ветка внутри каждого слоя**. Текущая плоская
структура `domain/entities`, `domain/services` сохраняется (в ней живёт Algorithm
Laboratory); новые контексты получают подпакеты. Файлы существующих пакетов не
перемещаются — перемещение сломало бы принятые тесты и контрактные пути импорта.

```text
src/cybertraffic_analyzer/
├── domain/
│   ├── exceptions.py                  # + сетевые подтипы DomainError
│   ├── entities/analysis_result.py    # Algorithm Laboratory — без изменений
│   ├── services/…                     # Algorithm Laboratory — без изменений
│   ├── network/                       # NEW bounded context «Network»
│   │   ├── entities/capture.py        # NetworkInterface, CaptureSession, CaptureStatistics
│   │   └── services/capture_service.py
│   ├── traffic/                       # NEW bounded context «Traffic»
│   │   ├── entities/packet.py         # NetworkPacket, TransportProtocol
│   │   ├── entities/flow.py           # NetworkFlow, FlowStatistics, ProtocolStatistics
│   │   └── services/flow_service.py   # агрегация 5-tuple, перенос состояний
│   └── security/                      # NEW bounded context «Security»
│       ├── entities/detection.py      # Severity, DetectionRule, DetectionResult,
│       │                              # SecurityEvent, SecurityIncident
│       └── services/detection_service.py
├── application/
│   ├── ports.py                       # + новые Protocol-порты (§4)
│   ├── dto/analysis_dto.py            # Algorithm Laboratory — без изменений
│   ├── dto/network_dto.py             # NEW: запросы/результаты сетевых сценариев
│   └── use_cases/                     # + use cases M9 (capture, pcap, flows, events)
├── infrastructure/
│   ├── capture/                       # NEW: адаптеры Scapy
│   │   ├── pcap_reader.py             #   PCAP/PCAPNG → кадры (PacketSourcePort)
│   │   ├── live_source_windows.py     #   Npcap live (PacketSourcePort)
│   │   ├── live_source_linux.py       #   libpcap live (PacketSourcePort)
│   │   └── scapy_decoder.py           #   кадры → NetworkPacket (PacketDecoderPort)
│   ├── persistence/                   # NEW: SQLite (stdlib sqlite3)
│   │   ├── database.py                #   соединение, WAL, миграции схемы
│   │   ├── flow_repository.py         #   FlowRepositoryPort
│   │   ├── event_repository.py        #   SecurityEventRepositoryPort
│   │   └── rule_repository.py         #   DetectionRuleRepositoryPort
│   └── platform/                      # NEW: диагностика ОС
│       └── probe.py                   #   PlatformProbePort (Npcap/libpcap/права)
├── presentation/
│   ├── shell/                         # NEW: Application Shell (10 разделов)
│   │   ├── section_registry.py        #   реестр секций (идентификатор, подпись, бейдж)
│   │   └── shell_window.py            #   окно-оболочка
│   ├── controllers/                   # + network_controller.py, security_controller.py
│   └── views/                         # + views по разделам; старые вьюхи — как есть
└── bootstrap/
    └── container.py                   # расширение графа сборки
```

Компонентная схема целевой системы:

```mermaid
graph TD
    subgraph shell["Application Shell (presentation)"]
        SHELL["shell_window + section_registry"]
        ALAB["Algorithm Laboratory<br/>(существующие views — без переписывания)"]
        NVIEW["views Live Monitor / PCAP /<br/>Connections / Protocols /<br/>Threat / Security Center /<br/>Analytics / Settings"]
    end
    subgraph app["application"]
        UCL["use cases лабораторий (4)"]
        UCN["use cases capture/pcap/flows/events"]
        PIPE["Processing Pipeline<br/>(оркестрация потоков)"]
        PORTS["ports: существующие 2 + новые 6"]
    end
    subgraph dom["domain"]
        ALD["services+entities лабораторий"]
        ND["network"]
        TD["traffic"]
        SD["security"]
    end
    subgraph infra["infrastructure"]
        SCAPY["capture: Scapy-адаптеры"]
        SQL["persistence: SQLite"]
        PROB["platform: probe"]
        EXP["exporters CSV/JSON"]
    end

    SHELL --> ALAB
    SHELL --> NVIEW
    ALAB --> UCL
    NVIEW --> UCN
    UCL --> ALD
    UCN --> ND & TD & SD
    PIPE --> TD & SD
    UCN --> PORTS
    SCAPY -. "реализует" .-> PORTS
    SQL -. "реализует" .-> PORTS
    PROB -. "реализует" .-> PORTS
    ND --> TD
    TD --> SD
```

---

## 3. Bounded contexts

| Контекст | Ответственность (одной фразой) | Зависимости |
|---|---|---|
| **Algorithm Laboratory** (существующий) | детерминированный анализ числовых последовательностей, матриц и строк по фиксированным формулам | нет (изолирован) |
| **Network** | жизненный цикл источников пакетов: перечисление интерфейсов, открытие/закрытие live-захвата и файлов, учёт принятого/потерянного | нет |
| **Traffic** | нормализованная модель пакета, агрегация пакетов в потоки (5-tuple), статистика по потокам и протоколам | Network (только id сессии/источника) |
| **Security** | правила детектирования, события, инциденты, severity, подавление повторов | Traffic (потоки, окна пакетов — read-only) |

Полные модели, инварианты и связи сущностей — [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md).
Контексты общаются через application-слой (use cases передают DTO), прямых импортов
между `domain/network`, `domain/traffic`, `domain/security` — только внутрь
(`security → traffic → network`), никогда наружу.

**Обоснование «без сущностей ради DDD»:** в каждый контекст вошли только те сущности,
которые имеют инварианты или поведение, проверяемые тестом (полный перечень —
NETWORK_DOMAIN.md). Словари/справочники (например, список портов well-known) —
данные-константы, не классы.

---

## 4. Порты и адаптеры: решение по каждому кандидату

Кандидаты из постановки M7 проверены; итог — **6 новых портов** (из них 5 из списка
плюс один выявленный аудитом, одно слияние):

| Порт | Решение | Обоснование |
|---|---|---|
| `PacketSourcePort` | **принят** | Единый поток «сырых кадров» для live и файла: `open()/close()/read_batch(max)/statistics()`. Оба механизма — внешний, абстракция нужна всем use cases захвата/импорта |
| `PacketFileReaderPort` | **объединён с `PacketSourcePort`** | PCAP-файл — источник пакетов с тем же контрактом; отдельный порт породил бы два параллельных интерфейса с одинаковыми методами. Файловая специфика (метаданные файла) — поле результата `open`, не отдельный порт |
| `PacketDecoderPort` | **принят** | Единственное место, где Scapy касается данных: `decode(frame) -> NetworkPacket | None` (битый кадр → None, не исключение). Без него Scapy протёк бы в use cases |
| `FlowRepositoryPort` | **принят** | Потоки/статистика переживают сессию (SQLite); use cases «Connections/Protocols/Analytics» читают из репозитория |
| `SecurityEventRepositoryPort` | **принят** | События — аудиторный след: пишутся, фильтруются, закрываются оператором; нужна персистентность и пагинация |
| `DetectionRuleRepositoryPort` | **принят** | Пользовательские пороги/окна/включение правил переживают сессию и загружаются до детектирования |
| `PlatformProbePort` | **принят (выявлен аудитом)** | Матрица §3.2 запрещает presentation импортировать infrastructure, а GUI обязан показывать диагностику Npcap/libpcap/прав. Без порта единственные варианты — нарушение матрицы или дублирование логики |

Существующие `ResultsExporter` и `AnalysisLogger` переиспользуются без изменений:
сетевые результаты выгружаются теми же экспортёрами (расширение union-а
`ExportSubject`), события пишутся в тот же журнал.

Адаптеры (реализации) — см. дерево §2: Scapy PCAP/PCAPNG reader, Windows live,
Linux live, Scapy decoder, три SQLite-репозитория, platform probe. **Ни одна
зависимость не добавляется в `pyproject.toml` до утверждения архитектуры (M8+).**

Канонические сигнатуры портов (будущий CONTRACT §11, фиксируется в M8).
Уточнение M7.1: `PacketSourcePort` и `DetectionRuleRepositoryPort` приведены к
финальным сигнатурам из [`M7_1_ARCHITECTURE_CLARIFICATIONS.md`](M7_1_ARCHITECTURE_CLARIFICATIONS.md) §1/§3
(противоречия C2, C3): `CaptureHandle` отменён, `SourceStatistics` → доменный
`CaptureStatistics`, `enabled_rules()` → `load_all()`, EOF и темп — через `BatchRead`.

```python
# application/ports.py — будущие протоколы (эскиз уровня имён и форм)
@runtime_checkable
class PacketSourcePort(Protocol):
    def capabilities(self) -> SourceCapabilities: ...  # kind / driver drops / pacing
    def open(self) -> SourceMetadata: ...  # идемпотентный повтор — ошибка
    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead: ...  # frames + eof
    def statistics(
        self,
    ) -> CaptureStatistics: ...  # received / dropped_driver / dropped_queue / errors
    def close(self) -> None: ...  # идемпотентный


@runtime_checkable
class PacketDecoderPort(Protocol):
    def decode(self, frame: RawFrame) -> NetworkPacket | None: ...


@runtime_checkable
class FlowRepositoryPort(Protocol):
    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None: ...
    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]: ...
    def protocol_totals(self, session_id: str) -> tuple[ProtocolTotal, ...]: ...


@runtime_checkable
class SecurityEventRepositoryPort(Protocol):
    def add_event(self, event: SecurityEvent) -> str: ...
    def events(self, query: EventQuery) -> tuple[EventRecord, ...]: ...
    def acknowledge(self, event_id: str, comment: str) -> None: ...


@runtime_checkable
class DetectionRuleRepositoryPort(Protocol):
    def load_all(self) -> tuple[RuleConfig, ...]: ...  # все правила, включая enabled=False
    def save(self, config: RuleConfig) -> None: ...


@runtime_checkable
class PlatformProbePort(Protocol):
    def capabilities(self) -> PlatformCapabilities: ...  # os, npcaps/libpcap, live rights
```

---

## 5. Application Shell

Единое окно с боковой навигацией из 10 разделов; строится на доказанном механизме
(`Sidebar` + `QStackedWidget` + контракт `View(controller)` + `refresh()`):

| # | Раздел | Содержательная нагрузка | Данные |
|---|---|---|---|
| 00 | Overview | состояние захвата, ключевые метрики трафика, последние события | Traffic + Security |
| 01 | Live Monitor | живой поток пакетов/потоков, старт/стоп захвата, статистика потерь | Network + Traffic |
| 02 | PCAP Analyzer | импорт PCAP/PCAPNG, разбор, та же картина что и live | Traffic |
| 03 | Connections | таблица потоков 5-tuple, фильтр, сортировка | Traffic |
| 04 | Protocols | распределение по протоколам, байты/пакеты | Traffic |
| 05 | Threat Detection | живые детекты, срабатывания правил | Security |
| 06 | Security Center | очередь событий, подтверждение/закрытие, инциденты | Security |
| 07 | Analytics | сводки за период, токи/пики, экспорт отчётов | Traffic + Security |
| 08 | Algorithm Laboratory | **существующие пять вьюхов** (Обзор, 1D, 2D, String, History) — без переписывания | Algorithm Laboratory |
| 09 | Settings | пути, пороги правил, экспорт, диагностика платформы | все |

Требования к Shell:

1. Algorithm Laboratory открывается отдельным пунктом навигации; его внутренние
   вьюхи, контроллер, use cases и тесты **не изменяются**. Технически: секция 08 —
   контейнер с собственной поднавигацией, вкладками которого становятся существующие
   `DashboardView/ArrayView/MatrixView/StringView/HistoryView` (композиция, не
   переписывание).
2. Раздел 02 (PCAP Analyzer) **полностью работоспособен без live-компонента**: если
   `PlatformProbePort` докладывает об отсутствии Npcap/libpcap, live-разделы показывают
   диагностику, а файловый анализ доступен (Scapy читает PCAP без libpcap).
3. Shell принимает контроллеры списком (registry), а не один `AnalysisController` —
   старые вызовы не меняются, новые добавляются секциями.

---

## 6. Хранение: SQLite + файлы PCAP

Решение: **SQLite (stdlib `sqlite3`) для метаданных/настроек/событий; PCAP/PCAPNG —
отдельными файлами, в БД только путь и контрольная сумма.** Серверных СУБД нет
(автономность ТЗ §9 сохраняется). Полный доступ — только из `infrastructure/persistence`.

Схема (фиксируется исполняемо в M10; здесь — принятая модель):

```mermaid
erDiagram
    CAPTURE_SESSION {
        text id PK
        text source_kind "live|pcap"
        text source_ref "имя интерфейса или путь файла"
        text pcap_path "файл дампа (для pcap — сам исходник)"
        text pcap_sha256
        integer started_at_us "epoch microseconds"
        integer finished_at_us "NULL = активна"
        text state "open|closing|closed|failed — уточнение M7.1 (C4): процессное состояние graceful shutdown из PROCESSING_PIPELINE §6"
        integer frames_received
        integer frames_dropped
        integer decode_errors
    }
    FLOW {
        text id PK
        text session_id FK
        text src_addr
        text dst_addr
        integer src_port
        integer dst_port
        integer protocol "TransportProtocol"
        integer first_seen_us
        integer last_seen_us
        integer packets_up
        integer packets_down
        integer bytes_up
        integer bytes_down
        text state "open|closed"
    }
    SECURITY_EVENT {
        text id PK
        text session_id FK
        text rule_id FK
        text incident_id FK "NULL = не группирован"
        text severity
        text title
        text evidence_json
        integer detected_at_us
        integer repeat_count
        integer suppressed_until_us
        text status "new|acknowledged|closed"
        text ack_comment
    }
    SECURITY_INCIDENT {
        text id PK
        text session_id FK
        text summary
        integer opened_at_us
        integer updated_at_us
        integer event_count
    }
    DETECTION_RULE {
        text rule_id PK
        integer enabled
        integer window_ms
        integer threshold
        integer cooldown_ms
        text params_json
    }
    SETTING {
        text key PK
        text value_json
    }
    CAPTURE_SESSION ||--o{ FLOW : "порождает"
    CAPTURE_SESSION ||--o{ SECURITY_EVENT : "в рамках"
    DETECTION_RULE ||--o{ SECURITY_EVENT : "активирует"
    SECURITY_INCIDENT ||--o{ SECURITY_EVENT : "группирует"
```

Индексы: `idx_flow_session (session_id, last_seen_us DESC)`,
`idx_flow_tuple (src_addr, dst_addr, dst_port)`,
`idx_event_time (detected_at_us DESC)`, `idx_event_severity (severity, status)`,
`idx_event_rule (rule_id, detected_at_us DESC)`.

Параметры соединения: `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`,
`PRAGMA synchronous=NORMAL`; запись — из worker-потока конвейера, чтение — из GUI
через use cases (соединение не передаётся между потоками: одно на поток).

---

## 7. Кроссплатформенность

| Аспект | Windows 10/11 | Linux |
|---|---|---|
| Live-захват | Scapy + **Npcap** (не WinPcap) | Scapy + **libpcap** |
| Права | администратор (или установка Npcap без «Restrict Npcap driver's access to Administrators only») | `CAP_NET_RAW` через `setcap` на интерпретатор либо членство в группе `pcap`; **запуск от root запрещён проектом** |
| Чтение PCAP | Scapy `rdpcap` — Npcap **не требуется** | Scapy — libpcap для чтения файлов **не требуется** |
| Диагностика при старте | `PlatformProbePort`: наличие Npcap (`scapy.conf.use_pcap`, импорт `pcap`), доступность live-источника | наличие `libpcap.so`, прав на raw-сокеты (пробное создание сокета) |
| Деградация | нет Npcap → live-разделы показывают русскую инструкцию установки; PCAP Analyzer работает | нет прав → инструкция `setcap`/группы; PCAP Analyzer работает |

Ограничения Scapy/libpcap, принятые в расчёт (изучены для M7):

1. Scapy медлителен на больших объёмах: конвейер читает батчами и декодирует лениво
   (см. PROCESSING_PIPELINE.md); для live-захвата используется `PcapReader`-стиль
   итерации, а не `sniff(callbacks=…)`, если нужен контроль backpressure.
2. `sniff()`/`PcapReader` блокируют поток-читатель — отсюда обязательная отдельная
   нить источника и bounded queue.
3. Потери live-захвата бывают двоякие: drop на уровне драйвера/Npcap (видно в
   статистике источника, если платформа отдаёт) и drop в очереди приложения
   (считаем сами). Обе величины отдаются в `CaptureStatistics` раздельно.
4. PCAPNG читается Scapy натужно в старых версиях — версия фиксируется в M8 и
   покрывается тестовым PCAPNG-фикстурой.

Безопасный запуск без root: приложение **не** вызывает `elevate`/`sudo`, не пишет в
системные каталоги (данные — в каталоге пользователя/`CTA_*`), при отсутствии прав
предлагает диагностику и продолжает работать в режиме PCAP-анализа.

---

## 8. Архитектурные риски (реестр)

| # | Риск | Вероятн. | Ущерб | Снятие/митигция |
|---|---|---|---|---|
| R1 | Scapy протекает в application/domain (ломает чистоту и тесты) | средняя | высокий | матрица импортов + исполняемый тест-аудитор; импорт `scapy` разрешён только в `infrastructure/capture/**` |
| R2 | Блокировка GUI-потока захватом/декодом | высокая | высокий | конвейер в worker-потоках, GUI только Qt-сигналы (queued); тест «анализ не в GUI-потоке» |
| R3 | Потеря пакетов без учёта («тихие» дыры в данных) | средняя | высокий | двойной счётчик потерь (источник + очередь), метрика в Overview, порог-предупреждение |
| R4 | Деградация производительности 506 существующих тестов | низкая | средний | Algorithm Laboratory не трогаем; новые тесты не импортируют старые модули иначе как по каноническим путям |
| R5 | Циклы Traffic↔Security, Shell↔домены | средняя | высокий | односторонние зависимости (§3), реестр секций, DTO-границы; регрессия аудитора циклов на каждом этапе |
| R6 | Разные права/поведение Npcap vs libpcap | высокая | средний | `PlatformProbePort` + режим деградации; CI-проверки только PCAP-путём, live — ручная приёмка на двух ОС |
| R7 | SQLite-блокировки при конкурентной записи | низкая | средний | один writer (worker конвейера), WAL, батч-коммиты; чтение — отдельные соединения |
| R8 | Рост объёма событий/потоков в БД | средняя | низкий | пакетная запись, индексы, лимиты retention в настройках (M10+) |

---

## 9. Неизменяемость принятого (гарантии M7)

1. Формула `f(x)`, подсчёты, классификация символов, контрактные числа CONTRACT §9 —
   не трогаются; Algorithm Laboratory открывается в Shell как есть.
2. Существующие use cases, порты, DTO, экспортёры, контроллер, вьюхи, тема,
   `build_container` — только расширяются аддитивно; ни одна принятая сигнатура не
   меняется.
3. 506 тестов и покрытие ≥ 80% — базовая линия регрессии каждого этапа M8–M14.
4. Зависимости (`scapy` и др.) добавляются в `pyproject.toml` только этапом M8
   отдельным решением заказчика; на M7 ни одна зависимость не добавлена.
