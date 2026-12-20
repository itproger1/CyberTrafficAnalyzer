# M10 — План реализации: конвейер обработки и персистентность SQLite

Документ плана этапа **M10** по [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md) §3
(«Этап M10 — конвейер и SQLite»). Источник истины по интерфейсам —
[`CONTRACT.md`](CONTRACT.md) (часть II, §11–§16); поведение конвейера —
[`PROCESSING_PIPELINE.md`](PROCESSING_PIPELINE.md); уточнения обязательны —
[`M7_1_ARCHITECTURE_CLARIFICATIONS.md`](M7_1_ARCHITECTURE_CLARIFICATIONS.md);
сущности — [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md); границы детекции —
[`DETECTION_ENGINE.md`](DETECTION_ENGINE.md). Формат плана повторяет
[`M9_IMPLEMENTATION_PLAN.md`](M9_IMPLEMENTATION_PLAN.md).

План **не** начинает реализацию: реализация — только после отдельного
разрешения заказчика.

---

## 1. Объём M10 (Scope)

### 1.1 Что входит в M10 (ровно это и ничего сверх)

1. **Конвейер** (PROCESSING_PIPELINE.md §1–§7): три потока — reader / worker /
   writer; две bounded-очереди `queue.Queue(maxsize=N)`; backpressure назад до
   источника; двойной учёт потерь (`frames_dropped_driver` /
   `frames_dropped_queue`); graceful shutdown по §6 с идемпотентным `stop()`;
   sentinel `_CLOSE`; защищённый слот снимков для GUI (слот под
   `threading.Lock` — AD-2, §13.2.1; сам GUI — M12).
2. **Персистентность SQLite** (PLATFORM_ARCHITECTURE.md §6, CONTRACT §14,
   M7.1 §4): `infrastructure/persistence/` — `database.py` (миграции по
   `PRAGMA user_version`, PRAGMA WAL/foreign_keys/synchronous/busy_timeout),
   `flow_repository.py`, `event_repository.py`, `rule_repository.py`
   (stdlib `sqlite3`, один writer-поток); схема из шести таблиц; retention и
   контроль размера; orphan-sweep сирот-сессий на старте.
   **SQLite входит в точный объём M10** — название и список работ roadmap §3
   («конвейер **и SQLite**», четыре модуля `persistence/`, тест миграций)
   однозначны; условный пункт постановки про SQLite разрешается в пользу
   включения.
3. **Порты** (CONTRACT §12, строки «добавляется на M10»):
   `FlowRepositoryPort`, `SecurityEventRepositoryPort`,
   `DetectionRuleRepositoryPort` — в `application/ports.py`.
   Плюс **предлагаемая поправка контракта**: `SessionRepositoryPort`
   (см. противоречие C-M10-1, §11.3) — без него запись `CAPTURE_SESSION`
   невозможна через порт, а таблица и атомарные единицы M7.1 §4 требуются в M10.
4. **DTO прикладного слоя**: `application/dto/network_dto.py` —
   `FlowQuery`, `EventQuery`, `FlowRecord`, `EventRecord`, команды записи Q2,
   `PipelineConfig`, `PipelineSnapshot` (PLATFORM_ARCHITECTURE §4, §11 таблицы
   модулей CONTRACT часть II).
5. **Настройки**: аддитивное расширение `infrastructure/config/settings.py`
   новыми `CTA_*` (тот же толерантный паттерн `from_env`), значения — §5.2.
   Закрытие висяка роадмапа R6: размер очереди фиксируется — **50 000 кадров**
   (`CTA_QUEUE_MAXSIZE`), как и обещано PROCESSING_PIPELINE §3 («фиксируется
   контрактом; ориентир 50 000»). Закрытие вопросов M7.1: **Q3** (retention и
   коммит-пороги писателя) и **Q4** (`app.lock`) — значения предложены в §5.2,
   подтверждаются заказчиком вместе с этим планом.
6. **Composition root**: расширение `bootstrap/container.py` — сборка БД,
   persistence factory и явное создание одного session-bound pipeline через
   `AppContainer.create_capture_pipeline(source, decoder, *, clock)`.
   `AppContainer.shutdown()` закрывает pipeline перед БД и logging; при
   `INCOMPLETE_TIMEOUT` сохраняет Database/logging открытыми и возвращает
   неполный Bootstrap result для non-zero process exit. Deferred cleanup нет.
7. **Тесты**: unit + интеграционные + нагрузочный FIX-03 (100k кадров) с
   заморозкой базовой линии производительности и памяти (M7.1 §5.5);
   миграции на пустой базе; GUI-offscreen проверка «очереди не трогаются из
   GUI-потока»; регрессионная базовая линия зелёная после каждого шага.

### 1.2 Границы объёма (решения по спорным пунктам постановки)

| Вопрос | Решение | Основание |
|---|---|---|
| SQLite — в объёме или нет? | **В объёме** | Roadmap §3: заголовок «конвейер и SQLite», четыре модуля `persistence/`, тест миграций — работы M10 |
| Правила детекции | **Не в M10** | Roadmap §4 (M11): движок + 5 правил + seed. M10 сдаёт *канал событий* целиком: Q2, писатель, схема `SECURITY_EVENT`/`SECURITY_INCIDENT`, `event_repository`. Продюсер событий подключается в M11 (ADR-6) — это не заглушка, а не начатый следующий этап |
| `rule_repository.py` | **M10**: таблица `DETECTION_RULE` (миграция), порт, репозиторий `load_all()`/`save()`. **M11**: seed дефолтов | Roadmap §3 включает модуль в M10; DETECTION_ENGINE §2 относит seed дефолтов к M11 (C-M10-4) |
| `PlatformProbePort` | **Не в M10** (M13/M14) | В работах roadmap §3 отсутствует; механизм диагностики платформы появится с разделом Settings |
| Use cases (`application/use_cases/`) | **Новых нет** | Требование 3 постановки отвечает: оркестратор сессии — `CapturePipeline` (прикладной сервис); use cases «старт/стоп захвата, импорт PCAP, запрос потоков/событий» — работы M12 (roadmap §5), они обернут конвейер в Outcome-паттерн. Создавать use cases в M10 означало бы проектировать API вслепую, без контроллера |
| `OperationKind`/`ExportSubject` расширения | **Не в M10** | NETWORK_DOMAIN §5 прямо относит аддитивные расширения к M12 |
| GUI-разделы, Shell, контроллеры | **Не в M10** | Roadmap §5–§6 |

---

## 2. Состояние архитектуры на начало M10 (проверено чтением фактического кода)

- **71 модуль**, базовая линия конца M9: **1069 passed**, покрытие **98,42 %**
  (порог 80), `ruff check` / `ruff format --check` чисто, `mypy` — 71 файл без
  ошибок, AST-аудитор: 118 рёбер, 0 циклов, 0 нарушений матрицы.
- **Порты** (`application/ports.py`): `ResultsExporter`, `AnalysisLogger`,
  `PacketSourcePort` (`capabilities/open/read_batch/statistics/close`),
  `PacketDecoderPort` (`decode(frame) -> NetworkPacket | None`). Докстринг
  модуля фиксирует: остальные порты CONTRACT §12 добавляются этапами M10–M14.
- **Источники M9** (`infrastructure/capture/`): `PcapFileSource(path,
  pace_factor=0.0)` — `open() -> SourceMetadata` (sha256 потока),
  `read_batch(max_frames, timeout_s) -> BatchRead` (короткая пачка = таймаут,
  `eof` для файла — последний непустой батч, затем пустые `eof=True`),
  `close()` идемпотентен; live-адаптеры Windows/Linux; `ScapyDecoder`.
  Разбор PCAP — чистый Python (struct), Scapy только в infrastructure.
- **Домен** (M8) готов к конвейеру:
  - `capture_service`: `ALLOWED_TRANSITIONS`
    (`open→{closing,failed}`, `closing→{closed}`, терминальные `closed/failed`),
    `open_session`, `begin_close`, `complete_close(session, finished_at_us)`,
    `mark_failed`, `record_batch(stats, received, dropped_driver,
    dropped_queue, decode_errors=None)` — счётчики **кумулятивные**,
    уменьшение → `DomainError`;
  - `flow_service`: `apply_packet(flow, packet)` (`FlowMismatchError` при
    несовпадении ключа/сессии, `DomainError` на закрытом потоке),
    `close_flow`, `sweep_flows(flows, now_us, idles)`, `finalize_flows`,
    `build_flow_statistics`, `build_protocol_statistics`, idle-константы
    120 000 / 30 000 / 10 000 мкс; `aggregate_flows` — батч-помощник для
    разового разбора, в конвейере **не используется** (ADR-5);
  - `detection_service` — чистые операции над событиями (подавление, повтор,
    эскалация, статусы); правил детекции в домене нет и не будет — это движок M11;
  - сущности: `FlowKey`, `NetworkFlow`, `ProtocolTotal` (domain/traffic),
    `RuleConfig`, `DetectionRule`, `SecurityEvent`, `SecurityIncident`
    (domain/security) — **уже существуют**, новых доменных сущностей M10 не требует.
- **Чего нет** (создаёт M10): `infrastructure/persistence/`,
  `application/dto/network_dto.py`, `application/pipeline/`, порты репозиториев,
  настройки конвейера/БД.
- **Настройки** (`infrastructure/config/settings.py`): frozen-датакласс
  `Settings.from_env(env)` — толерантный разбор (битое/пустое значение →
  default, без исключения), восемь констант `CTA_APP_NAME … CTA_EXPORT_FORMAT`,
  помощники `_text`/`_positive_int`/`_log_level`/`_export_format`.
- **Composition root** (`bootstrap/container.py`): frozen `AppContainer`,
  `build_container(env, *, logger, exporters, history)` — конструкторное
  внедрение, без Service Locator; `shutdown()` идемпотентен
  (`shutdown_logging()`), вызывается в `finally` точки входа.
- **Аудитор архитектуры** (`.qwen\tmp\check_arch.py`): матрица слоёв +
  `CONTEXT_ALLOW` (shared/lab/network/traffic/security) + запрет I/O в домене.
  Новые модули обязаны пройти с 0 нарушений.

---

## 3. Переиспользование существующих компонентов (без изменений)

| Компонент | Как используется в M10 |
|---|---|
| `PacketSourcePort` / `PacketDecoderPort` (M9) | Контракт reader-потока и воркера; конвейер зависит только от портов |
| `PcapFileSource` (M9) | Источник в интеграционных/нагрузочных тестах (`pace_factor=0.0` — детерминизм); в рантайме передаётся из bootstrap |
| `ScapyDecoder` (M9) | Декодер воркера; `None` → `decode_errors += 1` (PROCESSING_PIPELINE §4) |
| `capture_service` (M8) | Жизненный цикл сессии и кумулятивный учёт в worker-потоке |
| `flow_service.apply_packet / sweep_flows / finalize_flows / close_flow` (M8) | Инкрементная агрегация потоков воркером (M7.1 §2) |
| `flow_service.build_flow_statistics / build_protocol_statistics` (M8) | Снимки и итоговые метрики; `protocol_totals` репозитория — из таблицы FLOW |
| `SecurityEvent` / `SecurityIncident` / `RuleConfig` (M8) | Типы канала Q2 и репозиториев |
| `AnalysisLogger` (порт) | Все потоки пишут только через него (`logger.error` изоляции, `logger.warning` форс-стопа) |
| Паттерн `Settings.from_env` | Аддитивные `CTA_*` конвейера/БД в том же модуле |
| `AppContainer` / `build_container` | Точка сборки конвейера; идемпотентный `shutdown()` |
| `OperationHistory` | Конвейер в него **не пишет** (PROCESSING_PIPELINE §7.6) |

Algorithm Laboratory (домен A/B/C, use cases, экспортёры, GUI) — не
переписывается; её тесты не удаляются и не ослабляются.

---

## 4. Предлагаемые компоненты

### 4.1 Новые файлы

| # | Файл | Слой | Назначение |
|---|---|---|---|
| 1 | `application/dto/network_dto.py` | application | DTO репозиториев и конвейера (см. 4.3) |
| 2 | `application/pipeline/__init__.py` | application | Пустой (ре-экспортов нет, конвенция проекта) |
| 3 | `application/pipeline/queueing.py` | application | Обёртки bounded-очередей: политика переполнения файл/live, sentinel `_CLOSE`, защищённый слот снимков (единственная блокировка конвейера — AD-2, §13.2) |
| 4 | `application/pipeline/aggregation.py` | application | `FlowAggregatorState` — инкрементное состояние потоков воркера (владение `dict[FlowKey, NetworkFlow]`, flush-пачки) |
| 5 | `application/pipeline/session_pipeline.py` | application | `CapturePipeline` — оркестратор трёх потоков, очередей, stop/shutdown |
| 6 | `infrastructure/persistence/__init__.py` | infrastructure | Пустой |
| 7 | `infrastructure/persistence/database.py` | infrastructure | `Database`: открытие, PRAGMA, миграции `MIGRATIONS` по `user_version`, writer-коннект, read-only коннекты, `wal_checkpoint`, orphan-sweep, `app.lock` |
| 8 | `infrastructure/persistence/session_repository.py` | infrastructure | `SessionRepository` — `CAPTURE_SESSION` (порт — поправка §11.3 C-M10-1) |
| 9 | `infrastructure/persistence/flow_repository.py` | infrastructure | `FlowRepository` — `FLOW` (upsert/запрос/protocol_totals) |
| 10 | `infrastructure/persistence/event_repository.py` | infrastructure | `SecurityEventRepository` — `SECURITY_EVENT` + `SECURITY_INCIDENT` атомарно |
| 11 | `infrastructure/persistence/rule_repository.py` | infrastructure | `DetectionRuleRepository` — `DETECTION_RULE` (`load_all`/`save`) |
| 12 | `application/pipeline/pipeline_errors.py` | application | `PersistenceError` (исключение application-слоя — ADR-8, §13.9), `ShutdownReport` + `ShutdownStatus`, `SessionStartResult` |
| 13 | `application/pipeline/writer.py` | application | `SQLiteWriter`: единственный consumer Q2, транзакции, retry, commit accounting |
| 14 | `infrastructure/persistence/persistence_factory.py` | infrastructure | Реализация `PersistenceFactoryPort`; раздельные startup и writer contexts |

### 4.2 Изменяемые файлы (аддитивно)

| Файл | Изменение |
|---|---|
| `application/ports.py` | + `FlowRepositoryPort`, `SecurityEventRepositoryPort`, `DetectionRuleRepositoryPort`, `SessionRepositoryPort` (поправка C-M10-1) |
| `infrastructure/config/settings.py` | + константы и поля `CTA_*` конвейера/БД (§5.2), тот же толерантный разбор |
| `bootstrap/container.py` | Сборка `Database` и persistence factory; явная регистрация одного session-bound `CapturePipeline`; shutdown pipeline → Database → logging, timeout оставляет DB/logging открытыми |
| `.env.example` | Документация новых `CTA_*` (файл — документация, не код) |
| `tests/**` | Только **новые** файлы тестов; существующие — без правок, кроме аддитивных кейсов в `test_settings.py` и `test_container.py` |

### 4.3 Содержание `application/dto/network_dto.py` (frozen, slots)

- `FlowQuery(session_id, states: tuple[FlowState, ...] = (), limit: int | None)`
- `EventQuery(session_id: str | None, statuses: tuple[EventStatus, ...] = (), severities: ..., limit: int | None)`
- `FlowRecord` — строка таблицы FLOW для GUI/запросов (кортеж скаляров + enums)
- `EventRecord` — строка SECURITY_EVENT для запросов
- `PipelineConfig` — примитивы из `Settings` (очереди, батчи, таймауты,
  retention, commit-пороги); bootstrap строит из `Settings`, presentation/
  application `Settings` не видят
- `PipelineSnapshot` — снимок для слота: состояние сессии, счётчики
  `CaptureStatistics`, `flows_open/closed`, `decode_errors`,
  `events_written/events_not_written`, флаг деградации писателя, `last_error`
  — плюс счётчики деградации уровня конвейера `frames_read`, `frames_decoded`,
  `frames_not_decoded`, `flows_not_persisted` (пяти-состояней учёт AD-6,
  §13.6): они поля снимка, а **не** доменного `CaptureStatistics` — домен
  описывает сессию, деградация инсталляции конвейера в домен не входит
- Команды записи Q2 (union `WriteCommand`): `FlowBatchCommand(flows)`,
  `EventCommand(event)`, `SessionProgressCommand(stats)`,
  `SessionFinishCommand(session, finished_at_us)`,
  `SessionFailCommand(session, finished_at_us, error_message)`.

### 4.4 Сигнатуры портов (по эскизу PLATFORM_ARCHITECTURE §4)

```python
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
    def load_all(self) -> tuple[RuleConfig, ...]: ...
    def save(self, config: RuleConfig) -> None: ...


@runtime_checkable
class SessionRepositoryPort(Protocol):  # поправка CONTRACT §12 (C-M10-1)
    def create(self, session: CaptureSession) -> None: ...
    def update_progress(self, session_id: str, stats: CaptureStatistics) -> None: ...
    def finish(self, session: CaptureSession, finished_at_us: int) -> None: ...
    def fail(self, session: CaptureSession, finished_at_us: int, error_message: str) -> None: ...
    def sweep_orphans(self, finished_at_us: int) -> int: ...
```

Методы `upsert_flows`/`add_event`/`update_progress`/`finish`/`fail` вызываются
**только из writer-потока**. `create` использует короткий startup context,
который закрывается до запуска потоков; `sweep_orphans` завершает стартовое
обслуживание базы. Методы запросов открывают read-only соединение
(`file:...?mode=ro`) и потокобезопасны (M7.1 §4).

---

## 5. Ответственности компонентов

### 5.1 `CapturePipeline` (application/pipeline/session_pipeline.py)

Публичный API: `start(session: CaptureSession) -> SessionStartResult`
(сессия создаётся в БД на коротком соединении **до** запуска потоков —
Option A, AD-8, §13.7; при отказе persistence результат носит `ok=False`
с русским сообщением, потоки не стартуют),
`stop() -> None` (идемпотентен, не блокирует вызывающий поток),
`shutdown(timeout_s: float) -> ShutdownReport` (drain с таймаутом; статус —
`COMPLETED` только при подтверждённом писателем финальном COMMIT — AD-6,
§13.6), `current_snapshot() -> PipelineSnapshot`, `is_running() -> bool`.
`SessionStartResult` и `ShutdownReport` — DTO из
`application/pipeline/pipeline_errors.py` (§4.1, файл 12).

Конструктор принимает **только порты и DTO**: `PacketSourcePort`,
`PacketDecoderPort`, `SessionRepositoryPort`, `FlowRepositoryPort`,
`SecurityEventRepositoryPort`, `PipelineConfig`, `AnalysisLogger`.
Конкретные адаптеры приходят из bootstrap (composition root).

Внутреннее устройство:
- `Q1: queue.Queue[RawFrame | _CLOSE]` (maxsize = `CTA_QUEUE_MAXSIZE`),
  `Q2: queue.Queue[WriteCommand | _CLOSE]` (maxsize = `CTA_EVENT_QUEUE_MAXSIZE`);
- три `threading.Thread(daemon=True)` с именами `cta-reader-{id}`,
  `cta-worker-{id}`, `cta-writer-{id}`;
- `threading.Event` — флаг остановки; GUI-команда «Стоп» ставит его и **не ждёт
  ничего синхронно** (PROCESSING_PIPELINE §6.1, M7.1 §1.5);
- снимок публикуется через защищённый слот: публикация и чтение под
  `threading.Lock` (единственная блокировка конвейера — AD-2, §13.2);
  заменяется целиком готовый frozen-объект, «полуснимка» наблюдатель не видит.

### 5.2 Настройки (расширение `settings.py`) и закрытие Q3/Q4

| Переменная | Default | Обоснование |
|---|---|---|
| `CTA_QUEUE_MAXSIZE` | `50000` | PROCESSING_PIPELINE §3: «фиксируется контрактом; ориентир 50 000 кадров» — фиксируем здесь (закрытие R6) |
| `CTA_EVENT_QUEUE_MAXSIZE` | `10000` | Q2 bounded (CONTRACT §13.1); события на порядки реже кадров |
| `CTA_READ_BATCH_FRAMES` | `256` | Gate C-M10 (AD-3, §13.3): значение 1000 пересмотрено — доминирует стоимость декодирования кадра, а не операции очереди; границы 16–4096 |
| `CTA_READ_TIMEOUT_MS` | `100` | §3: читатель «останавливается на `timeout_s` и пробует снова»; ≤ 250 мс держит отклик stop |
| `CTA_SWEEP_INTERVAL_MS` | `1000` | M7.1 §2: ленивое закрытие + sweep каждые `sweep_interval_ms` по **пакетному** времени |
| `CTA_COMMIT_INTERVAL_MS` | `250` | **Q3 (подтвердить)**: M7.1 §4 — потеря при kill ≤ интервала коммита |
| `CTA_COMMIT_BATCH_ROWS` | `500` | **Q3 (подтвердить)**: верхняя граница хвоста |
| `CTA_RETENTION_DAYS` | `90` | **Q3 (подтвердить)**: дефолт M7.1 §4 |
| `CTA_RETENTION_SESSIONS` | `200` | **Q3 (подтвердить)** |
| `CTA_DB_MAX_MB` | `500` | **Q3 (подтвердить)**: порог «сначала retention, затем пауза записи» |
| `CTA_BUSY_TIMEOUT_MS` | `5000` | M7.1 §4: `busy_timeout` писателя |
| `CTA_SHUTDOWN_TIMEOUT_MS` | `5000` | §6.6: таймаут drain в `closeEvent` до форс-стопа |
| `CTA_DATA_DIR` | `data` (относительно cwd) | Каталог БД/lock; сетевой каталог отклоняется с русским сообщением (M7.1 §4 — WAL требует локальную ФС) |

Разбор — существующими толерантными помощниками; битое значение → default.
**Q4 (закрыто финальным review 2026-12-09, AD-5, §13.5):** `app.lock` в
`CTA_DATA_DIR` — **OS-level блокировка байта файла**, а не файл-маркер с PID:
Windows — `msvcrt.locking(fd, LK_NBLK, 1)`, Linux — `fcntl.flock(fd,
LOCK_EX | LOCK_NB)`; дескриптор держится открытым до конца процесса, ОС
снимает блокировку при **любом** завершении (штатном, крахе, kill). Файл
никогда не удаляется; чужой активный lock не удаляется никогда; проверка
живости PID не нужна. Сетевая ФС отклоняется тем же механизмом, что и для
WAL. Второй экземпляр получает русское сообщение и `EXIT_STARTUP_ERROR`.
Системные вызовы — только в `infrastructure/persistence/database.py`.

### 5.3 Reader-поток

1. `source.open()` уже выполнен до старта (ошибки формата — `PcapFormatError`
   **до** конвейера, частичный импорт запрещён — PROCESSING_PIPELINE §4).
2. Цикл: `read_batch(CTA_READ_BATCH_FRAMES, timeout_s)` → кадры в Q1.
   Короткая пачка — таймаут, не ошибка.
3. **Переполнение Q1 (поведение по типу источника, обязательная сверка)**:
   - *файл*: бесконечные повторные попытки `put(timeout=timeout_s)` — файл при
     живом downstream не теряет, только темп (§3.3); при терминальном отказе
     persistence — учёт остатка по AD-4 (§13.4); `frames_dropped_queue` не растёт;
   - *live*: попытка → ждать `timeout_s` → повторная попытка; снова `Full` →
     непринятые кадры этого батча в `frames_dropped_queue` («Full после
     повторной попытки», §3) и продолжение чтения.
4. `stop`-флаг: дочитать текущий `read_batch`, `source.close()`,
   положить `_CLOSE` в Q1. GUI `close()` из Qt-потока **не вызывает** (M7.1 §1.5).
5. Отказ live-источника (`CaptureError`): `SessionFailCommand` → `_CLOSE`,
   сессия `open → failed`, причина в `error_message`.
6. Файл: `eof` последнего непустого батча, затем пустые `eof=True`-батчи до
   явного стопа (M7.1 §1.4) — при импорте «до конца файла» читатель сам
   кладёт `_CLOSE` после последнего `eof=True`.
7. Темп (pacing) — свойство источника (`pace_factor` параметра импорта), не
   конвейера; `0.0` = максимум скорости (M7.1).

### 5.4 Worker-поток (единственный владелец состояния потоков)

Цикл: собрать батч из Q1 (блокирующий `get` + `get_nowait` до
`CTA_READ_BATCH_FRAMES`) до `_CLOSE`; для каждого кадра:

1. `decoder.decode(frame)`; `None` → `decode_errors += 1`, кадр пропущен (§4).
2. `FlowAggregatorState.apply(packet)` — внутри `apply_packet`;
   `FlowMismatchError` (дефект кода) ловится на уровне цикла:
   `logger.error`, пакет пропущен, сессия живёт (§4).
3. По пакетному времени: `sweep_flows` каждые `CTA_SWEEP_INTERVAL_MS`;
   закрытые потоки буферизуются и пачками ≥ `CTA_COMMIT_BATCH_ROWS` уходят в Q2
   как `FlowBatchCommand` (M7.1 §2: память держит открытые + недавно закрытые).
4. После батча: `record_batch` (кумулятив; `dropped_driver` из
   `source.statistics()`), обновление слота снимка, периодически —
   `SessionProgressCommand`.
5. Детекция: **этапа M10 нет в worker-цикле** — правил нет (таблица
   `DETECTION_RULE` пуста до seed M11), событийный канал Q2/писатель/схема
   готовы и покрыты тестами синтетическими событиями (ADR-6). M11 добавит
   стадию «пакет → события» перед Q2, не меняя контракт потоков.

Получив `_CLOSE` (порядок завершения worker — обязательная сверка):

1. доработать остатки батча (drain);
2. `finalize_flows` — финальный sweep всех открытых потоков относительно
   `max(captured_at_us)` (M7.1 кейс 10);
3. дослать в Q2 последние `FlowBatchCommand` и итоговый `SessionProgressCommand`
   — **до** `_CLOSE`;
4. положить `_CLOSE` в Q2 и завершиться.

Сохранение уже принятых пакетов: FIFO Q1 и drain-шаг 1 — **обязательство
протокола** (кадр, принятый в Q1 до `_CLOSE`, обрабатывается до финализации),
а не абсолютная гарантия: при отказе persistence или таймауте drain кадр может
не дойти до БД. Учёт ведётся по пяти состояниям кадра (AD-6, §13.6);
необработанные и незакоммиченные видны в `frames_not_decoded` /
`flows_not_persisted`, а не исчезают молча.

### 5.5 Writer-поток (единственный writer-коннект SQLite)

- `Q2.get()`; `FlowBatchCommand` → `upsert_flows`, `EventCommand` →
  `add_event` (событие + инцидент одним транзакционным ядром),
  `SessionProgressCommand` → `update_progress`; коммит по достижении
  `CTA_COMMIT_BATCH_ROWS` строк или `CTA_COMMIT_INTERVAL_MS` (M7.1 §4).
- `SessionFinishCommand` — **одна атомарная единица** (M7.1 §4): финальные
  потоки + события + состояние `closed` + `finished_at_us` + счётчики →
  `PRAGMA wal_checkpoint(TRUNCATE)` → `close()` в `finally`. Ошибка финального
  коммита — 3 повтора → `logger.error` → сессия `failed`.
- `SessionFailCommand` — состояние `failed` + `finished_at_us` + причина.
- `sqlite3.Error` в рабочем цикле: отказавшая команда изымается из Q2 в
  локальный буфер writer'а (buffer ownership — команда больше не «в очереди»,
  Q2 при этом не перечитывается), экспоненциальный повтор; после N=5 неудач —
  терминальная политика AD-4 (§13.4): флаг деградации в снимке (баннер GUI —
  M12), остаток Q2 и буфер считаются в `flows_not_persisted` /
  `events_not_written`, сессия → `failed`; молчаливого выброса нет (§4).
- Retention (M7.1 §4): после финализации сессии — удаление сессий старше
  `CTA_RETENTION_DAYS`/сверх `CTA_RETENTION_SESSIONS` (только
  `closed`/`failed`; `DETECTION_RULE` и `SETTING` не удаляются, PCAP-файлы не
  трогаются); размер = `page_count × page_size` **плюс** размер `-wal` файла
  (`os.path.getsize`, AD-8, §13.7) `> CTA_DB_MAX_MB` → сначала retention,
  затем пауза записи с подсчётом не записанного в `flows_not_persisted` /
  `events_not_written`.
- Методы запросов репозиториев (read-only коннекты) к retention/писателю не
  обращаются.

### 5.6 `Database` и миграции

- `open()`: создать каталог, проверить локальность ФС (сетевой каталог →
  `CaptureError` с русским сообщением — WAL), `app.lock` (Q4), PRAGMA на
  writer-коннекте: `journal_mode=WAL`, `foreign_keys=ON`,
  `synchronous=NORMAL`, `busy_timeout=CTA_BUSY_TIMEOUT_MS`,
  `check_same_thread=True` остаётся включённым (§7.3).
- `MIGRATIONS: tuple[Migration, ...]` — forward-only, разрывы номеров
  запрещены; каждая: `BEGIN IMMEDIATE` → DDL/DML → `PRAGMA user_version=n` →
  `COMMIT`. Ошибка — авто-откат и отказ старта с русским сообщением;
  `user_version` выше известного → read-only + флаг «база новее программы».
- Схема v1 (шесть таблиц CONTRACT §14): `CAPTURE_SESSION`, `FLOW`,
  `SECURITY_EVENT`, `SECURITY_INCIDENT`, `DETECTION_RULE`, `SETTING` +
  обязательные индексы M7.1 §4: `idx_event_suppression(suppression_key,
  detected_at_us DESC)`, `idx_flow_state(session_id, state)`,
  `idx_session_state(state)`. PCAP — файлы на диске, в БД путь + sha256.
- `sweep_orphans()` на старте приложения: `finished_at_us IS NULL` →
  `state='failed'`, причина «завершение не зафиксировано (аварийный
  останов)»; вызов — до старта потоков, отдельным коротким соединением.
- **Стартовая последовательность — Option A (ADR-4, AD-8, §13.7)**, жёсткий
  порядок **до** создания первого потока: миграции → `sweep_orphans()` →
  `create(session)` (возвращает `SessionStartResult`) — каждое на коротком
  соединении, закрытом до следующего шага. Writer-коннект создаётся **внутри**
  writer-потока при его старте. Параллельные writer-соединения исключены
  построением: короткое соединение закрывается до `Thread.start()`, а
  `Thread.start()` даёт happens-before — на момент жизни writer-коннекта
  коротких writer-соединений не существует. `check_same_thread=True` не
  отключается ни на одном коннекте.

### 5.7 Graceful shutdown (`shutdown(timeout_s)`, идемпотентно)

1. «Стоп» → stop-флаг (без ожидания) — §5.3.4.
2. Reader: конец текущего `read_batch` → `source.close()` → `_CLOSE` в Q1.
3. Worker: drain → finalize+sweep → финальные flow-пачки/события/прогресс →
   `_CLOSE` в Q2 — §5.4.
4. Writer: drain Q2 → финальный коммит (атомарная единица закрытия) →
   `wal_checkpoint(TRUNCATE)` → `close()` — §5.5.
5. Сессия `closing → closed`, `finished_at_us` заполнен, счётчики итоговые.
6. Повторный `stop()`/`shutdown()` — no-op (флаг + `join` уже мёртвых потоков).
7. Таймаут drain (`CTA_SHUTDOWN_TIMEOUT_MS`): потоки-демоны остаются,
   `logger.warning`; `ShutdownReport.status = INCOMPLETE_TIMEOUT` — это
   **не** успешный shutdown; незакоммиченный хвост учитывается счётчиками
   пяти состояний (`frames_not_decoded`, `flows_not_persisted`,
   `events_not_written`); закоммиченное живёт в WAL (со скидкой AD-8, §13.7).

`AppContainer.shutdown()` выполняется в потоке-владельце контейнера. Если
pipeline отсутствует, он закрывает `Database`, затем вызывает
`shutdown_logging()`. Если pipeline принадлежит контейнеру, сначала вызывает
его bounded `shutdown()` и проверяет `is_running()`. Только после завершения
всех pipeline threads закрывает Database и затем logging. Возвращаемый
Bootstrap `ContainerShutdownResult` сохраняет исходный `ShutdownReport` и
отличает полный cleanup от ошибки/неполного завершения; Application DTO не
меняются.

`build_container()` не создаёт pipeline. Вызов
`AppContainer.create_capture_pipeline(source, decoder, *, clock)` проверяет
существование портов, использует factory и `Settings.pipeline_config()`,
регистрирует один pipeline и не запускает его. Второй вызов и вызов после
начала shutdown отклоняются. Bootstrap lock сериализует создание/регистрацию с
началом shutdown и освобождается до ожидания pipeline; создание не открывает
соединений и не закрывает переданные source/decoder.

Если report равен `INCOMPLETE_TIMEOUT` либо любой pipeline thread остаётся
живым, Database и logging остаются открытыми, report не переинтерпретируется,
потоки не убиваются и deferred cleanup не запускается. `main.py` преобразует
неуспешный container shutdown в non-zero process exit, сохраняя уже
возвращённый ненулевой код GUI. При ошибке Database.close() logging не
закрывается. Успешный повторный shutdown возвращает сохранённый результат без
повторного освобождения ресурсов; повтор после timeout не вызывает повторный
pipeline shutdown.

После возврата `INCOMPLETE_TIMEOUT` позднее завершение Writer не инициирует
очистку Database/logging. Если процесс завершается раньше штатной очистки,
runtime/OS освобождает оставшиеся ресурсы; это не считается подтверждённым
application-level cleanup.

Полный протокол из 10 шагов с явными подтверждениями каждой стадии, случаем
«очередь полна во время shutdown» и четырьмя режимами останова — **AD-6
(§13.6)**; пункты 1–7 выше — его сжатое изложение.

### 5.8 Обязательные сверки постановки (контрольная таблица)

| Проверка | Значение/поведение M10 | Где |
|---|---|---|
| Размер очереди и `CTA_*` | Q1 = 50 000 (`CTA_QUEUE_MAXSIZE`), Q2 = 10 000; 13 новых настроек, толерантный разбор | §5.2 |
| Timeout и pacing | `read_batch(256, 0.1 с)`; короткая пачка = таймаут; pacing — `pace_factor` источника, вне конвейера | §5.3 |
| Остановка источника | stop-флаг → дочитать батч → `close()` → `_CLOSE`; GUI `close()` не трогает | §5.3.4 |
| Порядок завершения worker | drain → finalize_flows (sweep по `max(captured_at_us)`) → финальные пачки в Q2 → `_CLOSE` | §5.4 |
| Сохранение уже принятых пакетов | FIFO Q1 + drain — обязательство протокола; учёт по пяти состояниям кадра (AD-6, §13.6); при отказе persistence — `frames_not_decoded`/`flows_not_persisted` | §5.4 |
| Отсутствие потерь при штатном shutdown | Штатный shutdown подтверждается `ShutdownReport.status = COMPLETED` (финальный COMMIT подтверждён писателем — AD-6); тождество файла `frames_in_file == frames_received + frames_dropped_queue` (при штатном стопе `dropped_queue = 0`) — при отсутствии отказов persistence | §9, тесты 8.1 |
| Переполнение очереди | файл — вечный retry (только темп); live — retry после `timeout_s`, затем `frames_dropped_queue` | §5.3.3 |

---

## 6. Дизайн зависимостей

### 6.1 Новые внешние зависимости

**Нет.** `sqlite3`, `threading`, `queue`, `time` — stdlib. Scapy остаётся
только в `infrastructure/capture` (не расширяется). pyproject.toml не меняется.

### 6.2 Матрица зависимостей новых модулей

| Импортер | Импортирует | Запрещено |
|---|---|---|
| `application/pipeline/*` | `domain.*`, `application.ports`, `application.dto.network_dto`; stdlib: `threading`, `queue`, `time`, `dataclasses`, `enum`, `typing` | `PySide6`, `sqlite3`, `scapy`, `infrastructure.*`, `presentation.*` |
| `application/dto/network_dto.py` | `domain` (типы сущностей/enum), stdlib `dataclasses`, `typing` | всё остальное |
| `infrastructure/persistence/*` | `domain`, `application` (ports, dto); stdlib `sqlite3` (**только здесь**), `pathlib`, `os`, `logging`/порт логгера | `presentation`, `PySide6`, `scapy` |
| `bootstrap/container.py` | все слои (уже разрешено) | виджеты |
| `presentation` | **не меняется**; к конвейеру не обращается (M12) | `infrastructure.*` |

Домен не меняется вообще (новые сущности не нужны — проверено: `FlowKey`,
`NetworkFlow`, `ProtocolTotal`, `RuleConfig`, `SecurityEvent`,
`SecurityIncident`, `CaptureSession`, `CaptureStatistics` есть).

**Последствие для контракта (ADR-1, C-M10-2):** PLATFORM_ARCHITECTURE §3
размещает Processing Pipeline в слое application, а список разрешённого
stdlib application (CONTRACT §3.2) не содержит `threading`/`queue`/`time`.
Планируется поправка CONTRACT §3.2 (расширение списка stdlib application) —
вносится оркестратором/архитектором до шага 6 реализации, аудитора не обходят:
альтернатива `infrastructure/pipeline` отвергнута (оркестрация — сценарная
логика: порядок доменных сервисов, учёт, политика ошибок; к внешнему механизму
адаптироваться нечему, Scapy/sqlite3 там не появятся).

---

## 7. Порядок реализации (шаги; каждый — с зелёной базовой линией)

0. **Поправки контракта** (оркестратор): `SessionRepositoryPort` в §12,
   stdlib-список application в §3.2, фиксация `CTA_QUEUE_MAXSIZE = 50000`
   в §13; подтверждение Q3/Q4 заказчиком. *Выход: контракт обновлён.*
1. **DTO + порты**: `network_dto.py`, четыре протокола в `ports.py`.
   *Выход: mypy/ruff чисты, базовая линия зелёная (тестов пока нет — порты
   `runtime_checkable` покрываются тестами шага 3).*
2. **`database.py`**: PRAGMA, миграции v1 (шесть таблиц + индексы),
   read-only коннекты, `app.lock`, orphan-sweep, проверка локальности ФС.
   Тесты: пустая→latest, k→latest, битая миграция→откат+отказ старта,
   `user_version` новее→read-only, lock-конфликт, sweep сироты.
3. **Репозитории** (`session_`, `flow_`, `event_`, `rule_`): запись через
   writer-коннект, запросы через `mode=ro`; атомарность событие+инцидент.
   Тесты CRUD/атомарности на tmp_path.
4. **Настройки**: новые `CTA_*` + `.env.example`; аддитивные кейсы в
   `test_settings.py` (битое→default, границы).
5. **`queueing.py` + `aggregation.py`**: политики переполнения, sentinel,
   слот снимков; `FlowAggregatorState` поверх `flow_service`. Unit-тесты без
   потоков (детерминированные фейки очередей).
6. **`writer.py` + `session_pipeline.py`**: три потока, stop/shutdown, двойной учёт,
   снимки. Интеграционные тесты: backpressure, потери драйвера, graceful
   shutdown + идемпотентный stop, изоляция ошибки писателя, тождество потерь
   на фиктивном источнике.
7. **Bootstrap**: сборка БД/репозиториев/конвейера в `build_container`,
   `shutdown()`-цепочка; аддитивные кейсы `test_container.py` (GUI не
   запускается). *Поправка 7.0–7.0.2: конвейер создаётся не в
   `build_container`, а per-session методом
   `AppContainer.create_capture_pipeline` — фактический статус в §14.*
8. **Нагрузка и фиксация базовой линии**: генератор FIX-03 (100k кадров,
   ~0.5% битых, смешанные TCP/UDP/ICMP/DNS) → прогон end-to-end → сверка
   итогов; 5 прогонов (1 warmup) → медиана и разброс ≤ 15 % → **заморозка**
   чисел (throughput, peak tracemalloc, длительность) в отчёте этапа;
   GUI-offscreen тест «обработчики не обращаются к очередям».
9. **Финальная приёмка**: pytest+coverage, ruff, format, mypy, AST-аудитор,
   ручной запуск `run.py` (окно открывается — конвейер в простое не мешает),
   отчёт по §9, обновление документации этапа (README/ARCHITECTURE — по
   факту, без переписывания существующих разделов).

FIX-04 (1M кадров) — вне обязательной приёмки M10 (roadmap §3 требует 100k+);
прогон по решению заказчика вручную, только вывод в отчёт.

---

## 8. Стратегия тестирования

Новые файлы автономны (общих фикстур нет, `conftest.py` запрещён); новых
pytest-маркеров не вводим (`--strict-markers`, секции `markers` в pyproject
нет — менять pyproject нельзя).

### 8.1 Корректность
- `tests/integration/test_pipeline_flow.py`: фиктивный источник с известным
  набором кадров → потоки/байты/пакеты совпадают; файл-источник `PcapFileSource`
  на tmp-PCAP → тождество `frames_in_file == frames_received +
  frames_dropped_queue`; повторный прогон → идентичные результаты (время из
  `captured_at_us`, CONTRACT §13.7).
- `test_pipeline_shutdown.py`: старт → N кадров → stop → все N учтены, сессия
  `closed`, `_CLOSE` дошёл до writer, финальные потоки закрыты по
  `max(captured_at_us)`, повтор stop/shutdown идемпотентны; проверяются четыре
  инварианта учёта пяти состояний AD-6 (§13.6), в том числе тождество
  `frames_in_file == frames_read + frames_dropped_queue` после завершения
  reader.
- `test_persistence_repositories.py`: upsert/запрос потоков, событие+инцидент
  атомарно, `load_all`/`save` правил, `protocol_totals` из FLOW.

### 8.2 Негативные
- `test_pipeline_errors.py`: `FlowMismatchError` (кадр-диверсант) → пакет
  пропущен, `logger.error`, сессия жива; битые кадры → `decode_errors`;
  писатель-«взрыватель» (`sqlite3.Error`) → события остаются, экспоненциальный
  повтор, деградация после N; отказ live-источника → `open→failed`, очередь
  закрыта; `PcapFormatError` до конвейера (частичный импорт запрещён).
- Миграции: битая → откат + отказ старта (русское сообщение); `user_version`
  новее → read-only; сетевой каталог БД → отказ.

### 8.3 Граничные
- `test_pipeline_backpressure.py`: медленный consumer + быстрый источник →
  память ≤ maxsize, `frames_dropped_queue` растёт (live) / не растёт и темп
  падает (файл); пустые батчи `eof=True`; короткий батч = таймаут.
- Пустой PCAP (0 кадров) → сессия `closed`, нулевые счётчики; стоп до первого
  кадра; ретention: ровно на границе `CTA_RETENTION_DAYS`.
- `test_queueing.py` / `test_aggregation.py` (unit): Full-поведение, sentinel,
  слот снимка (нет «полуснимка»), sweep по пакетному времени, flush-пачки.

### 8.4 Контрактные
- Порты `runtime_checkable`: репозитории/источники проходят `isinstance`.
- GUI-offscreen: контроллер-тест подтверждает — ни один обработчик не вызывает
  `queue.get()`/`read_batch` (PROCESSING_PIPELINE §8); pipeline-тесты **не
  создают** `QApplication`.
- `test_container.py` (аддитивно): контейнер собирает persistence+pipeline,
  `shutdown()` освобождает соединения, `check_same_thread=True` не нарушается
  (writer-коннект живёт только в потоке писателя — проверка потоковой
  принадлежности).

### 8.5 Детерминизм и нагрузка
- `test_pipeline_load.py` (FIX-03, 100k кадров, 0.5% битых, `pace_factor=0.0`):
  итог (потоки/байты/пакеты/decode_errors) совпадает с ожидаемым; два прогона
  идентичны; медиана 5 прогонов (1 warmup) и peak `tracemalloc` **замораживаются**
  в отчёте этапа; регрессия будущих этапов ≤ медиана × 1.2, разброс ≤ 15 %
  (M7.1 §5.5).
- Покрытие ≥ 80 % (фактически держим уровень базовой линии ~98 %).

---

## 9. Критерии приёмки (M7.1 §5.5 + roadmap §3, дословно по смыслу)

1. **Тождество потерь FIX-03 (файл)**: `frames_in_file == frames_received +
   frames_dropped_queue`; для файла `frames_dropped_driver == 0` всегда.
2. **Graceful shutdown**: старт → N кадров → stop → все N учтены; сессия
   `closed` с `finished_at_us`; повторный stop идемпотентен; `shutdown()`
   возвращает `COMPLETED` только при подтверждённом писателем финальном
   COMMIT (AD-6, §13.6); закоммиченные пачки переживают kill (WAL-рекуперация
   — со скидкой AD-8, §13.7).
3. **Backpressure**: память ограничена maxsize очередей; live-переполнение
   честно считает `frames_dropped_queue`; файл не теряет при отсутствии
   отказов persistence — переполнение для файла замедляет только темп.
4. **Миграции**: пустая→latest, k→latest, битая→авто-откат и отказ старта;
   `user_version` новее → read-only.
5. **Orphan-sweep**: фиктивная незакрытая сессия после «аварийного останова»
   становится `failed` с русской причиной на следующем старте.
6. **Синтетический PCAP 100k+** проходит конвейер с известным итогом
   (числа потоков/байтов совпадают); детерминизм повторного прогона (CONTRACT
   §13.7).
7. **GUI offscreen**: очереди из GUI-потока не читаются; `QApplication` в
   pipeline-тестах не создаётся; `run.py` открывается, Laboratory работает.
8. **Идемпотентность и изоляция**: stop ×2 — no-op; ошибка писателя не роняет
   конвейер; `FlowMismatchError` не роняет сессию.
9. **Базовая линия зелёная**: ≥ 1069 passed + новые тесты; покрытие ≥ 80 %;
   ruff / format / mypy чисто; AST-аудитор 0 циклов / 0 нарушений; Algorithm
   Laboratory не тронута.

---

## 10. Совместимость Windows / Linux

- `sqlite3` stdlib, WAL — на обеих ОС; **требование локальной ФС** — общий
  каталог на сетевом диске отклоняется на старте с русским сообщением (M7.1 §4).
- `app.lock`: OS-level блокировка байта файла `data/app.lock` — Windows
  `msvcrt.locking(fd, LK_NBLK, 1)`, Linux `fcntl.flock(fd, LOCK_EX | LOCK_NB)`
  на дескрипторе от `os.open(..., O_RDWR | O_CREAT)`; дескриптор держится до
  конца процесса, ОС снимает блокировку при любом завершении (штатный выход,
  крах, kill). Файл не удаляется никогда; чужой активный lock не удаляется;
  PID-живость не проверяется (PID в файле — максимум диагностика). Неблокирующая
  попытка → при одновременном старте ровно один победитель, гонки нет. Сетевая
  ФС (SMB/NFS) отклоняется тем же стартовым механизмом, что и для WAL — её
  байтные блокировки ненадёжны. Импорты `msvcrt`/`fcntl`/`os` — только в
  `infrastructure/persistence/database.py`. Тесты T1–T3 (два процесса, крах
  владельца, штатный релиз) — на обеих ОС. Полный дизайн — **AD-5 (§13.5)**;
  прежняя схема `O_CREAT | O_EXCL` + PID заменена с обоснованием в AD-5.
- Пути — `pathlib`; `data/` относительный от cwd; обратные слеши только в
  командах запуска.
- Live-потока в M10 нет (источник в тестах — файл/фиктивный фейк) → Npcap/libpcap
  не требуются; live-приёмка — M14.

---

## 11. Риски и архитектурные решения

### 11.1 Риски и митигации

| # | Риск | Митигация |
|---|---|---|
| R1 | Гонки/флейки в потоковых тестах | Никаких `sleep`-синхронов: детерминированные фейк-источники, `join(timeout)`, event-флаги; батчи фиксированы |
| R2 | Блокирующий `put` читателя тормозит stop | Все `put` с `timeout=CTA_READ_TIMEOUT_MS` и проверкой stop-флага между попытками |
| R3 | Потеря хвоста при форс-стопе окна | Только не закоммиченный хвост; `ShutdownReport.status = INCOMPLETE_TIMEOUT` (не успех); считается `flows_not_persisted`/`events_not_written`; `logger.warning`; WAL хранит коммиченное (со скидкой AD-8, §13.7) |
| R4 | `SQLITE_BUSY` при конкурентных читателях GUI (M12) | `busy_timeout=5000`, читатели только `mode=ro`, writer один |
| R5 | Пик памяти на 100k кадров | bounded-очереди + flush-пачки + память только открытых/недавно закрытых потоков (M7.1 §2); peak замораживается tracemalloc |
| R6 | `--strict-markers` + pyproject неизменяем | Новых маркеров не заводим; slow-тесты отличаем по имени файла |
| R7 | `fail_under` срабатывает только с `--cov` | Приёмка всегда через команду с `--cov` (QWEN.md §7.3) |
| R8 | Тред-наследование `daemon=True` и зависание интерпретатора | Все потоки daemon + join с таймаутом в `shutdown()`; sentinel-протокол гарантирует штатное завершение |

### 11.2 ADR-кратко

- **ADR-1**: конвейер в `application/pipeline/` (схема PLATFORM_ARCHITECTURE
  §3); поправка stdlib-списка application (`threading`, `queue`, `time`).
- **ADR-2**: Q2 — очередь **команд записи** (`WriteCommand`), а не только
  событий: PROCESSING_PIPELINE §2 прямо помещает «пачки flow-метаданных» в Q2;
  это сохраняет инвариант CONTRACT §13.6 (один writer-поток).
- **ADR-3**: запись сессии — новый порт `SessionRepositoryPort` (поправка §12);
  слияние в `FlowRepositoryPort` отвергнуто (разные агрегаты).
- **ADR-4**: владение SQLite — **Option A** (выбрана финальным review
  2026-12-09 вместо неопределённой смешанной схемы): стартовое обслуживание
  (миграции → `sweep_orphans()` → `create(session)`) выполняется на коротких
  соединениях строго **до** создания первого потока, каждое соединение
  закрывается до следующего шага; writer-коннект создаётся внутри
  writer-потока. Гарантия отсутствия параллельных writer-соединений —
  построением: короткое соединение закрыто до `Thread.start()`, а
  `Thread.start()` даёт happens-before для writer-потока (§13.7).
  `check_same_thread=True` сохраняется.
- **ADR-5**: worker агрегирует инкрементно (`apply_packet`/`sweep_flows`/
  `finalize_flows`); `aggregate_flows` (батч-помощник) в конвейере не
  используется — пакетный поток не даёт «разового списка».
- **ADR-6**: детекция — шов M11: в M10 событийный канал (Q2, писатель, схема,
  репозиторий) полон и протестирован синтетическими событиями; стадия
  «пакет → события» добавляется в M11 без изменения контрактов потоков.
  Правила в `DETECTION_RULE` до seed M11 отсутствуют — нулевые события есть
  корректное поведение, а не заглушка.
- **ADR-7**: retention/размер — обязанность writer-потока (M7.1 §4); API
  настроек `SETTING` — M12/M13, таблица создаётся в v1.
- **ADR-8**: `PersistenceError` — исключение **application-слоя**
  (`application/pipeline/pipeline_errors.py`), а не доменное: домен
  (`domain/exceptions.py`, 13 классов) про persistence ничего не знает и не
  меняется; auditor матрицы зависимостей это разрешает (application вправе
  объявлять свои исключения на stdlib-базе). Так закрывается **C-M10-7** без
  правки `domain/exceptions.py` (§13.9).

### 11.3 Обнаруженные противоречия документации ↔ код (в этом плане НЕ исправляются)

| # | Противоречие | Предлагаемое разрешение (решение за заказчиком/оркестратором) |
|---|---|---|
| C-M10-1 | CONTRACT §12 обещает 6 портов, но `CAPTURE_SESSION` (таблица §14, атомарные единицы M7.1 §4) не имеет порта — writer не может писать сессию через порт | Добавить `SessionRepositoryPort` в §12 (правка контракта оркестратором, шаг 0) |
| C-M10-2 | CONTRACT §3.2 не разрешает application импортировать `threading`/`queue`/`time`, но PLATFORM_ARCHITECTURE §3 помещает конвейер в application | Расширить stdlib-список application в §3.2 (правка контракта) |
| C-M10-3 | PROCESSING_PIPELINE §3: размер очереди «фиксируется контрактом на M9», но CONTRACT §13.1 число не зафиксировал | Зафиксировать 50 000 в §13 (шаг 0); план фиксирует `CTA_QUEUE_MAXSIZE=50000` |
| C-M10-4 | Roadmap §3 включает `rule_repository.py` в M10, а DETECTION_ENGINE §2 относит наполнение `DETECTION_RULE` (seed) к M11 | M10: схема+порт+репозиторий (пустая таблица — корректное состояние); seed в M11. Код не меняется |
| C-M10-5 | Mermaid PROCESSING_PIPELINE §1 рисует Q2 как `Queue[SecurityEvent]`, а §2 того же документа — «и пачки flow-метаданных» | Q2 = `Queue[WriteCommand]` (ADR-2); документация фиксируется в CONTRACT при правках |
| C-M10-6 | PLATFORM_ARCHITECTURE §4 эскиз `FlowRepositoryPort.protocol_totals` возвращает `ProtocolTotal` (доменная сущность), тогда как остальные запросы — DTO-записи | Оставить как в эскизе: `ProtocolTotal` уже доменная frozen-сущность, второго типа не заводим |

Наследованные открытые записи (§2.3 CONTRACT: `__version__`, `docs/ARCHITECTURE.md`
отсутствует — входит в M5b-пакет документационного хвоста) этот план не трогает.

> Gate-запросом заказчика от 2026-12-09 строки C-M10-1…C-M10-6 закрыты
> решениями AD-1…AD-4 (§13). Финальный review 2026-12-09 пересмотрел AD-2
> (слот снимка под `threading.Lock`), AD-4 (терминальная политика писателя),
> AD-5 (OS-level блокировка вместо O_EXCL+PID), AD-6 (пяти-состояней учёт
> вместо абсолютных гарантий), AD-7 (усиленный дисклеймер `synchronous=NORMAL`)
> и добавил AD-8 (идемпотентность, размер DB+WAL, целостность); статус каждой
> строки — таблица §13.9. Расхождение **C-M10-7** (`PersistenceError`) закрыто
> ADR-8: исключение — application-слоя, домен не меняется. Финальный review
> добавил новое расхождение — **C-M10-8**: PROCESSING_PIPELINE §7.5 требует
> «атомарную замену ссылки» на снимок, что противоречит запрету опираться на
> атомарность ссылки CPython; закрывается контрактом слота под Lock в AD-2
> (§13.2); правка PROCESSING_PIPELINE §7.5 — при следующей ревизии того
> документа (оркестратором), код и тесты не затрагиваются.

---

## 12. Явно вне объёма M10

- Правила и движок детекции, seed `DETECTION_RULE`, use cases детекта — **M11**.
- Shell, контроллеры-адаптеры конвейера, use cases захвата/импорта/запросов,
  расширения `OperationHistory`/`ExportSubject` — **M12**.
- Разделы GUI (Live Monitor, Connections, Protocols, Threat Detection,
  Security Center, Analytics, Settings), экспорт результатов трафика — **M13**.
- `PlatformProbePort`, live-приёмка на хосте, Npcap/libpcap-диагностика,
  финальная кроссплатформенная приёмка — **M14**.
- Любые изменения Algorithm Laboratory, `pyproject.toml`, существующих тестов;
  Git — не используется (решение заказчика).

---

## 13. Architecture Decisions (gate C-M10, запрос заказчика от 2026-12-09)

Раздел закрывает вопросы архитектурного gate до начала реализации M10.
Раздел **не меняет код и тесты**: фиксирует решения; правки контракта — шаг 0.
Маппинг gate-вопросов и статус строк — таблица §13.9.

### 13.1 AD-1 — `SessionRepositoryPort`: полный контракт (C-M10-1)

Сигнатуры — эскиз §4.4 (без изменений); здесь — семантика каждого метода.
Входные типы — **доменные сущности** (`CaptureSession`, `CaptureStatistics`),
не отдельные write-DTO: единственный писатель — writer-поток, он владеет
агрегатом; отдельный DTO дублировал бы поля без снижения связности
(read-DTO `FlowRecord`/`EventRecord` остаются — там потребитель не знает
домена).

Общее правило транзакций: **методы записи не открывают своих транзакций** —
они исполняются в текущей транзакции writer-соединения, коммитом управляет
writer (пороги §5.2); `create` и `sweep_orphans` исполняются на коротких
соединениях строго до старта потоков (Option A, ADR-4, §13.7) и коммитят
сами. `sqlite3.Error` наружу не выпускается никогда; контрактное исключение —
`PersistenceError`, объявлена в `application/pipeline/pipeline_errors.py`
(**application-слой**, ADR-8; так закрыт **C-M10-7** — `domain/exceptions.py`
не меняется, домен про persistence ничего не знает).

| Метод | Предусловие | Результат | Гарантии | Повторный вызов |
|---|---|---|---|---|
| `create(session)` | `session.state is OPEN`, `finished_at_us is None` | `None` | одна транзакция на коротком коннекте **до запуска потоков** (Option A, §13.7): `INSERT` строки `CAPTURE_SESSION` (счётчики нули) + `COMMIT`; соединение закрыто до `Thread.start()` | тот же `id` → no-op (проверка существования до вставки, `IntegrityError` наружу не выходит) |
| `update_progress(session_id, stats)` | строка в `open` | `None` | `UPDATE` только колонок статистики абсолютными значениями с защитой `MAX(старое, новое)` (счётчики кумулятивные — монотонность гарантирована SQL, а не вызывающим); без коммита (общая транзакция writer) | идемпотентен (абсолютные значения + `MAX`) |
| `finish(session, finished_at_us)` | `session.state is CLOSED`, `session.finished_at_us == finished_at_us` (доменный инвариант «терминальное ⟺ заполнено») | `None` | `UPDATE ... SET state='closed', finished_at_us=?, statistics WHERE state NOT IN ('closed','failed')` + **COMMIT всей накопленной транзакции** — финальные потоки/события/прогресс/сессия уходят одним коммитом (атомарная единица закрытия M7.1 §4); ошибка — 3 повтора → `logger.error` → `fail` | 0 строк (уже терминальная) → no-op; терминальное состояние не перезаписывается никогда |
| `fail(session, finished_at_us, error_message)` | `session.state is FAILED`, согласованный `finished_at_us` | `None` | как `finish`, но `state='failed'` + `error_message`; тоже завершает транзакцию коммитом | no-op на терминальной строке |
| `sweep_orphans(finished_at_us)` | вызов до старта потоков | число обновлённых строк (`int`) | отдельное короткое соединение, своя транзакция: `UPDATE ... SET state='failed', finished_at_us=?, ошибка='завершение не зафиксировано (аварийный останов)' WHERE finished_at_us IS NULL AND state NOT IN ('closed','failed')` + `COMMIT` | идемпотентен: второй вызов возвращает `0` |

Атомарность закрытия: все данные, закоммиченные до `SessionFinishCommand`,
живут в WAL независимо; единственный «хвост» — строки текущей транзакции
писателя. Крах между коммитами оставляет `finished_at_us IS NULL` →
`sweep_orphans` при следующем старте приводит сессию к `failed`. Это закрытый
цикл M7.1 §4, а не дыра: гарантия SQLite — атомарность одного коммита;
сведение «данных» и «терминального состояния» к одному коммиту — обязанность
приложения, и она выполнена (общая транзакция writer).

**Почему `sweep_orphans` — метод репозитория, а не отдельный сервис:**
(1) он изменяет `CAPTURE_SESSION`, а владельцем SQL этой таблицы назначен
`SessionRepository` — отдельный сервис дублировал бы маппинг или лез бы в
чужие SQL; (2) порт — контракт «кто вообще имеет право писать сессию»; метод
вне порта сломал бы полноту CONTRACT §12: аудит «все пути записи
перечислены» стал бы невозможен; (3) отличие только в контексте вызова
(короткое соединение, до потоков) — это вопрос «когда и каким коннектом»,
а не «кто владелец». То же обоснование уже применено к `finish`/`fail`.

### 13.2 AD-2 — Минимальный stdlib для `application/pipeline` (C-M10-2)

Разрешить поправкой CONTRACT §3.2 **ровно три модуля** — `queue`,
`threading`, `time` — и ровно **пять** символов в их пределах:

| Символ | Зачем в Application |
|---|---|
| `queue.Queue` | Q1/Q2: bounded, FIFO, внутренне заблокированная, `put/get` с `timeout` — базис backpressure (§5.3.3) и drain (AD-6) |
| `threading.Thread` | три потока конвейера (reader/worker/writer) |
| `threading.Event` | stop-флаг и подтверждения стадий shutdown (`reader_done`, `worker_drained`) |
| `threading.Lock` | защищённый слот снимков (§13.2.1 ниже) — единственная блокировка конвейера |
| `time.monotonic` | измерение `CTA_COMMIT_INTERVAL_MS`, `CTA_SWEEP_INTERVAL_MS`, дедлайнов shutdown |

**13.2.1. Контракт публикации снимка (пересмотр финального обзора).**
Корректность **не** опирается на предполагаемую атомарность присваивания
ссылки в CPython/GIL: это свойство реализации, а не язык, и планировщик
может меняться. Вместо него — явный контракт защищённого слота в
`application/pipeline/queueing.py`:

1. Публикация: `publish_snapshot(new: PipelineSnapshot)` — под
   `threading.Lock` слот заменяется **целиком готовым** frozen-объектом;
   мутации внутри слота нет.
2. Чтение: `current_snapshot() -> PipelineSnapshot` — под тем же `Lock`;
   наблюдатель (GUI через контроллер) всегда получает либо старый, либо
   новый целиком собранный снимок — «полуснимка» не существует по
   построению.
3. `Lock` в слоте — **единственная** блокировка конвейера; живёт только в
   `queueing.py`; разделения состояния под замком нет (под замком — одна
   операция присваивания/чтения ссылки), поэтому contention пренебрежим и
   лишних синхронизационных примитивов не появляется.

Отвергнутые альтернативы: публикация снимка через Q1/Q2 — связывает опрос
GUI с трафиком данных и требует фильтрации sentinel'а в читателе снимков;
seqlock/двойная буферизация — избыточны при частоте публикаций ≤
`CTA_COMMIT_INTERVAL_MS` и микросекундной критической секции.
`threading.RLock`, семафоры, `Condition` — отвергнуты: нет вложенного
захвата и нет ожидания условия поверх слота. `time.time`/wall-clock — запрещён в логике конвейера (скачки NTP);
доменное время — пакетное (`captured_at_us`), системное приходит только как
аргументы (`finished_at_us`). `concurrent.futures`, `asyncio`,
`multiprocessing` — отвергнуты: фиксированная топология из трёх потоков,
пул не нужен; asyncio конфликтует с Qt-циклом.

Разделение механизмов по слоям: **Application** — семантика оркестрации
(очереди, sentinel-протокол, порядок drain, политика ошибок);
**Infrastructure** — механизмы ОС/движка (`sqlite3`, `os`, `msvcrt`/`fcntl` для
app.lock, `pathlib`); **Domain** — ноль: ни `threading`, ни `queue`, ни
системного времени; время и «счётчики» приходят параметрами. Аудитор
(`check_arch.py`) уже блокирует эти модули в домене (`DENIED_IN_DOMAIN`) —
домен остаётся независимым по построению, а не по договорённости.

### 13.3 AD-3 — Параметры очередей и батчей; оценка памяти (C-M10-3)

| Параметр | Дефолт | min–max | Обоснование |
|---|---|---|---|
| `CTA_QUEUE_MAXSIZE` (Q1) | `50000` | 1000–200000 | ориентир PROCESSING_PIPELINE §3; при типичном Ethernet держит ~82 МБ (см. ниже) и секунды работы writer при полном отставании |
| `CTA_EVENT_QUEUE_MAXSIZE` (Q2) | `10000` | 100–100000 | события/пачки на порядки реже кадров; 10 000 команд — запас на несколько финальных пачек + событий |
| `CTA_READ_BATCH_FRAMES` | `256` | 16–4096 | **уточнение gate: 1000 → 256.** Доминирует стоимость декодирования кадра (scapy, сотни мкс), а не операция очереди (~мкс): 256 кадров ≈ 25–100 мс работы worker'а; уменьшение батча снижает хвост отклика stop (читатель дочитывает текущий батч) и пик памяти, экономя лишь ~мкс/с на операциях очереди |
| `CTA_COMMIT_BATCH_ROWS` (writer batch) | `500` | 50–5000 | подтверждён gate-ом 500; верх границы хвоста при kill |
| `CTA_COMMIT_INTERVAL_MS` | `250` | 50–5000 | потеря при аварийном останове ≤ интервала (M7.1 §4) |
| `CTA_READ_TIMEOUT_MS` | `100` | 10–250 | отклик stop; ≤ 250 мс — PROCESSING_PIPELINE §3 |

Все — через `CTA_*` (§5.2), толерантный разбор, битое → default.

**Оценка памяти (оценка, а не гарантия потребления).** Модель: `RawFrame` ≈
`len(payload)` + ~200 Б (frozen-датакласс, int-поля, слоты очереди — ссылки).

| Сценарий | Расчёт | Итог |
|---|---|---|
| Обычный Ethernet (кадр ~1514 Б), Q1 полна | 50 000 × (1514 + 200) | ≈ 82 МБ |
| Крупные кадры (jumbo ~9000 Б), Q1 полна | 50 000 × 9200 | ≈ 440–460 МБ → рекомендация: на jumbo-источниках снижать `CTA_QUEUE_MAXSIZE` до 10 000 (≈ 92 МБ); осознанный trade-off, настройка доступна |
| Медленный writer: Q2 полна (10 000 команд) | худший случай — только `FlowBatchCommand` по 500 потоков × ~600 Б ≈ 0,3 МБ/команда | ≈ 150 МБ верхняя оценка; в реальности события и прогресс редки и много легче |
| Максимальное заполнение обеих очередей (типичные кадры) | Q1 82 МБ + Q2 ≤ 150 МБ + worker (открытые + недавно закрытые потоки — ограничены M7.1 §2) | ≈ 250–300 МБ |

Фактический пик замеряется `tracemalloc` в тестах FIX-03/FIX-04 и
замораживается базовой линией (M7.1) — цифры выше служат только выбору
дефолтов и границ.

### 13.4 AD-4 — Контракт `WriteCommand` (C-M10-5)

Набор полный, пять команд + служебный sentinel `_CLOSE` (не DTO, приватен
конвейеру). Все — `@dataclass(frozen=True, slots=True)`, payload'ы —
кортежи/сущности (правило §7.5: через границы потоков только immutable):

| Команда | Payload | Обработка writer'ом | Идемпотентность при повторе |
|---|---|---|---|
| `FlowBatchCommand` | `flows: tuple[NetworkFlow, ...]` | `upsert_flows` | `INSERT ... ON CONFLICT(id) DO UPDATE` абсолютными значениями — повтор безопасен |
| `EventCommand` | `event: SecurityEvent` | `add_event` (событие + инцидент одним ядром) | `id` уникален: `ON CONFLICT DO NOTHING` — повтор = no-op |
| `SessionProgressCommand` | `stats: CaptureStatistics` | `update_progress` | идемпотентна (абсолют + `MAX`, AD-1) |
| `SessionFinishCommand` | `session, finished_at_us` | `finish` — завершает транзакцию единым коммитом | терминал не перезаписывается (WHERE-guard) |
| `SessionFailCommand` | `session, finished_at_us, error_message` | `fail` — то же | то же |

**Порядок и FIFO-гарантия.** Q2 — одна очередь, один производитель (worker),
один потребитель (writer) → полное упорядочение = порядок постановки worker'ом.
Инварианты порядка: `SessionProgressCommand` — после затронутых данных;
финальные flow-пачки и итоговый прогресс — **до** `SessionFinishCommand`;
`SessionFinishCommand`/`SessionFailCommand` — последняя команда перед `_CLOSE`
(§5.4). Обгона нет: writer берёт строго по одному элементу.

**Обработка ошибок.** `sqlite3.Error`: транзакция откатывается, команда
**остаётся** на стороне writer'а (не теряется: команда **изымается из Q2** в
локальный буфер writer'а — «буфер ownership» — и повторяется из него, Q2 при
этом не читается), экспоненциальный backoff, после N=5 — терминальная
политика (ниже); молчаливого выброса нет (§5.5). Идемпотентность
каждой команды (колонка выше) — то, что делает повтор после отката
безопасным; без неё экспоненциальный повтор был бы невозможен.

**Терминальная политика (после исчерпания повторов, пересмотр финального
обзора).** Постоянный бесконечный повтор запрещён — он навсегда вешает
writer и замороживает конвейер. После N=5 неудач подряд:

1. Writer помечает сессию `failed`: пытается поставить `SessionFailCommand`
   в собственную транзакцию (если соединение ещё работоспособно — ошибка
   была временной на уровне батча). Если само соединение мертво и команда
   гарантированно не исполнится — writer выходит деградированно, а сессию
   доведёт до `failed` orphan-sweep при следующем старте (M7.1); потерей
   строки сессии это не считается, состояние будет достижено.
2. Остаток Q2 и локальный буфер **не** выбрасываются молча: каждую
   незаписанную команду учитываем в `flows_not_persisted` (flow-пачки,
   прогресс) и `events_not_written` (события+инциденты) — счётчиках
   пяти-состояней AD-6 (§13.6).
3. Writer перед выходом исполняет self-drain Q2: `get_nowait` до `Empty`,
   каждую изъятую команду списывает в `flows_not_persisted` /
   `events_not_written` (наряду с остатком локального буфера). Q2 пуста →
   worker больше не блокируется на `put` и переходит в режим «счёт без
   записи»: кадры продолжают декодироваться (`frames_decoded` растёт,
   потоки в памяти агрегируются до финала), в Q2 не ставится **ничего**, а
   всё, что не будет записано, списывается в те же счётчики. Читатель
   возобновляет чтение: Q1 дренируется worker'ом, для файла это означает
   лишь замедление темпа, для live-источника — рост
   `frames_dropped_queue` при переполнении Q1 (§5.3.3).
4. Снимок выставляет флаг деградации persistence — GUI видит «запись
   остановлена» через штатный опрос снимка, отдельного канала нет.
5. Запрещено сообщать «успех persistence»: `ShutdownReport.status` при
   терминальном отказе — `FAILED` (или `INCOMPLETE_TIMEOUT`, если дедлайн
   пришёл раньше), никогда не `COMPLETED` (§13.6).
6. Диск-спул (буферизация команд в файл для поздней replay) отвергнут:
   превращает приложение в очередь доставки с собственным протоколом
   воспроизведения, дублирует WAL SQLite и не требуется ТЗ; учебный объём
   данных это подтверждает.

**Batch commit.** Коммит по `CTA_COMMIT_BATCH_ROWS` строк **или**
`CTA_COMMIT_INTERVAL_MS` (`time.monotonic`); `finish`/`fail` принудительно
коммитят всё накопленное одним коммитом (атомарная единица закрытия, AD-1).

**Владение соединением.** Writer — единственный владелец writer-коннекта:
создаётся в writer-потоке (или передаётся один раз до старта и не покидает
поток), `check_same_thread=True` не отключается; репозитории-запросы —
отдельные `mode=ro` соединения. Никакой другой поток SQLite-соединение
писателя не видит (ADR-4).

### 13.5 AD-5 — `app.lock`: единственный экземпляр (C-M10-6)

**Пересмотр финального обзора.** Прежняя схема «`O_CREAT|O_EXCL` + PID +
платформенная проверка живости процесса» признана **недостаточной** и
заменена (решение зафиксировано здесь, а не удалено молча): `O_EXCL`
создаёт только файл-метку, а не блокировку — после kill/power loss метка
остаётся «висячей», и единственный способ её осмыслить — гадание по PID
(переиспользование PID, гонка «проверил-удалил-создал между двумя
одновременными запусками, чей токен победит). Требуемое свойство —
блокировка уровня ОС, автоматически снимаемая при **любом** завершении
процесса, — даёт только байтовая/мандатная блокировка открытого
дескриптора.

Файл `CTA_DATA_DIR/app.lock`. Содержимое (только диагностика, решения по
нему не принимаются): `pid`, время старта процесса ISO.

1. **Захват (истинная блокировка ОС)**: `os.open(path, O_RDWR | O_CREAT,
   0o666)` — файл создаётся при отсутствии и **никогда не удаляется**;
   затем немедленная **неблокирующая** блокировка первого байта:
   - Windows: `msvcrt.locking(fd, msvcrt.LK_NBLK, 1)`;
   - Linux: `fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)`.
   Неблокирующий вызов даёт ровно одного победителя при гонке двух
   одновременных запусков: проигравший получает исключение сразу, без
   ожидания и без второй попытки. Платформенные ветки раздельные
   (`sys.platform == "win32"`), общей абстракции нет — семантика разная и
   абстракция скрывала бы различия.
2. **Владение**: дескриптор держится открытым **весь жизненный цикл
   процесса** (поле контейнера); закрытие `fd` — единственное штатное
   освобождение. При kill, крахе, зависании с убитым процессом, потере
   питания ОС закрывает дескрипторы и снимает блокировку **сама** —
   «висячих» блокировок не существует по построению, PID-живость
   не проверяется **никогда** (PID в файле — максимум диагностика для
   журнала).
3. **Конфликт**: проигравший не трогает файл (не читает для решения, не
   перезаписывает, не удаляет): русское сообщение «другой экземпляр уже
   запущен» + `EXIT_STARTUP_ERROR`. **Чужой активный lock не удаляется
   никогда** — файл вообще никем не удаляется.
4. **Сетевые файловые системы**: байтовые блокировки на SMB/NFS ненадёжны
   (кэширование lock-менеджера, расхождения реализаций). Отказ от
   автодетекта; защита тем же механизмом, что и WAL (M7.1): сетевой
   `CTA_DATA_DIR` отклоняется на старте с русским сообщением — пользователь
   объявляет расположение сам. Ограничение документируется в README/
   `.env.example`.
5. Все импорты `msvcrt`/`fcntl`/`os.open` — **только**
   `infrastructure/persistence/database.py` (AD-2, матрица §3);
   application и presentation о lock не знают.

**Тестовые сценарии (оба ОС, §10):** T1 — два одновременных запуска: ровно
один победитель, второй получает отказ (проверяется реальным вторым
процессом, не потоком); T2 — владелец убит (`taskkill /F` / `SIGKILL`):
следующий запуск захватывает блокировку без удаления файла и без каких-либо
проверок PID; T3 — штатное освобождение: закрытие `fd` → следующий запуск
побеждает.

Отказ от альтернатив: `O_EXCL` + PID-живость — см. абзац выше (заменена);
именованные мьютексы/семафоры Windows (`CreateMutex`) — нет POSIX-ветки в
stdlib, нужен ctypes-слой шире, чем `msvcrt`/`fcntl`; блокировка самой БД —
связывает single-instance с доступностью хранилища (БД может быть
временно занята читателями) и смешивает две разные инварианты.

### 13.6 AD-6 — Graceful shutdown: пяти-состояний учёт и строгий протокол

**Пересмотр финального обзора.** Формулировка «кадры никогда не теряются»
из плана **удалена** и запрещена: при отказе persistence (AD-4), таймауте
останова и аварийном завершении кадры физически не записываются. План
гарантирует вместо этого **полноту учёта**: каждый кадр находится ровно в
одном из состояний ниже, переход возможен только в «учтённую потерю»,
ни один кадр не исчезает молча. Пункты 1–7 §5.7 — сжатое изложение; здесь —
модель состояний, протокол с подтверждениями и итоговый отчёт.

**Пять состояний кадра/результата:**

| # | Состояние | Когда наступает | Учёт |
|---|---|---|---|
| S1 | прочитан | reader успешно положил кадр в Q1 (`put` вернулся) | `frames_read` (снимок) |
| S2 | в очереди Q1 | кадр занимает Q1 | глубина `q1.qsize()` в снимке |
| S3 | декодирован | worker обработал кадр (агрегировал в потоки) | `frames_decoded` (снимок) |
| S4 | в команде Q2 | результат включён в команду, поставленную в Q2 | глубина `q2.qsize()` в снимке |
| S5 | закоммичен | транзакция с рядом прошла COMMIT | rows в БД |

Состояния «потери» (каждая — учтённый терминал, не молчание):
`frames_dropped_queue` (put в Q1 не удался из-за полноты — доменное поле
`CaptureStatistics`), `frames_not_decoded` (остаток Q1 на момент отказа
downstream/таймаута), `flows_not_persisted` (flow-данные в командах Q2 и
буфере writer'а, не дошедшие до COMMIT), `events_not_written` (то же для
событий+инцидентов). Три последних — поля `PipelineSnapshot` (§4.3), **не**
доменного `CaptureStatistics`.

**Инварианты (проверяются тестами §8):**

1. `frames_in_file == frames_read + frames_dropped_queue` — после завершения
   reader'а (во время работы добавляется текущий батч reader'а: кадры
   принятого, но ещё не поставленного батча — в S1 ещё не числятся);
2. `frames_read == frames_decoded + frames_not_decoded + q1_depth + текущий батч worker'а`;
3. `frames_not_decoded == 0` ⟺ worker завершил drain Q1 (шаг 5) без отказа
   downstream;
4. `flows_not_persisted + events_not_written == 0` ⟺ writer принял `_CLOSE`
   и финальный COMMIT прошёл без отказа (статус `COMPLETED`).

**Протокол останова (шаги 1–10 + эскалация).** Подтверждение стадии =
`threading.Event` (`reader_done`, `worker_drained`) и/или `join` потока,
проверяемое `shutdown(timeout_s)`.

1. **Прекращение чтения**: stop-флаг (`Event.set()`); GUI не ждёт. Reader
     замечает флаг не позднее `CTA_READ_TIMEOUT_MS`.
2. **Reader дочитывает и отдаёт весь принятый батч**: дочитать текущий
     `read_batch` (≤ 256 кадров), `source.close()`, положить **весь**
     принятый батч в Q1, затем `_CLOSE` в Q1, `reader_done.set()`.
3. **Постановка при полной Q1 — с проверкой downstream, без вечного
     блокирования**: каждый `put` в цикле с `timeout` и на каждой итерации
     проверкой флага «downstream жив» (writer не в терминальном отказе
     AD-4). Живой downstream гарантированно освобождает Q1 (worker по
     stop-флагу **не** останавливается — только sentinel), поэтому батч и
     `_CLOSE` проходят. Терминальный downstream → остаток батча
     списывается в `frames_not_decoded`, reader завершается (без sentinel —
     worker снимет это по тому же флагу downstream, а не вечным `get`).
4. **Sentinel — только после предшествующего производителя**: worker
     получает `_CLOSE` исключительно из Q1 по FIFO — все кадры, поставленные
     до sentinel, уже обработаны; остановки worker по таймеру/флагу нет.
5. **Drain Q1 worker'ом**: доработка остатка батча → `finalize_flows`
     (финальный sweep открытых потоков относительно `max(captured_at_us)`,
     M7.1 кейс 10) → `worker_drained.set()` после постановки последних
     команд.
6. **Последние команды в Q2 — с тем же правилом**: финальные
     `FlowBatchCommand` + итоговый `SessionProgressCommand` +
     `SessionFinishCommand`/`SessionFailCommand` до `_CLOSE`; при полной Q2
     — `put(timeout)` с проверкой «writer жив» (writer по флагу не
     останавливается, штатно Q2 дренируется). Отказ downstream → эти
     команды списываются в `flows_not_persisted`/`events_not_written`
     (терминальная политика AD-4, §13.4), worker завершается, не вися
     вечно. Таймаут наружного `shutdown()` команды не «отменяет» — он
     эскалирует к шагу 10′.
7. **Drain Q2 writer'ом**: все команды до терминальной и `_CLOSE`;
     подтверждение — Q2 пуста и терминальная команда исполнена.
8. **Подтверждение финального COMMIT**: `finish`/`fail` — один COMMIT всей
     накопленной транзакции (AD-1); ошибка — 3 повтора → `logger.error` →
     попытка `fail`; подтверждение — COMMIT без исключения. **Без
     подтверждённого финального COMMIT shutdown не является успешным**
     (§13.7).
9. **WAL checkpoint**: `PRAGMA wal_checkpoint(TRUNCATE)`; ошибка не фатальна
     → `logger.warning` (WAL восстановится при следующем открытии).
10. **Закрытие соединения**: `close()` в `finally`; writer-поток завершён;
     `shutdown()` выполняет `join` с бюджетом `CTA_SHUTDOWN_TIMEOUT_MS`;
     подтверждение — `is_running() is False`.
10′. **Эскалация по таймауту**: потоки-демоны остаются, `logger.warning`;
     статус отчёта — `INCOMPLETE_TIMEOUT`; незакоммиченный хвост и остаток
     очередей списываются в счётчики состояния (`frames_not_decoded`,
     `flows_not_persisted`, `events_not_written`); закоммиченное живёт в
     WAL (со скидкой AD-7, §13.8); тождество п. 1 инвариантов выполняется и
     при эскалации — `frames_read` считает только успешно поставленное.

**Итог — `ShutdownReport` (DTO, `application/pipeline/pipeline_errors.py`,
§4.1 файл 12):** поле `status` — enum `ShutdownStatus`:

| Статус | Условие |
|---|---|
| `COMPLETED` | все стадии 1–10 успешны, финальный COMMIT подтверждён writer'ом; сессия `closed` |
| `CANCELLED` | останов по отмене пользователем; отчёт штатный, но сессия терминально `failed` с причиной «сессия отменена пользователем» (доменный `SessionState` состояния «cancelled» не содержит) |
| `INCOMPLETE_TIMEOUT` | шаг 10′: дедлайн `CTA_SHUTDOWN_TIMEOUT_MS` истёк раньше подтверждения; успехом **не считается** |
| `FAILED` | терминальный отказ persistence (AD-4) либо ошибка финального COMMIT после 3 повторов; сессия `failed` |

Состояние сессии `closed` — только при `COMPLETED`; при остальных статусах
сессия терминальная `failed` (или станет ею через orphan-sweep, если процесс
умрёт до записи терминала).

**Четыре режима останова (разделены явно):**

| Режим | Протокол | Итог сессии | Статус отчёта |
|---|---|---|---|
| Штатный shutdown | шаги 1–10 | `closed`, `finished_at_us`, итоговые счётчики | `COMPLETED` |
| Отмена пользователем | те же шаги, терминальная команда — `SessionFailCommand` | `failed`, «сессия отменена пользователем» | `CANCELLED` |
| Аварийное завершение процесса | протокол неприменим; следующий старт: WAL-откат + `sweep_orphans` | `failed`, «завершение не зафиксировано (аварийный останов)»; потеря ≤ `CTA_COMMIT_INTERVAL_MS` (со скидкой AD-7) | отчёта нет (процесс мёртв) |
| Ошибка Writer | transient: буфер ownership + экспоненциальный повтор; после N=5 — терминальная политика AD-4 (§13.4): сессия `failed`, Q2 дренируется в счётчики, worker и reader размораживаются | `failed` (напрямую или через sweep) | `FAILED` |

При окончательной недоступности writer потерь «молча» нет: всё не
записанное и не обработанное считается (`frames_not_decoded`,
`flows_not_persisted`, `events_not_written`, `frames_dropped_queue`) и
видно в снимке.

### 13.7 AD-8 — Владение соединениями SQLite, UNKNOWN-исход коммита, лимиты (пересмотр финального обзора)

**Владение соединениями — Option A (выбран из двух).** Конфликт был
реальный: §5.6 обещал «одно writer-соединение — единственный писатель», а
AD-1 требовал `create`/`sweep_orphans` — записи до конвейера. Выбран
**Option A: стартовое обслуживание строго до потоков** (а не Option B —
«все записи через writer-очередь»):

- порядок жёсткий: миграции → `sweep_orphans()` → `create(session)` —
  каждый шаг на коротком соединении, закрытом **до** следующего шага и до
  любого `Thread.start()`;
- writer-соединение создаётся **внутри** writer-потока как единственное
  писательское соединение на всё время работы конвейера;
- параллельных writer-соединений не существует по построению: короткие
  соединения стартового обслуживания закрыты до запуска потоков, а
  `Thread.start()` даёт отношение happens-before — всё, что сделал
  bootstrap до старта, видно writer-потоку, и наоборот: ни один поток не
  открывает писательское соединение раньше writer'а;
- `check_same_thread=True` не отключается нигде; читатели — только
  `mode=ro`.

Option B отвергнут: `create` должен вернуть результат **до** старта
потоков (отказ БД = отказ запуска, `SessionStartResult.ok == False`, §5.1),
а `sweep_orphans` обязан отработать **до** появления новых сирот — оба
требуют записи до writer'а; затыкать это гонкой «поставить команду в
ещё не запущенный writer» нельзя.

**UNKNOWN-исход финального COMMIT.** Ошибка из `commit()` не означает, что
данные не записаны: COMMIT мог зафиксироваться и упасть уже на возврате
(обрыв на границе). Протокол: повтор команды **без чтения состояния «как
записалось»** — безопасно, потому что все команды идемпотентны и имеют
стабильные идентификаторы (§13.4): `upsert_flows` по `id` потока,
`add_event` `ON CONFLICT DO NOTHING` по `id` события, прогресс — абсолютные
значения с `MAX`-guard (AD-1), `finish`/`fail` — WHERE-guard по
незавершённому состоянию (повтор не перезапишет терминал). После 3 повторов
ошибка подтверждается: сессия `failed`, `ShutdownReport.status = FAILED`
(§13.6) — «успех» не сообщается никогда, но и ложный «провал» при
фактически записанных данных безвреден именно благодаря идемпотентности.

**Учёт размера БД (лимит `CTA_DB_MAX_MB`).** Размер =
`PRAGMA page_count × PRAGMA page_size` **плюс** `os.path.getsize(path + "-wal")`
(`os.path` — infrastructure, §3): при WAL основной файл отстаёт, и лимит
только по нему занижает реальность в разы. `-shm` в учёт не входит
(служебный, малый, удаляется при закрытии).

**Поведение при лимите.** Сначала retention (`CTA_RETENTION_DAYS` /
`CTA_RETENTION_SESSIONS` — удаление старых сессий и их строк); если после
retention всё равно выше лимита — **пауза записи** (writer не принимает
новые батчи) с подсчётом в `flows_not_persisted`/`events_not_written` и
флагом деградации в снимке; молчаливое удаление данных сверх retention и
«автоматическое расширение лимита» запрещены.

**`PRAGMA integrity_check` неуспешен** (сбой открытия либо явная проверка):
отказ старта с русским сообщением о повреждении базы + `EXIT_STARTUP_ERROR`;
автоудаление/автовосстановление базы запрещено (пользователь решает сам);
предложение создать новую базу — только через явное действие пользователя
вне приложения (удаление файлов), приложении это не делать.

**WAL на сетевой ФС** — отказ старта (M7.1 §4, тот же механизм, что и для
app.lock, AD-5 §13.5).

**Дисклеймер (обязателен к цитированию в README, шаг 0):** при
`synchronous=NORMAL` + WAL гарантирована долговечность **закоммиченного
относительно краха процесса**; при отказе ОС/питания последний
закоммиченный (и не только незавершённый) транзакционный хвост **может быть
потерян**, потому как WAL не синхронизируется на каждый коммит. План **не
обещает** «данные не теряются при отказе питания»; обещается только: что
закоммичено и уцелело — читается целостно (SQLite-рекуперация), а что не
уцелело — ограничено сверху `CTA_COMMIT_INTERVAL_MS` и не «восстанавливается»
выдуманными значениями.

### 13.8 AD-7 — SQLite: реальные гарантии против обязанностей приложения

**Что гарантирует SQLite** (при корректном использовании):
- атомарность и долговечность **закоммиченного относительно краха
  процесса**: при крахе процесса — ничего закоммиченное не потеряно. При
  отказе ОС/питания с `synchronous=NORMAL` в WAL может быть потерян
  последний закоммиченный хвост (WAL не fsync-ится на каждый коммит) —
  это принятие M7.1 (§4: потеря ≤ интервала коммита), а не гарантия
  «ничего не потеряется»; полная формулировка-дисклеймер — AD-8 (§13.7);
  `FULL` строже, но медленнее — не требуется по ТЗ;
- автоматическую WAL-рекуперацию при следующем открытии (откат незакоммиченного);
- FK-целостность — **на соединении** (`foreign_keys=ON` каждый коннект, включая
  read-only);
- разрешение конкурентных блокировок между соединениями — `busy_timeout`
  (writer + читатели `mode=ro`);
- «один писатель в момент времени» на уровне файла.

**Что обязанность приложения** (SQLite этого не делает):
- порядок миграций (forward-only по `user_version`, `BEGIN IMMEDIATE`, разрывы
  запрещены — §5.6) и отказ старта при базе новее программы;
- состав атомарных единиц (событие+инцидент, закрытие сессии) — SQLite
  атомарен лишь в границах выданной ему транзакции;
- retention (`CTA_RETENTION_DAYS`/`CTA_RETENTION_SESSIONS`), лимит размера
  (`CTA_DB_MAX_MB` → retention → пауза записи), сохранность `DETECTION_RULE`
  и `SETTING`, неразрушение PCAP;
- orphan-sweep (приложение знает смысл `finished_at_us IS NULL` — БД нет);
- детект повреждения: сбой открытия → `PRAGMA integrity_check` → русское
  сообщение и отказ старта (автоудаление базы запрещено);
- локальность ФС (WAL поверх сетевой ФС — неопределённое поведение → отказ
  на старте, M7.1 §4) и один экземпляр процесса (`app.lock`, AD-5: SQLite не
  различает два процесса одного приложения корректно для нашего сценария
  writer-потока).

### 13.9 Статус расхождений после gate и финального обзора

| # | Тема | Статус |
|---|---|---|
| C-M10-1 | `SessionRepositoryPort` | **Закрыто** — AD-1 (§13.1); правка CONTRACT §12 — шаг 0 |
| C-M10-2 | stdlib application | **Закрыто** — AD-2 (§13.2): ровно `queue`/`threading`/`time`, ровно **пять** символов (`Queue`, `Thread`, `Event`, `Lock`, `monotonic`); правка §3.2 — шаг 0 |
| C-M10-3 | размеры очередей/батчей | **Закрыто** — AD-3 (§13.3); в т.ч. сверка gate-значений: reader batch 1000 → **256** (правки §5.2/§5.8 внесены), writer batch 500 подтверждён |
| C-M10-4 | seed `DETECTION_RULE` M10 vs M11 | **Без изменений** — принятый разрез: схема+порт+репозиторий в M10 (пустая таблица корректна), seed в M11 (ADR-6) |
| C-M10-5 | контракт `WriteCommand` | **Закрыто** — AD-4 (§13.4), включая терминальную политику после N=5 (финальный обзор) |
| C-M10-6 | `app.lock` | **Закрыто** — AD-5 (§13.5) в пересмотренном виде: блокировка ОС над дескриптором (`msvcrt.locking`/`fcntl.flock`), а не `O_EXCL`+PID; §10 переписан |
| C-M10-7 | В домене нет исключения слоя персистентности: 13 классов `domain/exceptions.py` не покрывают ошибку БД, а `sqlite3.Error` не покидает репозитории | **Закрыто (финальный обзор)** — ADR-8: `PersistenceError` объявлена в application-слое (`application/pipeline/pipeline_errors.py`), `domain/exceptions.py` не меняется; правки CONTRACT не требует (исключения application-слоя контракту не противоречат) |
| C-M10-8 | PROCESSING_PIPELINE §7.5 («атомарная замена ссылки» как правило публикации снимка) против AD-2 финального обзора (корректность не может опираться на атомарность присваивания ссылки — свойство реализации CPython) | **Закрыто в плане** — §13.2.1: защищённый слот под `threading.Lock`; правка документа PROCESSING_PIPELINE — за оркестратором при следующей ревизии (файл вне зоны этой правки) |

### 13.10 AD-9 — Persistence contexts и владение соединениями (M10 Step 6)

`PersistenceFactoryPort` открывает два независимых scope. `startup_repository()`
создаёт временное соединение для `SessionRepositoryPort.create(session)`;
успешный выход фиксирует запись, а выход с исключением откатывает операцию.
Scope закрывает соединение до возврата в `CapturePipeline`, и только затем
разрешён запуск потоков. Этот репозиторий после выхода из scope не используется.

`writer_repositories()` создаёт новое соединение и четыре репозитория на нём.
Сам context вызывается из тела потока `SQLiteWriter`; следовательно соединение
создаётся, используется, коммитится/откатывается и закрывается в одном потоке,
при включённом `check_same_thread=True`. `WriterRepositoriesPort` также
предоставляет `commit()`, `rollback()`, WAL checkpoint, retention и проверку
лимита размера с учётом WAL; он не раскрывает соединение application-слою.
Фабрика — единственный владелец ресурсов context.

Последовательность: открыть/обслужить `Database` (миграции и orphan sweep) →
startup context: создать сессию, commit, close → запустить writer → worker →
reader. Shutdown: reader прекращает приём и ставит Q1 sentinel → worker
дренирует Q1, ставит терминальные команды и Q2 sentinel → writer дренирует Q2,
подтверждает финальный commit, checkpoint и выходит из context (close).
`COMPLETED` допустим только после подтверждённого terminal commit и завершения
writer thread; таймаут и ошибка остаются неуспешными статусами.

До каждой пачки writer проверяет лимит размера; если он превышен, удаляет
сначала только terminal-сессии по `CTA_RETENTION_DAYS` и
`CTA_RETENTION_SESSIONS`. Если БД вместе с WAL остаётся выше лимита, команды
этой и последующих пачек учитываются как незаписанные, writer продолжает
дренировать Q2, а worker/reader завершают обработку без вечной блокировки.

#### M10 Step 6 implementation clarification — Q2 accounting ownership

Q2 is the sole source of truth for persistence accounting. Its immutable
aggregate ledger is guarded by `queue.Queue`'s existing mutex; it stores only
counts and delivery identifiers, never duplicate `WriteCommand` objects.
One delivery registers one offer before the first bounded `put` attempt. Full
retries reuse that offer; acceptance atomically moves offered → queued and
closing a failed delivery moves offered → not-written.

Writer takes data only through `CommandQueue.take_into(batch)`. Under the Q2
mutex this appends the exact queue-head object to Writer's actual batch and
moves queued → pending before releasing the mutex. The pending list stores
objects only; its counts are derived from that list when a batch transitions.
Writer moves pending → committing before repository operations. A confirmed
COMMIT moves committing → committed. A pre-COMMIT failure with confirmed
rollback returns committing → pending for retry. COMMIT or rollback with an
uncertain result moves to outcome-unknown and is never reported as definitely
not-written. Retry exhaustion after confirmed rollback moves pending →
not-written. An in-progress committing batch remains visible in the
not-persisted metrics until COMMIT succeeds; outcome-unknown is reported in
timeout detail and is excluded from those metrics.

The ledger and `SnapshotSlot` are read sequentially, never while holding both
mutexes. `SnapshotSlot` remains the Worker snapshot slot and its sole Lock;
`current_snapshot()` overlays committed and outstanding persistence counters
from a separate immutable Q2 ledger snapshot. No SQL, retry wait, or shutdown
wait occurs under the Q2 mutex. Standard `Queue` methods retain their normal
size, FIFO, unfinished-task, sentinel, Full, Empty, `task_done()` and `join()`
semantics; production Writer extraction exclusively uses `take_into()`.
После финальной команды retention применяется также по сроку хранения.

Это уточнение разрешает ранее выявленное несоответствие Option A/§5.1 без
изменения DTO, существующих repository Protocol signatures или схемы SQLite.

---

## 15. M11.4 final-validation handoff (2026-12-17)

Этот документ остаётся планом M10; отдельный `M11_IMPLEMENTATION_PLAN.md` в
репозитории отсутствует. Для трассируемости финальной проверки M11.4 здесь
зафиксирован только handoff, без изменения M10 scope или semantics.

- Выбранный M11.4 regression subset: **507 passed**.
- `ruff check .`: PASS.
- `ruff format --check .`: PASS, 182 файла.
- `mypy --strict`: PASS, 101 исходный модуль.
- AST audit: 101 модуль, 238 внутренних связей, 0 циклов, 0 нарушений.
- AD-2 audit: 0 запрещённых импортов в pipeline.
- SQLite migration audit: новая база и существующая v1-база докатываются до
  v2; `SECURITY_INCIDENT.max_severity` присутствует после миграции.
- Полный pytest не запускался по отдельному ограничению gate.
- Worker-owned Engine, Q2, Writer persistence, repeat outcomes, rollback,
  backpressure и shutdown проверены целевыми тестами.
- Полная автоматическая composition-root передача Engine в `CapturePipeline`
  не доказана: текущий Worker поддерживает явную Engine injection, а
  `CapturePipeline`/Bootstrap её пока не собирают. Это оставлено как явное
  ограничение, а не отмечено как пройденный сценарий.

---

## 14. Фактический статус M10 Step 7 (финальная синхронизация документации, 2026-12-17)

Раздел фиксирует реализованное поведение Шага 7 по принятым архитектурным
решениям [M10_7_0_ARCHITECTURE_DECISIONS.md](M10_7_0_ARCHITECTURE_DECISIONS.md),
[M10_7_0_1_DEFERRED_CLEANUP_DECISION.md](M10_7_0_1_DEFERRED_CLEANUP_DECISION.md) и
[M10_7_0_2_FINAL_LIFECYCLE_DECISION.md](M10_7_0_2_FINAL_LIFECYCLE_DECISION.md).
Формулировки §7 (шаги 7–9), написанные до принятия 7.0–7.0.2, действуют с
поправкой этого раздела (см. также указатель в §7, шаг 7).

### 14.1 Шаг 7.1 — Database & Persistence Composition (реализовано)

- `AppContainer` владеет открытой `Database` и `SqlitePersistenceFactory`
  (поля `database` и `persistence_factory` frozen-контейнера).
- В `build_container()` `Database.open()` (миграции, orphan-sweep, process
  lock) выполняется **до** создания `SqlitePersistenceFactory(database)`.
- При любой ошибке последующей композиции (`except BaseException`) выполняется
  cleanup: закрытие уже открытой `Database` и `shutdown_logging()`; каждая
  ошибка cleanup присоединяется к исходной через `add_note`, исходная ошибка
  пробрасывается.
- `build_container()` **не** создаёт `CapturePipeline`: конвейер создаётся
  только per-session (п. 14.2) — решение 7.0 (вариант A), подтверждённое 7.0.2
  (§8, п. 7.2: «никаких фиктивных объектов и новых use cases»).

### 14.2 Шаг 7.2 — Per-session Pipeline Composition (реализовано)

- `AppContainer.create_capture_pipeline(source, decoder, *, clock)` создаёт
  `CapturePipeline` **без запуска потоков**; запуск остаётся отдельным
  существующим `CapturePipeline.start()`.
- Конвейер получает принадлежащие контейнеру зависимости:
  `persistence=self.persistence_factory`,
  `config=self.settings.pipeline_config()`, `logger=self.logger`;
  новых адаптеров метод не создаёт.
- На `AppContainer` допускается **один** зарегистрированный конвейер: повторная
  регистрация при уже зарегистрированном — `RuntimeError`.
- Создание конвейера и `shutdown()` сериализованы общим lifecycle lock
  (`_ContainerLifecycle.lock`); создание после начала shutdown (флаг
  `shutdown_started` или кэшированный результат) — `RuntimeError`.
- Проверки аргументов (`runtime_checkable`-порты `PacketSourcePort` /
  `PacketDecoderPort`, вызываемость `clock`) выполняются до регистрации;
  единственное присваивание `lifecycle.pipeline` происходит под тем же lock.

### 14.3 Шаг 7.3 — Shutdown Lifecycle (реализовано)

- Порядок `AppContainer.shutdown()`: **Pipeline → Database → Logging**.
- `Database` закрывается только после завершения всех потоков конвейера: при
  `pipeline.is_running()` или статусе `INCOMPLETE_TIMEOUT` Database и logging
  остаются открытыми (`resources_closed=False`) — bounded timeout есть граница
  application cleanup согласно решению 7.0.2 (§4, сценарий B; §10, п. 1–2).
- Writer закрывает свою SQLite connection сам в writer-потоке (выход из
  repository context, §13.10 и CONTRACT §17); Bootstrap соединение Writer
  напрямую не закрывает.
- При `INCOMPLETE_TIMEOUT` результат вызова кэшируется: повторный `shutdown()`
  возвращает тот же результат и **не** превращает timeout в success
  (решение 7.0.2, §8 п. 7.3 и §10 п. 6).
- `main.py` возвращает ненулевой код завершения при неуспешном shutdown:
  `EXIT_SHUTDOWN_ERROR = 2` (`run_exit_code or EXIT_SHUTDOWN_ERROR`).
- Deferred cleanup сознательно отсутствует (финальное решение 7.0.2 вместо
  варианта 7.0.1): позднее завершение Writer не инициирует закрытие
  Database/logging; это документированное ограничение архитектуры.

**Shutdown semantics незапущенного конвейера (намеренное поведение).** Если
зарегистрированный `CapturePipeline` не был запущен, его `shutdown()` возвращает
`ShutdownReport` со статусом `FAILED` (detail «Конвейер не был запущен»).
Потоков конвейера нет, поэтому Database и logging могут быть успешно закрыты
(`resources_closed=True`), но `ContainerShutdownResult.successful` остаётся
`False` (FAILED не входит в допустимые `{COMPLETED, CANCELLED}`), и `main.py`
возвращает `EXIT_SHUTDOWN_ERROR`. Поведение намеренное: зарегистрированная, но
не завершённая сессия не считается успешным завершением. Реализация и
существующие тесты этим разделом не меняются.
