# M13 Architecture Contract

Статус: проектный контракт и baseline-аудит перед реализацией M13. Документ не
авторизует реализацию и не изменяет контракты M10, M11.3, M11.4 или M12.

## 1. Назначение и границы

M13 превращает M12 Application Shell в рабочий desktop-интерфейс анализа
сетевого трафика, detection и moderation. Источником данных остаются реальные
capture/persistence/query boundaries. Placeholder, фиктивные строки и
неподтверждённые значения запрещены.

В M13 входят:

- полноценные Presentation views для Live Monitor, PCAP Analyzer, Connections,
  Protocols, Threat Detection, Security Center, Analytics и Settings & Platform
  Diagnostics;
- общие компоненты фильтрации, pagination, таблиц, состояний загрузки и
  bounded refresh;
- необходимые additive DTO, query ports, use cases, controllers и SQL query
  adapters;
- DI и page factories через существующий Bootstrap/Shell;
- экспорт сетевых и security projections через существующий exporter boundary,
  если конкретный сценарий будет включён в согласованный шаг.

В M13 не входят изменение алгоритмов детектирования, новые detection rules,
изменение packet/flow aggregation, новый Writer, новый SQLite connection для
записи, изменение схемы SQLite, переработка M10/M11.3/M11.4 или изменение
Algorithm Laboratory.

## 2. Фактический baseline аудита

Аудит выполнен чтением исходников и актуальных документов M12, а не по
наличию имён файлов.

### 2.1 Уже существует и переиспользуется

| Область | Фактическая реализация |
|---|---|
| Shell | `presentation/shell/section_registry.py`, `shell_window.py`, `app.py`; стабильные десять section IDs, `QStackedWidget`, page factories и eager page lifecycle. |
| Sections | `00 overview`, `01 live-monitor`, `02 pcap-analyzer`, `03 connections`, `04 protocols`, `05 threat-detection`, `06 security-center`, `07 analytics`, `08 algorithm-laboratory`, `09 settings`; кроме Algorithm Laboratory сетевые страницы пока truthful placeholders. |
| Controllers | `NetworkController` выполняет query sessions/flows/protocol totals/dashboard/interfaces; `SecurityController` выполняет query events/incidents/rules и acknowledge/close. Результаты — immutable Presentation projections/outcomes. |
| Query use cases | Восемь M12 query use cases, включая SQL-backed `DashboardSnapshot`, а также capture use cases `start_capture`, `stop_capture`, `import_pcap`. |
| Query persistence | `infrastructure/persistence/query_repositories.py` открывает отдельные read-only scopes с `mode=ro`; SQL aggregates dashboard выполняются в Infrastructure; writer repository не используется для чтения. |
| Capture | M9 содержит `PcapFileSource`, PCAP/PCAPNG reader, Scapy decoder и Windows/Linux live adapters. PCAP import существует на Application boundary, но полноценного PCAP Analyzer view нет. |
| Pipeline | M10 `CapturePipeline` владеет Reader, Worker, Writer, Q1/Q2 и immutable `PipelineSnapshot`; shutdown идёт reader → worker → writer. |
| Aggregation | M11.3 `FlowAggregatorState.apply()` возвращает immutable `AggregationFacts`; факты не передаются через внутренние списки/deque. |
| Detection | M11.4 Engine, bounded packet-time windows, registry, пять evaluators, suppression и composite persistence commands подключены к Worker. |
| Persistence | SQLite v2, один SQLiteWriter owner и существующие retry/accounting/outcome-unknown semantics. `DashboardSnapshot.pipeline` намеренно не является расширением PipelineSnapshot. |
| DI | `bootstrap/container.py` собирает query use cases, controllers, capture factories, moderation gateway, Shell registry и optional Detection Engine/window factories. `AppContainer.shutdown()` сначала завершает pipeline, затем закрывает Database и logging. |

### 2.2 Чего фактически нет

- production views для восьми сетевых разделов;
- потокового Presentation projection для текущего pipeline snapshot;
- общего M13 coordinator для coalescing refresh и защиты от устаревших ответов;
- offset/keyset pagination в текущих `FlowQuery`, `EventQuery`, `SessionQuery` и
  `IncidentQuery` (сейчас есть только `limit`);
- SQL time-series/analytics query contracts;
- отдельного `PlatformProbePort` и typed diagnostics projection;
- отдельного Application command contract для редактирования detection rule
  settings через bounded writer boundary;
- M13 view/controller для progress и lifecycle состояния PCAP import.

Следовательно, эти возможности являются scope будущих шагов, а не уже
принятыми возможностями M12.

## 3. Неприкосновенные контракты

### 3.1 Dependency direction

Сохраняется направление:

```text
Presentation → Application → Domain
Infrastructure → Application ports → Domain
Bootstrap → Domain/Application/Infrastructure/Presentation
```

Presentation не импортирует `infrastructure`, `sqlite3`, Scapy или Settings и
не получает SQLite connection. Application не импортирует PySide6, Scapy или
конкретные Infrastructure adapters. Domain остаётся без I/O, потоков, GUI и
часов реального мира.

### 3.2 Pipeline и persistence

- существует ровно один Writer owner;
- Q1 и Q2 остаются bounded, FIFO, с прежними backpressure, retry, accounting и
  `outcome_unknown` semantics;
- Detection Engine и mutable aggregation/detection state принадлежат одному
  Worker/session;
- GUI не читает очереди, не вызывает `queue.get`, не ждёт COMMIT и не выполняет
  запись в SQLite;
- `ACCEPTED` moderation означает только admission в Q2;
- moderation доступна только при active CapturePipeline и Writer; после shutdown
  исторические данные read-only;
- shutdown остаётся bounded и не объявляет успешным неподтверждённый drain;
- query scope создаёт собственное read-only connection и закрывает его до
  возврата управления вызывающему коду.

### 3.3 DTO и time semantics

Текущие immutable `SessionRecord`, `FlowRecord`, `EventRecord`,
`IncidentRecord`, `DashboardSnapshot` и `PipelineSnapshot` переиспользуются.
Domain entities в QWidget не передаются. Packet/detection time остаётся
`int` epoch microseconds. Wall-clock refresh timer используется только для
Presentation scheduling.

`PipelineSnapshot` в M13 не расширяется. Live Monitor получает его через новый
Application read boundary/projection, а throughput вычисляется только как
разность двух последовательно принятых immutable snapshots. Никакой
пересборки открытых Flow или повторного detection в GUI нет.

## 4. Целевая M13-модель Presentation

### 4.1 Общие компоненты

Каждая network page строится из следующих общих механизмов:

- immutable `PageState`: `loading`, `ready`, `empty`, `error`, `stale`;
- typed request generation, чтобы результат старого запроса не перезаписывал
  более новый фильтр или session selection;
- bounded refresh coordinator с coalescing: одновременно выполняется не более
  одного запроса одного ресурса;
- Qt model для immutable projection rows;
- общий filter toolbar, page control, table model, metric card и truthful
  empty/error state;
- best-effort cancellation или игнорирование устаревшего результата без
  блокировки GUI.

Первый запрос page может быть выполнен через bounded Qt query executor,
собранный Bootstrap. Это Presentation/query execution facility, не часть
`CapturePipeline`, не pipeline thread, не Writer и не использует Q1/Q2.
Начальная и обязательная конфигурация — **ровно 2 worker threads** и pending
queue ёмкостью **8 queued tasks**. Ёмкость 8 является единым начальным
контрактом; тесты проверяют её saturation/memory/latency behavior, но не
подменяют результат benchmark произвольным увеличением очереди.

Executor выполняет coalescing по ключу resource/page. Для каждого resource
допускаются максимум одна active task и одна coalesced pending request. Новый
queued request того же resource заменяет pending request этого resource. Для
нового resource при заполненных 8 местах submission без ожидания возвращает
typed `SATURATED`; при закрытом admission, отменённом executor или недопустимом
запросе возвращается typed `REJECTED`. Последний valid snapshot сохраняется,
page получает stale/busy state, а новый request не теряется молча.

Cancellation не предполагает принудительное безопасное прерывание произвольного
SQL. Queued task можно отменить до запуска; running task получает cancellation
marker, завершает текущий query в своём scope, закрывает scope и отдаёт
результат, который generation check может отбросить как stale.

Каждый worker выполняет query task в собственном read-only SQLite scope:
connection создаётся и закрывается внутри одной task и никогда не передаётся
между потоками, GUI thread, controllers или callers. Scope обязан закрываться
при success, exception, cancellation и shutdown.

`NetworkController` и `SecurityController` остаются единственными адаптерами
между views и M12 use cases. Если объём методов становится чрезмерным,
допустимо добавить `CaptureController`, `AnalyticsController` и
`DiagnosticsController`, но запрещено дублировать уже имеющиеся query use cases
в новых controllers.

### 4.2 Pagination и фильтры

Рекомендуемый additive contract: общий immutable `PageRequest(offset, limit)`
с `offset >= 0`, `limit >= 1`, а существующие query DTO получают совместимый
`offset=0` по умолчанию. Старые вызовы остаются семантически прежними.

Начальная реализация — SQL `LIMIT/OFFSET`. Каждый paged query обязан иметь
явный стабильный `ORDER BY` по основному времени/смысловому полю и уникальному
ID tie-breaker, например `ORDER BY detected_at_us DESC, id ASC`; порядок не
может зависеть от SQLite row order.

Для больших flows/events обязателен benchmark на реалистичном fixture dataset
с несколькими объёмами строк и несколькими значениями OFFSET. Для каждого
сценария фиксируются p50, p95, p99 latency, peak memory, page stability и
деградация latency/memory при увеличении OFFSET. Результаты benchmark не
предопределяются этим документом.

`LIMIT/OFFSET` сохраняется, пока измеренные значения не нарушают утверждённый
performance budget. Переход на additive keyset cursor требуется, если на
целевом объёме OFFSET даёт budget violation, либо измеренная деградация при
росте OFFSET делает целевой сценарий неприемлемым. Дополнительно должны быть
определены уникальный cursor, backward-compatible fallback и tests без
duplicate/skip при стабильном порядке. Переход не выполняется автоматически:
нужны отдельные contract decision и Gate с повторным benchmark.

Фильтры передаются как typed DTO и выполняются в Application/Infrastructure.
GUI не загружает полный набор строк ради локальной фильтрации.

### 4.3 Refresh и throughput

Refresh policy задаётся для каждого page и coalesces быстрые ticks. Начальные
целевые интервалы: Live Monitor 250–1000 ms в зависимости от нагрузки,
остальные pages — on-demand и не чаще 1 раза в секунду при автоматическом
refresh. Эти значения являются измеряемыми M13 defaults, а не изменением
pipeline timing.

Производительность означает:

- GUI thread только применяет готовую bounded projection к model;
- один запрос возвращает не более page limit rows;
- aggregates/time-series считаются SQL или Application query boundary;
- refresh не создаёт неограниченную очередь задач;
- stale result отбрасывается по generation;
- no-data отображается явно, без synthetic rows.

## 5. Контракты разделов

### 5.1 Overview (`00`)

Назначение — быстрый dashboard: total/active sessions, flows, events,
incidents, protocol totals, recent events и health текущего pipeline.

Источник — существующий `QueryDashboardUseCase`/`DashboardSnapshot` плюс
отдельный live snapshot boundary для активной сессии. Детализация маршрутизирует
в соответствующий раздел. Loading/empty/error — общие page states.

Dashboard не получает mutable Pipeline object и не расширяет `PipelineSnapshot`.

### 5.2 Live Monitor (`01`)

Сценарии: выбрать live interface, проверить capabilities, start/stop capture,
наблюдать frames received/decoded/dropped, open/closed flows, events, Q1/Q2
depth, writer health и throughput.

Источники: `QueryInterfacesUseCase`, existing capture use cases, immutable
pipeline snapshot/status port и session query. Throughput — delta bytes/frames
между snapshots с защитой от отрицательных или reset values. Вью не трогает
Q1/Q2 и не вызывает blocking shutdown из GUI thread; stop вызывает bounded
Application use case и показывает typed outcome.

Нужен новый immutable `LiveMonitorSnapshot` или эквивалентная Application
projection с обязательными полями:

- `session_id` — из active `CaptureSession`/`PipelineSnapshot.session_id`;
- `captured_at_us` — из injected application clock или snapshot publication
  boundary, а не из GUI wall-clock formatting;
- immutable counters — из `PipelineSnapshot.statistics` и pipeline counters;
- pipeline status/health — из `session_state`, `writer_degraded`, `last_error`,
  queue depths и active pipeline lifecycle;
- stale indicator — из возраста последнего принятого immutable snapshot и
  refresh policy; он не изменяет исходные counters.

Для каждого поля обязателен explicit source mapping в DTO/use-case contract.
`LiveMonitorSnapshot` не передаёт pipeline, Worker, queues, Writer или mutable
domain state в Presentation и **не расширяет `PipelineSnapshot`**.

### 5.3 PCAP Analyzer (`02`)

Сценарии: выбрать PCAP/PCAPNG, запустить импорт без live source, показать
preparation/running/completed/failed/stopped, progress/unknown progress,
результат по session и открыть flows/protocols/events.

Переиспользуются `ImportPcapUseCase`, `StopCaptureUseCase`, existing PCAP reader,
decoder и same CapturePipeline factory. Progress не фальсифицируется: если
источник не предоставляет размер/прогресс, UI показывает indeterminate/unknown,
а не процент из предположения. Read results появляются через query scope после
подтверждённой persistence.

Рекомендуется отдельный `CaptureController`, чтобы не превращать
`NetworkController` в lifecycle god object.

### 5.4 Connections (`03`)

Сценарии: выбрать session, искать/фильтровать по endpoint/protocol/state,
сортировать, листать страницы и открыть detail Flow.

Источник — existing `FlowQuery`/`FlowRecord` и `QueryFlowsUseCase`; SQL делает
filter/order/pagination. Detail не должен передавать `NetworkFlow` в GUI:
либо additive `FlowDetailQuery`, либо тот же query contract с фильтром по ID,
решение фиксируется тестом.

Состояния: loading, empty for valid session, error for query failure, stale при
смене session/filter. Page size bounded.

### 5.5 Protocols (`04`)

Сценарии: protocol totals за session, доли/bytes/packets, временной ряд и
выбор периода.

Totals используют existing SQL aggregate `protocol_totals`. Time-series требует
нового typed query port/use case и SQL aggregate на существующих timestamp
columns; GUI не группирует все Flow rows. При невозможности честно вычислить
ряд из текущей схемы отображается explicit unavailable state, а схема не
меняется молча.

### 5.6 Threat Detection (`05`)

Сценарии: список Security Events, severity/rule/status filters, repeat_count,
evidence, suppression context и detail события; переход к incident/rule.

Источник — existing `EventQuery`, `EventRecord`, `QuerySecurityEventsUseCase`,
`QueryDetectionRulesUseCase`, `SecurityController`. Engine не вызывается из UI,
events не пересчитываются и не редетектируются. Pagination и сортировка идут
через query adapter.

### 5.7 Security Center (`06`)

Сценарии: incident list/detail, связанные event IDs, acknowledge и close,
история статусов и severity escalation.

Используются existing query ports, `SecurityController` и moderation use cases.
UI показывает admission status отдельно от commit result. При shutdown кнопки
становятся read-only; `CLOSED → ACKNOWLEDGED` не предлагается UI и остаётся
запрещённым persistence contract. Повторные команды могут быть idempotent, но
не выдаются за новый commit.

### 5.8 Analytics (`07`)

Сценарии: time-series traffic, protocol analytics, detection counts/severity,
session comparison и bounded time range.

Все тяжёлые aggregates — SQL/Application queries. Нужен отдельный immutable
`AnalyticsSnapshot`/series DTO и `AnalyticsQueryPort`; `PipelineSnapshot` не
расширяется. Query result ограничен диапазоном, bucket size и page/series
limit. Устаревшие series не заменяют новые из-за generation check.

### 5.9 Algorithm Laboratory (`08`)

Shell только композирует существующий
`DashboardView`, `ArrayView`, `MatrixView`, `StringView`, `HistoryView`.
Никаких изменений в их views, controller, use cases, exporters, infrastructure,
tests, domain algorithms или public IDs. M13 общие компоненты не должны
встраиваться в старые Laboratory views без отдельного решения.

### 5.10 Settings & Platform Diagnostics (`09`)

Сценарии: просмотреть detection rule configuration, capture defaults, interface
capabilities, Npcap/libpcap/permissions diagnostics и platform health.

Read path: existing `QueryDetectionRulesUseCase` и `QueryInterfacesUseCase`.
Diagnostics требует typed `PlatformProbePort` в Application и Windows/Linux
Infrastructure adapters; Presentation не вызывает OS и не импортирует Scapy.

Редактирование rules — отдельный риск: текущий `DetectionRuleRepositoryPort.save`
существует, но M12 не определяет bounded GUI command path для него. До
утверждения такого command contract M13 Settings может быть read-only. Если
редактирование включается, оно проходит через существующий единственный Writer
или отдельно утверждённый bounded configuration boundary; прямой SQLite write
из GUI запрещён.

## 6. DI и lifecycle

Bootstrap остаётся единственной точкой composition. Новый M13 context передаёт
views только controllers, typed factories и refresh/query services. Section
factory не создаёт repository, SQLite connection, Scapy source или Worker.

Для active capture ownership остаётся в `AppContainer`/`CapturePipeline`;
Detection Engine создаётся factory и передаётся Worker. Вью получает только
immutable status/projections.

Закрытие приложения:

```text
close query executor admission
→ bounded drain/cancel query tasks
→ close all query scopes
→ stop capture admission and execute bounded pipeline shutdown
→ confirm Worker/Writer completion
→ close Database and logging resources
→ Qt teardown
```

Shutdown executor атомарно закрывает admission, выполняет bounded
drain/cancel и возвращает явный `COMPLETED` либо `INCOMPLETE_TIMEOUT`/`FAILED`.
При timeout нельзя объявлять shutdown успешным и нельзя закрывать Database или
logging, пока active task может ими пользоваться. Ни одно ожидание executor,
SQLite, pipeline или Writer не выполняется в Qt GUI thread: GUI получает
non-blocking status/progress outcome через application/bootstrap boundary.

Это совместимо с M10: M13 добавляет только lifecycle adapter в Bootstrap,
который сначала управляет query executor, затем вызывает существующий bounded
`CapturePipeline.shutdown()`. Внутренний M10 порядок Reader → Worker → Writer,
FIFO, retry, accounting и timeout semantics не изменяются. Если query executor
или pipeline не достиг completion до deadline, adapter возвращает non-success и
сохраняет ещё используемые ресурсы открытыми.

## 7. SQLite и schema policy

Базовый M13 scope использует текущую SQLite schema v2 и существующие indexes.
Новые read queries должны быть additive и read-only. Любая необходимость
migration, индекса или нового persisted column является отдельным architecture
decision gate, а не частью view step. Existing writer repositories и M10/M11.4
commands не изменяются ради удобства UI.

## 8. Acceptance invariants for all M13 views

Каждый раздел должен:

1. показывать данные только через typed controller/Application boundary;
2. иметь deterministic loading/empty/error/stale states;
3. не блокировать GUI thread и не выполнять SQLite/Scapy/OS access;
4. соблюдать bounded refresh, query result limits и generation ordering;
5. иметь unit tests для model/state/filter logic и integration tests через real
   adapters или deterministic fakes at the port boundary;
6. не менять M10/M11.3/M11.4 behavior и Algorithm Laboratory;
7. проходить Ruff, format, mypy strict и import/architecture audit.

## 9. Открытые вопросы перед реализацией

1. Утвердить benchmark dataset и performance budget для первоначального
   `LIMIT/OFFSET`; keyset cursor рассматривается только на отдельном gate при
   выполнении формальных transition criteria.
2. Утвердить additive fields/DTO для live pipeline snapshot projection без
   расширения `PipelineSnapshot`.
3. Утвердить источник PCAP progress: byte-based, packet-count или честный
   indeterminate state при отсутствии metadata.
4. Утвердить time-series SQL contract на текущей schema v2.
5. Утвердить, входит ли rule editing в M13 и какой bounded command boundary его
   обслуживает. Без этого Settings остаётся read-only.
6. По результатам Step 1 утвердить конкретный pending-queue limit для
   первоначальных 2 workers; изменение числа workers или policy требует
   отдельного решения.
