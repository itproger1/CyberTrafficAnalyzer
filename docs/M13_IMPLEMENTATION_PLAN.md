# M13 Implementation Plan

Статус: план до начала реализации. Ни один шаг ниже не считается выполненным.
Переход между шагами разрешён только после отдельного разрешения и прохождения
его gate. План согласован с M12 и сохраняет M10/M11.3/M11.4 contracts.

## 0. Правила выполнения M13

1. Каждый шаг изменяет только перечисленные файлы и соответствующие тесты.
2. Новые DTO и ports добавляются аддитивно; существующие вызовы и semantics
   сохраняются.
3. Presentation не импортирует Infrastructure, SQLite, Scapy или Settings.
4. Все query adapters открывают отдельный `mode=ro` scope; GUI не получает
   connection и не выполняет SQL.
5. Единственный SQLiteWriter, Q1/Q2, Worker-owned Detection Engine,
   backpressure, retry, accounting, `outcome_unknown` и bounded shutdown не
   меняются.
6. Algorithm Laboratory не входит в scope изменений: её существующие
   `views`, controller, use cases, exporters, infrastructure и tests остаются
   нетронутыми.
7. Полный pytest, coverage, architecture audit и regression baseline выполняются
   на финальном gate; каждый промежуточный шаг имеет targeted tests.

## 1. Baseline и архитектурные решения

### Результат

Этот документ и `M13_ARCHITECTURE_CONTRACT.md` фиксируют baseline: M12 Shell и
DI уже собраны, но разделы 00–07/09, кроме wrapper Algorithm Laboratory,
остаются placeholders. Реализация M13 не начинается автоматически созданием
документов.

### Обязательные решения до Step 1

- использовать additive `PageRequest(offset, limit)` с `offset=0` для обратной
  совместимости и начать с `LIMIT/OFFSET`; keyset допускается только через
  отдельный gate после benchmark и выполнения transition criteria;
- не расширять `PipelineSnapshot`; live status выдавать отдельным immutable
  projection;
- считать PCAP progress indeterminate, если source metadata недостаточно;
- вычислять analytics/time-series SQL/Application query, не в GUI;
- оставить rule editing read-only до утверждения bounded write command path;
- выполнять read-only queries через bounded Presentation executor/coordinator,
  не добавляя pipeline threads или Writer.

Начальная и обязательная конфигурация executor — ровно 2 worker threads и
pending queue ёмкостью 8 queued tasks. Queue limit 8 является единым начальным
контрактом; Step 1 тестирует saturation, memory и latency, но не расширяет
очередь как обход переполнения. Executor не является частью CapturePipeline и
не использует Q1, Q2 или Writer.

### Gate 0

Приняты decisions, зафиксированы file owners и список разрешённых изменений.
Пока Gate 0 не пройден, коду M13 не прикасаться.

## 2. Step 1 — Shared query, pagination and refresh foundation

### Цель

Создать один reusable механизм для immutable page state, filters, pagination,
bounded refresh и Qt model, чтобы sections не дублировали эту логику.

### Файлы

Создать или изменить только необходимые файлы:

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — additive
  `PageRequest`/pagination fields с прежними defaults;
- `src/cybertraffic_analyzer/application/ports.py` — только ports для новых
  typed query/projection contracts, без Concrete Infrastructure imports;
- `src/cybertraffic_analyzer/presentation/components/page_state.py`;
- `src/cybertraffic_analyzer/presentation/components/paged_table_model.py`;
- `src/cybertraffic_analyzer/presentation/components/filter_toolbar.py`;
- `src/cybertraffic_analyzer/presentation/components/refresh_coordinator.py`;
- `src/cybertraffic_analyzer/presentation/components/query_executor.py`;
- при необходимости `presentation/components/empty_state.py` и
  `error_state.py`;
- `tests/unit/test_m13_query_pagination.py`;
- `tests/unit/test_m13_presentation_components.py`;
- `tests/unit/test_m13_refresh_coordinator.py`.

### Scope

`PageState` и request generation должны быть frozen/typed. Refresh coordinator
coalesces ticks, не допускает параллельных запросов одного ресурса и отбрасывает
устаревший ответ. Table model принимает только immutable presentation rows.
Filter controls не обращаются к controllers напрямую без page coordinator.

`QueryExecutor` стартует ровно с двумя workers и владеет bounded pending queue
ёмкостью 8 queued tasks. Для каждого resource разрешены максимум одна active
task и одна coalesced pending request. Новый queued request того же resource
заменяет pending request. Для нового resource при заполнении очереди без
ожидания возвращается typed `SATURATED`; после закрытия admission, при
отменённом executor или недопустимом запросе — typed `REJECTED`. Последний
valid snapshot сохраняется и page получает stale/busy state; новейший request
не теряется молча.

Cancellation не предполагает принудительное безопасное прерывание произвольного
SQL: queued task отменяется до запуска, running task получает marker,
завершает текущий query в своём scope, закрывает его, а generation check может
отбросить результат как stale. Каждый worker выполняет query task в собственном
`mode=ro` scope: connection создаётся и закрывается внутри одной task и никогда
не передаётся между потоками, GUI, controller или Infrastructure callers.
Closure проверяется при success, exception, cancellation и shutdown executor.
Executor shutdown закрывает admission, выполняет bounded drain/cancel и не
блокирует Qt GUI thread.

### Tests и performance

- validation offset/limit, deterministic sorting contract и empty/error states;
- начальный `LIMIT/OFFSET` с устойчивым `ORDER BY` и уникальным ID tie-breaker;
- benchmark на реалистичном fixture dataset для нескольких объёмов и OFFSET;
- измерение p50/p95/p99 latency, peak memory, page stability и деградации при
  увеличении OFFSET; результаты не предполагаются заранее;
- формальные keyset criteria: budget violation/degradation, уникальный cursor,
  backward-compatible fallback и deterministic duplicate/skip tests;
- keyset transition только через отдельный decision gate, без автоматической
  замены `LIMIT/OFFSET`;
- старый вызов каждого M12 query DTO с default behavior;
- stale response ordering, coalescing, bounded pending work и saturation;
- saturation, memory и latency tests для установленной ёмкости 8;
- закрытие query scope при success, exception, cancellation и executor shutdown;
- GUI thread не вызывает `queue.get`, `sqlite3` или blocking `wait`;
- memory bounded числом строк текущей страницы.

Цель: ровно два workers, очередь максимум 8 queued tasks, один resource —
максимум одна active task и одна coalesced pending request, bounded total
pending tasks и отсутствие unbounded task growth.

### Acceptance и запрещённые изменения

Принять только при green targeted tests, Ruff/format/mypy/import audit.
Запрещены изменения schema, Writer, Q1/Q2, Detection Engine, Algorithm Lab и
полноценные views.

### Gate 1

Общие state/filter/pagination/refresh компоненты используются следующим шагом
без копирования. Pagination SQL adapter integration может завершиться только
после подтверждения M12 compatibility.

## 3. Step 2 — Live pipeline projection and Live Monitor

### Цель

Дать UI bounded immutable health/counter snapshot и рабочий live capture flow.

### Файлы

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — additive
  `LiveMonitorSnapshot` или эквивалентная immutable projection;
- `src/cybertraffic_analyzer/application/ports.py` — typed
  `PipelineSnapshotQueryPort`/status boundary;
- `src/cybertraffic_analyzer/application/use_cases/query_live_monitor.py`;
- `src/cybertraffic_analyzer/presentation/controllers/live_monitor_controller.py`
  или явно обоснованное additive расширение `NetworkController`;
- `src/cybertraffic_analyzer/presentation/views/live_monitor_page.py`;
- `src/cybertraffic_analyzer/bootstrap/container.py`;
- `src/cybertraffic_analyzer/presentation/shell/section_registry.py`;
- `tests/unit/test_m13_live_monitor.py`;
- `tests/integration/test_m13_live_monitor.py`.

### Scope

Переиспользовать existing `CapturePipeline.current_snapshot`, capture use cases,
`QueryInterfacesUseCase` и M12 moderation/lifecycle boundaries. Throughput
вычислять по двум snapshots в Presentation/application projection с защитой от
reset. Показывать frames, bytes, flows, events, queue depth, writer health,
capture state и last error. Start/stop/import никогда не блокируют GUI.

`LiveMonitorSnapshot` обязан быть immutable и содержать `session_id`,
`captured_at_us`, immutable counters, pipeline health/status и stale indicator.
Source mapping фиксируется так: `session_id`, session state, pipeline counters,
`writer_degraded`, `last_error` и queue depths — из active session и
`PipelineSnapshot`; `captured_at_us` — из injected application clock или
snapshot publication boundary; stale — из refresh age policy. Никакие mutable
pipeline/Worker/Writer objects не передаются в Presentation, а
`PipelineSnapshot` не расширяется.

### Tests и performance

- snapshot projection does not mutate or extend `PipelineSnapshot`;
- `LiveMonitorSnapshot` contains `session_id`, `captured_at_us`, immutable
  counters, pipeline status/health and stale indicator;
- every field has a tested source mapping: identity from active session/
  `PipelineSnapshot`, counters and health from immutable snapshot/lifecycle,
  timestamp from injected application clock/publication boundary, stale from
  refresh age policy;
- first sample, counter reset, stalled source, writer degraded, no active
  pipeline;
- start/stop repeat and bounded shutdown outcomes;
- refresh at 250–1000 ms with coalescing and no queue access from GUI;
- deterministic throughput from synthetic snapshots.

### Acceptance

Live Monitor displays only real immutable data, supports active start/stop and
truthful unavailable state when no pipeline exists. One Writer and Worker-owned
Engine remain observable only through projections.

### Gate 2

End-to-end test source → pipeline → projection → page passes; no M10/M11.4
regression; manual review confirms no mutable pipeline object crosses to View.

## 4. Step 3 — PCAP Analyzer and capture lifecycle presentation

### Цель

Сделать file import самостоятельным пользовательским сценарием без live
capture и без фиктивного progress.

### Файлы

- `src/cybertraffic_analyzer/presentation/controllers/capture_controller.py`;
- `src/cybertraffic_analyzer/presentation/views/pcap_analyzer_page.py`;
- additive capture lifecycle/progress DTO/use case only if Step 2 projection is
  insufficient;
- `src/cybertraffic_analyzer/bootstrap/container.py`;
- `src/cybertraffic_analyzer/presentation/shell/section_registry.py`;
- `tests/unit/test_m13_capture_controller.py`;
- `tests/integration/test_m13_pcap_analyzer.py`.

### Scope

Reuse `ImportPcapUseCase`, `StopCaptureUseCase`, `PcapFileSource`, PCAP/PCAPNG
reader, decoder and the existing pipeline factory. The controller returns
typed preparation/start/stop outcomes. File source errors are visible. If file
size/packet count is not available through a port, page renders indeterminate
progress and never fabricates a percentage. Results query sessions/flows/events
after persistence, not from Worker internals.

### Tests и performance

- PCAP and PCAPNG happy paths;
- missing/invalid file, decoder error, repeated start/stop;
- import without live interface or live source;
- bounded shutdown and resource release;
- no blocking call on GUI thread;
- no more than one active import operation in the controller.

### Acceptance

02 opens a real file, reuses normal pipeline semantics, reports a truthful
state, and leaves queryable session results. No schema or persistence changes.

### Gate 3

Decoder integration tests and capture regression pass; Scapy is used only by
Infrastructure and no new dependency is introduced.

## 5. Step 4 — Connections and Protocols

### Цель

Add bounded server-side pagination/filter/sort and protocol aggregates without
duplicating repository logic.

### Файлы

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — additive
  flow/session query filter/page/detail/series DTOs;
- `src/cybertraffic_analyzer/application/ports.py` — additive flow detail and
  protocol series read ports only where existing ports cannot express the
  contract;
- `src/cybertraffic_analyzer/application/use_cases/query_flows.py` and/or
  new `query_flow_detail.py`;
- new `query_protocol_series.py` only if time-series is approved;
- `src/cybertraffic_analyzer/infrastructure/persistence/query_repositories.py`;
- `src/cybertraffic_analyzer/presentation/controllers/network_controller.py`;
- `src/cybertraffic_analyzer/presentation/views/connections_page.py`;
- `src/cybertraffic_analyzer/presentation/views/protocols_page.py`;
- `src/cybertraffic_analyzer/bootstrap/container.py`;
- `tests/unit/test_m13_connections_protocols.py`;
- `tests/integration/test_m13_connections_protocols.py`.

### Scope

Use SQL `WHERE`, explicit `ORDER BY ... id`, `LIMIT/OFFSET` and existing
read-only scope. Do not load all flows/events into Qt. Flow detail uses a
typed record/projection, never `NetworkFlow` in GUI. Protocol totals reuse
existing `FlowRepositoryPort.protocol_totals`; time series gets a separate
contract and SQL aggregate. If schema v2 cannot support a requested aggregate,
stop at the gate rather than migrate silently.

### Tests и performance

- pagination boundaries, stable sort, filter combinations and empty pages;
- flow detail not found and malformed persistence rows;
- protocol totals and series bucket boundaries using packet-time columns;
- query result length never exceeds limit;
- concurrent read scopes close their connections;
- benchmark on the realistic fixture dataset records p50/p95/p99 page latency,
  peak memory and degradation as OFFSET grows; no result is assumed in advance;
- benchmark target: p95 page query under 200 ms on the project fixture dataset;
  this is a target for measurement, not permission to weaken correctness.

### Acceptance

03/04 show real persisted rows and aggregates with bounded pages and truthful
states. Existing M12 DTO callers and Writer remain compatible.

### Gate 4

SQL/query tests, import audit, schema v2 compatibility and M10 persistence
regression all pass. Any required migration is a blocker requiring a separate
decision.

## 6. Step 5 — Threat Detection and Security Center

### Цель

Expose persisted detection events/incidents and moderation safely, preserving
M11.4 event semantics and M12 admission semantics.

### Файлы

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — only additive
  page/detail filters if existing Event/Incident queries are insufficient;
- `src/cybertraffic_analyzer/application/use_cases/query_security_events.py`;
  `query_security_incidents.py` — additive pagination wiring only;
- `src/cybertraffic_analyzer/presentation/views/threat_detection_page.py`;
- `src/cybertraffic_analyzer/presentation/views/security_center_page.py`;
- `src/cybertraffic_analyzer/presentation/controllers/security_controller.py`;
- `src/cybertraffic_analyzer/bootstrap/container.py` only for page services;
- `src/cybertraffic_analyzer/presentation/shell/section_registry.py`;
- `tests/unit/test_m13_security_pages.py`;
- `tests/integration/test_m13_security_pages.py`.

### Scope

Threat Detection uses existing EventRecord evidence, severity, repeat_count,
rule and status queries. Security Center uses existing IncidentRecord and
moderation controller methods. Admission `ACCEPTED`, `QUEUE_FULL` and
`WRITER_UNAVAILABLE` are displayed separately from commit/readback. After
pipeline shutdown, historical data remains queryable but moderation controls
are disabled. No Engine call, event synthesis or direct repository write is
allowed.

### Tests и performance

- deterministic event/incident filtering and pagination;
- evidence, repeat count and severity escalation projection;
- acknowledge/close success, queue full, writer unavailable;
- shutdown race and historical read-only behavior;
- closed-to-acknowledged rejection and idempotent repeated commands;
- GUI remains responsive while read query and command admission run.

### Acceptance

05/06 operate on real M11.4 outputs, never claim queue admission is commit, and
preserve all Q2/accounting/transaction semantics.

### Gate 5

M11.4 detection/persistence tests plus M12 moderation/concurrency tests pass;
review verifies no event-command or Writer contract changed.

## 7. Step 6 — Overview and Analytics

### Цель

Deliver dashboard visualization and bounded analytics from SQL/Application query
contracts, without GUI-side scans or PipelineSnapshot changes.

### Файлы

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — immutable
  `AnalyticsQuery`, bucket/series DTOs and `AnalyticsSnapshot`;
- `src/cybertraffic_analyzer/application/ports.py` — `AnalyticsQueryPort`;
- `src/cybertraffic_analyzer/application/use_cases/query_analytics.py`;
- `src/cybertraffic_analyzer/infrastructure/persistence/query_repositories.py`;
- `src/cybertraffic_analyzer/presentation/controllers/analytics_controller.py`;
- `src/cybertraffic_analyzer/presentation/views/overview_page.py`;
- `src/cybertraffic_analyzer/presentation/views/analytics_page.py`;
- `src/cybertraffic_analyzer/bootstrap/container.py`;
- `tests/unit/test_m13_analytics.py`;
- `tests/integration/test_m13_analytics.py`.

### Scope

Overview reuses existing `DashboardSnapshot` and routes to detail sections.
Analytics provides bounded time range/bucket queries for traffic, protocol and
detection statistics. SQL performs `GROUP BY`/aggregates on existing schema v2
columns. No full-table transfer, Python-side raw packet iteration or changes to
`PipelineSnapshot`.

### Tests и performance

- zero-row, one-bucket, boundary timestamp and large-range queries;
- deterministic bucket ordering and bounded series size;
- dashboard correctness against seeded schema v2;
- stale refresh generations and concurrent read-only scopes;
- target p95 aggregate query under 500 ms on the project fixture dataset;
- memory proportional to requested buckets, not raw event count.

### Acceptance

00/07 show real aggregates and explicit no-data/error states; no heavy work runs
on GUI thread and no schema change is introduced.

### Gate 6

SQL query review confirms indexes/filters are explicit. If time-series requires
schema migration, stop and request a separate migration contract.

## 8. Step 7 — Settings and Platform Diagnostics

### Цель

Показать реальные platform capabilities, interfaces и detection settings через
ports; не выдавать недоступные OS features за доступные.

### Файлы

- `src/cybertraffic_analyzer/application/dto/network_dto.py` — immutable
  `PlatformDiagnosticsSnapshot` and settings projections;
- `src/cybertraffic_analyzer/application/ports.py` — `PlatformProbePort` and,
  only after approval, a bounded rule-settings command port;
- `src/cybertraffic_analyzer/application/use_cases/query_platform_diagnostics.py`;
- optional `update_detection_rule.py` only after the command decision gate;
- `src/cybertraffic_analyzer/infrastructure/capture/platform_probe_windows.py`;
- `src/cybertraffic_analyzer/infrastructure/capture/platform_probe_linux.py`;
- `src/cybertraffic_analyzer/presentation/controllers/diagnostics_controller.py`;
- `src/cybertraffic_analyzer/presentation/views/settings_page.py`;
- `src/cybertraffic_analyzer/bootstrap/container.py`;
- `tests/unit/test_m13_platform_diagnostics.py`;
- `tests/integration/test_m13_settings.py`;

### Scope

Use injected platform probe for Npcap/libpcap, permissions, interfaces and
capabilities. Keep existing `QueryDetectionRulesUseCase` read path. Display
settings read-only until an approved command path exists. A rule update may not
call `DetectionRuleRepositoryPort.save` from GUI and may not open another
SQLite write connection.

### Tests и performance

- Windows/Linux probe fakes at the port boundary;
- missing driver, permission denied, no interfaces and partial capability
  results;
- diagnostics does not import Scapy or OS APIs in Application/Presentation;
- settings use real rule projections and explicit unavailable state for writes;
- repeated diagnostics calls are bounded and do not leak resources.

### Acceptance

09 reports actual capabilities and rule state, never fabricates availability.
Rule editing is accepted only if its separately approved bounded command path is
implemented and tested; otherwise read-only is the accepted M13 scope.

### Gate 7

Cross-platform adapter contract tests pass. No Algorithm Laboratory files,
SQLite schema, Writer or capture pipeline files are modified for convenience.

## 9. Step 8 — Shell composition and Bootstrap integration

### Цель

Replace placeholders with accepted page factories while retaining M12 registry
compatibility and Algorithm Laboratory isolation.

### Файлы

- `src/cybertraffic_analyzer/presentation/shell/section_registry.py` — additive
  M13 context/factory support; retain old factory signature compatibility;
- `src/cybertraffic_analyzer/presentation/shell/shell_window.py` — navigation
  and refresh orchestration only;
- `src/cybertraffic_analyzer/presentation/app.py` — build/run M13 shell path,
  retain `run_gui` and M12 `run_shell` compatibility;
- `src/cybertraffic_analyzer/bootstrap/container.py` — compose controllers,
  query executor, page services and factories;
- `src/cybertraffic_analyzer/main.py` only if entrypoint selection needs the
  already-supported shell path;
- `tests/unit/test_m13_shell_composition.py`;
- `tests/integration/test_m13_bootstrap.py`;

Do not edit `presentation/shell/algorithm_laboratory_section.py` or any existing
Algorithm Laboratory file. If a context closure can preserve current
`SectionDescriptor.factory(parent)` signature, prefer that additive adapter over
a breaking registry signature change.

### Tests и performance

- all ten section IDs are unique and present;
- each page factory returns the accepted page exactly once;
- lazy/eager lifecycle has no duplicate query task or page;
- complete DI graph has one Writer and same Detection Engine/window factories;
- shell navigation never performs SQL or blocking pipeline calls;
- application startup remains bounded and deterministic.

### Acceptance

Bootstrap → Shell opens all ten sections; all eight M13 network sections show
real or truthful unavailable states; Algorithm Laboratory behaves exactly as
before. Legacy `run_gui` remains compatible.

### Gate 8

Composition integration, import audit and Algorithm Laboratory regression pass.

## 10. Step 9 — Final M13 validation gate

### Scope

Run the complete available validation only after Steps 1–8 are individually
accepted:

- targeted unit/integration tests for every step;
- full pytest and coverage baseline, including Scapy-backed decoder tests;
- `python -m compileall src tests`;
- Ruff check and `ruff format --check`;
- mypy strict over source modules;
- AST dependency/cycle audit and AD-2 whitelist audit;
- schema v2/read-only scope and migration audit;
- M10 pipeline/persistence regression;
- M11.3 aggregation/Worker regression;
- M11.4 detection/persistence/moderation regression;
- M12 DTO, ports, use cases, controllers, Shell and Bootstrap regression;
- all Algorithm Laboratory tests and untouched-file check;
- deterministic manual/offscreen scenarios for live capture, PCAP import,
  pagination, analytics, moderation/shutdown and resource release.

Финальный shutdown scenario обязан проверить порядок:

```text
close query executor admission
→ bounded drain/cancel query tasks
→ close all query scopes
→ stop capture admission and execute bounded pipeline shutdown
→ confirm Worker/Writer completion
→ close Database and logging resources
→ Qt teardown
```

Admission закрывается атомарно. Queued tasks отменяются или drained в рамках
bounded budget, running tasks закрывают scope в своём task boundary. При
При полном bounded completion executor возвращает `COMPLETED`; при timeout —
явный `INCOMPLETE_TIMEOUT` или `FAILED`. Shutdown не объявляется успешным, а
Database и logging не закрываются преждевременно.
Ожидание executor не выполняется в Qt GUI thread.

Адаптером совместимости с M10 является lifecycle coordinator в Bootstrap:
после закрытия query executor он вызывает существующий bounded
`CapturePipeline.shutdown()`, не меняя его внутренний Reader → Worker → Writer
порядок, FIFO, retry, accounting или timeout semantics. При неполном drain
возвращается non-success outcome и ресурсы, которыми ещё пользуется task или
pipeline, остаются открытыми.

### Final acceptance criteria

1. Every requested section has real data or an explicit, justified unavailable
   state; no placeholder remains in accepted M13 scope.
2. GUI never blocks on Q1/Q2, Writer, SQLite or capture.
3. All query connections close at their scopes; no SQLite connection reaches
   Presentation/Application.
4. Exactly one Writer and the existing Worker-owned Detection Engine remain in
   the graph.
5. M10/M11.3/M11.4 semantics, schema v2 and Algorithm Laboratory are unchanged.
6. Static audits report zero forbidden imports and zero cycles.
7. All failed/skipped/blocked checks are reported; none is silently omitted.

### Gate 9

M13 is accepted only after actual command output is recorded and every known
limitation is either resolved or explicitly approved. M14 is not started by
this plan.

## 11. Dependency graph and non-duplication rule

```text
Step 1 common state/filter/page/refresh
        ├── Step 2 Live Monitor
        ├── Step 3 PCAP Analyzer
        ├── Step 4 Connections + Protocols
        ├── Step 5 Threat Detection + Security Center
        └── Step 6 Overview + Analytics
Step 7 Settings/Diagnostics ──┘ (reuses common state and controllers)
Step 8 Shell/Bootstrap composition
Step 9 final validation
```

Only Step 1 owns pagination/filter/refresh primitives. Section pages own layout
and user interaction, controllers own application boundary mapping, use cases
own orchestration, and Infrastructure owns SQL/OS/capture adapters. This
prevents a second table model, second query executor, second Writer or duplicate
business logic from appearing in individual sections.

## 12. Risks and blockers

| Risk/blocker | Impact | Required resolution |
|---|---|---|
| Existing queries have `limit`, not offset/cursor | Large tables cannot paginate correctly | Approve additive `PageRequest` and benchmark OFFSET vs keyset. |
| `PipelineSnapshot` has no throughput field and dashboard query sets `pipeline=None` | Live/Overview cannot claim live health from DB query alone | Add separate immutable live projection; do not extend protected snapshot. |
| PCAP source may not expose progress | Percentage could become fabricated | Use indeterminate state unless typed source metadata is added. |
| Current schema has no explicit time-series tables | Analytics scope may be limited to existing timestamps | Use SQL bucketing on v2 or open a migration decision. |
| `DetectionRuleRepositoryPort.save` is not a GUI command boundary | Settings editing could violate Writer ownership | Keep M13 read-only until bounded command contract is approved. |
| Adding a query executor can be mistaken for pipeline threading | Ownership/lifecycle confusion | Compose it as bounded read-only Presentation facility; never share Writer/Q queues. |
| Qt/PySide6 test environment can be platform-sensitive | Offscreen tests may be blocked | Report BLOCKED; do not replace with unexecuted manual claims. |

## 13. Required report for every implementation step

Each future step report must list exact changed files, targeted tests and counts,
Ruff/format/mypy status, architecture audit, performance observations,
deviations, blocked checks and the next gate. It must explicitly confirm that
Algorithm Laboratory and M10/M11.3/M11.4 contracts were not changed.
