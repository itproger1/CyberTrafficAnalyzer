# M12 — Implementation Plan

План основан на [M12_ARCHITECTURE_CONTRACT.md](M12_ARCHITECTURE_CONTRACT.md),
`PLATFORM_ROADMAP.md`, `PLATFORM_ARCHITECTURE.md`, `CONTRACT.md` и
`PROCESSING_PIPELINE.md`.

Каждый Step завершается целевыми тестами и останавливается до отдельного
разрешения на следующий Step. Полный pytest не является частью промежуточных
Steps без отдельного разрешения.

## Step 0 — Contract and baseline freeze

Файлы:

- `docs/M12_ARCHITECTURE_CONTRACT.md`;
- `docs/M12_IMPLEMENTATION_PLAN.md`;
- существующие M10/M11.4 contract files — только read-only.

Scope:

- зафиксировать M12/M13 boundary;
- проверить отсутствие duplicate DTO/ports/use cases;
- подтвердить, что moderation command gateway не создаёт второго SQLite writer.

Зависимости: отсутствуют.

Тесты:

- read-only architecture inventory;
- AST baseline;
- contract signature inventory.

Приёмка:

- список изменяемых файлов для Step 1–8 утверждён;
- Algorithm Laboratory закрыт от изменений;
- M10/M11.4 contracts отмечены как immutable.

Ограничения: production-код и существующие документы не изменять.

## Step 1 — Query DTO and read ports

Файлы:

- `application/dto/network_dto.py`;
- `application/ports.py`;
- новые `tests/unit/test_m12_query_dto.py`;
- новые `tests/unit/test_m12_read_ports.py`.

Scope:

- добавить `SessionQuery`, `SessionRecord`;
- добавить `IncidentQuery`, `IncidentRecord`;
- добавить `DashboardQuery`, `DashboardSnapshot`;
- добавить `CaptureSessionQueryPort`, `SecurityIncidentQueryPort`,
  `DashboardQueryPort`;
- добавить additive query repository factory contract;
- переиспользовать `FlowQuery`, `EventQuery`, `FlowRecord`, `EventRecord` и
  `DetectionRuleRepositoryPort.load_all()`.

Зависимости: Step 0.

Тесты:

- frozen/slots;
- validation пустых IDs, limits и enum values;
- deterministic ordering;
- empty result contracts;
- runtime-checkable port doubles.

Приёмка: DTO не содержат Qt, SQLite, Scapy или mutable collections.

Ограничения: `PipelineSnapshot` не расширять; существующие DTO не дублировать.

## Step 2 — Read-only SQLite adapters

Файлы:

- `infrastructure/persistence/persistence_factory.py`;
- `infrastructure/persistence/session_repository.py` или отдельный
  `session_query_repository.py`;
- новый `infrastructure/persistence/incident_query_repository.py`;
- новый dashboard aggregate adapter;
- соответствующие integration tests.

Scope:

- реализовать session read adapter;
- реализовать incident read adapter, включая `max_severity`;
- реализовать SQL aggregate queries для Dashboard;
- предоставить query repository context через Bootstrap-facing port;
- открывать read-only connections per operation/scope;
- не использовать writer connection в GUI.

Зависимости: Step 1.

Тесты:

- fresh DB и существующая v2 DB;
- пустые таблицы;
- session/incident ordering и limits;
- dashboard aggregate correctness;
- concurrent read scopes;
- writer connection ownership;
- отсутствие schema migration.

Приёмка: SQLite schema version не меняется, один writer owner сохраняется.

Ограничения: SQL остаётся только в Infrastructure; Application видит только
ports и DTO.

## Step 3 — Query use cases

Файлы:

- `application/use_cases/query_capture_sessions.py`;
- `query_flows.py`;
- `query_protocol_totals.py`;
- `query_security_events.py`;
- `query_security_incidents.py`;
- `query_detection_rules.py`;
- `query_dashboard.py`;
- `query_interfaces.py`;
- unit tests для каждого use case.

Scope:

- thin orchestration над ports;
- фильтры и limits передаются в DTO;
- no-data является успешным пустым результатом;
- persistence errors не скрываются;
- detection rules загружаются через существующий Registry/port boundary.

Зависимости: Step 2.

Тесты:

- fake ports;
- success, empty и persistence error;
- filter propagation;
- отсутствие повторных запросов/rescanning;
- deterministic results.

Приёмка: use cases не импортируют Infrastructure, PySide6, SQLite или Scapy.

## Step 4 — Capture command use cases

Файлы:

- `application/use_cases/start_capture.py`;
- `stop_capture.py`;
- `import_pcap.py`;
- `query_interfaces.py`;
- при необходимости `application/ports.py` для pipeline/source factory port;
- unit/integration tests.

Scope:

- start/stop capture через DI;
- PCAP import без live dependencies;
- проверка source capabilities через port;
- Outcome для invalid source, malformed PCAP и shutdown failure;
- передача pipeline lifecycle в существующий `CapturePipeline`.

Зависимости: Steps 1–3.

Тесты:

- PCAP source success/failure;
- stop idempotency;
- shutdown timeout;
- source/decoder fake ports;
- existing M10 pipeline regression.

Приёмка: GUI-thread не блокируется, Q1/Q2 и Worker lifecycle не меняются.

Ограничения: Scapy selection и concrete source creation остаются Bootstrap/
Infrastructure responsibility.

## Step 5 — Security Center command boundary

Файлы:

- `application/use_cases/acknowledge_security_event.py`;
- `close_security_event.py`;
- additive moderation command DTOs;
- additive application command gateway port;
- `infrastructure/persistence/event_repository.py`;
- `application/pipeline/writer.py` только если утверждён additive dispatch;
- command/rollback/idempotency tests.

Scope:

- отдельные acknowledge и close use cases;
- immutable commands;
- gateway работает только при активном `CapturePipeline` и доступном
  существующем `SQLiteWriter`;
- немедленные gateway outcomes `ACCEPTED`, `QUEUE_FULL` и
  `WRITER_UNAVAILABLE`, без ожидания commit;
- доставка через существующий bounded Q2 и единственный writer owner;
- FIFO, retry, rollback и explicit failure outcome;
- сохранение единственного SQLite writer owner.

`ACCEPTED` означает только принятие командой queue boundary. Commit,
rollback и `outcome_unknown` остаются responsibility существующего writer и
не меняют M10 accounting semantics. После завершения pipeline moderation
команды не принимаются: исторические events остаются read-only. Создание
maintenance writer, второй SQLite connection/thread и GUI-thread SQLite write
запрещены. Session-independent moderation выносится за пределы M12 и требует
отдельного архитектурного решения.

Зависимости: Steps 1–3.

Тесты:

- acknowledge/close success;
- already terminal event;
- missing event;
- rollback/retry;
- no GUI direct SQLite access;
- M10/M11.4 command accounting regression.

Приёмка: gateway принимает команды только при активном pipeline, возвращает
ровно согласованный immediate outcome, не создаёт второй writer
connection/thread, а существующие event, repeat и composite commands проходят
без изменения semantics. После остановки pipeline попытка moderation получает
`WRITER_UNAVAILABLE` и не выполняет SQLite write.

## Step 6 — Controllers

Файлы:

- `presentation/controllers/network_controller.py`;
- `presentation/controllers/security_controller.py`;
- новые immutable Presentation Outcomes;
- controller unit tests.

Scope:

- адаптировать query/command use cases;
- форматировать rows и labels;
- отдавать русские error/no-data messages;
- добавить snapshot polling API;
- не расширять `AnalysisController` сетевой логикой.

Зависимости: Steps 3–5.

Тесты:

- successful outcomes;
- domain/application/persistence errors;
- no-data states;
- no Infrastructure imports;
- no direct domain entity leakage to view API.

Приёмка: controllers являются единственным Presentation boundary к Application.

## Step 7 — Shell registry and Algorithm Laboratory wrapper

Файлы:

- `presentation/shell/section_registry.py`;
- `presentation/shell/shell_window.py`;
- `presentation/shell/algorithm_laboratory_section.py`;
- `presentation/app.py`;
- новые Shell tests.

Scope:

- registry и 10 section IDs;
- navigation through `QStackedWidget`;
- section refresh contract;
- composition wrapper для существующих пяти Algorithm Laboratory views;
- совместимость существующего `MainWindow`/`run_gui` до миграции.

Зависимости: Step 6.

Тесты:

- all 10 routes;
- unknown/duplicate ID rejection;
- refresh invocation;
- offscreen Qt;
- существующие Algorithm Laboratory GUI tests без изменений файлов.

Приёмка: Algorithm Laboratory остаётся отдельной секцией 08 и не смешивается с
Network/Security controllers.

## Step 8 — Bootstrap composition

Файлы:

- `bootstrap/container.py`;
- `presentation/app.py`;
- `main.py`;
- integration tests для composition root.

Scope:

- собрать query factory, command gateway, use cases и controllers;
- собрать Shell registry;
- сохранить существующий M11.4 Engine factory/window factory DI;
- сохранить AppContainer shutdown order;
- исключить Service Locator и global state.

Зависимости: Steps 2–7.

Тесты:

- Bootstrap → Shell → Controller → Query Use Case → read adapter;
- Bootstrap → CapturePipeline → Worker → DetectionEngine → Q2;
- invalid dependency graph;
- shutdown before/after capture;
- no duplicate controller/use-case instances where sharing is intentional.

Приёмка: `presentation` не знает Bootstrap/Infrastructure; все concrete adapters
созданы только в Bootstrap.

## Step 9 — M12 integration gate

Файлы: только тестовые файлы, audit scripts и отчётные артефакты, если они
разрешены отдельным gate.

Проверки:

- targeted M12 tests;
- M10/M11.3/M11.4 regression subset;
- Algorithm Laboratory regression;
- Ruff check;
- Ruff format check;
- mypy strict;
- AST dependency audit;
- AD-2 whitelist;
- cycle detection;
- SQLite read/write ownership audit.

Приёмка:

- все критерии [M12_ARCHITECTURE_CONTRACT.md](M12_ARCHITECTURE_CONTRACT.md)
  выполнены фактически;
- непроверенные сценарии не объявляются пройденными;
- M13 не начинается автоматически.

## 10. Запрещённые изменения во всех Steps

- Algorithm Laboratory files and tests;
- M10 pipeline semantics, queue bounds, accounting, retry and shutdown;
- M11.3 aggregation facts and Worker contracts;
- M11.4 Detection Engine/Registry/composite persistence semantics;
- SQLite schema without a separately approved migration;
- direct SQLite/Scapy imports in Application or Presentation;
- new external dependencies;
- Git operations;
- full pytest without separate permission;
- fake data, TODO-only screens or silently swallowed errors.

