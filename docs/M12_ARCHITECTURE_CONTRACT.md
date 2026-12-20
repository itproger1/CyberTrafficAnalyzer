# M12 — Architecture Contract

Статус: утверждённая архитектурная основа для реализации M12. Документ не
изменяет контракты M10 и M11.4 и не разрешает реализацию M13.

## 1. Назначение и границы

M12 реализует прикладную интеграцию:

- Application Shell;
- query use cases;
- command use cases для capture lifecycle и Security Center;
- Presentation controllers;
- DI и composition root в Bootstrap;
- read-only persistence boundaries для GUI;
- интеграционные контракты между M12 и M13.

M13 реализует полноценные сетевые Presentation Views на реальных данных:
Live Monitor, Connections, Protocols, Threat Detection, Security Center,
Analytics и Settings. M12 не реализует их расширенную визуализацию, графики,
пагинацию и live-UX.

M12 не изменяет:

- M10 bounded pipeline, Q1/Q2, Writer, shutdown и accounting;
- M11.3 AggregationFacts и Worker semantics;
- M11.4 Detection Engine, Registry, persistence commands и Engine ownership;
- SQLite schema и migration history;
- Algorithm Laboratory;
- зависимости проекта.

## 2. Источники и согласованные ограничения

Основание контракта:

- `docs/PLATFORM_ROADMAP.md` — M12 Shell/use cases и граница M13;
- `docs/PLATFORM_ARCHITECTURE.md` — Shell из 10 секций и матрица слоёв;
- `docs/CONTRACT.md` — dependency matrix, ports и Application Shell;
- `docs/PROCESSING_PIPELINE.md` — snapshot, threading, backpressure и shutdown;
- фактические `application`, `presentation`, `infrastructure` и `bootstrap`.

Отдельного принятого M12 implementation contract до этого документа не было.

## 3. Слои и направления зависимостей

Сохраняется Clean Architecture и Hexagonal Architecture:

```text
Presentation → Application → Domain
Infrastructure → Application ports → Domain
Bootstrap → Domain/Application/Infrastructure/Presentation
```

Запрещено:

- `presentation` → `infrastructure`, `sqlite3`, `Scapy`, `Settings` или `bootstrap`;
- `application` → PySide6, SQLite, Scapy или concrete Infrastructure;
- передача SQLite connection за пределы Infrastructure;
- передача mutable domain state в GUI;
- вычисление dashboard totals или фильтрация больших наборов в Qt-потоке.

Presentation получает только immutable application DTO, строки для таблиц и
immutable Outcomes. Domain entities не передаются непосредственно в QWidget.

## 4. Application Shell

Новый Shell размещается в:

```text
presentation/shell/section_registry.py
presentation/shell/shell_window.py
presentation/shell/algorithm_laboratory_section.py
```

Registry содержит immutable descriptors с уникальными `section_id`, title,
badge и factory страницы. Порядок и идентификаторы фиксированы:

| ID | Секция | M12 | M13 |
|---|---|---|---|
| 00 | Overview | маршрут и базовый snapshot contract | полноценный dashboard |
| 01 | Live Monitor | маршрут и capture lifecycle contract | рабочий live view |
| 02 | PCAP Analyzer | рабочий import PCAP | расширенный анализ |
| 03 | Connections | query contract | рабочая таблица/фильтры |
| 04 | Protocols | query contract | рабочие диаграммы/таблицы |
| 05 | Threat Detection | query contract | live detection view |
| 06 | Security Center | query/command contract | полноценный UI событий/инцидентов |
| 07 | Analytics | query contract | аналитика и экспорт |
| 08 | Algorithm Laboratory | composition wrapper | без изменений |
| 09 | Settings | route/read contract | полноценный Settings view |

`ShellWindow` отвечает только за navigation, `QStackedWidget`, создание страниц
через registry и вызов `refresh()`. Он не вызывает repositories и use cases
напрямую.

Существующие `MainWindow`, `Sidebar` и пять Algorithm Laboratory views остаются
рабочими. Секция 08 композирует существующие:

- `DashboardView`;
- `ArrayView`;
- `MatrixView`;
- `StringView`;
- `HistoryView`.

Их файлы, `AnalysisController`, Algorithm Laboratory use cases, exporters,
domain services и tests не изменяются.

## 5. Read boundaries

### 5.1 Уже существующие query contracts

Повторно не создаются:

- `FlowQuery`, `FlowRecord`, `FlowRepositoryPort.flows()`;
- `FlowRepositoryPort.protocol_totals()`;
- `EventQuery`, `EventRecord`, `SecurityEventRepositoryPort.events()`;
- `DetectionRuleRepositoryPort.load_all()`.

Их writer-операции не вызываются из GUI.

### 5.2 Capture Sessions

Добавляется отдельный read-only port:

```python
class CaptureSessionQueryPort(Protocol):
    def sessions(self, query: SessionQuery) -> tuple[SessionRecord, ...]: ...
```

Он не расширяет writer-only `SessionRepositoryPort`. `SessionRecord` является
application DTO со скалярными полями schema projection: id, source kind/ref,
state, timestamps и counters.

### 5.3 Security Incidents

Добавляется отдельный read-only port:

```python
class SecurityIncidentQueryPort(Protocol):
    def incidents(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]: ...
```

`SecurityIncidentRepositoryPort.upsert()` остаётся write boundary M11.4 и не
используется для GUI query. `IncidentRecord` включает `id`, session, summary,
opened/updated timestamps, event count и `max_severity`.

### 5.4 Read repository factory

Bootstrap получает additive `QueryRepositoryFactoryPort`. Его context
предоставляет read-only ports и закрывает scope после запроса. Ни один объект
Presentation не видит factory connection или SQLite type.

### 5.5 Dashboard

`PipelineSnapshot` не расширяется. Для исторических и агрегированных данных
добавляется отдельный immutable DTO:

```python
@dataclass(frozen=True, slots=True)
class DashboardSnapshot:
    sessions_total: int
    sessions_active: int
    flows_total: int
    events_total: int
    incidents_total: int
    protocol_totals: tuple[ProtocolTotal, ...]
    recent_events: tuple[EventRecord, ...]
    pipeline: PipelineSnapshot | None
```

Dashboard totals выполняются SQL aggregate queries в Infrastructure. Запрещено
загружать все flows/events в Application или вычислять totals в GUI.

## 6. Query use cases

Новые Application use cases:

```text
query_capture_sessions.py
query_flows.py
query_protocol_totals.py
query_security_events.py
query_security_incidents.py
query_detection_rules.py
query_dashboard.py
query_interfaces.py
```

Они принимают immutable request DTO, зависят только от ports и возвращают
immutable result DTO. Persistence errors преобразуются в application Outcome
на границе controller, а не скрываются.

`query_detection_rules` использует существующий `DetectionRuleRegistry` и
`load_all()`, сохраняя пользовательские конфигурации и не создавая второй
registry.

## 7. Command use cases

### 7.1 Capture

Отдельные use cases:

```text
start_capture.py
stop_capture.py
import_pcap.py
```

Они не создают Scapy и не знают concrete source. Source/decoder/pipeline
factories приходят через DI из Bootstrap. PCAP import должен работать без live
компонента.

### 7.2 Security Center

Отдельные use cases:

```text
acknowledge_security_event.py
close_security_event.py
```

GUI не вызывает SQLite repository напрямую. Команды проходят через application
command boundary, который сохраняет единственного writer owner и FIFO.

Новые moderation commands должны быть additive и immutable. Они не меняют
смысл `EventCommand`, `RepeatUpdateCommand`, composite-команд или M10
accounting. Concrete dispatch/ownership для команд должен использовать
существующий writer boundary; создание второго независимого SQLite writer
запрещено.

`close` не добавляется молча в старые M10/M11.4 сигнатуры: для него требуется
отдельный command port или additive command DTO с явным writer dispatch.

### 7.3 Утверждённый moderation gateway

`acknowledge` и `close` разрешены только пока существует активный
`CapturePipeline` и доступен его существующий `SQLiteWriter`. Gateway не
ожидает commit и немедленно возвращает один из статусов:

- `ACCEPTED` — команда принята существующим Q2;
- `QUEUE_FULL` — команда не принята из-за bounded backpressure;
- `WRITER_UNAVAILABLE` — активный pipeline или его writer недоступен.

Принятая команда проходит через существующий Q2 в FIFO-порядке и исполняется
единственным writer owner в его текущем retry/rollback boundary. Возврат
`ACCEPTED` означает только принятие командой queue boundary, а не успешный
commit. Commit, rollback и `outcome_unknown` остаются внутренними результатами
writer и существующей M10/M11.4 accounting semantics.

После завершения pipeline исторические events доступны только для чтения.
M12 не создаёт maintenance writer, вторую SQLite connection/thread или
GUI-thread write для acknowledge/close. Session-independent moderation, в том
числе запись после завершения pipeline, отложена до отдельного
архитектурного решения и не входит в M12.

## 8. Controllers

Сохраняется `AnalysisController` без сетевых обязанностей.

Добавляются:

- `NetworkController` — sessions, interfaces, capture lifecycle, flows,
  protocols, pipeline snapshot;
- `SecurityController` — events, incidents, rules, acknowledge и close.

Controllers:

- вызывают только Application use cases;
- переводят ошибки в immutable Outcome;
- форматируют данные в строки/табличные rows;
- не содержат domain algorithms;
- не импортируют Infrastructure или Bootstrap.

## 9. DI и lifecycle

Bootstrap расширяет существующий `AppContainer` и `build_container()`.

Bootstrap собирает:

1. read repository factory;
2. command gateway;
3. query/command use cases;
4. Network/Security controllers;
5. Shell registry и страницы;
6. существующий Algorithm Laboratory graph;
7. существующий CapturePipeline/DetectionEngine graph.

Qt GUI не владеет SQLite connection и не вызывает `Database.close()`.
`AppContainer.shutdown()` сохраняет M10 порядок: pipeline drain → writer
completion → database/logging cleanup.

## 10. Потоки и snapshots

- GUI только отображает immutable snapshots.
- `PipelineSnapshot` читается через существующий protected `SnapshotSlot`.
- GUI не вызывает `queue.get()`, `read_batch()` или blocking persistence.
- refresh выполняется через Qt timer/queued signal с throttling.
- Detection Engine остаётся owned by Worker/session.
- Q1/Q2, backpressure, retry, accounting и `outcome_unknown` не изменяются.

## 11. M12/M13 boundary

M12 обязан предоставить:

- стабильные Shell section IDs;
- DI registry;
- query/command use case APIs;
- controller Outcomes;
- рабочий PCAP import;
- базовую навигацию и honest no-data/error states;
- Algorithm Laboratory wrapper.

M13 обязан предоставить:

- полноценные network views;
- live rendering и filters;
- графики и расширенную Analytics;
- Settings UI и platform diagnostics;
- production UX для acknowledge/close;
- экспорт сетевых и security read models.

M12 не создаёт временные заглушки с фиктивными данными. Если view ещё относится
к M13, Shell показывает только честное состояние доступности, без fake metrics.

## 12. Приёмка M12

M12 принимается, если:

1. открываются все 10 section IDs;
2. PCAP Analyzer работает без live backend;
3. query ports используют read-only adapters;
4. dashboard использует отдельный `DashboardSnapshot` и SQL aggregates;
5. acknowledge/close имеют отдельные use cases и writer-safe command boundary;
6. Bootstrap собирает все зависимости без Service Locator;
7. Presentation не импортирует Infrastructure/Scapy/SQLite;
8. `PipelineSnapshot` и M10/M11.4 contracts не изменены;
9. Algorithm Laboratory проходит существующие tests без изменения его файлов;
10. AST audit показывает отсутствие циклов и нарушений dependency matrix.

## 13. Закрытое архитектурное решение

Механизм доставки Security Center moderation commands зафиксирован в разделе
7.3. Открытый вопрос о session-independent moderation остаётся вне M12 и
требует отдельного архитектурного решения; его нельзя решать в рамках Steps
1–8 созданием второго writer или записью из GUI-thread.

