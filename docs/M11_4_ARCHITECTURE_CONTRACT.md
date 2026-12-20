# M11.4 — Architecture Contract

Статус: архитектурный контракт M11.4.

Документ фиксирует границы и решения для реализации Detection Engine после
M11.3. Он не изменяет существующие контракты M10/M11.3, не описывает GUI и не
разрешает изменения Algorithm Laboratory.

Нормативные документы:

- [`CONTRACT.md`](CONTRACT.md);
- [`DETECTION_ENGINE.md`](DETECTION_ENGINE.md);
- [`PROCESSING_PIPELINE.md`](PROCESSING_PIPELINE.md);
- [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md);
- [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md).

## 1. Границы этапов

### 1.1. M11

M11 отвечает за:

- выполнение Detection Engine в Worker-потоке;
- registry пяти правил;
- пять evaluators: Port Scan, SYN Flood, DNS Burst, Connection Burst,
  Traffic Spike;
- скользящие окна и packet-time eviction;
- suppression и повторные срабатывания;
- создание событий и инцидентов;
- seed дефолтных конфигураций в `DETECTION_RULE`;
- передачу событий, повторов и инцидентов в Q2;
- атомарную персистентность результатов детектирования.

### 1.2. M12

M12 отвечает за пользовательские query use cases, контроллеры, Shell и GUI.
M11.4 не создаёт представления, Qt-контроллеры, навигацию или пользовательские
сценарии запроса событий и правил.

Query-порты и DTO, необходимые M12, должны оставаться стабильными после M11.4.

## 2. RuleConfig → Registry → DetectionRule

### 2.1. Repository port

Существующий контракт не меняется:

```text
DetectionRuleRepositoryPort.load_all() -> tuple[RuleConfig, ...]
DetectionRuleRepositoryPort.save(config: RuleConfig) -> None
```

Repository хранит только пользовательскую конфигурацию правила. Он не отвечает
за evaluator, title или severity.

### 2.2. Registry

Application registry содержит immutable descriptors пяти известных правил:

```text
rule_id -> (title, default severity, evaluator factory)
```

Registry обязан:

1. проверять уникальность `rule_id`;
2. загружать `RuleConfig` через существующий repository port;
3. сопоставлять конфигурацию со статическим descriptor;
4. собирать `DetectionRule`;
5. применять default config только для отсутствующей конфигурации;
6. сохранять пользовательские `enabled`, `window_ms`, `threshold`,
   `cooldown_ms` и `params`.

Итоговая цепочка:

```text
SQLite RuleConfig
    → DetectionRuleRegistry
    → DetectionRule
    → DetectionEngine
```

### 2.3. Неизвестный `rule_id`

Неизвестный `rule_id` не должен молча игнорироваться и не должен создавать
динамическое правило.

- При сборке registry неизвестная сохранённая конфигурация является явной
  ошибкой конфигурации.
- Pipeline не запускает Reader/Worker/Writer при невозможности собрать полный
  registry.
- При попытке сохранить неизвестный `rule_id` repository/application boundary
  возвращает явную ошибку.
- Дубликаты `rule_id` в registry также являются ошибкой сборки.

Так сохраняется детерминированный набор evaluators и исключается выполнение
неизвестной логики.

## 3. Размещение компонентов

### 3.1. Domain

В Domain размещаются pure evaluators правил. Они:

- принимают immutable projections/facts, окно и `RuleConfig`;
- не читают SQLite;
- не знают Worker, Q2, GUI, Scapy и часы реального мира;
- не владеют mutable state;
- возвращают immutable `DetectionResult` либо чистый rule output.

`RuleConfig`, `DetectionRule`, `DetectionResult`, `SecurityEvent` и
`SecurityIncident` остаются domain entities.

### 3.2. Application

В Application размещаются:

- `DetectionRuleRegistry`;
- `DetectionEngine`;
- mutable sliding windows;
- suppression orchestration;
- преобразование результатов evaluators в immutable persistence commands.

Один `DetectionEngine` принадлежит одному Worker-потоку одной capture session.
Его окна не передаются другим потокам и не защищаются дополнительными locks.

### 3.3. Bootstrap

Bootstrap собирает:

- registry;
- загруженные `RuleConfig`;
- evaluators;
- Detection Engine;
- зависимости Worker и persistence.

Глобальный registry и service locator запрещены.

### 3.4. Infrastructure

Infrastructure отвечает за:

- SQLite repository для `RuleConfig`;
- seed дефолтных конфигураций;
- persistence events, repeats и incidents;
- отсутствие SQLite-знаний в Domain и Detection Engine.

Новые внешние зависимости не добавляются.

## 4. Detection Engine и владение состоянием

Mutable state Engine включает sliding windows, suppression state и локальные
связи событий с субъектами.

Правила владения:

- состояние создаётся для конкретной session;
- состояние доступно только Worker-потоку;
- GUI, Reader, Writer и persistence не получают ссылку на windows;
- время eviction берётся из `captured_at_us` фактов;
- полное rescanning истории запрещено;
- windows реализуются bounded `deque` с амортизированной O(1) обработкой;
- закрытие Worker освобождает Engine state после финального batch.

Registry и descriptors immutable. Mutable являются только внутренние windows
и runtime state экземпляра Engine.

Ошибка одного evaluator изолируется по `rule_id`: она журналируется, остальные
правила текущего batch продолжают оцениваться, Worker и pipeline не падают.

## 5. Persistence commands

### 5.1. Существующие команды

Существующие M10/M11.1.2 команды сохраняются:

- `EventCommand(event)` — совместимая команда создания события;
- `RepeatUpdateCommand(event_id, repeat_count, evidence, severity)` — immutable
  payload абсолютного repeat update.

`RepeatUpdateCommand` не превращается в новое событие.

### 5.2. Composite-команды M11.4

Для атомарной связи event и incident M11.4 использует две новые immutable
команды-обёртки в application DTO.

```text
EventIncidentCommand
    event: SecurityEvent
    incident: SecurityIncident
```

Семантика: создать/идемпотентно подтвердить событие и записать актуальный
снимок инцидента одной транзакцией.

```text
RepeatIncidentCommand
    repeat: RepeatUpdateCommand
    incident: SecurityIncident
```

Семантика: применить абсолютный repeat update и соответствующий снимок
инцидента одной транзакцией.

Обе команды:

- frozen и slots-based;
- входят в `WriteCommand`;
- проходят bounded Q2;
- не содержат mutable ссылок;
- не передаются напрямую в GUI.

`EventCommand` и прямой `RepeatUpdateCommand` сохраняются для совместимости с
существующим M10/M11.1.2 каналом. M11.4 engine для результатов, связанных с
инцидентом, обязан использовать composite-команды.

### 5.3. Порядок атомарной записи

В рамках одной Writer-транзакции:

```text
EventIncidentCommand:
    upsert incident
    add event with incident_id
    commit

RepeatIncidentCommand:
    apply absolute repeat update
    if outcome is APPLIED or ALREADY_APPLIED:
        upsert incident
    commit
```

При `EVENT_ABSENT` или `CONFLICT` repeat operation не изменяет incident snapshot.
Эти исходы являются штатными результатами операции и журналируются по
контракту `RepeatApplyOutcome`.

Любая ошибка persistence до подтверждённого commit откатывает всю транзакцию.
Частичное сохранение event и incident запрещено.

## 6. SecurityIncident persistence port

Добавляется отдельный application port, не смешанный с Rule repository:

```text
SecurityIncidentRepositoryPort.upsert(incident: SecurityIncident) -> None
```

Для сохранения связи события с инцидентом event repository получает отдельный
additive метод:

```text
SecurityEventRepositoryPort.add_event_with_incident(
    event: SecurityEvent,
    incident_id: str,
) -> str
```

Существующий `add_event(event)` сохраняется без изменения для backward
compatibility. M11.4 composite command использует только новый метод.

Для повторов добавляется additive persistence-операция:

```text
SecurityEventRepositoryPort.update_repeat(
    command: RepeatUpdateCommand,
) -> RepeatApplyOutcome
```

Операция обновляет абсолютные значения и должна быть идемпотентной:

- `APPLIED` — значение применено;
- `ALREADY_APPLIED` — абсолютное значение уже достигнуто;
- `EVENT_ABSENT` — событие отсутствует;
- `CONFLICT` — в базе уже более новое значение.

Существующие методы и сигнатуры M10 не удаляются и не переопределяются.

## 7. RepeatUpdateCommand и M10 accounting

`RepeatUpdateCommand` всегда содержит абсолютные значения:

- `repeat_count >= 2`;
- полный snapshot `evidence`;
- абсолютный `severity`.

Повторная доставка не увеличивает значение повторно и не создаёт новую строку.

### 7.1. Сохранение существующей семантики

Существующее поле `CommandCounts.events` продолжает означать количество новых
event rows, создаваемых `EventCommand` или `EventIncidentCommand`.

Repeat update не считается новой Security Event. Чтобы не терять accounting,
добавляется отдельное поле:

```text
CommandCounts.repeat_updates
```

Правила:

- `EventCommand` / `EventIncidentCommand`: `commands += 1`, `events += 1`;
- `RepeatUpdateCommand` / `RepeatIncidentCommand`:
  `commands += 1`, `repeat_updates += 1`;
- `FlowBatchCommand`: существующий `flow_rows` без изменений;
- session commands: существующая семантика без изменений.

Существующие `events_written`, `events_not_written` и
`flows_not_persisted` не меняют смысл. Для repeat operations добавляются
отдельные `repeat_updates_written` и `repeat_updates_not_written` в Q2
accounting snapshot. Они не подменяют и не увеличивают `events_written`.

Если расширение публичного `PipelineSnapshot` понадобится M12, оно выполняется
аддитивно и отдельным контрактным решением; M11.4 не меняет смысл старых полей.

## 8. Retry, rollback и outcome_unknown

### 8.1. Ошибка до COMMIT

При ошибке до попытки commit:

1. Writer выполняет rollback;
2. команда помечается retryable;
3. применяется существующая bounded retry policy;
4. после исчерпания повторов команда получает `not_written` accounting;
5. pipeline не сообщает ложный успех.

### 8.2. Неизвестный результат COMMIT

Если commit был начат, но его результат неизвестен:

- команда переводится в `outcome_unknown`;
- она не помечается как `not_written`;
- повторная запись допустима только благодаря идемпотентности;
- terminal/shutdown semantics M10 сохраняются;
- Worker и Pipeline не объявляют данные подтверждённо записанными.

Для composite-команд идемпотентность обеспечивается:

- стабильным event id;
- upsert incident по стабильному incident id;
- абсолютным repeat update;
- `RepeatApplyOutcome` для конфликтов и повторной доставки.

### 8.3. Атомарность

Ни event, ни incident не считаются подтверждёнными по отдельности. Если одна
часть composite command не сохранена, транзакция считается неуспешной и
откатывается. При неизвестном исходе обе части относятся к одному
`outcome_unknown`.

## 9. Q2 и Writer whitelist

Q2 остаётся bounded FIFO queue `WriteCommand`.

Whitelist должна включать:

- существующие M10 commands;
- `RepeatUpdateCommand` для совместимости;
- `EventIncidentCommand`;
- `RepeatIncidentCommand`.

Writer обязан:

- распознавать все команды whitelist;
- не silently ignore ни одну команду;
- считать composite command одной логической persistence operation;
- выполнять её внутри общего transaction/commit protocol;
- сохранять FIFO-порядок относительно Flow, Event и terminal commands.

## 10. Неизменяемые контракты и ограничения

Сохраняются без изменения семантики:

- `FlowAggregatorState.apply() -> AggregationFacts`;
- immutable `AggregationFacts`, `PacketFact`, `NewFlowFact`, `FlowUpdateFact`;
- immutable `DetectionBatch`;
- bounded Q1 и Q2;
- единственный SQLite writer;
- владение flow state Worker-потоком;
- детерминированный packet-time;
- `take_closed`, `take_all_closed`, `finalize`;
- shutdown, drain, retry, rollback и `outcome_unknown` semantics M10;
- отсутствие SQLite в Presentation и Domain;
- отсутствие Scapy в Detection Engine;
- отсутствие новых внешних зависимостей.

Algorithm Laboratory является закрытой зоной:

- его production-код не меняется;
- его тесты не меняются;
- его алгоритмы не переписываются;
- Detection Engine не импортирует и не объединяется с ним.

## 11. Acceptance criteria M11.4

M11.4 принимается только при одновременном выполнении условий:

1. Registry собирает ровно пять известных правил и не принимает неизвестный
   `rule_id`.
2. Все пять evaluators имеют threshold, boundary, disabled и deterministic
   tests.
3. Windows bounded, packet-time based и не требуют rescanning.
4. Ошибка одного evaluator не останавливает остальные правила и Worker.
5. Новое событие и incident сохраняются одной транзакцией.
6. Repeat update идемпотентен, абсолютен и не создаёт новую event row.
7. Repeat accounting отделён от `events` M10.
8. `EVENT_ABSENT`, `CONFLICT`, retry и `outcome_unknown` покрыты тестами.
9. Q2 whitelist и Writer обрабатывают все команды без silent ignore.
10. Existing M10/M11.3 lifecycle, backpressure, shutdown и persistence tests
    не регрессируют.
11. Algorithm Laboratory tests и поведение остаются без изменений.
12. Query use cases и GUI остаются scope M12.

## 12. Закрытие архитектурных вопросов

Следующие решения утверждены для реализации M11.4.

### 12.1. Размещение DTO и команд

Composite-команды и detection-команды размещаются в
`application/dto/detection_dto.py`.

Существующие DTO `network_dto.py` не переносятся и не переопределяются.
`WriteCommand` может расширяться ссылками на новые команды, сохраняя владение
типами в detection DTO и обратную совместимость существующих network DTO.

### 12.2. Repeat accounting

Repeat accounting оформляется отдельным immutable
`CommandAccountingSnapshot`, содержащим как минимум:

```text
repeat_updates_written
repeat_updates_not_written
```

Существующая семантика M10 сохраняется:

- `events_written` и `events_not_written` считают только новые event rows;
- repeat update не считается новой Security Event;
- repeat counters не перегружают существующие поля `events`.

### 12.3. PipelineSnapshot

`PipelineSnapshot` в M11.4 не расширяется.

Repeat accounting остаётся в Q2/Writer accounting snapshot и не добавляется в
публичный pipeline snapshot. Возможное отображение repeat counters относится к
последующим пользовательским сценариям и не входит в M11.4.

### 12.4. Связь Event и Incident

Связь передаётся через `incident_id` на persistence boundary.

`SecurityEvent` не изменяется без доказанной необходимости. Composite-команда
передаёт event и incident раздельно, а persistence adapter получает
`incident_id` при записи события.

Перед реализацией persistence необходимо подтвердить совместимость с текущей
SQLite-схемой:

- колонка `SECURITY_EVENT.incident_id` уже является целевой точкой связи;
- `SECURITY_INCIDENT.id` остаётся стабильным идентификатором инцидента;
- event и incident записываются одной Writer-транзакцией;
- исходная v1-схема не содержала `SECURITY_INCIDENT.max_severity`, хотя поле
  является частью утверждённой доменной сущности и полного incident snapshot;
- поэтому добавлена только forward migration v2 с `max_severity`; v1-файл
  мигрируется без изменения существующих v1 statements.

### 12.5. Pure evaluators

Pure evaluators размещаются в:

```text
domain/security/rules/
```

Они не владеют mutable state и не импортируют Application, Infrastructure,
SQLite, Scapy, Worker или GUI. Windows и registry остаются в Application.

## 13. Оставшиеся вопросы

Архитектурных вопросов из прежнего списка не осталось. Конкретные сигнатуры
persistence-портов, SQL-условия идемпотентного обновления и состав тестовых
doubles реализованы аддитивно и не изменяют утверждённые M10/M11.3 контракты.

## 14. Фактический статус M11.4 Step 8

Проверка выполнена 2026-12-17 в существующем `.venv` Python 3.11.9. Полный
pytest намеренно не запускался согласно gate-ограничению; ниже указаны только
фактически выполненные проверки.

| Область | Статус | Основание |
|---|---|---|
| Registry: пять правил, unknown/duplicate IDs | PASS | `test_rule_registry.py`, orchestration tests |
| Пять evaluators, thresholds, boundaries, disabled, deterministic output | PASS | `test_evaluators.py`, `test_detection_orchestration.py` |
| bounded packet-time Engine windows и eviction | PASS | `test_detection_engine.py` |
| evaluator isolation в Worker | PASS | `test_worker_detection.py` |
| Composite event + incident persistence и rollback | PASS | `test_m11_4_persistence.py` |
| Repeat outcomes, absolute updates и idempotency | PASS | `test_m11_4_persistence.py` |
| Q2 FIFO, overflow, accounting, retry/outcome_unknown | PASS | queueing, Writer, backpressure и shutdown tests |
| SQLite fresh-v2 и existing-v1 migration | PASS | explicit migration probe + `test_database.py` |
| M10/M11.3 lifecycle regression subset | PASS | 507 selected tests passed |
| AST dependency audit | PASS | 101 modules, 238 internal edges, 0 cycles, 0 violations |
| AD-2 import audit | PASS | 0 forbidden imports in pipeline; 0 event-command references in Aggregator/Worker |
| Full automatic PacketSource → Reader → Worker → Engine → Q2 → Writer composition | NOT PROVEN | Worker Engine injection tested directly; `CapturePipeline`/Bootstrap do not currently compose an Engine and window factory |
| Algorithm Laboratory | NOT FULLY RE-RUN | No separate Laboratory package was present; no Laboratory files were changed, but full pytest was prohibited |

Итог Step 8: **CONDITIONALLY ACCEPTED**. Реализованные компоненты M11.4
проверены, но автоматическая composition-root интеграция полного production
пути и полный независимый regression Algorithm Laboratory не объявляются
пройденными. M12 не начинался.
