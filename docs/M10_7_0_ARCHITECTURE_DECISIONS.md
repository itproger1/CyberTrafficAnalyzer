# M10 Step 7.0 — Architecture Decision Gate

Статус: архитектурные решения для Step 7; реализация не входит в этот документ.

Область анализа: текущие `CapturePipeline`, application ports, capture
adapters, `SqlitePersistenceFactory`, `Database`, `AppContainer`,
`build_container()` и `main.py`. Основание требований —
`docs/M10_IMPLEMENTATION_PLAN.md` §§1.1, 4.2, 5.1, 7, 8.4, 9;
`docs/CONTRACT.md` §§3.2, 8, 12–13; `docs/PROCESSING_PIPELINE.md` §§2, 6–8;
корневой `AGENTS.md`.

## 1. Контекст и проблема

M10 Step 7 предписывает расширить composition root: собрать Database,
persistence-компоненты и pipeline в `build_container()`, а
`AppContainer.shutdown()` должен освобождать pipeline и соединения до
`shutdown_logging()`. Тесты `test_container.py` должны покрыть композицию без
запуска GUI.

Большая часть графа уже реализована. `Database`, SQLite repositories,
`SqlitePersistenceFactory`, `CapturePipeline`, `PipelineConfig`, capture
adapters и порты существуют. Текущий Bootstrap содержит только граф
Algorithm Laboratory и logging: Database/factory/pipeline в нём не создаются,
`AppContainer.shutdown()` снимает только logging handlers.

Два жизненных цикла требуют явной композиции:

1. `CapturePipeline` зависит от конкретного `PacketSourcePort` и
   `PacketDecoderPort`, поэтому его нельзя корректно создать в момент
   `build_container()` без конкретного источника/сессии.
2. При `INCOMPLETE_TIMEOUT` Writer может продолжать работу и владеть своим
   SQLite connection. Закрытие Database до завершения Writer нарушит
   установленное Step 6 владение соединением.

Также `DatabaseStartupError` — infrastructure exception, а `main.py` сейчас
обрабатывает startup `OSError`. Способ преобразования ошибки на границе
composition root должен быть определён без импорта Infrastructure в entry point.

## 2. Рассмотренные варианты

### A. Композиция CapturePipeline

**A1. Создать один CapturePipeline в `build_container()`.**

Отклонено. Для экземпляра нужны source и decoder, связанные с конкретным
захватом. `PcapFileSource` требует путь к файлу; live adapters — устройство;
`ScapyPacketDecoder` создаётся для идентификатора сессии. `build_container()`
не получает эти данные. Подстановка placeholder/default source создала бы
фиктивный pipeline, нарушила бы контракты source и не имела бы действительной
сессии.

**A2. Оставить Database/factory в общем контейнере и создавать pipeline при
появлении capture source.**

Выбран как минимальная композиционная модель. Bootstrap создаёт общие
ресурсы один раз. На границе конкретной capture session ему передаются
существующие `PacketSourcePort`, `PacketDecoderPort` и `clock`; он создаёт
`CapturePipeline` с общей `PersistenceFactoryPort`, `PipelineConfig` и
`AnalysisLogger`. Это не добавляет Application use case или новый Application
port.

Для этого `AppContainer` предоставляет bootstrap-level фабричный метод
`create_capture_pipeline(source, decoder, clock) -> CapturePipeline`. Метод
делегирует внутреннему владельцу pipeline, который хранит общие persistence,
config и logger, создаёт pipeline по существующему конструктору и сохраняет
ссылку для последующего shutdown. Внутренний владелец разрешает только один
активный pipeline на AppContainer/Database; создание второго до окончания
первого отклоняется. Это сохраняет единственного SQLite writer без нового
Application port, DTO или use case.

### B. Shutdown при живом Writer

**B1. Всегда вызвать `Database.close()` после возврата из
`CapturePipeline.shutdown()`.**

Отклонено. При timeout Writer ещё может быть жив. `Database.close()` закрывает
отслеживаемые соединения, а writer connection должен закрыться внутри
Writer thread. Вызов закрытия из Bootstrap/main thread был бы cross-thread
close.

**B2. После `INCOMPLETE_TIMEOUT` принудительно закрыть соединение или
остановить Writer.**

Отклонено. Это нарушает владение соединением, не даёт подтверждения COMMIT и
противоречит Step 6: timeout не превращается в успешный shutdown.

**B3. Завершить shutdown только после того, как все pipeline threads
завершились; на timeout сохранить владельцев и отложить закрытие Database и
logging.**

Выбрано как безопасное правило порядка ресурсов. Pipeline инициируется и
ожидается в пределах установленного timeout. Если по его истечении любой
pipeline thread ещё работает, AppContainer не закрывает Database и не вызывает
`shutdown_logging()`. Состояние остаётся incomplete; ссылки на pipeline,
Database и logger сохраняются. После фактического завершения всех pipeline
threads повторный вызов shutdown может выполнить оставшиеся этапы в исходном
порядке.

Это правило не добавляет timeout ожидание, kill или cross-thread close. Однако
текущий `main.py` вызывает `container.shutdown()` один раз в `finally`, а
Step 6 возвращает cached `ShutdownReport` после timeout. Поэтому завершение
отложенной очистки в одноразовом процессе не обеспечено текущим контрактом.
Это ограничение оставлено открытым в §8 и должно быть разрешено до реализации
полного Step 7.3.

### C. DatabaseStartupError на startup boundary

**C1. Импортировать Database exception в `main.py` и ловить его там.**

Отклонено. Это протащило бы Infrastructure-зависимость в entry point,
контракт которого оставляет композицию слоёв за Bootstrap.

**C2. Преобразовать DatabaseStartupError в `OSError`.**

Отклонено. Ошибка миграции, повреждённой базы или lock-конфликта не обязана
быть файловым `OSError`; такое преобразование размывает тип исходной причины.

**C3. Перевести database initialization failure в bootstrap-level startup
exception.**

Выбрано. `DatabaseStartupError` остаётся исходным infrastructure exception и
`__cause__` bootstrap-level ошибки. Bootstrap exception объявляется на
границе `bootstrap.container`; `main.py` импортирует только этот тип из
Bootstrap и отображает его в `EXIT_STARTUP_ERROR`. Существующая обработка
`OSError` остаётся без изменений. Не следует перехватывать произвольные
`Exception` в `main.py` и превращать программные дефекты в штатный startup
отказ.

Инициализация ресурсов в `build_container()` обрамляется cleanup-обработкой:

- если `Database.open()` не завершился, его текущая реализация сама вызывает
  `Database.close()` перед повторным возбуждением исключения;
- если БД уже открыта, а последующая композиция завершилась ошибкой, Bootstrap
  закрывает Database;
- если logging уже настроен, Bootstrap снимает logging handlers при провале
  сборки;
- после провала `build_container()` контейнер не возвращается, следовательно
  `main()` не вызывает `run()` и GUI не запускается.

Исключения, не являющиеся database startup failure, не переводятся в новый
startup exception без необходимости; уже существующее поведение `OSError`
сохраняется.

## 3. Принятые решения

### Решение A — общая инфраструктура и per-session pipeline

`build_container()` создаёт общую инфраструктуру: Settings, logger, Database,
открывает Database, создаёт `SqlitePersistenceFactory` и передаёт
`PipelineConfig` из `Settings.pipeline_config()`. Сам `CapturePipeline` до
получения конкретных source/decoder не создаётся.

При подготовке конкретной capture session Bootstrap использует реальные
`PacketSourcePort`, `PacketDecoderPort`, `clock`, общую persistence factory,
config и logger. Pipeline принадлежит AppContainer lifecycle owner и
управляется его shutdown. В один момент времени допускается не более одного
активного pipeline на Database.

Конкретный Bootstrap API — `AppContainer.create_capture_pipeline(source,
decoder, clock)`. Он возвращает session-bound `CapturePipeline` и одновременно
регистрирует его как активный ресурс AppContainer. После завершения pipeline
владелец может освободить ссылку и разрешить создание следующего.

Конкретный путь/устройство и политика создания source/decoder остаются у
владельца capture request. Это решение не создаёт M10 use case: use cases
захвата остаются работой последующих этапов согласно плану.

### Решение B — shutdown с живым Writer

Writer thread владеет writer connection от входа в
`PersistenceFactoryPort.writer_repositories()` до выхода из context. Только
этот context закрывает writer connection в Writer thread. `Database.close()`
можно вызывать для композиции только после того, как pipeline больше не имеет
работающих threads и writer context уже завершён.

На timeout AppContainer сохраняет Database и logging resources открытыми,
фиксирует incomplete outcome и не сообщает об успешном освобождении ресурсов.
Закрытие Database, затем logging разрешено только после фактического
завершения pipeline. Штатный путь остаётся:

`CapturePipeline shutdown/join → Database.close() → shutdown_logging()`.

Механизм завершения отложенной очистки для одноразового `main.py` отдельно не
определён текущими контрактами; до его решения Step 7.3 не должен заявлять,
что shutdown chain полностью завершён при `INCOMPLETE_TIMEOUT`.

### Решение C — типизация и cleanup startup failure

Bootstrap переводит database initialization failure в собственный тип ошибки,
сохраняя `DatabaseStartupError` как cause. `main.py` ловит только bootstrap
startup exception и текущий `OSError`, печатает startup failure и возвращает
`EXIT_STARTUP_ERROR`. Неуспешная сборка не достигает `container.run()`.

Bootstrap освобождает ранее созданные ресурсы в обратном порядке. Ошибка
`Database.open()` обрабатывается согласно имеющейся гарантии self-cleanup в
`Database.open()`; ошибка более поздней стадии сборки приводит к
`Database.close()` перед `shutdown_logging()`.

## 4. Владение ресурсами и последовательность lifecycle

| Ресурс | Владелец | Создание | Нормальное закрытие |
|---|---|---|---|
| `Database` и process `app.lock` | `AppContainer` | `build_container()` вызывает `Database.open()` | После завершения всех pipeline threads; `Database.close()` |
| `SqlitePersistenceFactory` | `AppContainer` | После открытия Database | Сам не закрывает Database; выдаёт scoped repositories |
| Startup SQLite connection | `PersistenceFactoryPort` scope | Во время старта конкретной сессии до pipeline threads | В startup thread при выходе из context |
| Writer SQLite connection | Writer repository context | Внутри Writer thread | В том же Writer thread при выходе из context |
| `CapturePipeline` | AppContainer lifecycle owner | Только при наличии реальных source/decoder для session | Pipeline shutdown; container не закрывает Database, пока pipeline threads живы |
| Logging handlers | AppContainer/process logging setup | При `build_container()` | После Database.close(); при build failure — cleanup уже настроенного logging |

Порядок успешной сборки: Settings/logger → Database.open (миграции и
orphan-sweep) → persistence factory → container готов к созданию pipeline
для session → GUI run. GUI не запускается из `build_container()`.

Порядок нормального завершения: pipeline drain и join всех его threads →
Writer context закрыл writer connection в Writer thread → Database.close
освобождает app lock → shutdown_logging.

На timeout порядок не перескакивает к Database/logging: оставшиеся resources
не закрываются из чужого потока.

## 5. Sequence diagram shutdown

```mermaid
sequenceDiagram
    participant Main as main.py
    participant App as AppContainer
    participant Pipe as CapturePipeline
    participant Reader as Reader thread
    participant Worker as Worker thread
    participant Writer as Writer thread
    participant Factory as SqlitePersistenceFactory
    participant DB as Database
    participant Log as logging

    Main->>App: shutdown(timeout)
    App->>Pipe: shutdown(timeout)
    Pipe->>Reader: stop / drain / join
    Pipe->>Worker: drain Q1/Q2 / join
    Pipe->>Writer: drain Q2 / final COMMIT / join
    Writer->>Factory: exit writer_repositories context
    Factory->>Factory: close writer connection in Writer thread
    Pipe-->>App: ShutdownReport
    alt all pipeline threads stopped
        App->>DB: close()
        App->>Log: shutdown_logging()
        App-->>Main: cleanup complete
    else INCOMPLETE_TIMEOUT and a thread is alive
        Note over App,DB: Keep Database and logging open; no cross-thread close
        App-->>Main: incomplete; cleanup remains pending
    end
```

Вторая ветвь безопасно сохраняет владение, но её последующее завершение в
one-shot `main.py` не обеспечивается существующим API — см. §8.

## 6. Обязательные инварианты Step 7

1. `build_container()` не создаёт фиктивный CapturePipeline без реального
   `PacketSourcePort` и `PacketDecoderPort`.
2. Bootstrap собирает конкретные adapters; Application продолжает зависеть
   только от Domain и объявленных ports.
3. Не создаются новые M10 use cases без отдельного основания; capture use
   cases остаются вне M10 согласно плану.
4. На одном Database не запускаются одновременно несколько SQLite writers.
5. Q1/Q2 bounded; SQLite writer connection принадлежит только Writer thread;
   никаких изменений Q2 ledger/COMMIT accounting в Bootstrap.
6. При `INCOMPLETE_TIMEOUT` статус не превращается в success, поток не
   убивается, writer connection не закрывается из другого потока.
7. Нормальный порядок закрытия строго pipeline → Database → logging.
8. Ошибка Database initialization очищает уже созданные ресурсы, не создаёт
   GUI и доходит до entry point с различимым startup failure type.
9. GUI не получает Database, persistence factory или writer connection.
10. Domain, DTO, SQLite schema, bounded-context boundaries и Algorithm
    Laboratory остаются неизменными.

## 7. Последствия для Step 7.1–7.3

### Step 7.1 — Database и persistence composition

Предполагаемый scope: `bootstrap/container.py` и аддитивные тесты
`tests/integration/test_container.py`. Собрать Database из уже существующих
Settings, открыть её, создать `SqlitePersistenceFactory`, обеспечить cleanup
при ошибке последующей композиции. Проверить, что build failure не запускает
GUI и не оставляет уже настроенные ресурсы.

### Step 7.2 — per-session pipeline creation

Предполагаемый scope: `AppContainer.create_capture_pipeline()` и его внутренний
Bootstrap lifecycle owner в `bootstrap/container.py`, плюс тесты контейнера.
Создавать pipeline только при передаче source/decoder реальной session;
использовать существующий `PipelineConfig`, `AnalysisLogger` и persistence
factory. Проверить single-writer ограничение и отсутствие database/pipeline
запуска до получения source. Владелец остаётся внутренней композицией, не
Application port и не use case.

### Step 7.3 — shutdown chain и startup failure mapping

Предполагаемый scope: `bootstrap/container.py`, при необходимости
`main.py`, и `tests/integration/test_container.py`. Проверить нормальный порядок
pipeline → Database → logging, startup exception mapping, cleanup при ошибках
сборки, idempotence и отсутствие cross-thread close. Сценарий timeout нельзя
считать законченным, пока не выбран механизм отложенного завершения cleanup.

## 8. Открытый вопрос

**Как завершается отложенный cleanup после `INCOMPLETE_TIMEOUT` в one-shot
`main.py`, не превышая shutdown timeout и не добавляя watcher thread или
cross-thread close?**

Существующие контракты дают только bounded `CapturePipeline.shutdown()` и
проверку `is_running()`. При живом Writer единственные безопасные действия —
сохранить Database/logging открытыми и не объявлять cleanup завершённым. Но
`main.py` вызывает `AppContainer.shutdown()` один раз, а API не предоставляет
completion callback для повторного закрытия после завершения threads. Нельзя
одновременно гарантировать bounded return, полную очистку ресурсов в этом
вызове и отсутствие нового completion mechanism. Step 7.3 требует отдельного
решения владельца; ни kill, ни принудительное закрытие SQLite connection не
являются допустимыми вариантами.
