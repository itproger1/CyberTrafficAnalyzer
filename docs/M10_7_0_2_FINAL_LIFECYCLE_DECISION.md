# M10 Step 7.0.2 — Final Lifecycle Decision

Статус: архитектурное решение для shutdown lifecycle M10 Step 7. Анализ опирается на решения 7.0 и 7.0.1 и на текущие реализации только указанных lifecycle компонентов. Код и тесты не изменялись; GUI и Git не запускались.

## 1. Контекст и цель

Step 7 должен включить Database и persistence factory в общий Bootstrap container, а конкретный CapturePipeline создавать только для реального capture session. При штатном shutdown порядок ресурсов: завершение pipeline threads и Writer persistence context, затем Database, затем logging.

Оставшийся случай — shutdown исчерпал bounded timeout, вернул INCOMPLETE_TIMEOUT, но Writer завершился позже. Pipeline умеет проверить фактическую живость потоков через is_running(), однако повторный shutdown() возвращает неизменный cached ShutdownReport. main.py вызывает container.shutdown() ровно один раз. Сам факт позднего завершения Writer не вызывает дальнейшую очистку container resources.

## 2. Фактические границы

- Writer открывает и закрывает writer connection внутри своего repository context и Writer thread.
- Database.close() закрывает все отслеживаемые connections. Его нельзя вызывать, пока Writer thread жив: это попытка закрыть writer connection из другого потока.
- Database.close() в container-owner thread допустим после того, как все pipeline threads завершились и Writer context вышел.
- shutdown_logging() следует за Database.close(); при живом pipeline преждевременно вызывать ни один из этих шагов нельзя.
- Reader, Worker и Writer — daemon threads. Если main возвращает управление завершению процесса, runtime может прекратить daemon Writer прежде, чем тот штатно выйдет из context. Операционная система освободит process resources, но это не application-level cleanup и не гарантированный Writer context exit.
- Никакое конечное число проверок is_running() не гарантирует, что произвольно задержанный Writer завершится до истечения всех бюджетов. Ожидание без верхней границы нарушило бы bounded shutdown.

## 3. Сравнение вариантов

| Вариант | Новые потоки | CapturePipeline / Writer / report | Кто и где закрывает Database; logging | Timeout, повторный shutdown и завершение процесса | Оценка |
|---|---|---|---|---|---|
| 1. Повторный вызов из существующего lifecycle | Нет, если существующий owner продолжает lifecycle. Сейчас такого повторного вызова нет. | CapturePipeline менять не требуется для проверки is_running(); cached report остаётся прежним. Writer и ShutdownReport/DTO не меняются. | Повторный AppContainer cleanup в owner thread закрывает Database только после is_running() == False, затем logging. | Нужен существующий повторный инициатор, которого нет в main.py. Конечный retry/grace period оставляет возможность позднего Writer; бесконечное ожидание неприемлемо. | Не является рабочим вариантом в текущем one-shot lifecycle. |
| 2. Completion callback от последнего pipeline thread | Сам callback не требует watcher, но достоверное определение «последний» и доставка cleanup владельцу требуют координации. Текущего callback API нет. | Нужен новый completion hook/порт или внутренний callback в Pipeline/Worker/Writer. ShutdownReport/DTO менять не обязательно. Writer не должен закрывать Database; callback из Writer thread не должен напрямую вызывать Database.close(). | Callback должен передать событие владельцу, который закроет Database после завершения всех threads и затем logging. | Добавляет новый механизм и вопросы thread affinity/однократного вызова. При выходе процесса до callback гарантия не действует. | Возможен только с новыми контрактами; избыточен для текущего bounded one-shot решения. |
| 3. Bootstrap lifecycle coordinator | Для автоматического deferred cleanup обычно нужен watcher/coordinator thread либо работающий внешний event loop. Ни того, ни другого для этих ресурсов сейчас нет. | CapturePipeline API можно оставить, если coordinator опрашивает is_running(), но новый coordinator всё равно нужен. Writer/DTO менять не обязательно. | Coordinator после подтверждения остановки всех pipeline threads закрывает Database; затем logging. | Daemon coordinator может быть прекращён вместе с процессом; non-daemon coordinator может удерживать процесс неограниченно при зависшем Writer. Ограниченный coordinator не гарантирует позднее завершение. | Не удовлетворяет одновременно bounded return, гарантию cleanup и завершение при зависании; добавление не оправдано. |
| 4. Принять bounded shutdown как границу application cleanup | Нет. | CapturePipeline, Writer, ShutdownReport и DTO не меняются. AppContainer публикует/возвращает результат cleanup; при timeout сохраняет ресурсы и не объявляет успех. | В обычном полном shutdown container owner закрывает Database, затем logging. При timeout не закрывает ни Database, ни logging; process exit освобождает OS resources. | Повторный вызов остаётся идемпотентным. При позднем Writer, пока процесс ещё жив, нет обещания автоматического cleanup. Если процесс завершается, штатный application cleanup не гарантируется. | Выбрано: минимально, честно отражает возможности и не добавляет новый механизм синхронизации. |

## 4. Окончательное решение

Выбрать вариант 4: bounded timeout является границей гарантии application-level shutdown. Не добавлять watcher/coordinator thread и не вводить completion callback только ради deferred cleanup.

### Сценарий A — штатное завершение

Если все стадии завершаются в пределах бюджета, AppContainer получает полный результат pipeline shutdown. После фактического завершения Reader, Worker и Writer, включая выход Writer из persistence context, container owner закрывает Database, затем logging. Cleanup идемпотентен. Итог процесса может быть штатным только если pipeline report не INCOMPLETE_TIMEOUT и все container resources закрыты.

### Сценарий B — timeout, затем позднее завершение Writer

Вызвавший получает INCOMPLETE_TIMEOUT; этот report не изменяется позднее. AppContainer удерживает Database и logging открытыми и не закрывает writer connection. Writer, если продолжает работу, сам завершает repository context и закрывает connection в собственном потоке.

Текущий процесс не имеет гарантированного следующего cleanup инициатора. Если Writer завершится, пока процесс ещё жив, его connection будет закрыт Writer context, но Database/app lock и logging могут оставаться открытыми до завершения процесса. Если процесс завершится раньше Writer, штатный выход Writer из context не гарантирован; завершение процесса освобождает OS handles/connections. Архитектура не заявляет, что в сценарии B обязательно выполнится Database.close() или shutdown_logging().

Чтобы не сообщать ложный успех процесса, Bootstrap shutdown должен сообщать неполный результат вызывающему, а main.py должен сохранять неуспешный exit outcome при INCOMPLETE_TIMEOUT. Это не меняет семантику ShutdownReport и не превращает timeout в завершение pipeline. Точный код возврата следует связать с уже принятым контрактом кодов завершения; если подходящего кода нет, это уточняется в Step 7.3 без изменения pipeline DTO.

## 5. Lifecycle ownership

| Ресурс / действие | Владелец | Поток и условие |
|---|---|---|
| Writer repository context и writer connection | SQLiteWriter | Создаются и закрываются только Writer thread; закрытие выполняет context exit. |
| CapturePipeline session | AppContainer lifecycle owner | Pipeline существует только после передачи настоящих source и decoder. |
| Database и process lock | AppContainer | Закрываются container-owner thread только после завершения всех pipeline threads. При timeout остаются открыты. |
| Logging handlers | AppContainer/process composition | Закрываются последними, только после Database.close() в штатном cleanup. При timeout остаются активны до окончания процесса. |
| Q1/Q2 и accounting | CapturePipeline/Worker/Writer по Step 6 контрактам | Shutdown coordinator не изменяет queues, ledger, retry либо commit state. |
| ShutdownReport | CapturePipeline, immutable result | Cached timeout report остаётся неизменным после позднего завершения. |

## 6. Sequence diagram: штатное завершение

~~~mermaid
sequenceDiagram
    participant Main as main.py
    participant App as AppContainer
    participant Pipe as CapturePipeline
    participant Reader as Reader thread
    participant Worker as Worker thread
    participant Writer as Writer thread
    participant Factory as writer repository context
    participant DB as Database
    participant Log as logging

    Main->>App: shutdown()
    App->>Pipe: shutdown(bounded timeout)
    Pipe->>Reader: drain and join
    Pipe->>Worker: drain Q1/Q2 and join
    Pipe->>Writer: drain Q2, final COMMIT and join
    Writer->>Factory: exit context
    Factory->>Factory: close writer connection in Writer thread
    Pipe-->>App: completed report; all stages stopped
    App->>DB: close() in container-owner thread
    App->>Log: shutdown_logging()
    App-->>Main: cleanup complete
    Main-->>Main: return successful process outcome
~~~

## 7. Sequence diagram: INCOMPLETE_TIMEOUT

~~~mermaid
sequenceDiagram
    participant Main as main.py
    participant App as AppContainer
    participant Pipe as CapturePipeline
    participant Writer as Writer thread
    participant Factory as writer repository context
    participant DB as Database
    participant Log as logging
    participant OS as process runtime

    Main->>App: shutdown()
    App->>Pipe: shutdown(bounded timeout)
    Pipe->>Writer: wait within remaining budget
    Writer-->>Pipe: still alive
    Pipe->>Pipe: cache immutable INCOMPLETE_TIMEOUT report
    Pipe-->>App: incomplete report
    App->>Pipe: is_running()
    Pipe-->>App: true
    Note over App,DB: Keep Database open; do not cross-close writer connection
    Note over App,Log: Keep logging active; no later callback is guaranteed
    App-->>Main: incomplete shutdown outcome
    Main-->>OS: return non-success process outcome
    alt Writer exits before process termination
        Writer->>Factory: exit context
        Factory->>Factory: close writer connection in Writer thread
        Note over DB,Log: Database and logging cleanup still is not triggered
    else process terminates while Writer is alive
        OS->>OS: reclaim process handles and connections
        Note over Writer,OS: Writer context exit is not guaranteed
    end
~~~

## 8. Последствия для Step 7.1–7.3

- **7.1:** composition Database и SqlitePersistenceFactory остаётся в Bootstrap; cleanup при ошибке сборки выполняется в обратном порядке. Pipeline ещё не существует.
- **7.2:** AppContainer создаёт только session-bound pipeline из реальных source/decoder и удерживает единственного pipeline owner. Никаких фиктивных объектов и новых use cases.
- **7.3:** реализовать bounded pipeline shutdown; при полном завершении закрывать pipeline → Database → logging. При INCOMPLETE_TIMEOUT сохранить ссылки/ресурсы до окончания вызова, вернуть неполный исход вызывающему и не запускать Database/logging close. Повторный container shutdown должен быть идемпотентным и не переинтерпретировать cached pipeline report как success.
- **main.py:** отразить неполный container cleanup неуспешным exit outcome, сохранив существующий startup error mapping. Не делать бесконечные retry/join.
- Поздний Writer completion не инициирует container cleanup автоматически; это документированное ограничение выбранной архитектуры, а не обещание deferred cleanup.
- Не менять Q1/Q2 accounting, retry, COMMIT state machine, DTO, SQLite schema, Domain или Algorithm Laboratory.

## 9. Файлы, требуемые при реализации

Минимальный предполагаемый scope по решениям Step 7.0–7.0.2:

Production:

- src/cybertraffic_analyzer/bootstrap/container.py — Database/factory composition, per-session pipeline owner, bounded/idempotent shutdown и результат cleanup.
- src/cybertraffic_analyzer/main.py — преобразование неполного shutdown в неуспешный итог процесса без импорта Infrastructure.

Тесты:

- tests/integration/test_container.py — composition, реальный per-session pipeline lifecycle, штатный порядок закрытия, timeout не закрывает Database/logging, идемпотентность.
- tests/integration/test_main.py — exit outcome при timeout и штатном cleanup (новый файл, если тесты main не существуют).

Документация, если критерии Step 7 требуют их актуализации:

- docs/M10_IMPLEMENTATION_PLAN.md — закрепить поведение process exit при INCOMPLETE_TIMEOUT и отсутствие гарантии deferred cleanup.
- docs/M10_7_0_ARCHITECTURE_DECISIONS.md — согласовать ранее оставленное обещание «повторный вызов может завершить cleanup» с финальным bounded решением.

Не предполагается менять CapturePipeline, Writer, ShutdownReport, DTO, ports, SQLite schema, Database или persistence factory для этого решения. Если Step 7 implementation вскроет необходимость такого изменения, это выходит за данное архитектурное решение и требует отдельной проверки.

## 10. Остаточные риски и ограничения

1. При timeout приложение намеренно не закрывает Database и logging на уровне приложения. Если процесс затем заканчивается, освобождение остаётся за runtime/OS.
2. Поздний Writer может успеть закрыть свой connection в своём thread, но без отдельного инициатора Database.close() и shutdown_logging() не последуют.
3. Если Writer зависает, bounded shutdown возвращает управление, но выбранная политика не гарантирует, что SQLite transaction завершится до процесса exit. INCOMPLETE_TIMEOUT остаётся явным неуспешным исходом.
4. Не определён существующий process exit code для shutdown timeout. Step 7.3 должен выбрать/переиспользовать неуспешный код в main.py, не меняя ShutdownReport.
5. Удержание logging после timeout сохраняет возможность поздней диагностики пока процесс жив; оно не гарантирует записи финального сообщения при внезапном завершении процесса.
6. Повторный вызов pipeline.shutdown() не пересчитывает report; container обязан использовать pipeline.is_running() только как наблюдение, а не считать повторный вызов механизмом deferred cleanup.

## 11. Инварианты

- Writer connection закрывает только Writer thread через выход из repository context.
- Bootstrap не закрывает writer connection напрямую.
- Database закрывается после завершения всех pipeline threads.
- Logging закрывается после Database.
- Потоки не убиваются; shutdown bounded и timeout остаётся timeout.
- Q1/Q2 accounting, retry и commit state machine не меняются.
- CapturePipeline создаётся только для реального capture session.
- Algorithm Laboratory и bounded-context boundaries остаются изолированными.
- Новые зависимости и application use cases не добавляются.

