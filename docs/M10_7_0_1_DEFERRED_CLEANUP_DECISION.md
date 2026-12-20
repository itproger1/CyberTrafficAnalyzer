# M10 Step 7.0.1 — Deferred Cleanup Lifecycle Decision

Статус: целевой READ-ONLY анализ; документ фиксирует фактические возможности текущих API и границы гарантии очистки после INCOMPLETE_TIMEOUT.

Область: CapturePipeline, PacketReader, ProcessingWorker, SQLiteWriter, Q2 accounting, persistence context, Database.close(), AppContainer.shutdown() и main.py. Код и тесты не изменялись; GUI и тесты не запускались.

## 1. Точная проблема

CapturePipeline.shutdown(timeout_s) ждёт Reader, Worker и Writer в пределах одного общего deadline. Если любой wait_done() возвращает False, pipeline создаёт immutable ShutdownReport со статусом INCOMPLETE_TIMEOUT, сохраняет его в _shutdown_report и возвращает вызывающему. Потоки созданы как daemon threads. После возврата вызывающий обязан оставить Database и logging живыми, пока Writer завершает persistence context: writer connection закрывается только самим Writer thread.

Текущий AppContainer.shutdown() этого lifecycle не координирует и сразу вызывает shutdown_logging(). В текущем AppContainer нет Database или CapturePipeline, однако решение Step 7.0 предусматривает их добавление и задаёт порядок pipeline → Database → logging. main.main() в finally вызывает container.shutdown() один раз. Текущих механизмов, которые гарантированно продолжат cleanup после этого вызова, не обнаружено.

## 2. Фактическое поведение API

### CapturePipeline

- is_running() каждый раз проверяет живость Reader, Worker и Writer через Thread.is_alive(). После INCOMPLETE_TIMEOUT этот API может определить, что все потоки завершились, если вызвать его позднее.
- Повторный shutdown() первым делом возвращает сохранённый _shutdown_report. Он не повторяет join и не обновляет report. Это сохраняет неизменность ранее выданного отчёта, но не завершает cleanup.
- wait_done() каждой стадии выполняет ограниченный Thread.join() и проверяет is_alive(). Pipeline не предоставляет отдельного completion callback/future для container.

### Writer и SQLite connection

Writer открывает writer_repositories() внутри run() и держит context в течение своего цикла. SqlitePersistenceFactory открывает connection в этом же потоке и закрывает его в finally при выходе из context. SQLiteWriter.is_closed выставляется в финале тела Writer, а is_running() проверяет Thread.is_alive().

Пока Writer жив, AppContainer не должен закрывать Database: Database.close() обходит отслеживаемые connections и вызывает connection.close() из потока-владельца контейнера. Это cross-thread close и нарушает ownership Step 6 и sqlite3 check_same_thread.

После завершения Writer его context уже закрыл connection в правильном потоке. Только после фактического завершения всех pipeline threads container lifecycle owner может закрыть Database и освободить process lock. Повторное закрытие уже закрытого connection подавляется текущим кодом, но это не разрешает вызывать Database.close(), пока Writer жив.

### AppContainer и entry point

Сейчас AppContainer.shutdown() только снимает logging handlers; защиты от преждевременного или двойного закрытия ресурсов нет. main.py имеет один finally с одним вызовом shutdown. Других текущих компонентов, которые позднее проверили бы этот pipeline и продолжили container cleanup, не обнаружено. is_running() наблюдает состояние, но не планирует продолжение lifecycle.

## 3. Сравнение вариантов

| Вариант | Инициатор и проверка Writer | Где закрывается Database / logging | Двойное закрытие и завершение процесса | Оценка |
|---|---|---|---|---|
| 1. Повтор shutdown из существующего lifecycle | Существующий владелец проверяет pipeline.is_running() и повторно вызывает cleanup после завершения. Но повторный pipeline.shutdown() возвращает cache; контейнеру всё равно нужно проверять живость. Текущий main.py не имеет повторного lifecycle-вызова. | Database закрывает вызывающий container owner после подтверждения, что pipeline завершён; затем вызывается shutdown_logging(). | Идемпотентный флаг контейнера мог бы защитить закрытие. Для позднего вызова нужен компонент, который продолжит работу. Конечное число проверок не гарантирует завершения, ожидание до завершения не ограничено при зависшем Writer. | Наименьшая сложность при наличии повторного owner, которого сейчас нет. |
| 2. Completion callback или watcher | Writer/pipeline уведомляет lifecycle owner по завершении; callback либо watcher повторно проверяет все потоки. | Callback из Writer не может сам закрыть Database: это закрывает connection не из его потока. Управление должно перейти container owner. Watcher мог бы закрыть Database сам, если станет её владельцем. | Требуются одноразовая передача владения, защита от двойного close, удержание контейнера и поведение при завершении процесса. Это новый механизм и изменение контрактов. | Может обеспечить deferred cleanup, но сейчас отсутствует; watcher без отдельного обоснования не добавляется. |
| 3. Перенести финальную очистку на другой существующий компонент | main.py/GUI lifecycle либо иной существующий owner повторно опрашивает pipeline. После единственного finally такого owner не найдено. | main/container owner закрывает Database после проверки, затем logging. Передача закрытия Writer нарушает ownership. | Main может удержать container и закрыть ровно один раз, но должен продолжать работать. Бесконечное ожидание нарушит bounded return; конечное ожидание не гарантирует позднее завершение. Daemon Writer может быть остановлен завершением процесса. | Невозможно на текущих компонентах без изменения lifecycle либо ослабления одной из гарантий. |

## 4. Решение и граница гарантии

Безопасно гарантировать deferred cleanup текущими контрактами нельзя. Нельзя одновременно обеспечить bounded return из shutdown, позднее закрытие ресурсов после произвольно позднего завершения Writer, отсутствие нового механизма продолжения lifecycle и отсутствие принудительного завершения. Если Writer может оставаться живым неопределённо долго, конечное число повторных проверок не докажет его завершение; ожидание до завершения не имеет верхней границы.

Минимальная безопасная политика для Step 7.3 до отдельного решения владельца:

1. При INCOMPLETE_TIMEOUT контейнер сохраняет ссылки на pipeline, Database и logger; не вызывает Database.close() и shutdown_logging().
2. ShutdownReport остаётся cached и неизменным. Текущее состояние доступно через CapturePipeline.is_running(); повторный shutdown() не означает ожидания или завершения deferred cleanup.
3. Если внешний lifecycle owner позднее снова вызывает container cleanup, он сначала подтверждает завершение всех pipeline threads, затем закрывает Database и после этого вызывает shutdown_logging(). Это условный путь, не гарантия текущего main.py.
4. Если main() возвращает управление процессу с живым daemon Writer, процесс может завершиться прежде, чем Writer выполнит finally. Приложение не должно утверждать, что connection штатно закрыт. Освобождение ресурсов ОС при завершении процесса не эквивалентно контролируемому cleanup.

Вариант 1 — наименее сложный только при наличии повторно вызывающего lifecycle owner. Сейчас его нет. Варианты 2 и 3 нельзя считать существующими решениями без разрешения на изменение lifecycle/контрактов. Требование безопасного deferred cleanup и одноразовый entry point остаются несовместимыми.

## 5. Lifecycle sequence при timeout и условном позднем cleanup

~~~mermaid
sequenceDiagram
    participant Main as main / container owner
    participant Pipe as CapturePipeline
    participant Writer as Writer thread
    participant Factory as persistence context
    participant DB as Database
    participant Log as logging

    Main->>Pipe: shutdown(bounded timeout)
    Pipe->>Writer: wait_done(remaining budget)
    Writer-->>Pipe: timeout; thread still alive
    Pipe->>Pipe: cache INCOMPLETE_TIMEOUT report
    Pipe-->>Main: immutable incomplete report
    Note over Writer,Factory: Writer still owns its connection/context
    Main->>Pipe: is_running()
    Pipe-->>Main: true
    Note over Main,Log: Do not close Database or logging here
    Writer->>Factory: finish work / exit context
    Factory->>DB: close writer connection in Writer thread
    Writer-->>Pipe: thread terminates
    Note over Main: A later owner invocation is required; current main has none
    Main->>Pipe: is_running() [if lifecycle is invoked again]
    Pipe-->>Main: false
    Main->>DB: close() in container-owner thread
    Main->>Log: shutdown_logging()
~~~

Переходы после возврата main() не гарантированы: поздний вызов возможен только при наличии повторного инициатора.

## 6. Правила владения

1. Writer thread владеет writer repository context и SQLite connection; connection закрывается выходом из этого context.
2. AppContainer владеет Database/process lock и вызывает Database.close() только после фактического завершения всех pipeline threads.
3. Container owner закрывает Database в своём потоке, затем вызывает shutdown_logging().
4. CapturePipeline.shutdown() возвращает ограниченный по времени результат и кеширует его; cached report не означает завершение ресурсов.
5. CapturePipeline.is_running() сообщает фактическую живость стадий, но не является механизмом отложенного вызова cleanup.
6. Ни Writer, ни callback в Writer не закрывает Database из Writer thread.
7. После timeout Database и logging остаются открытыми до безопасного container-owner cleanup. Без повторного owner штатное закрытие до конца процесса не гарантируется.

## 7. Последствия для Step 7.3

- Реализовать штатную последовательность pipeline drain/join → Database.close() → shutdown_logging() и идемпотентность закрытия.
- При timeout сохранять ресурсы открытыми и сообщать incomplete outcome; не вызывать Database.close() при живом pipeline.
- Не заявлять, что одноразовый main.finally гарантирует позднюю очистку.
- Чтобы гарантировать deferred cleanup до штатного завершения процесса, требуется отдельное решение владельца: разрешить повторно работающий lifecycle owner/callback, изменить политику удержания процесса либо принять, что application-level cleanup после timeout может не завершиться до окончания процесса.
- Не использовать принудительное закрытие connection, kill потока или бесконечный join.

## 8. Открытый вопрос

Какое поведение утверждается при INCOMPLETE_TIMEOUT в одноразовом desktop процессе: (a) разрешить новый lifecycle механизм, удерживающий owner до завершения Writer; (b) разрешить завершение процесса без application-level cleanup после bounded timeout; либо (c) изменить политику timeout/выхода? До ответа гарантия deferred cleanup отсутствует.

