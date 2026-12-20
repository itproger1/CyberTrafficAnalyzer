# Архитектура CyberTraffic Analyzer

Документ описывает фактическую архитектуру приложения. Имена, сигнатуры и правила
импортов заданы контрактом [`CONTRACT.md`](CONTRACT.md); алгоритмы —
[`ALGORITHMS.md`](ALGORITHMS.md).

## 1. Общая архитектура

Приложение построено по **Clean Architecture** с элементами **гексагональной
архитектуры** (Ports & Adapters) и DDD. Пять пакетов верхнего уровня:

| Пакет | Роль |
|---|---|
| `domain` | бизнес-правила: чистые функции и неизменяемые сущности |
| `application` | сценарии использования (use cases), DTO, порты, разбор ввода, история |
| `infrastructure` | адаптеры: экспортёры CSV/JSON, логгер, настройки |
| `presentation` | Qt-интерфейс: вьюхи, компоненты, контроллер, тема |
| `bootstrap` | composition root: сборка графа зависимостей |

Прикладные правила, проверяемые на ревью:

1. Домен — чистые функции: без I/O, без глобальных изменяемых переменных, исходные
   данные не мутируются, возврат — новые кортежи.
2. `transform_matrix` обязан вызывать `transform_sequence` — вторая реализация формулы
   `f(x)` в проекте запрещена (единственность закреплена тестом со шпионом).
3. Единственная классификация символа — `classify_character`; другие модули её только
   вызывают.
4. Исключения не выпускаются наружу из GUI: контроллер перехватывает `DomainError`,
   `ValueError`, `OSError` и возвращает `Outcome`-датакласс с `ok=False`.
5. Неизменяемость: `@dataclass(frozen=True, slots=True)`; единственный изменяемый
   объект — `OperationHistory` (только память процесса).

## 2. Ответственность слоёв

### Domain (`src/cybertraffic_analyzer/domain/`)

- `exceptions.py` — `DomainError` и подтипы: `UnsupportedValueTypeError`,
  `EmptyInputError`, `InvalidDimensionError`, `SizeMismatchError`,
  `InvalidMatrixShapeError`, `ExportError`. Сообщения на русском.
- `entities/analysis_result.py` — `ArrayAnalysis`, `MatrixAnalysis`,
  `StringStatistics` (frozen+slots), `CharacterClass` (`StrEnum`:
  `letter`/`digit`/`space`/`other`).
- `services/transformation_service.py` — `transform_value`, `transform_sequence`,
  `transform_matrix`.
- `services/array_analysis_service.py` — `is_odd`, `count_odd`, `count_odd_matrix`,
  `analyze_array`, `analyze_matrix`.
- `services/string_analysis_service.py` — `classify_character`, `count_letters`,
  `analyze_text`.

Разрешённые импорты: только stdlib `dataclasses`, `enum`, `typing`,
`collections.abc`. Ни PySide6, ни `csv`, ни `json`, ни другой слой.

### Application (`application/`)

- `ports.py` — ровно два Protocol-порта: `ResultsExporter.export(subject, path)` и
  `AnalysisLogger.info/warning/error(message, /, **fields)`.
- `dto/analysis_dto.py` — `ExportFormat`, `ExportSubject`, запросы/результаты
  (`OneDimensionalRequest/Result`, `TwoDimensionalRequest/Result`,
  `StringRequest/Result`, `ExportRequest/Result`).
- `parsing.py` — `parse_dimension`, `parse_integer_sequence`, `parse_integer_matrix`;
  разделители `;` `,` `\n` `\t` пробел (regex `[;,\s]+`).
- `operation_history.py` — `OperationKind`, `OperationRecord`, `SessionTotals`,
  `OperationHistory`.
- `use_cases/` — `AnalyzeOneDimensionalArrayUseCase`,
  `AnalyzeTwoDimensionalArrayUseCase`, `AnalyzeStringUseCase`,
  `ExportAnalysisUseCase`; у каждого — метод `execute(request) -> Result`.

Шаблон сценария: вызвать домен → записать `OperationRecord` в историю →
`logger.info(...)` → вернуть результат-датакласс. Проверки домена сценарий не
дублирует (иначе два источника истины); своя ответственность сценария — валидные
границы приложения (пусто, размерность, рваные строки — через `parsing.py` и
преусловия домена).

### Infrastructure (`infrastructure/`)

- `config/settings.py` — `Settings.from_env()`: 8 переменных `CTA_*`, снисходительная
  валидация (некорректное значение → дефолт, запуск не прерывается).
- `logging/logger.py` — `configure_logging` (идемпототентна: свои обработчики помечены
  `_cybertraffic_managed`, чужие не трогаются), `shutdown_logging`, `get_logger`,
  `StandardLogger` (адаптер порта `AnalysisLogger`).
- `exporters/serialization.py` — единый набор полей выгрузки: `analysis_type_of`,
  `result_to_mapping`, `flatten_rows`.
- `exporters/csv_exporter.py` — `CsvResultsExporter` (`utf-8-sig`, BOM);
  `exporters/json_exporter.py` — `JsonResultsExporter` (`utf-8`,
  `ensure_ascii=False`, `indent=2`). Оба реализуют порт `ResultsExporter`;
  `OSError` превращают в `ExportError`.

### Presentation (`presentation/`)

- `styles/theme.py` — палитра, типографика, отступы, `build_stylesheet`; PySide6
  не импортирует (pure-string модуль, тестируется без `QApplication`).
- `components/` — `Sidebar`, `ResultCard` + `render_metric_cards`, `DataTable`.
- `controllers/analysis_controller.py` — `AnalysisController`: единственная точка
  касания GUI и application. Методы: `analyze_array`, `analyze_matrix`,
  `analyze_text`, `export`, `suggest_export_path`, `preferred_export_format`,
  `generate_array`, `generate_matrix`, `random_values`, `random_matrix`,
  `session_totals`, `recent_operations`, `array_rows`, `matrix_rows`, `string_rows`,
  `matrix_header`, `matrix_source_rows`, `matrix_transformed_rows`, `history_rows`.
  Возвращает `Outcome`-датаклассы (`ok`, данные, `error_message`).
- `views/` — `DashboardView`, `ArrayView`, `MatrixView`, `StringView`,
  `HistoryView`; контракт вьюхи: `View(controller, parent=None)` + `refresh()`.
- `windows/main_window.py` — `MainWindow`: sidebar + стек вьюхов.
- `app.py` — `WindowSpec`, `apply_theme`, `run_gui(controller, spec) -> int`.

Запрещено: импортировать `infrastructure.*` (в том числе `Settings`) и `bootstrap`.

### Bootstrap (`bootstrap/`) и точки входа

- `bootstrap/container.py` — `AppContainer` (frozen, slots) и `build_container(env, *,
  logger, exporters, history)`.
- `main.py` — `main() -> int`: собрать контейнер, `container.run()`, в `finally` —
  `container.shutdown()`; `EXIT_STARTUP_ERROR = 1`.
- `run.py` (вне пакета) — добавляет `src/` в `sys.path` до импорта пакета и вызывает
  `main()`. Единственное разрешённое место с `sys.path`-манипуляцией.

## 3. Направление зависимостей

Матрица импортов (контракт §3.2) — зависимость всегда смотрит внутрь, к домену:

| Импортер | Разрешено | Запрещено |
|---|---|---|
| `domain` | stdlib: `dataclasses`, `enum`, `typing`, `collections.abc` | PySide6, csv, json, logging, os, pathlib, любой слой |
| `application` | `domain`; stdlib: `dataclasses`, `datetime`, `typing`, `re`, `collections.abc`, `enum`, `pathlib` (только тип `Path`) | PySide6, csv, json, конфигурация логгера |
| `infrastructure` | `domain`, `application` (dto, ports); stdlib: `csv`, `json`, `logging`, `os`, `pathlib`, `io`, `datetime` | `presentation` |
| `presentation` | `domain` (сущности как типы), `application` (use cases, ports, history, parsing), PySide6; stdlib: `logging`, `pathlib`, `random`, `typing` | `infrastructure.*` (в т. ч. `Settings`), `bootstrap` |
| `bootstrap` | все слои | создание виджетов (PySide6) |
| `main.py` / `run.py` | `bootstrap`, `presentation.app.run_gui`, `infrastructure.config.Settings` | домен, use cases напрямую |

Направление зависимостей между слоями (зависимость всегда смотрит к домену):

```mermaid
graph TD
    ENTRY["main.py / run.py"] --> BOOT["bootstrap"]
    BOOT --> PRES["presentation"]
    BOOT --> INFRA["infrastructure"]
    BOOT --> APP["application"]
    PRES --> APP
    INFRA --> APP
    APP --> DOM["domain"]
    INFRA --> DOM
    PRES -. "только типы" .-> DOM

    style DOM fill:#1f3b2a,color:#fff
    style APP fill:#1f2f4b,color:#fff
    style INFRA fill:#4b3a1f,color:#fff
    style PRES fill:#3a1f4b,color:#fff
```

Компонентная архитектура (модули и связи внутри слоёв):

```mermaid
graph TD
    subgraph entry["Точки входа"]
        RUN["run.py"]
        MAIN["main.py"]
    end
    subgraph bootstrap["bootstrap"]
        CONTAINER["container.py<br/>build_container()"]
    end
    subgraph presentation["presentation"]
        APP["app.py<br/>run_gui, WindowSpec"]
        CTRL["AnalysisController"]
        VIEWS["views / components /<br/>windows / theme"]
    end
    subgraph application["application"]
        UC["use_cases (4)"]
        PARSING["parsing"]
        HISTORY["OperationHistory"]
        PORTS["ports:<br/>ResultsExporter,<br/>AnalysisLogger"]
        DTO["dto"]
    end
    subgraph infrastructure["infrastructure"]
        CSV["CsvResultsExporter"]
        JSON["JsonResultsExporter"]
        LOG["StandardLogger"]
        SETTINGS["Settings"]
    end
    subgraph domain["domain"]
        SERVICES["services:<br/>transformation,<br/>array_analysis,<br/>string_analysis"]
        ENTITIES["entities:<br/>ArrayAnalysis,<br/>MatrixAnalysis,<br/>StringStatistics"]
        EXC["exceptions"]
    end

    RUN --> MAIN
    MAIN --> CONTAINER
    MAIN --> APP
    MAIN --> SETTINGS
    CONTAINER --> CSV & JSON & LOG & SETTINGS
    CONTAINER --> UC & HISTORY
    CONTAINER --> CTRL
    CONTAINER --> APP
    APP --> VIEWS
    VIEWS --> CTRL
    CTRL --> UC & PARSING & HISTORY & DTO
    CTRL -. "типы" .-> ENTITIES
    UC --> SERVICES
    UC --> DTO & PORTS & HISTORY
    CSV & JSON -. "реализуют порт" .-> PORTS
    LOG -. "реализует порт" .-> PORTS
    UC --> ENTITIES
    SERVICES --> ENTITIES & EXC

    style domain fill:#1f3b2a,color:#fff
    style application fill:#1f2f4b,color:#fff
    style infrastructure fill:#4b3a1f,color:#fff
    style presentation fill:#3a1f4b,color:#fff
```

Стрелка означает «импортирует / знает о»; пунктир — реализацию протокола или
использование только как типа. Циклов нет и быть не может: bootstrap → presentation
— единственное «нисходящее» знание, presentation → bootstrap запрещён.

## 4. Composition Root и внедрение зависимостей

`build_container()` — **единственное** место, где конкретные адаптеры создаются и
вручаются сценариям. Порядок сборки:

1. `Settings.from_env(env)` — настройки;
2. `configure_logging(settings)` — один раз на сборку (идемпототентно);
3. адаптеры: `StandardLogger`, `CsvResultsExporter`, `JsonResultsExporter`,
   `OperationHistory` — либо подмены из именованных аргументов (точка для тестов);
4. каждый use case создаётся **один раз** и тот же экземпляр передаётся в
   `AnalysisController` (общая `OperationHistory`);
5. результат — frozen-датакласс `AppContainer` c полями `settings`, `logger`,
   `history`, `exporters`, `analyze_1d`, `analyze_2d`, `analyze_string`, `export`,
   `controller`, `window`.

Внедрение — только через конструкторы (constructor injection). Глобального реестра
нет, Service Locator запрещён. Presentation не видит `Settings`: bootstrap передаёт
в `run_gui` только `WindowSpec(title, width, height)` и готовый контроллер.

## 5. Порты и адаптеры

| Порт (`application/ports.py`) | Адаптеры (`infrastructure/`) | Контракт |
|---|---|---|
| `ResultsExporter` | `CsvResultsExporter` (`utf-8-sig`), `JsonResultsExporter` (`utf-8`) | `export(subject, path) -> Path`; `OSError` → `ExportError` |
| `AnalysisLogger` | `StandardLogger` поверх `logging` | `info/warning/error(message, /, **fields)`; формат `текст \| ключ='значение'` |

Сценарии зависят от Protocol, а не от модулей `csv`/`json`/`logging`. Замена
адаптера (например, in-memory экспортёр в тесте) не меняет ни домен, ни сценарий.

## 6. Жизненный цикл

```
run.py → main()
  → build_container()        # настройки → логирование → адаптеры → use cases → контроллер
  → container.run()          # run_gui(controller, window): QApplication, MainWindow, exec()
  ← код завершения Qt
  → finally: container.shutdown()   # shutdown_logging(): снять свои обработчики
```

Ошибки сборки контейнера (например, недоступный файл журнала → `OSError`)
перехватываются в `main()`; возвращается `EXIT_STARTUP_ERROR = 1`, обработчики
журнала освобождаются в `finally`.

## 7. Обработка ошибок

Разделение ответственности за проверками (контракт §3.3):

| Проверка | Где живёт |
|---|---|
| Тип элемента не `int` / `bool` → `UnsupportedValueTypeError` | domain |
| Пусто, размерность ≤ 0, не то число элементов, рваные строки матрицы | application (`parsing.py` + use cases) |
| Разбор текста поля и разделителей | application (`parsing.py`) |
| Показ сообщения, подсветка поля, `QFileDialog` | presentation |
| Кодировка, файл, BOM, `OSError` → `ExportError` | infrastructure |

Из GUI исключения не выпускаются: каждый метод `AnalysisController` обёрнут в
перехват `DomainError` / `ValueError` / `OSError` и возвращает `Outcome` с
`ok=False` и русским `error_message`; вьюха показывает сообщение и подсвечивает поле.

## 8. Экспорт

`ExportAnalysisUseCase.execute(ExportRequest(subject, path, fmt))`: выбор экспортёра
из `Mapping[ExportFormat, ResultsExporter]` — часть сценария; неподдерживаемый
формат → `ExportError`. Кодировка, файл, BOM и `OSError` — в адаптерах. Единый набор
полей задаёт `serialization.result_to_mapping` (array — 3 поля, matrix — 5,
string — 6), поэтому CSV и JSON не могут разойтись, а `ExportResult.fields` всегда
совпадает с фактической выгрузкой.

## 9. Логирование

`configure_logging(settings)` вешает на корневой логгер консольный обработчик и —
только при заданном `CTA_LOG_FILE` — файловый (`encoding="utf-8"`). Формат:
`%(asctime)s %(levelname)-8s %(name)s :: %(message)s`. Идемпотентность достигается
отметкой `_cybertraffic_managed` на собственных обработчиках: повторная сборка
контейнера не дублирует вывод, чужие обработчики (тестов, библиотек) не затрагиваются.
`shutdown_logging()` вызывается из `AppContainer.shutdown()`.

## 10. История операций

`OperationHistory` — единственный изменяемый объект приложения, живёт только в памяти
сессии. Сценарий после успешного анализа записывает `OperationRecord(kind,
performed_at, items, headline)`; наружу история отдаёт кортежи (копии) через
`records()`, `recent(limit)`, `totals()` → `SessionTotals(analyses, numeric_items,
strings)`. Вьюха «История» получает строки через `AnalysisController.history_rows()`
и `session_totals()`.

## 11. Последовательность: анализ одномерного массива от нажатия кнопки до результата

```mermaid
sequenceDiagram
    actor U as Пользователь
    participant V as ArrayView
    participant C as AnalysisController
    participant P as parsing.parse_integer_sequence
    participant UC as AnalyzeOneDimensionalArrayUseCase
    participant D as analyze_array (domain)
    participant H as OperationHistory
    participant L as StandardLogger

    U->>V: ввод "5, 10, 15, 7, 3" и кнопка «Анализ»
    V->>C: analyze_array(raw_size, raw_values)
    C->>P: разбор текста (разделители ; , \n \t пробел)
    P-->>C: (5, 10, 15, 7, 3)
    C->>UC: execute(OneDimensionalRequest(values))
    UC->>D: analyze_array(values)
    D->>D: transform_sequence → transform_value (f(x))
    D->>D: count_odd по преобразованному массиву
    D-->>UC: ArrayAnalysis(source, transformed=(1,2,3,8,4), odd_count=2)
    UC->>H: record(OperationRecord(ARRAY_1D, …))
    UC->>L: info("Одномерный массив проанализирован", items=5, odd_count=2)
    UC-->>C: OneDimensionalResult(analysis)
    C-->>V: Array1DOutcome(ok=True, rows=…)
    V-->>U: карточки метрик и таблица результата
```

При ошибке (пустой ввод, не `int`, рваные строки) `execute` поднимает
`DomainError`/`ValueError`, контроллер перехватывает его и возвращает
`Outcome(ok=False, error_message=…)` — вьюха показывает русское сообщение,
приложение продолжает работать.
