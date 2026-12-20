# CONTRACT.md — обязательный контракт интеграции CyberTraffic Analyzer

**Статус:** обязательный для исполнения. Это единственный источник истины по именам, сигнатурам, типам,
направлению зависимостей, ожидаемым числам и внешнему виду.
**Правило №1:** разработчик не читает код других разработчиков и не меняет их файлы. Если контракт неудобен —
менять нужно этот файл (через архитектора), а не код.
**Правило №2:** код, отклоняющийся от сигнатуры из этого документа, считается дефектным, даже если он работает.

Источник требований: `TechSpec.md` (ТЗ). Все адаптации ТЗ вынесены в §2.3 с обоснованием в одну строку.

---

## 1. Как проект запускается и как pytest находит пакет (единственное решение)

Пакет **не устанавливается** через pip. Код лежит в `src/cybertraffic_analyzer`, запуск — из корня проекта.

Зафиксировано **одно** решение из двух частей:

1. **Тесты:** `pythonpath = ["src"]` в `[tool.pytest.ini_options]` (см. §10.4). pytest сам добавляет `src/`
   в `sys.path`, поэтому `import cybertraffic_analyzer` работает без установки.
2. **Приложение:** корневой launcher `run.py` (вне пакета) добавляет `src/` в `sys.path` **до** импорта пакета
   и вызывает `cybertraffic_analyzer.main.main()`.

Запрещено: `pip install -e .`, `PYTHONPATH=...` в командах, `setup.py`, `sys.path`-манипуляции внутри
`src/cybertraffic_analyzer/**` (кроме `run.py`, который лежит снаружи пакета).

### 1.1. Точные команды (Windows, PowerShell/cmd из корня `D:\Suvaido\CyberTrafficAnalyzer`)

```bat
:: зависимости (уже установлены в .venv: PySide6 6.12.0, pytest 9.2.0, pytest-cov 7.1.0, ruff 0.17.6, mypy 2.4.1)
.venv\Scripts\python.exe -m pip install PySide6 pytest pytest-cov ruff mypy

:: запуск приложения
.venv\Scripts\python.exe run.py

:: тесты
.venv\Scripts\python.exe -m pytest

:: покрытие (порог 80% включён в pyproject -> fail_under)
.venv\Scripts\python.exe -m pytest --cov=cybertraffic_analyzer --cov-report=term-missing

:: линтер / форматтер / типы
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m ruff format .
.venv\Scripts\python.exe -m mypy
```

Python интерпретатора: **3.11.9** (`D:\Suvaido\CyberTrafficAnalyzer\.venv`). `requires-python = ">=3.11"`.
Любой код, использующий синтаксис новее 3.11, запрещён.

---

## 2. Дерево файлов проекта

`M` — файл создаёт разработчик с указанным номером пакета (§11). Файлы без `M` уже существуют или созданы
архитектором.

```
D:\Suvaido\CyberTrafficAnalyzer\
├── TechSpec.md                                   (есть, не трогать)
├── run.py                                        M5  launcher: sys.path + main()
├── pyproject.toml                                M5  ruff / mypy / pytest / coverage (блок в §10.4)
├── README.md                                     M5  ТЗ §12, 10 обязательных разделов
├── .gitignore                                    M5
├── .env.example                                  M5  перечень переменных окружения из §6.1
├── docs\
│   ├── CONTRACT.md                               (этот файл, создан архитектором)
│   ├── ARCHITECTURE.md                           (создан архитектором, ТЗ §12)
│   └── ALGORITHMS.md                             M5  ТЗ §12 (математика + сложность)
├── src\
│   └── cybertraffic_analyzer\
│       ├── __init__.py                           M5  только __version__ и APP_NAME
│       ├── main.py                               M5  def main() -> int
│       ├── domain\
│       │   ├── __init__.py                       M1  пустой
│       │   ├── exceptions.py                     M1  иерархия исключений (§4.1)
│       │   ├── entities\
│       │   │   ├── __init__.py                   M1  пустой
│       │   │   └── analysis_result.py            M1  CharacterClass, ArrayAnalysis, MatrixAnalysis, StringStatistics
│       │   └── services\
│       │       ├── __init__.py                   M1  пустой
│       │       ├── transformation_service.py     M1  transform_value / transform_sequence / transform_matrix
│       │       ├── array_analysis_service.py     M1  is_odd / count_odd / count_odd_matrix / analyze_array / analyze_matrix
│       │       └── string_analysis_service.py    M1  classify_character / count_letters / analyze_text
│       ├── application\
│       │   ├── __init__.py                       M2  пустой
│       │   ├── ports.py                          M2  ResultsExporter, AnalysisLogger (Protocol)
│       │   ├── parsing.py                        M2  parse_dimension / parse_integer_sequence / parse_integer_matrix
│       │   ├── operation_history.py              M2  OperationKind, OperationRecord, SessionTotals, OperationHistory
│       │   ├── dto\
│       │   │   ├── __init__.py                   M2  пустой
│       │   │   └── analysis_dto.py               M2  запросы/результаты use cases + ExportRequest + ExportSubject
│       │   └── use_cases\
│       │       ├── __init__.py                   M2  пустой
│       │       ├── analyze_one_dimensional_array.py  M2  AnalyzeOneDimensionalArrayUseCase
│       │       ├── analyze_two_dimensional_array.py  M2  AnalyzeTwoDimensionalArrayUseCase
│       │       ├── analyze_string.py                 M2  AnalyzeStringUseCase
│       │       └── export_analysis.py                M2  ExportAnalysisUseCase
│       ├── infrastructure\
│       │   ├── __init__.py                       M3  пустой
│       │   ├── config\
│       │   │   ├── __init__.py                   M3  пустой
│       │   │   └── settings.py                   M3  Settings, SettingsError-сценарии, from_env()
│       │   ├── logging\
│       │   │   ├── __init__.py                   M3  пустой
│       │   │   └── logger.py                     M3  configure_logging / get_logger / StandardLogger
│       │   └── exporters\
│       │       ├── __init__.py                   M3  пустой
│       │       ├── serialization.py              M3  result_to_mapping / flatten_rows / analysis_type_of
│       │       ├── csv_exporter.py               M3  CsvResultsExporter
│       │       └── json_exporter.py              M3  JsonResultsExporter
│       ├── presentation\
│       │   ├── __init__.py                       M4  пустой
│       │   ├── app.py                            M4  WindowSpec, apply_theme, run_gui
│       │   ├── windows\
│       │   │   ├── __init__.py                   M4  пустой
│       │   │   └── main_window.py                M4  MainWindow (QMainWindow), wiring view↔controller
│       │   ├── views\
│       │   │   ├── __init__.py                   M4  пустой
│       │   │   ├── dashboard_view.py             M4  DashboardView
│       │   │   ├── array_view.py                 M4  ArrayView (ТЗ §5.2)
│       │   │   ├── matrix_view.py                M4  MatrixView (ТЗ §5.3)
│       │   │   ├── string_view.py                M4  StringView (ТЗ §5.4)
│       │   │   └── history_view.py               M4  HistoryView (ТЗ §5.5)
│       │   ├── components\
│       │   │   ├── __init__.py                   M4  пустой
│       │   │   ├── sidebar.py                    M4  SECTION_* константы + Sidebar
│       │   │   ├── result_card.py                M4  ResultCard
│       │   │   └── data_table.py                 M4  DataTable
│       │   ├── controllers\
│       │   │   ├── __init__.py                   M4  пустой
│       │   │   └── analysis_controller.py        M4  AnalysisController + Outcome-датаклассы (§7.2)
│       │   └── styles\
│       │       ├── __init__.py                   M4  пустой
│       │       └── theme.py                      M4  COLORS / FONTS / SPACING / RADIUS / build_stylesheet (§7.6)
│       └── bootstrap\
│           ├── __init__.py                       M5  пустой
│           └── container.py                      M5  AppContainer, build_container()
└── tests\
    ├── unit\
    │   ├── test_transformation_service.py        M1  ТЗ §8.1
    │   ├── test_array_analysis_service.py        M1  ТЗ §8.2, §8.3
    │   ├── test_string_analysis_service.py       M1  ТЗ §8.4
    │   ├── test_parsing.py                       M2
    │   ├── test_operation_history.py             M2
    │   ├── test_serialization.py                 M3
    │   ├── test_csv_exporter.py                  M3
    │   ├── test_json_exporter.py                 M3
    │   ├── test_settings.py                      M3
    │   ├── test_logger.py                        M3  configure_logging + StandardLogger (решение заказчика 2026-12-01)
    │   ├── test_theme.py                         M4  pure-string проверки theme.py (без QApplication)
    │   ├── test_controller.py                    M5  AnalysisController: маппинг результатов, ошибки, генераторы, экспорт
    │   └── test_views.py                         M5  view + Sidebar + MainWindow в offscreen-режиме (без событийного цикла)
    └── integration\
        ├── test_array_use_cases.py               M2  ТЗ §8.2, §8.3 через use cases
        ├── test_string_use_cases.py              M2  ТЗ §8.4 через use case
        ├── test_export_use_case.py               M3  ExportAnalysisUseCase + оба экспортера
        ├── test_container.py                     M5  build_container() собирает все слои (без запуска GUI)
        └── test_gui_flow.py                      M5  сценарии пользователя сквозь реальные виджеты + run()/main()
```

**`tests/conftest.py` не создаётся.** Каждый тестовый файл автономен. Общие фикстуры запрещены (связность между
пакетами через общий файл = конфликт при интеграции).

Запрещено создавать любые другие файлы: `conftest.py`, `setup.py`, `Makefile`, `.python-version`,
`tests/__init__.py`, `src/**/migrations`, дополнительные `*.md`, `__main__.py`.

**Статус дерева на 2026-12-01 (после этапа Presentation).** Буква `M` в дереве — номер рабочего пакета
§11, он не совпадает с нумерацией этапов заказчика: сдана была сначала сборка (`bootstrap/container.py`,
этап заказчика M4), затем весь `presentation/**` вместе с `main.py` и `run.py` (этап заказчика M5).
Реализованы все файлы дерева, кроме `README.md`, `.gitignore`, `.env.example`, `docs/ARCHITECTURE.md`
и `docs/ALGORITHMS.md` — это пакет M5b (этап заказчика M6). Временные проверочные скрипты в репозитории
не остаются: проверка циклов и матрицы импортов выполняется одноразовым скриптом, который удаляется
до финального `ruff check .` / `ruff format --check .`.

### 2.3. Адаптации структуры ТЗ §4 (все — с обоснованием)

| # | Изменение | Обоснование (одна строка) |
|---|---|---|
| 1 | `+ run.py` в корне | ТЗ не предусматривает pip-установку, а `python -m` не найдёт пакет в `src/` — нужен launcher вне пакета (§1). |
| 2 | `+ application/ports.py` | ТЗ §3.3 требует Ports-слой; отдельный каталог для двух Protocol-портов избыточен (KISS). |
| 3 | `+ application/operation_history.py` | ТЗ §5.5 требует историю текущей сессии, но в §4 у неё нет владельца; единственный владелец — application. |
| 4 | `+ application/parsing.py` | ТЗ §7 требует валидацию пользовательского ввода; разбор строки в `int` — предусловие сценария (§3.2), а не домена и не GUI. |
| 5 | `+ application/use_cases/export_analysis.py` | ТЗ §6 требует экспорт; выбор экспортёра по формату и централизованная обработка файловых ошибок — сценарий, а не механизм. |
| 6 | `+ infrastructure/exporters/serialization.py` | ТЗ §6 задаёт один и тот же набор полей для CSV и JSON; общий сериализатор исключает дублирование (DRY). |
| 7 | `+ presentation/views/history_view.py` | ТЗ §5.5 требует отдельный раздел History, в §4 файла под него нет. |
| 8 | `+ tests/**` сверх §4 | §8 требует проверки парсинга, истории, экспортёров, настроек, темы и сборки контейнера — под каждый свой файл. |
| 9 | `__init__.py` пустые, ре-экспортов нет | Убирает неоднозначность «откуда импортировать»: путь импорта один и канонический (§3.1). |
| 10 | Без `.env`-парсера и python-dotenv | Приложение офлайн, конфигурация минимальна; переменные читаются из `os.environ`, `.env.example` — только документация (ТЗ §9 «не подключать ненужные библиотеки»). |
| 11 | `+ tests/unit/test_logger.py` (M3) | Решение заказчика от 2026-12-01: `infrastructure/logging/logger.py` оставался без постоянного теста (0% покрытия), а настройка корневого логгера, идемпотентность `configure_logging` и сохранение чужих обработчиков — поведение, которое нужно закреплять тестом, а не разовым прогоном. |
| 12 | `+ infrastructure/logging.shutdown_logging()` (§6) | Требование заказчика «единый управляемый жизненный цикл зависимостей»: файловый обработчик журнала держит открытый дескриптор, и composition root обязан его освобождать. Функция симметрична `configure_logging` и переиспользует уже существующий внутренний механизм снятия отметки, новой абстракции не появляется. |
| 13 | Необязательные параметры `logger` / `exporters` / `history` в `build_container()` (§8) | Требование заказчика «возможность подмены адаптеров в тестах». Именованные ключевые параметры с `None` по умолчанию не меняют способ вызова из боевого кода (`build_container(env)`), но дают единственную точку подмены; альтернатива — фабричный класс-обёртка, то есть лишняя абстракция. |
| 14 | `+ tests/unit/test_controller.py`, `+ tests/unit/test_views.py`, `+ tests/integration/test_gui_flow.py` | Требование этапа Presentation: тесты контроллера, преобразования результатов в состояние интерфейса, обработки ошибок, view и Bootstrap после интеграции. Общего файла под них нет, `conftest.py` запрещён — по файлу на уровень. |
| 15 | Методы `AnalysisController.suggest_export_path`, `preferred_export_format`, `generate_array`, `generate_matrix` и `GeneratorOutcome` (§7) | Каталог и формат экспорта знает только `Settings`; bootstrap передаёт их в конструктор, иначе GUI читал бы настройки напрямую (запрет §3.2). Генераторам нужен разбор размерности с русским сообщением и подстановка в поле — это адаптер, а не логика виджета. |
| 16 | Методы маппинга `array_rows`, `matrix_rows`, `string_rows`, `matrix_header`, `matrix_source_rows`, `matrix_transformed_rows`, `history_rows` и хелперы `input_text`, `sequence_text` (§7) | Требование «не размещать бизнес-логику в QWidget»: view только рисует, форматирование подписей карточек и таблиц делает единственный адаптер между Presentation и Application. |
| 17 | `+ components/result_card.py::render_metric_cards` | Карточки метрик нужны четырём разделам; без общей функции повторялись бы блоки создания и очистки виджетов (DRY). |
| 18 | Аудит цветов убран из `styles/theme.py`, проверка живёт в `tests/unit/test_theme.py` | `theme.py` не может импортировать `re`: этого stdlib-разрешения нет в матрице §3.2 для presentation. Требование «в таблице стилей нет цвета вне палитры» сохранено и проверяется тестом — правило усилено, а не ослаблено. |
| 19 | Корневой `src/cybertraffic_analyzer/__init__.py` пуст: `__version__` и `APP_NAME` не введены | Имя приложения уже является настройкой (`Settings.app_name`, §6.1) — продублировать его в `__init__.py` значит завести два источника одного значения; `__version__` офлайн-приложению без дистрибутива не нужен, а незадействованная константа — мёртвый код (ТЗ §11). Решение подтверждает заказчик при приёмке. |

---

## 3. Слои, направление зависимостей и правила импорта

### 3.1. Канонические пути импорта

Только **абсолютные** импорты от пакета `cybertraffic_analyzer`. Относительные импорты запрещены
(ruff `TID201`). Импортировать нужно из модуля-владельца, а не из `__init__.py` (они пустые).

| Что импортируем | Канонический путь |
|---|---|
| `transform_value`, `transform_sequence`, `transform_matrix` | `cybertraffic_analyzer.domain.services.transformation_service` |
| `is_odd`, `count_odd`, `count_odd_matrix`, `analyze_array`, `analyze_matrix` | `cybertraffic_analyzer.domain.services.array_analysis_service` |
| `classify_character`, `count_letters`, `analyze_text` | `cybertraffic_analyzer.domain.services.string_analysis_service` |
| `CharacterClass`, `ArrayAnalysis`, `MatrixAnalysis`, `StringStatistics` | `cybertraffic_analyzer.domain.entities.analysis_result` |
| все исключения | `cybertraffic_analyzer.domain.exceptions` |
| DTO (`OneDimensionalAnalysisRequest` … `ExportRequest`, `ExportSubject`) | `cybertraffic_analyzer.application.dto.analysis_dto` |
| `ResultsExporter`, `AnalysisLogger` | `cybertraffic_analyzer.application.ports` |
| `parse_dimension`, `parse_integer_sequence`, `parse_integer_matrix` | `cybertraffic_analyzer.application.parsing` |
| `OperationKind`, `OperationRecord`, `SessionTotals`, `OperationHistory` | `cybertraffic_analyzer.application.operation_history` |
| use cases | `cybertraffic_analyzer.application.use_cases.<имя_модуля>` |
| `Settings` | `cybertraffic_analyzer.infrastructure.config.settings` |
| `configure_logging`, `get_logger`, `StandardLogger` | `cybertraffic_analyzer.infrastructure.logging.logger` |
| `CsvResultsExporter`, `JsonResultsExporter`, `result_to_mapping`, `flatten_rows`, `analysis_type_of` | `cybertraffic_analyzer.infrastructure.exporters.<имя_модуля>` |
| `AnalysisController` и Outcome-классы | `cybertraffic_analyzer.presentation.controllers.analysis_controller` |
| `WindowSpec`, `apply_theme`, `run_gui` | `cybertraffic_analyzer.presentation.app` |
| `COLORS`, `FONTS`, `SPACING`, `RADIUS`, `build_stylesheet` | `cybertraffic_analyzer.presentation.styles.theme` |
| `SECTION_DASHBOARD`, `SECTION_ARRAY_1D`, `SECTION_ARRAY_2D`, `SECTION_STRING`, `SECTION_HISTORY`, `SECTIONS`, `Sidebar` | `cybertraffic_analyzer.presentation.components.sidebar` |
| `AppContainer`, `build_container` | `cybertraffic_analyzer.bootstrap.container` |

### 3.2. Матрица разрешённых зависимостей

Строки — кто импортирует, столбцы — кого. `+` разрешено, `—` запрещено, `-` слой не импортирует сам себя
(кроме своего пакета).

| Импортер ↓ / Зависимость → | domain | application | infrastructure | presentation | bootstrap | PySide6 | stdlib |
|---|---|---|---|---|---|---|---|
| **domain** | − | — | — | — | — | — | только `dataclasses`, `enum`, `typing`, `collections.abc` |
| **application** | + | − | — | — | — | — | `dataclasses`, `datetime`, `typing`, `re`, `collections.abc`, `enum`; с этапа M10 для конвейера — ровно пять символов: `queue.Queue`, `threading.Thread`, `threading.Event`, `threading.Lock`, `time.monotonic` |
| **infrastructure** | + | + (dto, ports) | − | — | — | — | `csv`, `json`, `logging`, `os`, `pathlib`, `io`, `datetime` |
| **presentation** | + (только DTO/сущности как типы) | + (use cases, ports, history, parsing) | — | − | — | + | `logging`, `pathlib`, `random`, `typing` |
| **bootstrap** | + | + | + | + | − | — (не создаёт виджеты) | `pathlib` |
| **main.py / run.py** | — | — | + (только `Settings`) | + (`run_gui`) | + | — | `sys`, `logging` |

Практические следствия (проверяются на ревью):

1. `domain/**` не содержит `import PySide6`, `import csv`, `import json`, `import logging`, `import os`,
   `from pathlib`. Домен = чистые функции, без I/O, без глобальных изменяемых переменных (ТЗ §3.1, §11).
2. `application/**` не импортирует `PySide6`, `csv`, `json`, `logging` (конфигурацию логгера), `pathlib`
   (кроме типа `Path` в `ExportRequest` — он comes из stdlib `pathlib` и разрешён как тип-контракт пути).
3. `presentation/**` **не импортирует** `infrastructure.*`. В частности `Settings` недоступен GUI: bootstrap
   передаёт в `run_gui` только `WindowSpec` (§8.2). Точка входа приложения не знает, откуда взялись настройки.
4. `bootstrap/**` и `main.py` — единственные, кто знает все слои (composition root, ТЗ §11).
5. `infrastructure` зависит от `application` (реализует порты), а не наоборот — классическая инверсия
   зависимостей гексагональной архитектуры.
6. Циклических импортов нет; при обнаружении цикла решение — сузить тип параметра до DTO/примитива, а не
   двигать код в другой слой.
7. Пять символов `queue.Queue`, `threading.Thread`, `threading.Event`, `threading.Lock`,
   `time.monotonic` разрешены `application` **только** в `application/pipeline/**` (конвейер M10,
   M10_IMPLEMENTATION_PLAN.md §13.2): оркестрация потоков — Application, ОС-механизмы (`msvcrt`/`fcntl`) —
   Infrastructure, `domain/**` — ноль (threading/queue/time в домене запрещены). Иная stdlib-широта
   (`threading` целиком, `time.time`, `queue` кроме `Queue`) — дефект, даже если работает.

### 3.3. Разделение ответственности между слоями (правило «кто за что отвечает»)

| Проверка | Где живёт | Почему |
|---|---|---|
| Тип элемента — `int` (не `bool`, не `str`) | domain (`UnsupportedValueTypeError`) | Инвариант самой функции f(x) (ТЗ §2 «проверять корректность входных данных»). |
| Пусто / не то количество / размерность ≤ 0 / строки матрицы разной длины | application (`parsing.py` + use cases) | Предусловие сценария использования (ТЗ §3.2 п.2). |
| Текст поля, разделители, «N не совпало с числом элементов» | application (`parsing.py`) | Это разбор пользовательского ввода, а не бизнес-правило. |
| Показ сообщения, подсветка поля, QFileDialog | presentation | Только отображение (ТЗ §3.5). |
| Кодировка, файл, BOM, `OSError` | infrastructure | Внешний механизм (ТЗ §3.4). |

---

# ЧАСТЬ 2 (дополнение оркестратора). Сигнатуры — обязательный минимум

Часть 1 оборвалась на §3 (агент архитектуры упал на лимите контекста модели).
Ниже — недостающие §4–§11 в сжатом виде. Это тоже обязательный контракт.

## 4. domain

### 4.1 `domain/exceptions.py`
```python
class DomainError(Exception): ...
class UnsupportedValueTypeError(DomainError):   # value не int либо bool
    def __init__(self, value: object) -> None    # .value
class EmptyInputError(DomainError): ...          # пустой ввод пользователя
class InvalidDimensionError(DomainError):        # размерность <= 0
    def __init__(self, dimension: int, name: str = "размерность") -> None   # .dimension, .name
class SizeMismatchError(DomainError):
    def __init__(self, expected: int, actual: int) -> None                   # .expected, .actual
class InvalidMatrixShapeError(DomainError):
    def __init__(self, row_index: int, expected: int, actual: int) -> None   # .row_index
class ExportError(DomainError):
    def __init__(self, path: str, reason: str) -> None                       # .path, .reason
```
Все тексты ошибок — на русском.

### 4.2 `domain/entities/analysis_result.py`
```python
class CharacterClass(StrEnum): LETTER="letter"; DIGIT="digit"; SPACE="space"; OTHER="other"

@dataclass(frozen=True, slots=True)
class ArrayAnalysis:      source: tuple[int, ...]; transformed: tuple[int, ...]; odd_count: int
@dataclass(frozen=True, slots=True)
class MatrixAnalysis:     source: tuple[tuple[int, ...], ...]; transformed: tuple[tuple[int, ...], ...]
                          odd_count: int; rows: int; columns: int
@dataclass(frozen=True, slots=True)
class StringStatistics:   source: str; total_characters: int; letters: int; digits: int
                          spaces: int; other: int
```

### 4.3 `domain/services/transformation_service.py`
```python
def transform_value(value: int) -> int
def transform_sequence(values: Sequence[int]) -> tuple[int, ...]
def transform_matrix(rows: Sequence[Sequence[int]]) -> tuple[tuple[int, ...], ...]
```
`transform_value`: `value % 5 == 0` → `value // 5`, иначе `value + 1`. Тип `bool` запрещён
(`UnsupportedValueTypeError`). `transform_matrix` обязан вызывать `transform_sequence` для каждой
строки — второй реализации формулы в проекте быть не может (ТЗ §2B).

### 4.4 `domain/services/array_analysis_service.py`
```python
def is_odd(value: int) -> bool
def count_odd(values: Sequence[int]) -> int
def count_odd_matrix(rows: Sequence[Sequence[int]]) -> int
def analyze_array(values: Sequence[int]) -> ArrayAnalysis
def analyze_matrix(rows: Sequence[Sequence[int]]) -> MatrixAnalysis
```
`analyze_*` = `transform_*` + подсчёт нечётных; пустая последовательность → `EmptyInputError`;
рваная матрица → `InvalidMatrixShapeError`. Исходные данные не мутируются, возврат — новые кортежи.

### 4.5 `domain/services/string_analysis_service.py`
```python
def classify_character(character: str) -> CharacterClass
def count_letters(text: str) -> int
def analyze_text(text: str) -> StringStatistics
```
Порядок проверок в `classify_character`: `isalpha()` → LETTER, `isdigit()` → DIGIT,
`isspace()` → SPACE, иначе OTHER. Пустая строка — валидный вход (все счётчики 0).
Таджикские буквы (Ғ ғ Ӣ ӣ Қ қ Ӯ ӯ Ҳ ҳ Ҷ ҷ) — кириллица, их покрывает `isalpha()`.

## 5. application
```python
# application/ports.py  — только два Protocol, других портов не создавать
@runtime_checkable
class ResultsExporter(Protocol):
    def export(self, subject: ExportSubject, path: Path) -> Path: ...
@runtime_checkable
class AnalysisLogger(Protocol):
    def info(self, message: str, /, **fields: object) -> None: ...
    def warning(self, message: str, /, **fields: object) -> None: ...
    def error(self, message: str, /, **fields: object) -> None: ...

# application/dto/analysis_dto.py
class ExportFormat(StrEnum): CSV="csv"; JSON="json"
ExportSubject = ArrayAnalysis | MatrixAnalysis | StringStatistics
@dataclass(frozen=True, slots=True)
class OneDimensionalRequest:  values: tuple[int, ...]
class OneDimensionalResult:   analysis: ArrayAnalysis
class TwoDimensionalRequest:  rows: tuple[tuple[int, ...], ...]
class TwoDimensionalResult:   analysis: MatrixAnalysis
class StringRequest:          text: str
class StringResult:           statistics: StringStatistics
class ExportRequest:          subject: ExportSubject; path: Path; fmt: ExportFormat
class ExportResult:           path: Path; fmt: ExportFormat; fields: int

# application/operation_history.py  (единственный изменяемый объект в приложении, только память)
class OperationKind(StrEnum): ARRAY_1D="1D"; ARRAY_2D="2D"; STRING="STRING"
@dataclass(frozen=True, slots=True)
class OperationRecord: kind: OperationKind; performed_at: datetime; items: int; headline: str
class SessionTotals:   analyses: int; numeric_items: int; strings: int
class OperationHistory:
    def record(self, record: OperationRecord) -> None
    def entries(self) -> tuple[OperationRecord, ...]
    def recent(self, limit: int = 5) -> tuple[OperationRecord, ...]   # новые первыми
    def totals(self) -> SessionTotals
    def clear(self) -> None

# application/parsing.py — разбор пользовательского ввода, разделители: ; , \n \t и пробелы
def parse_dimension(raw: str, name: str) -> int                       # >0, иначе InvalidDimensionError
def parse_integer_sequence(raw: str, expected: int) -> tuple[int, ...]
def parse_integer_matrix(raw: str, rows: int, columns: int) -> tuple[tuple[int, ...], ...]

# application/use_cases/  — конструктор (deps..., logger: AnalysisLogger, history: OperationHistory)
class AnalyzeOneDimensionalArrayUseCase:  def execute(self, request: OneDimensionalRequest) -> OneDimensionalResult
class AnalyzeTwoDimensionalArrayUseCase:  def execute(self, request: TwoDimensionalRequest) -> TwoDimensionalResult
class AnalyzeStringUseCase:               def execute(self, request: StringRequest) -> StringResult
class ExportAnalysisUseCase:
    def __init__(self, exporters: Mapping[ExportFormat, ResultsExporter], logger: AnalysisLogger) -> None
    def execute(self, request: ExportRequest) -> ExportResult
```
Каждый use case: предусловия → доменная операция → структурированный результат → запись в историю
(`ARRAY_1D`/`ARRAY_2D`/`STRING`) → лог. Ничего не знает про Qt.

## 6. infrastructure
```python
# config/settings.py
@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str; window_title: str; window_width: int; window_height: int
    log_level: str; log_file: Path | None; export_dir: Path; default_export_format: str
    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings   # значения по умолчанию обязательны
# logging/logger.py
def configure_logging(settings: Settings) -> None
def shutdown_logging() -> None             # снимает только свои обработчики; идемпотентна
def get_logger(name: str) -> logging.Logger
class StandardLogger:                    # реализует AnalysisLogger
    def __init__(self, logger: logging.Logger) -> None
# exporters/serialization.py — общий для CSV и JSON (DRY)
def analysis_type_of(subject: ExportSubject) -> str
def result_to_mapping(subject: ExportSubject) -> dict[str, Any]
def flatten_rows(subject: ExportSubject) -> tuple[tuple[str, str], ...]
# exporters/csv_exporter.py / json_exporter.py
class CsvResultsExporter:   def __init__(self, encoding: str = "utf-8-sig") -> None
class JsonResultsExporter:  def __init__(self, encoding: str = "utf-8") -> None
    def export(self, subject: ExportSubject, path: Path) -> Path      # OSError -> ExportError
```

### 6.1. Переменные окружения (заполняет пробел: §6.1 отсутствовал, хотя на него ссылалось §2)

Имена добавлены на этапе M3, потому что `.env.example` (пакет M5b) обязан их перечислять.
Префикс `CTA_`. Пустое или некорректное значение НЕ роняет запуск: берётся значение по
умолчанию (ТЗ §7 — «не допускать аварийного завершения приложения»).

| Переменная | Поле `Settings` | По умолчанию |
|---|---|---|
| `CTA_APP_NAME` | `app_name` | `CyberTraffic Analyzer` |
| `CTA_WINDOW_TITLE` | `window_title` | `CyberTraffic Analyzer — анализ данных` |
| `CTA_WINDOW_WIDTH` | `window_width` | `1100` |
| `CTA_WINDOW_HEIGHT` | `window_height` | `720` |
| `CTA_LOG_LEVEL` | `log_level` | `INFO` (приводится к верхнему регистру; неизвестное → `INFO`) |
| `CTA_LOG_FILE` | `log_file` | пусто → `None` (файловый логгер не создаётся) |
| `CTA_EXPORT_DIR` | `export_dir` | `exports` |
| `CTA_EXPORT_FORMAT` | `default_export_format` | `csv` (значение вне `ExportFormat` → `csv`) |

### 6.2. Формат выгрузки (фиксируется, чтобы `ExportResult.fields` имел один смысл)

Набор полей результата — единственный, из `exporters/serialization.py`:

| Вид результата | Ключи `result_to_mapping` | `fields` |
|---|---|---|
| `ArrayAnalysis` | `source`, `transformed`, `odd_count` | 3 |
| `MatrixAnalysis` | `source`, `transformed`, `odd_count`, `rows`, `columns` | 5 |
| `StringStatistics` | `source`, `total_characters`, `letters`, `digits`, `spaces`, `other` | 6 |

- **CSV**: заголовок `field,value`, далее ровно `fields` строк из `flatten_rows`. Значения
  рендерятся текстом (`[5, 10, 15]`, `[[5, 10, 7], [15, 3, 20]]`), кодировка `utf-8-sig` (BOM для Excel).
- **JSON**: плоский объект `{"analysis_type": <строка>, ...поля результата}` со `ensure_ascii=False`
  и `indent=2`, кодировка `utf-8`.
- `analysis_type_of` возвращает `array_1d` | `matrix_2d` | `string`.
- Инвариант, который проверяют тесты: `ExportResult.fields == len(result_to_mapping(subject))`.

## 7. presentation
```python
# styles/theme.py — единственное место с цветами
COLORS: dict[str, str]   # bg #0E1116, surface #141A22, surface_alt #1B2430, border #26313F,
                         # text #E6EDF3, text_muted #8B98A8, accent #3FA9F5, ok #2ECC71,
                         # warn #F39C12, error #E5484D
FONTS / SPACING / RADIUS: dict[str, int|str]
def build_stylesheet() -> str
# components/sidebar.py
SECTION_DASHBOARD="dashboard"; SECTION_ARRAY_1D="array-1d"; SECTION_ARRAY_2D="array-2d"
SECTION_STRING="string"; SECTION_HISTORY="history"; SECTIONS: tuple[tuple[str,str],...]
class Sidebar(QWidget):
    section_changed = Signal(str)
    def __init__(self, parent: QWidget | None = None) -> None
    def select(self, section: str) -> None
# components/result_card.py
class ResultCard(QFrame):  def __init__(self, title: str, parent=None) -> None
                           def set_value(self, value: str) -> None
def render_metric_cards(layout: QBoxLayout,
                        pairs: Sequence[tuple[str, str]]) -> list[ResultCard]
# components/data_table.py
class DataTable(QTableWidget):
    def __init__(self, parent=None) -> None
    def fill(self, rows: Sequence[Sequence[object]], header: Sequence[str] | None = None) -> None
# controllers/analysis_controller.py — ЕДИНСТВЕННАЯ точка касания GUI и Application
@dataclass(frozen=True, slots=True)
class Array1DOutcome: ok: bool; error_message: str; analysis: ArrayAnalysis | None = None
class MatrixOutcome:  ok: bool; error_message: str; analysis: MatrixAnalysis | None = None
class StringOutcome:  ok: bool; error_message: str; statistics: StringStatistics | None = None
class ExportOutcome:  ok: bool; error_message: str; path: Path | None = None
class GeneratorOutcome: ok: bool; error_message: str; text: str = ""
class AnalysisController:
    def __init__(self, analyze_1d, analyze_2d, analyze_string, export, history,
                 export_dir: Path | None = None,
                 default_export_format: str | None = None) -> None
    def analyze_array(self, raw_size: str, raw_values: str) -> Array1DOutcome
    def analyze_matrix(self, raw_rows: str, raw_columns: str, raw_values: str) -> MatrixOutcome
    def analyze_text(self, text: str) -> StringOutcome
    def export(self, subject: ExportSubject, fmt: ExportFormat, path: Path) -> ExportOutcome
    def suggest_export_path(self, fmt: ExportFormat) -> Path
    def preferred_export_format(self) -> ExportFormat
    def generate_array(self, raw_size: str) -> GeneratorOutcome
    def generate_matrix(self, raw_rows: str, raw_columns: str) -> GeneratorOutcome
    def random_values(self, size: int) -> tuple[int, ...]
    def random_matrix(self, rows: int, columns: int) -> tuple[tuple[int, ...], ...]
    def session_totals(self) -> SessionTotals
    def recent_operations(self, limit: int = 5) -> tuple[OperationRecord, ...]
    # преобразование результатов домена в состояние интерфейса (подписи/значения карточек и таблиц)
    def array_rows(self, analysis: ArrayAnalysis) -> tuple[tuple[str, str], ...]
    def matrix_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, str], ...]
    def string_rows(self, statistics: StringStatistics) -> tuple[tuple[str, str], ...]
    def matrix_header(self, columns: int) -> tuple[str, ...]
    def matrix_source_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, ...], ...]
    def matrix_transformed_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, ...], ...]
    def history_rows(self, limit: int = 0) -> tuple[tuple[str, str, str, str], ...]
# модульные хелперы того же модуля (форматирования, не логика)
def input_text(values: Sequence[int]) -> str        # "5, 10, 15" — принимает parsing.py
def sequence_text(values: Sequence[int]) -> str     # "[5, 10, 15]" — для карточек
EXPORT_FILE_STEM = "analysis"
```
Контроллер перехватывает `DomainError`, `ValueError`, `OSError` и возвращает `ok=False` с русским
`error_message` — в GUI исключений наружу не выпускаем (ТЗ §7).
Все view: конструктор `View(controller: AnalysisController, parent: QWidget | None = None)`,
метод `refresh(self) -> None`. Больше main_window о view ничего не знает.

Дополнения, появившиеся при реализации (обоснования — §2.3, строки 14—19):

1. `export_dir` и `default_export_format` контроллер получает **из bootstrap** (`Settings`), сам GUI
   настройки не читает — иначе нарушается матрица §3.2. Оба параметра необязательны: без них путь
   предлагается в `Path.cwd()`, а формат — `CSV`.
2. `generate_array` / `generate_matrix` возвращают `GeneratorOutcome.text` уже в том формате, который
   принимает `application/parsing.py` (значения через запятую), чтобы цепочка
   «Случайные данные» → «Анализ» работала без ручного редактирования поля.
3. `MainWindow(controller, title, width, height, parent=None)` принимает **скаляры**, а не `WindowSpec`:
   `WindowSpec` живёт в `presentation/app.py`, а `app.py` импортирует `MainWindow` — импорт спеки назад
   в окно дал бы цикл внутри слоя.
4. `render_metric_cards(layout, pairs)` — единственная точка пересоздания карточек метрик; используется
   дашбордом, 1D-, 2D- и строковым представлением.

## 8. bootstrap и точка входа (циклов нет)
```python
# bootstrap/container.py — реализовано (сборка графа Application ↔ Infrastructure)
LOGGER_NAME = "cybertraffic_analyzer"

@dataclass(frozen=True, slots=True)
class AppContainer:
    settings: Settings
    logger: AnalysisLogger                                  # фактически StandardLogger
    database: Database                                      # открыт при build_container
    persistence_factory: SqlitePersistenceFactory           # использует эту Database
    history: OperationHistory
    exporters: Mapping[ExportFormat, ResultsExporter]        # CSV и JSON
    analyze_1d: AnalyzeOneDimensionalArrayUseCase
    analyze_2d: AnalyzeTwoDimensionalArrayUseCase
    analyze_string: AnalyzeStringUseCase
    export: ExportAnalysisUseCase
    def create_capture_pipeline(
        self,
        source: PacketSourcePort,
        decoder: PacketDecoderPort,
        *,
        clock: Callable[[], int],
    ) -> CapturePipeline
    def shutdown(self) -> ContainerShutdownResult

def build_container(
    env: Mapping[str, str] | None = None,
    *,
    logger: AnalysisLogger | None = None,
    exporters: Mapping[ExportFormat, ResultsExporter] | None = None,
    history: OperationHistory | None = None,
) -> AppContainer
```
Правила сборки: `Settings.from_env(env)` → `configure_logging(settings)` (один раз на сборку,
идемпотентен) → адаптеры → сценарии через конструкторы. Глобального реестра нет: зависимость
передаётся только аргументом конструктора (Service Locator запрещён). Необязательные параметры
`logger`/`exporters`/`history` — единственная точка подмены адаптеров в тестах; по умолчанию
создаются боевые адаптеры.

`ContainerShutdownResult` — контракт Bootstrap, не Application DTO. Он сохраняет
исходный `ShutdownReport` pipeline, признак закрытия принадлежащих контейнеру
ресурсов и исключение cleanup, если оно было. `successful` истинно только после
завершения pipeline без `FAILED`/`INCOMPLETE_TIMEOUT` и успешного закрытия
ресурсов. Если pipeline отсутствует, закрытие идёт в порядке
`Database.close()` → `shutdown_logging()`. Если pipeline вернул
`INCOMPLETE_TIMEOUT` или его потоки ещё живы, контейнер возвращает неполный
результат и оставляет Database и logging открытыми. Повторный вызов возвращает
сохранённый результат без повторного shutdown pipeline. Database закрывается
только потоком-владельцем контейнера после проверки завершения всех pipeline
threads; Writer connection закрывается его context в Writer thread.
Deferred cleanup после timeout не запускается: если Writer завершится позже,
контейнер автоматически не повторяет shutdown; при завершении процесса runtime
освобождает оставшиеся OS resources, что не считается application-level cleanup.

`build_container()` не создаёт `CapturePipeline`. Его создаёт явный вызов
`AppContainer.create_capture_pipeline(source, decoder, *, clock)` для реальных
портов конкретной сессии; метод регистрирует ровно один экземпляр и не запускает
его потоки. Повторное создание и создание после начала shutdown завершаются
`RuntimeError`. Короткая Bootstrap lock сериализует регистрацию pipeline с
началом shutdown; она не удерживается во время `CapturePipeline.shutdown()` и
не управляет очередями или рабочими потоками. Ошибка конструктора не меняет
регистрацию и не закрывает переданные source/decoder, Database или factory.

```python
# bootstrap/container.py — добавляется вместе со слоем presentation (он обязательный участник)
@dataclass(frozen=True, slots=True)
class AppContainer:
    controller: AnalysisController; window: WindowSpec       # поля §8 ниже
    def run(self) -> int            # вызывает presentation.app.run_gui(controller, window)

# presentation/app.py
@dataclass(frozen=True, slots=True)
class WindowSpec: title: str; width: int; height: int
def apply_theme(app: QApplication) -> None
def run_gui(controller: AnalysisController, spec: WindowSpec) -> int
```
> **Порядок реализации (обоснование).** `controller: AnalysisController` и `window: WindowSpec`
> объявлены в слое `presentation` (§7), которого на этом этапе ещё нет. Реализовать их сейчас
> означало бы написать заглушку, что запрещено и ТЗ §13, и правилом контракта. Поэтому §8 выполняется
> двумя шагами: граф `Application ↔ Infrastructure` собран и протестирован сейчас, `controller`,
> `window` и `run()` добавляются вместе с `presentation` — без изменения уже принятых контрактов M1–M3.
> `main.py` и `run.py` создаются тем же шагом, что и `run()`: без `run_gui` точка входа нечего не делает,
> а выдумывать CLI-сценарий ТЗ не предусматривает.

`main.py` импортирует только `bootstrap`; `run.py` (в корне) добавляет `src/` в `sys.path` и зовёт `main()`.
Правило против цикла: `presentation` НЕ импортирует `bootstrap`; `AppContainer.run()` direction
bootstrap→presentation разрешён матрицей §3.2.

## 9. Ожидаемые числа (единый источник истины)
| Вход | Ожидание |
|---|---|
| f(5) f(10) f(15) f(7) f(3) f(0) f(-5) f(-10) f(-7) | 1, 2, 3, 8, 4, 0, -1, -2, -6 |
| `[5,10,15,7,3]` | transformed `[1,2,3,8,4]`, odd_count **2** |
| `[[5,10,7],[15,3,20]]` | transformed `[[1,2,8],[3,4,4]]`, odd_count **2** |
| `"Cyber Security 2026!"` | letters 13, digits 4, spaces 2, other 1, total 20 |

> **Расхождение с ТЗ §8.2 — ЗАКРЫТО (подтверждено заказчиком 2026-12-01).**
> Для transformed `[1, 2, 3, 8, 4]` корректный `odd_count = 2`: нечётные элементы — `1` и `3`.
> Правило «подсчёт нечётных в ПРЕОБРАЗОВАННОМ массиве» (ТЗ §2B.1 п.4 и §2B.2 п.4) даёт `2`
> и для 1D, и для 2D; значение `3` в прежней редакции ТЗ §8.2 было опечаткой.
> ТЗ §8.2 приведён в соответствие (правка с обоснованием). Альтернативы («считать по source» = 4,
> «считать ветку x+1» = 2 для 1D и 2 для 2D, «считать ветку x/5» = 3 для 1D и 4 для 2D) не согласуют
> §8.2 и §8.3 одновременно. Реализация и тесты не менялись — они всегда считали по правилу ТЗ.

> **Опечатка в этой таблице (исправлена).** Для `"Cyber Security 2026!"` было указано `spaces 1`,
> при этом сумма счётчиков `13 + 4 + 1 + 1 = 19` не равна `total 20`. Пробелов в строке два
> (после `Cyber` и после `Security`), корректное значение — `spaces 2`, сумма `13 + 4 + 2 + 1 = 20`.
> Реализация и тесты (`tests/unit/test_string_analysis_service.py`) считают именно 2.

## 10. Рабочие пакеты (непересекающиеся зоны записи)
M1 domain · M2 application · M3 infrastructure · M4a theme+components · M4b controller+app+main_window ·
M4c views · M5a bootstrap+main+run.py · M5b README+docs.
`pyproject.toml` создан оркестратором до старта волн — менять его рабочие не могут.

---

# Часть II. Платформенная архитектура (этап M7, аддитивно)

> Разделы §11–§16 описывают **будущую** архитектуру расширения (сетевой трафик,
> мониторинг безопасности) и добавлены после §1–§10, ничего в них не меняя.
> Действуют с момента подтверждения этапа M7 заказчиком; фактические сигнатуры
> фиксируются здесь же по мере закрытия этапов M8–M14 (дорожная карта —
> [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md)). Детали —
> [`PLATFORM_ARCHITECTURE.md`](PLATFORM_ARCHITECTURE.md),
> [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md),
> [`PROCESSING_PIPELINE.md`](PROCESSING_PIPELINE.md),
> [`DETECTION_ENGINE.md`](DETECTION_ENGINE.md).
> Algorithm Laboratory (разделы §1–§10) остаётся рабочим без переписывания;
> его файлы — закрытая зона, расширение только аддитивное.

## 11. Новые модули и направление зависимостей

Дерево будущих модулей — PLATFORM_ARCHITECTURE.md §2. Матрица §3.2 не меняется;
новые пакеты наследуют правила своего слоя:

| Новый модуль | Слой | Импортирует |
|---|---|---|
| `domain/network`, `domain/traffic`, `domain/security` | domain | только stdlib-разрешение §3.2; связи между контекстами односторонние: `security → traffic → network` |
| `application/dto/network_dto.py` | application | `domain` |
| `infrastructure/capture/*`, `infrastructure/persistence/*`, `infrastructure/platform/*` | infrastructure | `domain`, `application`; `scapy` — только здесь; `sqlite3` — только здесь |
| `presentation/shell/*`, новые views/controllers | presentation | как §3.2 (без `infrastructure`, без `re`) |
| `bootstrap` | composition root | все слои; реестр секций Shell собирается здесь |

## 12. Новые порты (application/ports.py, расширение списка)

Канонические сигнатуры — PLATFORM_ARCHITECTURE.md §4; окончательные уточнения
M7.1 (DTO `SourceCapabilities`/`SourceMetadata`/`BatchRead`/`CaptureStatistics`,
отмена `CaptureHandle`, `load_all()` вместо `enabled_rules()`) —
[M7_1_ARCHITECTURE_CLARIFICATIONS.md](M7_1_ARCHITECTURE_CLARIFICATIONS.md) §1, §3, §6.
Обоснование каждого — там же
(включая объединение `PacketFileReaderPort` в `PacketSourcePort` и порты, отвергнутые
по правилу «порт только там, где реальный внешний механизм»):

| Порт | Методы (сухой остаток) | Адаптеры |
|---|---|---|
| `PacketSourcePort` | `capabilities()`, `open()`, `close()`, `read_batch(max_frames, timeout_s)`, `statistics()` | PCAP/PCAPNG-файл, live Windows, live Linux |
| `PacketDecoderPort` | `decode(frame) -> NetworkPacket \| None` | Scapy-декодер |
| `FlowRepositoryPort` | сохранение/запрос потоков сессии | SQLite |
| `SecurityEventRepositoryPort` | сохранение/запрос событий и инцидентов | SQLite |
| `DetectionRuleRepositoryPort` | `load_all()`, сохранение конфигурации | SQLite (seed дефолтов) |
| `SessionRepositoryPort` | создание/прогресс/завершение сессии, sweep осиротевших | SQLite |
| `PlatformProbePort` | `capabilities() -> PlatformCapabilities` | Windows/Linux-проба Npcap/libpcap/прав |

Канонические сигнатуры репозиторий-портов (этап M10, C-M10-1; DTO-аргументы —
`application/dto/network_dto.py`, сущности — domain M8):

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
class SessionRepositoryPort(Protocol):
    def create(self, session: CaptureSession) -> None: ...
    def update_progress(self, session_id: str, stats: CaptureStatistics) -> None: ...
    def finish(self, session: CaptureSession, finished_at_us: int) -> None: ...
    def fail(self, session: CaptureSession, finished_at_us: int, error_message: str) -> None: ...
    def sweep_orphans(self, finished_at_us: int) -> int: ...
```

Методы `upsert_flows`/`add_event`/`update_progress`/`finish`/`fail` вызываются
**только из writer-потока**. `SessionRepositoryPort.create` вызывается из
короткого startup repository context до запуска pipeline-потоков; этот context
закрывает собственное соединение до `Thread.start()` и его репозиторий больше
не используется. `sweep_orphans` выполняется при startup обслуживании базы.
Методы запросов открывают read-only соединение (`file:...?mode=ro`) и
потокобезопасны (M7.1 §4).

## 13. Конвейер обработки (инварианты контракта)

1. Очереди между зонами — только bounded; backpressure назад до источника.
2. Потери считаются раздельно: `frames_dropped_driver` и `frames_dropped_queue`.
3. Битый кадр — рабочий отказ значением (`None` + `decode_errors`), не исключение.
4. Переходы сессии: `open → closing → closed`, `open → failed`; stop идемпотентен.
5. GUI не читает из очередей и источников: только снимки через Qt-сигналы
   (queued), throttling перерисовки.
6. SQLite — один writer-поток, соединение не передаётся между потоками.
7. Время событий — из пакета (`captured_at_us`): повторный прогон того же PCAP
   даёт идентичный набор событий.

Синхронизация с архитектурными решениями M10 (M10_IMPLEMENTATION_PLAN.md,
добавлено шагом 0 без изменения пунктов 1–7):

8. Снимок для GUI публикуется в **защищённый слот** (`application/pipeline/queueing.py`):
   `publish_snapshot(new: PipelineSnapshot)` и `current_snapshot() -> PipelineSnapshot`
   под одним `threading.Lock`; слот заменяется целиком готовым frozen-объектом,
   «полуснимок» не существует по построению; корректность **не** опирается на
   атомарность присваивания ссылки в интерпретаторе (AD-2, план §13.2.1;
   PROCESSING_PIPELINE.md §7, правила 4–5). Разделяемого изменяемого состояния
   по-прежнему нет.
9. Очередь писателя (Q2) передаёт `WriteCommand`'ы, а не «голые» события —
   финализация сессии идёт тем же упорядоченным каналом, что и данные (ADR-2).
10. `PersistenceError` — исключение **application-слоя**
    (`application/pipeline/pipeline_errors.py`), а не доменное: отказ
    персистентности — рабочий отказ сценария, а не нарушение доменного
    инварианта; `domain/exceptions.py` не расширяется (ADR-8, закрывает C-M10-7).
11. Системное время в логике конвейера — только `time.monotonic()` (таймеры
    батчей и дедлайны shutdown); `time.time`/wall-clock запрещён; доменное
    время остаётся пакетным (`captured_at_us`), системное приходит только
    аргументами вроде `finished_at_us` (AD-2).

## 14. Хранение

SQLite (stdlib `sqlite3`, только infrastructure): таблицы `CAPTURE_SESSION`,
`FLOW`, `SECURITY_EVENT`, `SECURITY_INCIDENT`, `DETECTION_RULE`, `SETTING`;
PRAGMA `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=NORMAL`. PCAP/PCAPNG
хранятся отдельными файлами, в БД — путь и sha256. Схема и индексы —
PLATFORM_ARCHITECTURE.md §6. Серверная БД запрещена (ТЗ §9 остаётся в силе).

## 15. Application Shell (presentation)

Реестр секций 00–09 (PLATFORM_ARCHITECTURE.md §5): Overview, Live Monitor,
PCAP Analyzer, Connections, Protocols, Threat Detection, Security Center,
Analytics, **Algorithm Laboratory (раздел 08)**, Settings. Раздел 08 — контейнер,
переиспользующий существующие вьюхи без изменений; раздел 02 работает без
live-компонента. Существующие `MainWindow`/`Sidebar` остаются рабочими до
явного решения о переносе.

## 16. Рабочие пакеты платформенных этапов

M8 домен network/traffic/security · M9 порты + capture-адаптеры ·
M10 конвейер + SQLite · M11 Detection Engine · M12 Shell + сетевые use cases ·
M13 платформенные разделы GUI · M14 кроссплатформенность + документация.
Критерии завершения каждого — [`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md).
Регрессионная базовая линия обязана оставаться зелёной после каждого этапа.

## 17. M10 Step 6 — фабрика persistence и владение соединениями

`PersistenceFactoryPort` (Application) выдаёт два независимых context manager:
`startup_repository()` предоставляет `SessionRepositoryPort` для создания
строки новой сессии; `writer_repositories()` предоставляет
`WriterRepositoriesPort` (сессии, потоки, события, правила, `commit`,
`rollback`, checkpoint, retention и проверка лимита размера). Фабрика отвечает за открытие и закрытие ресурсов;
Application не импортирует `Database` или `sqlite3`.

Startup-порядок: `Database.open()` выполняет миграции и orphan-sweep; затем
короткий startup context создаёт сессию и фиксирует её; context закрывает
соединение; только после этого запускаются writer, worker и reader. Startup
соединение никогда не передаётся в другой поток и его repository не
переиспользуется после выхода из context.

Writer connection создаётся вызовом `writer_repositories()` **внутри
writer-потока**. Все четыре SQLite repository используют только это соединение
для writer-команд. Операции идут в FIFO-порядке; коммит выполняется по порогу
строк или интервалу, а терминальная команда принудительно коммитит всю
накопленную транзакцию. Перед записью проверяется размер БД вместе с WAL; при
превышении применяется retention только к terminal-сессиям, затем при нехватке
места writer входит в режим учёта без записи. При ошибке выполняется rollback и
до пяти повторов команд из локального буфера. После исчерпания повторов writer
также дренирует Q2 в режиме учёта, чтобы worker и reader могли завершить
обработку. Незаписанные потоки и события отражаются в снимке. Соединение
закрывает factory context в том же writer-потоке.

Штатный shutdown может вернуть `COMPLETED` только после исполнения
терминальной команды, подтверждённого `COMMIT`, checkpoint и завершения
writer-потока. Таймаут возвращает `INCOMPLETE_TIMEOUT`; отказ записи — `FAILED`.
Этот контракт аддитивен и не меняет существующие repository signatures или
SQLite schema.

## 18. M10 Step 7 — владение источником и shutdown незапущенного конвейера

Раздел аддитивен: не меняет порты (§12), инварианты конвейера (§13), владение
SQLite-соединениями (§14, §17) и lifecycle `PacketReader`. Источники решений —
[`M10_7_0_ARCHITECTURE_DECISIONS.md`](M10_7_0_ARCHITECTURE_DECISIONS.md),
[`M10_7_0_1_DEFERRED_CLEANUP_DECISION.md`](M10_7_0_1_DEFERRED_CLEANUP_DECISION.md),
[`M10_7_0_2_FINAL_LIFECYCLE_DECISION.md`](M10_7_0_2_FINAL_LIFECYCLE_DECISION.md)
и план §14.

### 18.1 Source Ownership Contract

1. До успешного запуска Reader владелец источника — компонент, открывший его
   (вызывающая сторона): `CapturePipeline` и `AppContainer` источник не открывают.
2. Если конвейер создан (`AppContainer.create_capture_pipeline`), но не
   запущен, контейнер источник **не** закрывает.
3. Если `CapturePipeline.start()` завершился отказом до запуска Reader
   (например, ошибка startup-репозитория), источник закрывает вызывающая
   сторона.
4. После успешного запуска Reader ответственность за закрытие источника
   переходит к Reader.
5. Reader закрывает источник ровно один раз при любом штатном или аварийном
   завершении; повторный вызов исключён внутренним флагом, а отказ закрытия
   только протоколируется.
6. `AppContainer` никогда не закрывает источник напрямую.

Контракт не вводит новых портов, классов или use cases и не требует изменения
lifecycle Reader: пункты 4–5 описывают уже реализованное поведение
`application/pipeline/reader.py` (источник обязан быть открыт до `start()`;
закрытие — в финале потока-читателя).

### 18.2 Shutdown semantics незапущенного конвейера

Для зарегистрированного, но не запущенного `CapturePipeline` метод
`shutdown()` возвращает `ShutdownReport` со статусом `FAILED` (detail
«Конвейер не был запущен»). Потоков конвейера нет, поэтому Database и logging
могут быть успешно закрыты (`resources_closed=True`); при этом
`ContainerShutdownResult.successful` остаётся `False`, и `main.py` возвращает
`EXIT_SHUTDOWN_ERROR`. Поведение намеренное: зарегистрированная, но не
завершённая сессия не считается успешным завершением приложения.
