# CyberTraffic Analyzer — контекст для агента

**Проект:** учебное десктоп-приложение (курсовая работа) — анализ числовых последовательностей,
массивов/матриц и Unicode-строк, с GUI на PySide6.
**Стек:** Python 3.11.9 · PySide6 6.12.0 · pytest 9.2.0 · pytest-cov 7.1.0 · ruff 0.17.6 · mypy 2.4.1.
**Архитектура:** Clean Architecture + Hexagonal (Ports & Adapters) + элементы DDD.
**Режим работы:** полностью офлайн, без БД, сервера, Docker, интернета и внешних API (ТЗ §9).

---

## 1. Иерархия источников истины (читать в этом порядке)

1. **`docs/CONTRACT.md`** — обязательный контракт: имена, сигнатуры, типы, направление зависимостей,
   ожидаемые числа, структура файлов, внешний вид. Единственный источник истины по интерфейсам.
   - **Правило №1:** разработчик не читает и не меняет файлы других пакетов. Если контракт неудобен —
     меняется `CONTRACT.md` (через архитектора), а не код.
   - **Правило №2:** код, отклоняющийся от сигнатуры из контракта, считается дефектным, даже если работает.
2. **`TechSpec.md`** — требования (ТЗ): функциональные модули A/B/C, GUI, экспорт, валидация, тесты,
   критерии приёмки (§13), порядок этапов (§14).
3. **`pyproject.toml`** — настройки pytest/coverage/ruff/mypy. **Создан оркестратором; рабочие пакеты его
   не меняют.**

При конфликте ТЗ и контракта действует контракт, а расхождение фиксируется в §2.3 / §9 файла `CONTRACT.md`.

### Закрытые расхождения ТЗ ↔ контракт

Расхождение №1 — **закрыто заказчиком 2026-12-01.** Для `[5,10,15,7,3]` → transformed `[1,2,3,8,4]`
правильный `odd_count = **2**` (нечётные — `1` и `3`). Прежняя редакция ТЗ §8.2 содержала `3` —
опечатка. Правило: подсчёт нечётных **по преобразованному** массиву (`value % 2 != 0`); §8.3
(`[[1,2,8],[3,4,4]]` → 2) его подтверждает. ТЗ §8.2 приведён в соответствие с обоснованием,
пометка «ожидает подтверждения» снята. Реализация и тесты не менялись — они всегда считали по правилу ТЗ.

Расхождение №2 — опечатка в CONTRACT.md §9: для `"Cyber Security 2026!"` было `spaces 1` при сумме
счётчиков 19 ≠ `total 20`. Пробелов в строке два, корректно `spaces 2`. Исправлено в CONTRACT.md §9
(там же обоснование); реализация и тесты считают 2.

---

## 2. Команды (Windows, из корня `D:\Suvaido\CyberTrafficAnalyzer`)

Всё через интерпретатор венда — системный Python не использовать:

```bat
:: зависимости (уже установлены в .venv)
.venv\Scripts\python.exe -m pip install PySide6 pytest pytest-cov ruff mypy

:: запуск приложения (launcher в корне, см. §4 CONTRACT.md)
.venv\Scripts\python.exe run.py

:: тесты / покрытие (порог 80% включён в pyproject -> fail_under)
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m pytest --cov=cybertraffic_analyzer --cov-report=term-missing

:: линтер / форматтер / типы
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m ruff format .
.venv\Scripts\python.exe -m mypy
```

Отдельного шага сборки нет. Пакет **не** устанавливается через pip: pytest добавляет `src/` в `sys.path`
через `pythonpath = ["src"]`, а `run.py` добавляет `src/` вручную до импорта пакета.

**Запрещено:** `pip install -e .`, `setup.py`, `PYTHONPATH=...` в командах, `sys.path`-манипуляции внутри
`src/cybertraffic_analyzer/**` (единственное исключение — `run.py`, он лежит снаружи пакета).

---

## 3. Слои и направление зависимостей

`domain` ← `application` ← `infrastructure` (реализует порты) · `presentation` → `application` ·
`bootstrap` = composition root, знает все слои.

| Импортер | Разрешено импортировать | Запрещено |
|---|---|---|
| `domain` | stdlib: `dataclasses`, `enum`, `typing`, `collections.abc` | `PySide6`, `csv`, `json`, `logging`, `os`, `pathlib`, любые слои |
| `application` | `domain`; stdlib: `dataclasses`, `datetime`, `typing`, `re`, `collections.abc`, `enum`, `pathlib` (только тип `Path`) | `PySide6`, `csv`, `json`, конфигурация логгера |
| `infrastructure` | `domain`, `application` (dto, ports); stdlib: `csv`, `json`, `logging`, `os`, `pathlib`, `io`, `datetime` | `presentation` |
| `presentation` | `domain` (только DTO/сущности как типы), `application` (use cases, ports, history, parsing), `PySide6`; stdlib: `logging`, `pathlib`, `random`, `typing` | **`infrastructure.*` (в т.ч. `Settings`)** |
| `bootstrap` | все слои | создание виджетов (`PySide6`) |
| `main.py` / `run.py` | `bootstrap`, `presentation.app.run_gui`, `infrastructure.config.Settings` | домен, use cases напрямую |

Практические следствия, проверяемые на ревью:

1. Домен — чистые функции: без I/O, без глобальных изменяемых переменных, исходные данные не мутируются,
   возврат — новые кортежи.
2. `presentation` не видит `Settings`: bootstrap передаёт в `run_gui` только `WindowSpec`.
3. `presentation` не импортирует `bootstrap`; цикл разрешён только bootstrap → presentation.
4. `transform_matrix` обязан вызывать `transform_sequence` — второй реализации формулы в проекте быть не может.
5. При обнаружении цикла — сузить тип параметра до DTO/примитива, а не переносить код в другой слой.

### Разделение ответственности за проверками

| Проверка | Где живёт |
|---|---|
| Тип элемента не `int` / `bool` → `UnsupportedValueTypeError` | domain |
| Пусто, размерность ≤ 0, не то число элементов, рваные строки матрицы | application (`parsing.py` + use cases) |
| Разбор текста поля и разделителей (`;` `,` `\n` `\t` пробел) | application (`parsing.py`) |
| Показ сообщения, подсветка поля, `QFileDialog` | presentation |
| Кодировка, файл, BOM, `OSError` → `ExportError` | infrastructure |

### Канонические пути импорта

Только **абсолютные** импорты от пакета `cybertraffic_analyzer` (ruff `TID201` блокирует относительные).
Импортировать из модуля-владельца, **не** из `__init__.py` — все `__init__.py` пустые, ре-экспортов нет.
Полная таблица «что откуда импортировать» — CONTRACT.md §3.1; точные сигнатуры — CONTRACT.md §4–§8.

---

## 4. Код и конвенции

- **Только Python 3.11** (`requires-python = ">=3.11"`); синтаксис новее запрещён.
- Type hints на всех публичных функциях/методах (ruff `ANN`) + Google-style docstrings на публичных
  компонентах (ruff `D`, `convention = "google"`). Для `tests/**` правила `D`, `ANN`, `S101` отключены.
- Ruff: `line-length = 100`, `target-version = "py311"`, включённые наборы `E,W,F,I,N,D,UP,B,C4,SIM,TID,ANN,RUF,RET,PTH`.
- mypy `strict = true`, `files = ["src"]`, `warn_unreachable`, `disallow_any_generics`; импорты `PySide6.*`
  и `shiboken6.*` не проверяются на наличие (`ignore_missing_imports`).
- Неизменяемость: `@dataclass(frozen=True, slots=True)`; изменяемый объект в приложении один —
  `OperationHistory` (только память).
- Вся пользовательская речевая часть (тексты ошибок, сообщения, докстринги, комментарии) — **на русском**.
- Исключения наружу из GUI не выпускаются: `AnalysisController` перехватывает `DomainError`, `ValueError`,
  `OSError` и возвращает `Outcome`-датакласс с `ok=False` и русским `error_message`.
- Без магических значений; цвета — единственное место `presentation/styles/theme.py`.
- Не создавать абстракции «ради количества классов»; композиция вместо наследования; голые `except` запрещены.

### Запрещено создавать

`conftest.py` (общие фикстуры = связность между пакетами), `setup.py`, `Makefile`, `.python-version`,
`tests/__init__.py`, `__main__.py`, `src/**/migrations`, любые дополнительные `*.md`, а также файлы и
классы сверх перечисленных в CONTRACT.md §2.

---

## 5. Тестирование

- pytest, `testpaths = ["tests"]`, `addopts = "-q --strict-markers --disable-warnings"`.
- Структура: `tests/unit/**` и `tests/integration/**`; файлы фиксированы контрактом (§2).
- **Каждый тестовый файл автономен** — общих фикстур нет (`conftest.py` запрещён).
- Покрытие ≥ 80% (`fail_under = 80`, `branch = true`, `source = ["cybertraffic_analyzer"]`).
- GUI-тесты: `test_theme.py` — pure-string проверки `theme.py` без `QApplication`; `test_views.py` и
  `test_gui_flow.py` создают виджеты в offscreen (`QT_QPA_PLATFORM=offscreen` до создания
  `QApplication`, окно не показывается). Окно на каждый unit-тест не требуется.
- `test_container.py` собирает все слои через `build_container()`, но **не запускает GUI**.

Обязательные ожидаемые числа (CONTRACT.md §9):

| Вход | Ожидание |
|---|---|
| `f` от `5,10,15,7,3,0,-5,-10,-7` | `1,2,3,8,4,0,-1,-2,-6` |
| `[5,10,15,7,3]` | transformed `[1,2,3,8,4]`, odd_count **2** |
| `[[5,10,7],[15,3,20]]` | transformed `[[1,2,8],[3,4,4]]`, odd_count **2** |
| `"Cyber Security 2026!"` | letters 13, digits 4, spaces **2**, other 1, total 20 |

Порядок проверок в `classify_character`: `isalpha()` → LETTER, `isdigit()` → DIGIT, `isspace()` → SPACE,
иначе OTHER. Пустая строка — валидный вход (все счётчики 0). Таджикские буквы `Ғ ғ Ӣ ӣ Қ қ Ӯ ӯ Ҳ ҳ Ҷ ҷ`
— кириллица, покрываются `isalpha()`.

---

## 6. Текущее состояние (проверено в этой сессии)

**Этапы 1–5 закрыты** (архитектура/контракт, домен M1, application M2, infrastructure M3, composition
root M4, presentation M5). Приложение запускается и работает: `.venv\Scripts\python.exe run.py`.
Этапы — ТЗ §14.

**Есть:** пустые `__init__.py` по всем слоям; домен полностью реализован и соответствует контракту §4:
`exceptions.py` (§4.1), `entities/analysis_result.py` (§4.2 — `CharacterClass`, `ArrayAnalysis`,
`MatrixAnalysis`, `StringStatistics`), `services/transformation_service.py` (§4.3 — `transform_value`,
`transform_sequence`, `transform_matrix`), `services/array_analysis_service.py` (§4.4),
`services/string_analysis_service.py` (§4.5); `pyproject.toml`; `TechSpec.md`; `docs/CONTRACT.md`.

Прикладной слой реализован и соответствует контракту §5: `ports.py` (только `ResultsExporter` и
`AnalysisLogger`), `dto/analysis_dto.py` (`ExportFormat`, `ExportSubject`, запросы/результаты,
`ExportRequest`/`ExportResult`), `parsing.py` (`parse_dimension`, `parse_integer_sequence`,
`parse_integer_matrix`; разделители `;` `,` `\n` `\t` пробел), `operation_history.py`
(`OperationKind`, `OperationRecord`, `SessionTotals`, `OperationHistory` — единственный изменяемый
объект, только память) и 4 use case в `use_cases/`.

Инфраструктура реализована и соответствует контракту §6: `config/settings.py` (`Settings.from_env()`,
переменные `CTA_*` — список в контракте §6.1), `logging/logger.py` (`configure_logging`,
`shutdown_logging`, `get_logger`, `StandardLogger` реализует порт `AnalysisLogger`),
`exporters/serialization.py` (единый набор полей, §6.2), `exporters/csv_exporter.py` (`utf-8-sig`, BOM)
и `exporters/json_exporter.py` (`utf-8`, `ensure_ascii=False`). `OSError` в обоих экспортёрах
превращается в `ExportError`.

Composition root: `bootstrap/container.py` — `AppContainer` (frozen, slots) и `build_container(env, *,
logger, exporters, history)`. Порядок сборки: `Settings.from_env` → `configure_logging` (один раз на
сборку) → адаптеры → use cases через конструкторы. Глобального реестра нет, Service Locator запрещён.
Именованные `logger`/`exporters`/`history` — единственная точка подмены адаптеров в тестах.
`AppContainer.shutdown()` освобождает обработчики журнала.

Presentation реализован и соответствует контракту §7: `styles/theme.py` (палитра, типографика, отступы,
радиусы, `build_stylesheet`; PySide6 **не** импортирует), `components/` (`Sidebar` + `SECTION_*`,
`ResultCard` + `render_metric_cards`, `DataTable`), `controllers/analysis_controller.py` (единственная
точка касания GUI и Application: `analyze_*`, `export`, `suggest_export_path`,
`preferred_export_format`, `generate_*`, `random_*`, `session_totals`, `recent_operations`,
`*_rows`/`matrix_header` для маппинга результатов в состояние интерфейса), `views/` (dashboard, array,
matrix, string, history), `windows/main_window.py`, `app.py` (`WindowSpec`, `apply_theme`, `run_gui`).
Точка входа: `main.py` (`main() -> int`, `EXIT_STARTUP_ERROR = 1`, `finally: container.shutdown()`) и
корневой `run.py` (добавляет `src/` в `sys.path` до импорта пакета). `AppContainer` дополнен полями
`controller`/`window` и методом `run()`; `build_container()` создаёт каждый use case **один раз** и
передаёт те же экземпляры в контроллер (общая `OperationHistory`).

**Тесты:** `tests/unit/` — `test_transformation_service.py`, `test_array_analysis_service.py`,
`test_string_analysis_service.py`, `test_parsing.py`, `test_operation_history.py`, `test_settings.py`,
`test_serialization.py`, `test_csv_exporter.py`, `test_json_exporter.py`, `test_logger.py`,
`test_theme.py`, `test_controller.py`, `test_views.py`; `tests/integration/` —
`test_array_use_cases.py`, `test_string_use_cases.py`, `test_export_use_case.py`,
`test_container.py`, `test_gui_flow.py`. Итого **506 passed**. Покрытие **97,86%** при пороге 80.
`mypy` — без ошибок (50 файлов), `ruff check` / `ruff format --check` — чисто. Циклов импортов и
нарушений матрицы зависимостей (§3) не обнаружено. Единственность формулы `f(x)` и единственность
классификации символа закреплены исполняемыми тестами со шпионами через `monkeypatch`.

GUI-тесты не требуют дисплея: `QT_QPA_PLATFORM=offscreen` ставится **до** создания `QApplication`, окно
не показывается; реальный событийный цикл проверяется одним тестом через
`QTimer.singleShot(0, app.quit)`. `test_container.py` собирает все слои, но GUI не запускает.

> `tests/unit/test_logger.py` добавлен по решению заказчика от 2026-12-01 (запись в контракте §2 и §2.3
> п.11): раньше `logger.py` не имел постоянного теста. `application/ports.py` — 73%: непокрыты тела `...`
> Protocol-методов, по решению заказчика искусственно наращивать покрытие портов не нужно.
> `use_cases/export_analysis.py` закрыт до 100% тестом `test_export_use_case.py`.

**Нет (пакет M5b — документация):** `README.md`, `.gitignore`, `.env.example`,
`docs/ARCHITECTURE.md`, `docs/ALGORITHMS.md`. Весь код (`domain`, `application`, `infrastructure`,
`presentation`, `bootstrap`, `main.py`, `run.py`) реализован и работает.

> Открытый вопрос к заказчику: контракт §2 обещал в корневом `src/cybertraffic_analyzer/__init__.py`
> `__version__` и `APP_NAME`, но имя приложения уже является настройкой (`Settings.app_name`), а
> `__version__` не читает никто; файл оставлен пустым, расхождение зафиксировано в §2.3 п.19.

> Замечание: в CONTRACT.md §2 файлы `docs/ARCHITECTURE.md` и `pyproject.toml` помечены как «создан
> архитектором», но `docs/ARCHITECTURE.md` на диске отсутствует — он входит в пакет M5b.

Рабочие пакеты (непересекающиеся зоны записи): M1 domain · M2 application · M3 infrastructure ·
M4a theme+components · M4b controller+app+main_window · M4c views · M5a bootstrap+main+run.py ·
M5b README+docs.

**Git не используется по решению заказчика от 2026-12-01** — инициализация репозитория, коммиты и
Git-инфраструктура не требуются. Проверять «diff» нечем: сверка изменений делается чтением файлов.

---

## 7. Подводные камни

1. `--strict-markers` включён в `addopts`, а секции `markers` в `pyproject.toml` нет. Некорректно
   повешенный `@pytest.mark.<name>` уронит прогон ошибкой. Нужен новый маркер — сначала `markers` в
   `pyproject.toml` (это меняет только оркестратор), иначе использовать встроенные маркеры.
2. `pyproject.toml` объявляет `readme = "README.md"`, файла нет → любая сборка/публикация пакета упадёт.
   Для текущих команд (запуск и тесты без установки) это не мешает.
3. `fail_under = 80` срабатывает только при включённом `--cov`; голый `pytest` порог не проверяет.
4. Порог покрытия и `branch = true` считаются по `cybertraffic_analyzer`, поэтому тесты, импортирующие
   модуль не по каноническому пути, дают ложные дыры в покрытии.
5. `Presentation` не имеет доступа к `Settings` — попытка прочитать переменные окружения в GUI нарушает
   матрицу зависимостей и считается дефектом, а не упрощением.
6. Система запуска — PowerShell/cmd из корня проекта; пути в командах обратными слешами, как в §2.
7. **Отклонение от контракта §10:** `pyproject.toml` помечен «создан оркестратором — рабочие не меняют»,
   но в него внесены правки (иначе `ruff check .` не проходил на кириллических докстрингах и пустых
   `__init__.py`): в `ignore` добавлены `RUF001`, `RUF002`, `RUF003`, `ANN401`, `D203`, `D213`, `D401`;
   добавлен `per-file-ignores` (`tests/**` → `D`, `ANN`, `S101`; `**/__init__.py` → `D100`, `D104`).
   Правки узкие и не ослабляют ни правило импортов, ни типизацию `src/**`. Оставить как решение
   оркестатора или откатить и скорректировать контракт — на усмотрение заказчика.

---

## 8. Критерии готовности (ТЗ §13)

Приложение запускается без ошибок · GUI работоспособен · реализованы `f(x)`, 1D и 2D массивы, подсчёт
нечётных и подсчёт букв · поддержаны кириллица и таджикские буквы · валидация ввода · экспорт CSV и JSON ·
история операций · все тесты проходят · направление зависимостей соблюдено · документация создана ·
приложение автономно.

Заглушки, `TODO`, фиктивные результаты и неработающие кнопки запрещены. О завершении не заявлять, пока
приложение не запущено и основные сценарии не проверены.
