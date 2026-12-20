# Дорожная карта платформы: этапы M8–M14

Документ этапа **M7**. Порядок перехода от Algorithm Laboratory к платформе
анализа сетевого трафика. Каждый этап — закрытый инкремент: не начинается
следующий, пока текущий не реализован, не проверен и не зафиксирован отчётом
(постоянное требование заказчика). Код Algorithm Laboratory на всех этапах не
переписывается — только аддитивные расширения, отмеченные в
[`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md) §5.

## 0. Регрессионная базовая линия (обязательна после каждого этапа)

| Проверка | Команда | Базовая линия на конец M7 |
|---|---|---|
| Тесты + покрытие | `.venv\Scripts\python.exe -m pytest --cov=cybertraffic_analyzer --cov-report=term-missing` | 506 passed, покрытие ≥ 97 %, порог 80 |
| Линтер | `.venv\Scripts\python.exe -m ruff check .` | All checks passed |
| Формат | `.venv\Scripts\python.exe -m ruff format --check .` | все файлы already formatted |
| Типы | `.venv\Scripts\python.exe -m mypy` | Success, без ошибок |
| Циклы/матрица | проверка импортов по матрице CONTRACT §3.2 | 0 циклов, 0 нарушений |
| Запуск | `.venv\Scripts\python.exe run.py` | окно открывается, все разделы работают |

Числа тестов монотонно растут (новые тесты только добавляются); ни один
существующий тест не удаляется и не ослабляется. Исключение `Algorithm
Laboratory` из прогона — дефект этапа.

## 1. Этап M8 — зависимости и доменные контексты

**Цель:** домен Network/Traffic/Security по [`NETWORK_DOMAIN.md`](NETWORK_DOMAIN.md),
без I/O и без Scapy в рантайме.

Работы:
- Зависимость `scapy` — добавляется в окружение и `pyproject.toml` **с
  обоснованием** (единственная новая зависимость платформы; решение заказчика
  «зависимости только с обоснованием»); импортируется позже — только из
  `infrastructure/capture` (M9). На M8 домен от неё не зависит.
- `domain/exceptions.py`: новые подтипы `DomainError` (список — NETWORK_DOMAIN §5).
- `domain/network/`, `domain/traffic/`, `domain/security/` — сущности, enum'ы,
  чистые сервисы по таблицам инвариантов.
- Unit-тесты: **каждый инвариант** NETWORK_DOMAIN — минимум один тест
  (нарушение → исключение; соблюдение → корректный возврат).

Критерии завершения: базовая линия зелёная; покрытие новых модулей ≥ 95 %;
матрица зависимостей не нарушена (домен по-прежнему импортирует только
`dataclasses`/`enum`/`typing`/`collections.abc`); Algorithm Laboratory не
менялась (diff файлов пуст).

## 2. Этап M9 — порты и capture-адаптеры

**Цель:** PacketSourcePort / PacketDecoderPort + адаптеры PCAP-файл, Windows
live, Linux live (PLATFORM_ARCHITECTURE.md §4).

Работы:
- `application/ports.py`: новые протоколы-порты (сигнатуры — CONTRACT §11 после
  подтверждения M7).
- `infrastructure/capture/pcap_reader.py` — чтение PCAP/PCAPNG без Npcap/libpcap
  (чистый Python-разбор заголовков файла + скачивание кадров; Scapy — для
  сложных случаев link-layer).
- `infrastructure/capture/live_source_windows.py`, `live_source_linux.py` —
  Scapy `PcapReader`-стиль батчами (не `sniff(callbacks=...)` — PROCESSING_PIPELINE.md §3).
- `infrastructure/capture/scapy_decoder.py` — `RawFrame → NetworkPacket`.
- Интеграционные тесты на фиксированных мини-PCAP (генерируются тестами в
  tmp_path); live-адаптеры — тесты контракта на фиктивных устройствах, реальный
  захват вручную проверяется на хосте и фиксируется в отчёте.

Критерии завершения: импорт PCAP работает без прав администратора и без live;
декодер покрывает TCP/UDP/ICMP + DNS-имена; ошибки формата → `PcapFormatError`
с русским сообщением; базовая линия зелёная.

## 3. Этап M10 — конвейер и SQLite

**Цель:** сквозной pipeline (PROCESSING_PIPELINE.md) + персистентность
(PLATFORM_ARCHITECTURE.md §6).

Работы:
- Потоки reader/worker/writer, bounded-очереди, backpressure, двойной учёт
  потерь, graceful shutdown по §6.
- `infrastructure/persistence/`: `database.py` (миграции, PRAGMA),
  `flow_repository.py`, `event_repository.py`, `rule_repository.py` (stdlib
  `sqlite3`, один writer).
- Тесты: backpressure, потери, shutdown, идемпотентный stop, изоляция ошибки
  писателя; схема БД — тест миграций на пустой базе.

Критерии завершения: синтетический PCAP 100k+ кадров проходит конвейер с
известным итогом (числа потоков/байт совпадают с ожидаемыми); GUI-тесты
offscreen подтверждают, что очереди не трогаются из GUI-потока; базовая линия
зелёная.

## 4. Этап M11 — Detection Engine

**Цель:** движок + 5 правил по [`DETECTION_ENGINE.md`](DETECTION_ENGINE.md).

Работы: реестр правил, окна-`deque`, подавление повторов, инциденты; правила
Port Scan / SYN Flood / DNS Burst / Connection Burst / Traffic Spike;
seed дефолтов в `DETECTION_RULE`; use cases детекта и запроса событий.

Критерии завершения: критерии приёмки DETECTION_ENGINE §7; детерминизм на
фиксированном PCAP (хеш событий совпадает между прогонами); базовая линия
зелёная.

## 5. Этап M12 — Application Shell и сетевые use cases

**Цель:** единая навигация из 10 разделов (PLATFORM_ARCHITECTURE.md §5),
Algorithm Laboratory — раздел 08 без переписывания.

Работы:
- `presentation/shell/section_registry.py` + `shell_window.py` (реестр секций;
  существующие `SECTIONS`/`Sidebar`/`MainWindow` остаются рабочими — Shell
  оборачивает, а не заменяет, до явного решения о переносе).
- Контроллеры-адаптеры конвейера (Outcome-паттерн, снимки по таймеру —
  PROCESSING_PIPELINE §5).
- Use cases: список интерфейсов, старт/стоп захвата, импорт PCAP, запрос
  потоков/протоколов/событий/правил; расширение `OperationHistory` и
  `ExportSubject` (аддитивно).

Критерии завершения: все 10 разделов открываются; раздел 02 (PCAP Analyzer)
работает без live-компонента; Algorithm Laboratory проходит существующие
GUI-тесты без правок; базовая линия зелёная.

## 6. Этап M13 — разделы платформенного GUI

**Цель:** Live Monitor, Connections, Protocols, Threat Detection, Security
Center, Analytics, Settings — рабочие, на реальных данных (заглушки запрещены).

Работы: вьюхи по контракту `View(controller)` + `refresh()`; экспорт результатов
трафика/событий CSV/JSON (переиспользование `ResultsExporter`); диагностика
платформы в Settings через `PlatformProbePort`.

Критерии завершения: каждый раздел демонстрирует данные end-to-end (захват →
конвейер → раздел); no-data состояние — русская подсказка, не выдумка;
базовая линия зелёная.

## 7. Этап M14 — кроссплатформенность, документация, приёмка

**Цель:** Windows 10/11 + Linux; полная документация; финальная приёмка.

Работы:
- Проверка и диагностика Npcap/libpcap (`PlatformProbePort.capabilities()`),
  запуск live без root на Linux (возможности — только разрешённые capabilities
  либо честное «нужны права» с инструкцией); PCAP-анализ работает везде.
- README/ARCHITECTURE/ALGORITHMS — дополнения по платформе; CONTRACT —
  фиксация фактических сигнатур M8–M13.
- Ручная проверка сценариев на обеих ОС, отчёт.

Критерии завершения: критерии приёмки ТЗ §13 (старые) + новые: импорт PCAP на
обеих ОС без прав администратора; live-захват при установленных драйверах;
отсутствие live не блокирует остальные разделы; все тесты, линтер, формат,
mypy, покрытие ≥ 80 % — зелёные; циклов и нарушений матрицы — 0.

## 8. Сквозные ограничения всех этапов

1. Algorithm Laboratory: Domain/Application/Infrastructure/Controller/Views
   существующих модулей, их алгоритмы и тесты — не переписываются.
2. Матрица зависимостей CONTRACT §3.2 нерасширяема без правки контракта.
3. Git не используется (решение заказчика); сверка — чтением файлов.
4. `pyproject.toml` — только при технической необходимости (M8: `scapy`).
5. Заглушки, TODO и неработающие кнопки запрещены; завершение этапа не
   заявляется без фактического запуска и проверки.
6. Каждая новая зависимость — отдельным обоснованием в отчёте этапа.
