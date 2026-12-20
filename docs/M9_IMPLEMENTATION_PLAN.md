# M9 — План реализации: порты источников пакетов и capture-адаптеры

Статус: **только проектирование**. Документ не изменяет код, тесты, зависимости
и `pyproject.toml`. Основание: PLATFORM_ROADMAP.md §2, M7_1_ARCHITECTURE_CLARIFICATIONS.md §1/§5,
CONTRACT.md §11–§12, PROCESSING_PIPELINE.md §3, NETWORK_DOMAIN.md §2/§5.

Проверка фактического состояния выполнена чтением кода M8 (не только документов):
797 passed, покрытие 98,61 %, ruff/mypy зелёные, AST-аудит 66 модулей / 107 рёбер /
0 нарушений матрицы / 0 циклов. Противоречия документации и кода зафиксированы
в §11.3 — в реализации на этапе M9 они не исправляются без отдельного решения.

---

## 1. M9 Scope — точное назначение этапа

**M9 по PLATFORM_ROADMAP.md §2:** реализовать контракты источников пакетов и
адаптеры к реальному миру — `PacketSourcePort` / `PacketDecoderPort` в
`application/ports.py` и четыре адаптера в `infrastructure/capture/`:
чтение PCAP/PCAPNG-файла, live-захват Windows, live-захват Linux, декодирование
`RawFrame → NetworkPacket`.

Что входит в M9 (закрытый перечень):

1. Протоколы-порты `PacketSourcePort` и `PacketDecoderPort`
   (`runtime_checkable`, сигнатуры — M7.1 §1.2 и CONTRACT §12).
2. `infrastructure/capture/pcap_reader.py` — файловый источник: чистый
   Python-разбор заголовков PCAP/PCAPNG, выдача батчей `RawFrame`, `pace_factor`.
3. `infrastructure/capture/live_source_windows.py` — live-источник Windows
   (Scapy поверх Npcap, батчи, не `sniff(callbacks=...)`).
4. `infrastructure/capture/live_source_linux.py` — live-источник Linux
   (Scapy поверх libpcap, тот же протокол батчей).
5. `infrastructure/capture/scapy_decoder.py` — `PacketDecoderPort`: нормализация
   кадра в `NetworkPacket` (TCP/UDP/ICMP/other, IPv4/IPv6, флаги, DNS-имена).
6. Интеграционные тесты на мини-PCAP/PCAPNG, генерируемых тестами в `tmp_path`
   (аналоги FIX-01/FIX-02/FIX-11, M7.1 §5.2), и контракт-тесты live-адаптеров
   на фиктивных устройствах.
7. Зависимость `scapy` — единственная новая зависимость платформы
   (обоснование — §6.1; добавляется только при реализации M9).

Что НЕ входит — см. §12 (Explicitly Out of Scope).

Критерии приёмки M9 берутся из M7.1 §5.5 и ROADMAP §2 (полный перечень — §9).

---

## 2. Current Architecture State — фактическое состояние после M8

Проверено чтением файлов, а не только документов:

| Область | Факт |
|---|---|
| `application/ports.py` | Только `ResultsExporter` и `AnalysisLogger`; докстринг модуля утверждает «Их два… список закрыт» — см. противоречие R3 |
| `domain/network/entities/capture.py` | Все DTO порта M7.1 §1.3 уже реализованы: `SourceKind`, `SourceCapabilities` (фабрики `for_live()`/`for_file()`), `SourceMetadata` (инварианты live/file, SHA-256 файла обязателен), `BatchRead` (строгая возрастаемость `seq`, семантика `eof`), `RawFrame`, `CaptureStatistics`, `LinkLayer` (ETHERNET/LINUX_SLL/LOOPBACK/RAW_IP/PPP/UNKNOWN) |
| `domain/traffic/entities/packet.py` | `NetworkPacket` со всеми полями, инварианты портов/протоколов/DNS-имени; поля `tcp_seq` **нет** (см. R4) |
| `domain/exceptions.py` | Все шесть сетевых исключений на месте: `CaptureError`, `PcapFormatError`, `PlatformCapabilityError`, `InvalidCaptureStateError`, `FlowMismatchError`, `InvalidEventStateError` |
| `infrastructure/capture/` | **Не существует** — весь объём M9 создаётся с нуля |
| `application/dto/network_dto.py` | Не существует — это объём M12, не зазор M9 |
| `pyproject.toml` | `dependencies = ["PySide6>=6.6"]` — **scapy отсутствует**; в `.venv` — `pip show scapy` → «Package(s) not found» (см. R1) |
| `infrastructure/config/settings.py` | Только 8 переменных `CTA_*` лабораторного модуля; очередных/захватных настроек нет |
| `.qwen/tmp/check_arch.py` | AST-аудитор уже запрещает `scapy` вне `infrastructure` — граница CONTRACT §11 защищена исполняемо |
| Тесты | 25 файлов; `tests/integration/capture/` нет; `conftest.py` нет (запрещён) |

Вывод: доменный слой M8 полностью готов к M9 — DTO источника, доменная модель
пакета и все исключения существуют; конфликтов M8-домена с контрактом порта нет.
Единственный внешний зазор — отсутствие `scapy` в окружении (R1).

---

## 3. Existing Components Reuse — что переиспользуется без изменений

| Компонент | Как используется в M9 |
|---|---|
| `domain/network/entities/capture.py` | Адаптеры конструируют только существующие DTO: `RawFrame`, `BatchRead`, `SourceCapabilities`, `SourceMetadata`, `CaptureStatistics`, `LinkLayer`, `SourceKind`. Ни одно поле не добавляется |
| `domain/traffic/entities/packet.py` | Декодер строит `NetworkPacket`; его `__post_init__` — приёмочный валидатор результата декодирования |
| `domain/exceptions.py` | `PcapFormatError` — битый файл; `CaptureError` — рабочий отказ источника; `PlatformCapabilityError` — нет Npcap/libpcap/прав; `DomainError` — нарушение аргументов `read_batch` |
| `application/ports.py` | Файл расширяется двумя протоколами в уже принятом стиле (`@runtime_checkable`, `Protocol`, Google-docstrings) |
| Матрица зависимостей CONTRACT §3.2 | `infrastructure` уже имеет право импортировать `domain`, `application`(dto, ports) и stdlib — новых правил не требуется |
| `.qwen/tmp/check_arch.py` | Продолжает быть исполняемым стражем границы «scapy ⊂ infrastructure/capture» |
| Стиль тестов | Автономные файлы без фикстур-общаков (conftest запрещён), offscreen не нужен — M9 не трогает GUI |

---

## 4. Proposed Components — состав новых компонентов

Новые файлы (реализуются только после подтверждения плана):

```text
src/cybertraffic_analyzer/
├── application/ports.py                      # ИЗМЕНЕНИЕ: +2 протокола (+правка докстринга, R3)
└── infrastructure/capture/
    ├── __init__.py                           # пустой (конвенция CONTRACT §2)
    ├── pcap_reader.py                        # PcapFileSource : PacketSourcePort
    ├── live_source_windows.py                # WindowsLiveSource : PacketSourcePort
    ├── live_source_linux.py                  # LinuxLiveSource : PacketSourcePort
    └── scapy_decoder.py                      # ScapyPacketDecoder : PacketDecoderPort

tests/
├── unit/capture/
│   ├── test_ports_contract.py                # runtime_checkable-соответствия, сигнатуры
│   ├── test_pcap_reader.py                   # разбор PCAP/PCAPNG, негативные заголовки
│   ├── test_scapy_decoder.py                 # RawFrame → NetworkPacket по link-layer
│   └── test_live_sources.py                  # контракт-тесты на фиктивных устройствах
└── integration/capture/
    ├── test_pcap_file_source.py              # FIX-01/02/11-аналоги в tmp_path, сквозной цикл
    └── test_decoder_pipeline.py              # источник → декодер, эталонные таблицы потоков
```

Обоснование количества файлов: ROADMAP §2 назвал эти четыре модуля явно;
общий базовый класс между live-адаптерами **не вводится** — композиция вместо
наследования (QWEN.md §4), общее поведение оформляется внутренним helper-объектом
внутри модуля-адаптера либо дублируется при трёх и менее повторах.
Новых `CTA_*` настроек M9 не вводит: `max_frames`/`timeout_s` — аргументы метода,
`pace_factor` — аргумент конструктора файлового адаптера (M7.1 ADOPTED-1).

---

## 5. Component Responsibilities — ответственность каждого компонента

### 5.1 `PacketSourcePort` (изменение `application/ports.py`)

- **Назначение:** единый контракт любого источника кадров (файл и live — один порт,
  M7.1 ADOPTED-1).
- **Ответственность:** только декларация протокола; поведения нет.
- **Слой:** `application`.
- **Вход/выход и сигнатуры (M7.1 §1.2, CONTRACT §12):**

  ```python
  @runtime_checkable
  class PacketSourcePort(Protocol):
      def capabilities(self) -> SourceCapabilities: ...  # до open, неблокируемый
      def open(self) -> SourceMetadata: ...  # повторный без close → CaptureError
      def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead: ...
      def statistics(self) -> CaptureStatistics: ...  # потокобезопасный снимок
      def close(self) -> None: ...  # идемпотентен
  ```

- **Зависимости:** `domain.network.entities.capture` (типы DTO), stdlib `typing`.
- **Тестируемые инварианты (контракт, обязателен для всех трёх адаптеров):**
  1. `max_frames >= 1` и `timeout_s > 0`; нарушение → `DomainError` (проверка в адаптерах).
  2. Повторный `open()` без `close()` → `CaptureError`.
  3. Пустой батч без `eof` — штатный таймаут, не ошибка (live).
  4. Отказ устройства/файла в процессе → `CaptureError`.
  5. `close()` идемпотентен; ждущий `read_batch` возвращается за время ≤ `timeout_s`;
     чтение после `close()` → `CaptureError`.
  6. Вызовы `open`/`read_batch`/`close` принадлежат одному потоку (reader-потоку);
     `statistics()`/`capabilities()` — из любого.
  7. `seq` кадров строго возрастает в рамках источника (проверяется и внутри батча
     сущностью `BatchRead`).

### 5.2 `PacketDecoderPort` (изменение `application/ports.py`)

- **Назначение:** контракт нормализации сырого кадра в доменный пакет.
- **Ответственность:** декларация `decode(frame: RawFrame) -> NetworkPacket | None`.
  Битый кадр — **не** рабочий отказ: возврат `None`; накопление счётчика
  `decode_errors` — обязанность вызывающей стороны (конвейер, M10), сам декодер
  декларирован как не имеющий накапливаемого состояния (M7.1 §1).
- **Слой:** `application`.
- **Зависимости:** `RawFrame`, `NetworkPacket`, `typing`.
- **Тестируемые инварианты:** существование метода; для реализации — детерминизм
  (одинаковый кадр → одинаковый результат) и отсутствие мутации входа.

### 5.3 `PcapFileSource` (`infrastructure/capture/pcap_reader.py`)

- **Назначение:** источник кадров из PCAP (magic `0xa1b2c3d4`/`0xd4c3b2a1` и
  nanosecond-варианты) и PCAPNG (SHB/IDB/EPB) без Npcap/libpcap и без прав
  администратора.
- **Ответственность:**
  - чистый Python-разбор глобального заголовка/блоков секции, заголовков record'ов,
    big/little endian, snaplen, truncation-флага;
  - неизвестный magic / битый заголовок / рваная длина record → `PcapFormatError`
    с русским сообщением; неизвестный `LINKTYPE_*` → `LinkLayer.UNKNOWN`
    (кадры отдаются, решение за декодером), либо `PcapFormatError` для заведомо
    неподдерживаемых блоков PCAPNG — фиксируется тестом;
  - выдача батчей `BatchRead` с `eof=True` на исчерпании; после eof — пустой
    батч с `eof=True` (идемпотентность);
  - `pace_factor` — **аргумент конструктора** (Q5: `0.0` — режим анализа,
    воспроизведение без пауз — по умолчанию); при `pace_factor > 0` — паузы
    между кадрами пропорционально дельтам меток;
  - `SourceMetadata`: `file_name`, `file_bytes`, `file_sha256` (считается потоково
    при `open()`), `link_layer` из заголовка;
  - `frames_dropped_driver` для файла всегда 0 (M7.1 §1.4).
- **Слой:** `infrastructure`.
- **Вход:** путь к файлу (конструктор), `max_frames`/`timeout_s` (метод).
  **Выход:** `SourceCapabilities.for_file()`, `SourceMetadata`, `BatchRead`,
  `CaptureStatistics`.
- **Зависимости:** `domain` (capture-сущности, исключения), `application.ports`
  (реализация), stdlib `struct`, `hashlib`, `pathlib`, `io`, `time`; Scapy —
  **не** нужен для чтения заголовков файла; допустим только для сложных
  link-layer-случаев (ROADMAP §2), на практике это зона декодера.
- **Тестируемые инварианты:** перечисленные выше + «файл открыт на чтение —
  байт не записано» (открывается в режиме read-only), sha256 совпадает с
  `hashlib`-эталоном того же файла.

### 5.4 `WindowsLiveSource` (`infrastructure/capture/live_source_windows.py`)

- **Назначение:** live-источник Windows через Scapy (поверх Npcap; WinPcap не
  поддерживается — M7.1 §4).
- **Ответственность:** перечисление интерфейсов недоступно порту (это M12/GUI);
  адаптер принимает **имя устройства** в конструкторе; `open()` открывает
  «PcapReader-стиль»-чтение с устройства **батчами**, `sniff(callbacks=...)`
  запрещён (PROCESSING_PIPELINE §3); потери драйвера читаются из статистики
  capture-кольца и кладутся в `frames_dropped_driver`; Npcap не установлен /
  прав нет → `PlatformCapabilityError` с русской инструкцией по установке.
- **Слой:** `infrastructure`.
- **Вход:** имя устройства (конструктор). **Выход:** `SourceCapabilities.for_live()`,
  `SourceMetadata` (без файловых полей — инвариант сущности), `BatchRead`
  (`eof` никогда `True`), `CaptureStatistics`.
- **Зависимости:** `scapy` (единственное место импорта на Windows-ветке),
  `domain`, `application.ports`, stdlib `time`, `threading` (для возврата
  ждущего `read_batch` по `close()`).
- **Тестируемые инварианты:** контракт-инварианты §5.1 (все семь), `eof` никогда
  не `True`, `frames_dropped_driver` монотонен; отсутствие Npcap даёт
  `PlatformCapabilityError`, а не `ImportError`/`OSError`.

### 5.5 `LinuxLiveSource` (`infrastructure/capture/live_source_linux.py`)

- **Назначение:** live-источник Linux через Scapy (поверх libpcap).
- **Ответственность:** зеркало §5.4 для Linux; запуск от root **запрещён
  проектом**; без `CAP_NET_RAW` → `PlatformCapabilityError` с русской инструкцией
  про `setcap`/группу `pcap`; типичный `LINKTYPE_LINUX_SLL`/`SLL2` маппится на
  `LinkLayer.LINUX_SLL` (SLL2 — UNKNOWN до подтверждения фикстурой).
- **Слой / вход / выход / зависимости:** как §5.4.
- **Тестируемые инварианты:** как §5.4 + на не-Linux платформах конструктор
  (или `open()`) поднимает `PlatformCapabilityError` — адаптер не притворяется
  рабочим вне своей ОС. Аналогично `WindowsLiveSource` обязан отказывать на
  не-Windows.

### 5.6 `ScapyPacketDecoder` (`infrastructure/capture/scapy_decoder.py`)

- **Назначение:** реализация `PacketDecoderPort`: `RawFrame → NetworkPacket | None`.
- **Ответственность:**
  - разбор link-layer по `RawFrame.link_layer`: Ethernet (14 байт + VLAN 802.1Q),
    Linux SLL, Loopback, RAW_IP, PPP — покрывается Scapy-слоями; UNKNOWN/битый —
    `None`;
  - IPv4/IPv6 → текстовые адреса (`src_addr`/`dst_addr`), TCP/UDP → порты,
    ICMP/иное → `TransportProtocol.ICMP/OTHER` с портами `None` (инвариант
    `NetworkPacket`);
  - флаги в канонический набор домена: `syn`, `syn_ack`, `fin`, `rst`
    (константы `packet.py`); остальные флаги Scapy не транслируются — перечень
    закрыт доменом;
  - DNS: UDP/53 с корректным запросом → `dns_query_name` (кэширования нет —
    декодер stateless); обрезанный DNS — `None`-имя, кадр всё равно пачкуется;
  - `payload_bytes` — длина L4-нагрузки, `wire_bytes` — длина кадра на канале;
    обрезанный снаффлером кадр (`truncated=True`) декодируется по факту: если
    заголовки читаются — пакет валиден, если нет — `None`;
  - нулевой/мусорный кадр → `None` без исключения (это «рабочий отказ значением»,
    M7.1 §5.5);
  - фрагменты IPv4/IPv6: портов нет → `protocol=other`, порты `None` —
    согласованно с Q6 (псевдопоток 3-tuple решается агрегатором в M10).
- **Слой:** `infrastructure`.
- **Вход:** `RawFrame`. **Выход:** `NetworkPacket | None`.
- **Зависимости:** `scapy` (импорт изолирован в этом модуле и capture-адаптерах),
  `domain` (packet, capture, exceptions), `application.ports`.
- **Тестируемые инварианты:** детерминизм; ни один валидный кадр FIX-01/02/11 не
  отбракован; ни один `None` не «выдумывает» пакет; мутация входа отсутствует;
  `seq` и `captured_at_us` наследуются из кадра. Открытый вопрос контракта: ни
  `RawFrame`, ни сигнатура `decode(frame)` не переносят `session_id`, который
  требует `NetworkPacket`. Проектное решение M9: декодер получает `session_id`
  аргументом конструктора (один экземпляр на сессию) — фиксируется в §11.2 ADR-9.1.

---

## 6. Dependency Design

### 6.1 Новая зависимость: `scapy` (единственная)

- **Обоснование:** ROADMAP §1 и §8.4 — единственная новая зависимость платформы,
  решение заказчика «зависимости только с обоснованием». Ручной разбор TCP/UDP/
  ICMP/DNS/IPv6/VLAN-заголовков собственным кодом противоречит требованию
  корректного декодирования FIX-фикстур на 100 % и нарушает принцип «не
  изобретать парсеры протоколов». Альтернатива `dpkt` отвергнута: слабее поддержка
  link-layer-разновидностей и live-захвата (live без Scapy в принципе невозможен).
- **Граница:** импорт разрешён **только** в `infrastructure/capture/**`
  (CONTRACT §11); исполняемо защищается `.qwen/tmp/check_arch.py`.
- **Фиксация версии (при реализации):** `dependencies = ["PySide6>=6.6", "scapy>=2.6,<2.7"]`;
  в `.venv` ставится та же версия, что зафиксирована; mypy-override
  `[[tool.mypy.overrides]] module = ["scapy.*"] ignore_missing_imports = true`
  — по образцу `PySide6.*` (Scapy без type stubs).
- **Правка `pyproject.toml`** — единственное изменение этого файла на M9;
  основание — ROADMAP §8.4 («изменение по технической необходимости с
  обоснованием в отчёте этапа», §8.6).

### 6.2 Матрица зависимостей (новых правил нет)

| Модуль | Импортирует |
|---|---|
| `application/ports.py` (расширение) | `domain.network.entities.capture`, `domain.traffic.entities.packet`, `typing` |
| `infrastructure/capture/*` | `domain`, `application.ports`, stdlib (`struct`, `hashlib`, `pathlib`, `io`, `time`, `threading`, `platform`), `scapy` (только здесь) |
| `domain`, `presentation`, `bootstrap` | Без изменений на M9 (composition root подключит адаптеры в M12, когда появятся use cases) |

Порядок импортов, ruff (`TID201`, абсолютные импорты), mypy strict, Google-docstrings —
как во всём проекте. `bootstrap/container.py` на M9 **не** меняется: адаптировать
некому (use cases — M12), тесты собирают адаптеры напрямую.

---

## 7. Implementation Sequence

Порядок выбран так, чтобы каждый шаг оставлял базовую линию зелёной:

1. **Порты** — `PacketSourcePort`, `PacketDecoderPort` в `application/ports.py`
   + правка докстринга модуля (R3) + `tests/unit/capture/test_ports_contract.py`
   (runtime-соответствия заглушек).
2. **Зависимость** — `scapy` в `pyproject.toml` + `.venv` + mypy-override
   (обоснование §6.1 в отчёте этапа).
3. **`scapy_decoder.py`** — первым: он не требует файловой машины, проверяется
   синтетическими `RawFrame` и даёт эталон для шага 4.
4. **`pcap_reader.py`** — чистый разбор PCAP/PCAPNG; юнит-тесты на байтовых
   заголовках; интеграционные — генерация мини-файлов в `tmp_path`.
5. **Сквозная интеграция «файл → декодер»** — FIX-01/02/11-аналоги, эталонные
   таблицы (для FIX-01 — таблица потоков M7.1 §5.2), двойной прогон побайтово
   идентичен.
6. **`live_source_windows.py`** + контракт-тесты на фиктивном устройстве
   (monkeypatched Scapy-слой; реальный захват — ручная проверка на хосте).
7. **`live_source_linux.py`** + контракт-тесты (на Windows-хосте — только
   фиктивные устройства и проверка «не моя ОС → PlatformCapabilityError»;
   живой Linux-прогон — ручной чек-лист M14).
8. **Финальная сверка** — полный прогон pytest+coverage (порог 80, новые модули
   целевые ≥ 95 % как у домена), ruff, mypy, AST-аудит; отчёт этапа.

Каждый шаг — атомарен и не ломает предыдущие; шаги 3–5 не требуют прав
администратора и сети.

---

## 8. Test Strategy

Все тесты автономны (conftest запрещён), GUI не затрагивается, сеть не
используется. Фикстуры не коммитятся бинарными файлами — **генерируются тестами
в `tmp_path`** с ground truth по построению (seed фиксирован, M7.1 §5.2).

### 8.1 Корректность (приёмочные FIX-аналоги)

- **FIX-01-аналог**: 10 кадров TCP/IPv4 → декодируются 10/10, эталонная таблица
  потоков M7.1 §5.2 сходится побайтово (порты, адреса, флаги, счётчики).
- **FIX-02-аналог**: тот же трафик в PCAPNG (SHB/IDB/EPB) — идентичный результат
  с FIX-01-аналогом (общий тест-параметр «формат не влияет на смысл»).
- **FIX-11-аналог**: IPv6, фрагментация, обрезанные кадры, нулевые пакеты —
  читатель не падает; декодер: валидные → пакеты, мусор → `None`; сумма
  «пакеты + None» = число кадров.

### 8.2 Негативные

- Magic не PCAP/PCAPNG / неверный endian-маркер / `version_major` вне диапазона /
  record-длина за пределами файла / PCAPNG без SHB → `PcapFormatError`, сообщение
  на русском (тест проверяет кириллицу в тексте).
- Live: устройство отсутствует / Npcap-libpcap не установлен / права отозваны →
  `PlatformCapabilityError`/`CaptureError`, не `ImportError`/`OSError`.
- Файл удалён между `open()` и `read_batch()` → `CaptureError`.

### 8.3 Граничные

- `read_batch(max_frames=0)` и `timeout_s=0/-1` → `DomainError`.
- Пустой PCAP (только заголовок) → первый батч пуст, `eof=True`; повторный
  `read_batch` после eof → пустой батч `eof=True` (идемпотентность).
- Батч короче `max_frames` у файла — норма (весь файл одним батчем при большом
  `max_frames`); у live — пустой батч по таймауту без `eof`.
- Повторный `open()` → `CaptureError`; двойной `close()` — без исключения;
  `close()` во время ждущего `read_batch` → возврат ≤ `timeout_s` (замер гранулярно,
  допуск по таймеру теста).
- `pace_factor=0.0` — файл читается без пауз (время прогона фикстуры — верхняя
  граница в тесте); `pace_factor` влияет только на файловый адаптер
  (`supports_pacing` capabilities).
- Кадр ровно на границе snaplen; кадр с VLAN-тегом; кадр LINKTYPE_NULL/RAW.

### 8.4 Контрактные live-тесты (фиктивные устройства)

Единый набор проверок §5.1-инвариантов, прогоняемый над каждой из трёх
реализаций портов (файл — тоже участник: контракт один). Scapy-слой live-адаптеров
подменяется фиктивным генератором кадров через monkeypatch (импортируется
функция-фабрика внутри адаптера — единственная точка подмены). Реальный захват
на живом интерфейсе в автотесты **не входит** (недетерминирован) — ручная
проверка на хосте, результат в отчёте этапа.

### 8.5 Детерминизм и регрессия

Двойной прогон «источник → декодер» над одной фикстурой даёт идентичные
последовательности `NetworkPacket` (сравнение кортежей полей). Тест-«шпион»
убеждается, что `scapy` не импортируется ни одним модулем вне
`infrastructure/capture` (дублирует AST-аудитор исполняемо на уровне тестов).

---

## 9. Acceptance Criteria (объективно проверяемые)

Из M7.1 §5.5 и ROADMAP §2; каждое пункт — исполняемая проверка или фиксируемый
в отчёте факт ручной проверки:

1. FIX-01/02/11-аналоги декодируются **на 100 %**: каждый кадр либо корректный
   `NetworkPacket` по эталонной таблице, либо обоснованный `None` (мусорные кадры
   FIX-11); эталонная таблица потоков FIX-01 сходится.
2. Импорт PCAP работает **без Npcap/libpcap и без прав администратора** —
   проверяется на хосте (обычный пользователь, драйвер live-захвата не
   установлен/выключен), факт фиксируется в отчёте этапа.
3. Все ошибки формата файла → `PcapFormatError` с русским сообщением (тест).
4. Декодер покрывает TCP/UDP/ICMP + DNS-имена (тесты §8.1/§8.3).
5. Контракт-тесты live-адаптеров на фиктивных устройствах зелёные (оба адаптера,
   все инварианты §5.1).
6. Реальный live-захват на хосте Windows работает — ручная проверка, скриншот/
   лог в отчёте; Linux — переносится на ручной чек-лист M14 (нет хоста сейчас),
   это фиксируется в отчёте как осознанная отсрочка, а не провал.
7. Базовая линия зелёная: все тесты проекта проходят, покрытие ≥ 80 % (порог),
   новые модули — целевые ≥ 95 %; `ruff check`/`ruff format --check` и `mypy`
   без замечаний; AST-аудит: 0 нарушений матрицы, 0 циклов, scapy только в
   `infrastructure/capture`.
8. Algorithm Laboratory и все файлы M0–M8 не изменены (сверка чтением — Git нет).

---

## 10. Windows/Linux Compatibility

| Аспект | Windows | Linux |
|---|---|---|
| Чтение PCAP/PCAPNG | Чистый Python, без драйверов и прав | идентично |
| Live-захват | Scapy + **Npcap** (не WinPcap — M7.1 §4); без Npcap → `PlatformCapabilityError` с русской инструкцией | Scapy + libpcap; права `CAP_NET_RAW` (root запрещён проектом); без прав → `PlatformCapabilityError` с инструкцией `setcap` |
| Типичный link-layer | ETHERNET / LOOPBACK | LINUX_SLL (cooked), ETHERNET |
| Кросс-отказ | конструктор/`open()` чужой ОС → `PlatformCapabilityError` (тест на хосте Windows доказывает отказ Linux-адаптера) | зеркально; автоматический live-тест не входит в приёмку, Linux-приёмка — ручной чек-лист Ubuntu 24.04 LTS на M14 |
| Пути/кодировка | только `pathlib`, никаких разделителей в строках; сообщения — UTF-8 (в проекте кириллица штатна) | идентично |
| Тайминги | `time.monotonic()` для `timeout_s`/`pace_factor` (не wall-clock — защита от перевода часов) | идентично |
| Потоки | `threading` стандартен для обеих ОС; никаких WinAPI-специфичных примитивов | идентично |

Единственное ОС-различие, видимое верхним слоям — выбор класса адаптера; сам
выбор делает не M9 (bootstrap — M12). Оба live-адаптера импортируются безопасно
на обеих ОС (ошибка платформы — время `open()`, не время импорта), иначе
тесты на одном хосте не собирались бы.

---

## 11. Risks and Architectural Decisions

### 11.1 Риски

| # | Риск | Митигция |
|---|---|---|
| RK-1 | Протечка Scapy выше `infrastructure/capture` | Граница исполняемо защищена AST-аудитором + тестом-шпионом (§8.5) |
| RK-2 | Недетерминизм live-захвата в тестах | В автотестах только фиктивные устройства; реальный захват — ручная проверка |
| RK-3 | PCAPNG-разночтения (block padding, options) | Генераторы тестов пишут канонические блоки; неизвестные опции игнорируются по спецификации; неизвестные block types → явный `PcapFormatError` |
| RK-4 | Двойной учёт потерь (driver vs queue) | M9 заполняет только `frames_dropped_driver` (live) / 0 (файл); `frames_dropped_queue` остаётся 0 до M10 — зафиксировано тестом |
| RK-5 | Производительность больших файлов | M9 не устанавливает абсолютных чисел (M7.1 §5.3); замер throughput читателя/декодера на FIX-аналогах выполняется, медиана 5 прогонов записывается в отчёт как **частичная** базовая линия (полная — M10, конвейера в M9 нет) |
| RK-6 | Scapy API-дрейф между версиями | Диапазон `>=2.6,<2.7`; импорт только через тонкую обёртку-фабрику внутри capture-модулей — единственная точка подмены |
| RK-7 | Блокирующий `read_batch` и `close()` из другого потока | Ждущий вызов возвращается ≤ `timeout_s`; поведение — контрактный тест с фиктивным генератором |

### 11.2 Проектные решения плана (ADR-кратко)

- **ADR-9.1** — `session_id` для `NetworkPacket`: `decode()` переносит только кадр,
  поэтому `ScapyPacketDecoder` получает `session_id` аргументом конструктора
  (экземпляр на сессию). Альтернатива «сигнатура decode(frame, session_id)»
  отвергнута — CONTRACT §12 фиксирует `decode(frame)`; менять контракт план не вправе.
- **ADR-9.2** — без базового класса live-адаптеров (композиция, QWEN.md §4).
- **ADR-9.3** — Q5 закрывается как рекомендовано: `pace_factor=0.0` по умолчанию
  (режим анализа); Q6: фрагменты → `protocol=other` без портов (агрегатор M10
  построит псевдопоток 3-tuple). Оба — подтверждённые дорожной картой рекомендации
  M7.1 §8, становятся поведением реализации.
- **ADR-9.4** — неизвестный `LINKTYPE_*`: читатель маппит на `LinkLayer.UNKNOWN`
  и отдаёт кадры; решение «декодировать или отбраковать» принимает декодер
  (`None`). Формат файла при этом не считается битым.

### 11.3 Обнаруженные противоречия документации ↔ код (НЕ исправляются)

| # | Противоречие | Статус |
|---|---|---|
| R1 | ROADMAP §1 обещал добавление `scapy` в окружение и `pyproject.toml` **на M8**; фактически scapy нет ни в `pyproject.toml`, ни в `.venv` (`pip show` — not found). M8-отчёт расхождение не заявлял | M9 принимает scapy как свою зависимость (шаг 2 последовательности); обоснование — ROADMAP §8.4/§8.6 |
| R2 | PROCESSING_PIPELINE §8 озаглавлен «проверки M9–M11», но backpressure/shutdown/очереди — объём M10 (ROADMAP §3); очередей в M9 нет | Тесты §8 того документа к приёмке M9 не относятся; в §8 плана включены только capture-проверки |
| R3 | Докстринг `application/ports.py`: «Их два… список закрыт» — противоречит CONTRACT §12 (6 портов; два из них добавляет M9) | При реализации M9 докстринг правится как часть шага 1 (это код, поэтому — только в реализации, не сейчас) |
| R4 | M7.1 §8 Q1 (`tcp_seq` в `NetworkPacket`, дедлайн M8, рекомендация «да») — поле не реализовано | Для M9 не блокирует (`tcp_seq` нужен правилу SYN-ретрансмиссии в M11); решение — за заказчиком, план сущность самовольно не меняет |
| R5 | M7.1 §5.3: «базовая линия производительности замораживается на M9/M10» — конвейера в M9 нет | M9 замораживает только throughput читателя/декодера (RK-5); полная линия — M10 |
| R6 | PROCESSING_PIPELINE §3: размер bounded-очереди «фиксируется контрактом на M9» (ориентир 50 000), но очередей в M9 нет и `CTA_*`-настроек нет | Константа очереди фиксируется на M10 вместе с конвейером; M9 ничего не фиксирует — расхождение переносится в отчёт M10 |
| R7 | `application/dto/network_dto.py` (NETWORK_DOMAIN §5) отсутствует | Не противоречие: это объём M12 (use cases), а не M9 |
| R8 | ROADMAP §2 отсылает к «CONTRACT §11» за сигнатурами портов; фактические сигнатуры — CONTRACT §12 (§11 — про модули и зависимости) | Опечатка нумерации ссылки; сигнатуры берутся из CONTRACT §12 и M7.1 §1.2 (они идентичны) |

---

## 12. Explicitly Out of Scope (категорически не входит в M9)

- Конвейер: reader/worker/writer-потоки, bounded-очереди, backpressure,
  graceful shutdown, двойной учёт queue-потерь — **M10**.
- Агрегация пакетов в потоки и `FlowRepositoryPort`/репозитории SQLite — **M10**.
- Правила детекции, `DetectionRuleRepositoryPort`, события — **M11**.
- Use cases сетевого стебла, `application/dto/network_dto.py`, `OperationKind`
  сетевых значений, подключение адаптеров в `bootstrap/container.py` — **M12**.
- GUI-экраны захвата, перечисление интерфейсов в интерфейсе, экспорт сетевых
  результатов — **M12/M13**.
- Диагностика платформы, `PlatformProbePort`, автоматический Linux live-тест —
  **M14**.
- Изменения Algorithm Laboratory, доменных сущностей M8, существующих тестов,
  `pyproject.toml` (кроме шага 2 при реализации), CONTRACT.md и прочих документов —
  **ни на одном шаге M9**.
- Любые новые зависимости кроме `scapy`; любые `CTA_*` переменные окружения;
  любые заглушки, TODO и «реализации потом».
