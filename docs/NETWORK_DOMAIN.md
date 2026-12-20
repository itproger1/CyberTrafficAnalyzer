# Сетевые домены: Network · Traffic · Security

Документ этапа **M7**. Определяет сущности, инварианты и связи трёх новых bounded
contexts. Реализация — этап M8 (домен) и далее по
[`PLATFORM_ROADMAP.md`](PLATFORM_ROADMAP.md). Общая рамка —
[`PLATFORM_ARCHITECTURE.md`](PLATFORM_ARCHITECTURE.md).

## 0. Общие правила домена (унаследованы от M1, проверены кодом)

1. Сущности — `@dataclass(frozen=True, slots=True)`; изменение состояния — только
   «перезапись» (`replace`) с возвратом нового экземпляра.
2. Домен не знает I/O: разрешённые импорты — `dataclasses`, `enum`, `typing`,
   `collections.abc` (матрица CONTRACT §3.2). **Метки времени в домене — `int`
   микросекунд UNIX (UTC)**, не `datetime`.
3. Ошибки — подтипы `DomainError` с русскими сообщениями; домен поднимает исключение
   только на нарушении инварианта, «рабочие» отказы (битый кадр) возвращаются значением.
4. Каждый инвариант обязан иметь исполняемый unit-тест на M8; сущность без инвариантов
   и поведения в домен не попадает (данные-константы остаются константами).
5. Направление импортов между контекстами: `security → traffic → network`; обратные
   импорты запрещены (ссылки наружу — только строковые id).

---

## 1. Контекст Network — «источник пакетов»

**Ответственность:** перечисление интерфейсов, открытие/закрытие live-захвата и
файла, учёт принятого/потерянного. Пакетную семантику не знает (видит только
«сырой кадр» — байты + метаданные).

### 1.1 Сущности

| Сущность | Поля (канон) | Инварианты |
|---|---|---|
| `NetworkInterface` | `id: str`, `name: str`, `description: str`, `is_loopback: bool`, `is_up: bool`, `addresses: tuple[str, ...]` | `id`, `name` непустые; `addresses` — корректные текстовые IP; loopback-интерфейс помечен `is_loopback=True` |
| `RawFrame` | `seq: int`, `captured_at_us: int`, `link_layer: LinkLayer`, `payload: bytes`, `truncated: bool` | `seq >= 0` и строго возрастает в рамках источника; `captured_at_us > 0`; `payload` непустой |
| `CaptureSession` | `id: str`, `kind: CaptureKind (live\|file)`, `source_ref: str`, `state: SessionState (open\|closing\|closed\|failed)`, `started_at_us: int`, `finished_at_us: int \| None`, `statistics: CaptureStatistics` | переходы состояний только `open → closing → closed` и `open → failed`; `finished_at_us` заполнен ⟺ состояние терминальное; `finished_at_us ≥ started_at_us` |
| `CaptureStatistics` | `frames_received: int`, `frames_dropped_driver: int`, `frames_dropped_queue: int`, `decode_errors: int` | все счётчики ≥ 0; монотонны (сложение даёт только рост); `frames_received` ≥ число реально переданных кадров |

Уточнение M7.1: к сущностям источника добавлены финальные DTO контракта порта
`SourceKind`, `SourceCapabilities`, `SourceMetadata`, `BatchRead` — поля, инварианты
и различия live/файла фиксированы в
[M7_1_ARCHITECTURE_CLARIFICATIONS.md](M7_1_ARCHITECTURE_CLARIFICATIONS.md) §1.3
(`CaptureHandle` отменён, `SourceStatistics` = `CaptureStatistics`).

### 1.2 Поведение (сервисы)

- `open_session(...)`/`close_session(...)` — валидация переходов состояния
  (`InvalidCaptureStateError`), возврат новых экземпляров.
- `record_batch(stats, received, dropped_driver, dropped_queue)` — возвращает новые
  `CaptureStatistics`; уменьшение счётчика — `DomainError` (защита от перепутанных
  источников).

### 1.3 Границы контекста

Network **не** знает: протоколы, IP-адреса внутри кадра, потоки, правила. Файл и live
для него — одинаковые `PacketSourcePort`-источники (слияние портов —
PLATFORM_ARCHITECTURE.md §4).

---

## 2. Контекст Traffic — «пакеты, потоки, статистика»

**Ответственность:** нормализованная модель пакета, агрегация в потоки по 5-tuple,
статистика по потокам и протоколам. Знает Network только как `session_id` и `seq`.

### 2.1 Сущности

| Сущность | Поля (канон) | Инварианты |
|---|---|---|
| `TransportProtocol` (StrEnum) | `tcp`, `udp`, `icmp`, `other` | — (enum) |
| `NetworkPacket` | `seq: int`, `session_id: str`, `captured_at_us: int`, `src_addr: str`, `dst_addr: str`, `protocol: TransportProtocol`, `src_port: int \| None`, `dst_port: int \| None`, `flags: tuple[str, ...]`, `payload_bytes: int`, `wire_bytes: int`, `dns_query_name: str \| None` | порты в диапазоне 0–65535 и заполнены ⟺ протокол `tcp`/`udp`; `wire_bytes ≥ payload_bytes ≥ 0`; `dns_query_name` заполнен ⟺ UDP/53; адреса — текстовые IPv4/IPv6 |
| `FlowKey` | `src_addr`, `dst_addr`, `protocol`, `src_port`, `dst_port` | ключевые поля совпадают с полями пакетов, из которых построен; порты `0` для ICMP/other |
| `NetworkFlow` | `id: str`, `session_id: str`, `key: FlowKey`, `state: FlowState (open\|closed)`, `first_seen_us: int`, `last_seen_us: int`, `packets_up/down: int`, `bytes_up/down: int`, `syn_count: int`, `synack_seen: bool`, `dns_queries: int` | `last_seen_us ≥ first_seen_us`; все счётчики ≥ 0; «up/down» считаются относительно `key.src_addr`; `dns_queries > 0` ⇒ протокол UDP (подсчёт допустим и 0 — тогда ограничения нет на значение, но не на протокол) |
| `FlowStatistics` | `total_flows: int`, `open_flows: int`, `top_talkers: tuple[tuple[str, int], ...]` (addr→bytes, ≤ N), `median_flow_bytes: int` | `open_flows ≤ total_flows`; `top_talkers` отсортирован по убыванию, длина ≤ N |
| `ProtocolStatistics` | `session_id: str`, `by_protocol: tuple[ProtocolTotal, ...]` (`protocol`, `packets`, `bytes`), `total_packets: int`, `total_bytes: int` | сумма `by_protocol` равна total'ам; протоколи `unique`; пустая сессия → пустой кортеж и нули |

Уточнение M7.1 (детали — [M7_1_ARCHITECTURE_CLARIFICATIONS.md](M7_1_ARCHITECTURE_CLARIFICATIONS.md) §2):
`FlowKey` — канонический лексикографический (нормализация портов `None → 0`,
меньший конец пары первым); `NetworkFlow` дополняется аддитивными полями
`initiator_addr: str`, `initiator_by_syn: bool`, `fin_up: bool`, `fin_down: bool`,
`rst_seen: bool`; закрытие по неактивности считается packet-time, таймауты
TCP/UDP/other — настройки (`120 000`/`30 000`/`10 000` мс, Q2).

### 2.2 Поведение (сервисы)

- `apply_packet(flow, packet) -> NetworkFlow` — чистая функция: возвращает новый flow
  с обновлёнными счётчиками/состоянием; чужие пакеты (другой `FlowKey`) —
  `FlowMismatchError(DomainError)`.
- `close_flow(flow) -> NetworkFlow` — только `open → closed`.
- Агрегация и статистика — чистые функции над кортежами (паттерн
  `analyze_array`/`analyze_matrix` из Algorithm Laboratory).

### 2.3 Границы контекста

Traffic **не** детектирует аномалии и не хранит события (это Security), не открывает
источники (это Network). Событийные поля (`syn_count`, `dns_queries`) хранятся здесь
только потому, что это агрегаты потока; интерпретацию «сканирование/флуд» даёт
Security по своим порогам.

---

## 3. Контекст Security — «правила, события, инциденты»

**Ответственность:** конфигурируемые правила детектирования, порождение событий,
группировка в инциденты, severity, подавление повторов. Знает Traffic read-only.

### 3.1 Сущности

| Сущность | Поля (канон) | Инварианты |
|---|---|---|
| `Severity` (StrEnum) | `low`, `medium`, `high`, `critical` | порядок значимости зафиксован (`low < medium < high < critical`) — тест |
| `RuleConfig` | `rule_id: str`, `enabled: bool`, `window_ms: int`, `threshold: int`, `cooldown_ms: int`, `params: Mapping[str, int \| str]` | `window_ms > 0`, `threshold > 0`, `cooldown_ms ≥ 0`; неизвестный `params`-ключ не запрещён (расширяемость правил) |
| `DetectionRule` (Protocol-подобная сущность-описание) | `rule_id: str`, `title: str`, `severity: Severity`, `config: RuleConfig` | `rule_id` уникален в реестре; `title` непустой |
| `DetectionResult` | `rule_id: str`, `triggered: bool`, `events: tuple[SecurityEvent, ...]`, `suppressed_count: int` | `triggered` ⟺ `events` непустой **или** `suppressed_count > 0`; при `triggered=False` оба нуля |
| `SecurityEvent` | `id: str`, `session_id: str`, `rule_id: str`, `severity: Severity`, `title: str`, `detected_at_us: int`, `evidence: tuple[EvidenceItem, ...]`, `suppression_key: str`, `repeat_count: int`, `status: EventStatus (new\|acknowledged\|closed)` | `repeat_count ≥ 1`; `suppression_key` непустой (детерминирован: `rule_id:src:dst`); `title` непустой; `evidence` непустой (событие без улик запрещено) |
| `EvidenceItem` | `label: str`, `value: str` | `label` непустой — минимальная структура улик (детали правил — DETECTION_ENGINE.md) |
| `SecurityIncident` | `id: str`, `session_id: str`, `summary: str`, `opened_at_us: int`, `updated_at_us: int`, `event_count: int`, `max_severity: Severity` | `updated_at_us ≥ opened_at_us`; `event_count ≥ 1`; `max_severity` = максимум по событиям инцидента |

### 3.2 Поведение (сервисы)

- `should_suppress(last_event_at_us, now_us, cooldown_ms) -> bool` — чистая функция
  подавления повторов.
- `bump_repeat(event) -> SecurityEvent` — новый экземпляр с `repeat_count + 1`
  (повтор не создаёт новое событие — DETECTION_ENGINE.md §4).
- `escalate_incident(incident, event) -> SecurityIncident` — пересчёт
  `event_count`/`max_severity`/`updated_at_us`.
- Переходы статуса события `new → acknowledged → closed` — только вперёд, назад
  запрещён (`InvalidEventStateError`).

### 3.3 Границы контекста

Security **не** читает пакеты напрямую (окна потоков передаёт pipeline через Traffic-
типы), не пишет в БД (репозитории — порты application), не решает, что показывать в
GUI (Outcome-контроллеры presentation).

---

## 4. Схема связей сущностей

```mermaid
classDiagram
    direction LR
    class NetworkInterface {
        +str id
        +str name
        +bool is_loopback
        +bool is_up
    }
    class CaptureSession {
        +str id
        +CaptureKind kind
        +str source_ref
        +SessionState state
        +int started_at_us
        +CaptureStatistics statistics
    }
    class CaptureStatistics {
        +int frames_received
        +int frames_dropped_driver
        +int frames_dropped_queue
        +int decode_errors
    }
    class RawFrame {
        +int seq
        +int captured_at_us
        +bytes payload
    }
    class NetworkPacket {
        +int seq
        +str session_id
        +str src_addr
        +str dst_addr
        +TransportProtocol protocol
        +int wire_bytes
    }
    class FlowKey {
        +str src_addr
        +str dst_addr
        +TransportProtocol protocol
    }
    class NetworkFlow {
        +str id
        +str session_id
        +FlowState state
        +apply_packet() NetworkFlow
    }
    class FlowStatistics
    class ProtocolStatistics
    class DetectionRule {
        +str rule_id
        +Severity severity
        +RuleConfig config
    }
    class SecurityEvent {
        +str id
        +str rule_id
        +Severity severity
        +str suppression_key
        +int repeat_count
        +EventStatus status
    }
    class DetectionResult
    class SecurityIncident

    CaptureSession --> CaptureStatistics
    CaptureSession ..> NetworkInterface : live: source_ref
    RawFrame ..> NetworkPacket : декодер (infrastructure)
    NetworkPacket ..> FlowKey : проекция
    NetworkFlow --> FlowKey
    CaptureSession "1" --> "0..*" NetworkFlow : session_id
    NetworkFlow ..> FlowStatistics : агрегат
    CaptureSession ..> ProtocolStatistics : агрегат
    DetectionRule ..> DetectionResult : evaluate
    DetectionResult --> SecurityEvent : 0..*
    SecurityEvent --> Severity
    SecurityIncident "1" o-- "1..*" SecurityEvent : id-ссылки
    NetworkFlow <.. SecurityEvent : evidence (текст/id)
```

Пунктир — слабая связь (по id/проекции), стрелка — прямое поле-владение.
`SecurityEvent` не владеет `NetworkFlow`: улики — текстовые `EvidenceItem`, чтобы
событие переживало закрытие и очистку потоков (аудиторный след).

---

## 5. Расширение существующих компонентов (без правок принятых)

| Компонент | Что добавляется |
|---|---|
| `domain/exceptions.py` | `CaptureError`, `InvalidCaptureStateError`, `PcapFormatError`, `FlowMismatchError`, `InvalidEventStateError`, `PlatformCapabilityError` — подтипы `DomainError` |
| `application/dto/network_dto.py` (новый) | запросы/результаты: `ListInterfacesRequest`, `StartCaptureRequest/Result`, `StopCaptureRequest/Result`, `ImportPcapRequest/Result`, `FlowsQueryRequest/Result`, `ProtocolStatsRequest/Result`, `EventsQueryRequest/Result`, `RuleUpdateRequest/Result` |
| `application/operation_history.py` | новые значения `OperationKind`: `CAPTURE_START`, `CAPTURE_STOP`, `PCAP_IMPORT`, `FLOWS_VIEW`, `EVENTS_VIEW`, `RULE_UPDATE` |
| `application/dto/analysis_dto.py` | `ExportSubject` расширяется результатами трафика/событий (union); существующие ветки не меняются |
