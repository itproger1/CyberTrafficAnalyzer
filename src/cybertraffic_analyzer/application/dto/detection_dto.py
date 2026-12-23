"""DTO движка детектирования и security-команды M11.4/M12.

Факты, которые рабочий конвейера передаёт правилам-оценщикам, и команда
свёртки повтора события для очереди Q2. Правил оценки здесь нет: только
неизменяемые носители. Импорты — только ``domain`` и stdlib (CONTRACT §11);
``network_dto`` из этого модуля не импортируется: наоборот, ``network_dto``
берёт :class:`RepeatUpdateCommand` отсюда для объединения ``WriteCommand``,
поэтому цикла между модулями нет. Security Center moderation commands также
живут здесь: они проходят тем же immutable Q2 command boundary.

Неизменяемость: все датаклассы ``frozen=True, slots=True``. Ошибки валидации —
``ValueError`` с русским сообщением: недопустимый DTO — предусловие сценария
(как разбор ввода в ``parsing.py``), а не нарушение доменного инварианта
(CONTRACT §13.10).

Значимость здесь не сравнивается: порядок задают только доменные
``SEVERITY_ORDER`` и :func:`severity_rank`; строковое сравнение членов
``StrEnum`` (``"high" < "medium"``) обманчиво и запрещено.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    EvidenceItem,
    SecurityEvent,
    SecurityIncident,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    MAX_PORT,
    NetworkPacket,
    is_ip_text,
)

_REPEAT_COUNT_MIN: Final = 2
"""Минимальный абсолютный счётчик повторов команды свёртки: свёртка имеет
смысл, только когда повтор уже второй (первое срабатывание — ``EventCommand``)."""


def _check_text(value: str, name: str) -> None:
    """Проверяет непустоту обязательного текста.

    Args:
        value: проверяемая строка.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: строка пуста.
    """
    if not value:
        raise ValueError(f"{name} не может быть пустым")


def _check_positive(value: int, name: str) -> None:
    """Проверяет положительность метки времени.

    Args:
        value: проверяемое значение.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: значение не положительно.
    """
    if value <= 0:
        raise ValueError(f"{name} должен быть положительным, получено {value}")


def _check_non_negative(value: int, name: str) -> None:
    """Проверяет неотрицательность счётчика байтов.

    Args:
        value: проверяемое значение.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: значение отрицательное.
    """
    if value < 0:
        raise ValueError(f"{name} не может быть отрицательным, получено {value}")


def _check_ip(value: str, name: str) -> None:
    """Проверяет адрес через доменный валидатор :func:`is_ip_text`.

    Args:
        value: проверяемая адресная запись.
        name: название поля для сообщения об ошибке.

    Raises:
        ValueError: запись не является канонической IPv4 или IPv6.
    """
    if not is_ip_text(value):
        msg = f"{name} обязан быть корректной записью IPv4 или IPv6, получено {value!r}"
        raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class PacketFact:
    """Факт пакета для окон правил: минимум данных и ничего лишнего.

    Выжимка ``NetworkPacket`` (поправка D11): ``byte_count`` — это
    ``wire_bytes``, байты, а не пакеты. Протокола в факте нет, поэтому
    ``dst_port`` допускается ``None`` всегда (а не только для ICMP/OTHER), а
    ``dns_query_name`` проверяется только на непустоту — привязку к UDP:53
    обеспечивает источник фактов.

    Attributes:
        captured_at_us: момент захвата, микросекунды UNIX (UTC); > 0.
        src_addr: адрес источника; каноническая IPv4/IPv6 запись.
        dst_addr: адрес назначения; каноническая IPv4/IPv6 запись.
        dst_port: порт назначения; ``None`` — порта нет, иначе 0–65535.
        byte_count: размер в байтах (``wire_bytes``); ≥ 0.
        dns_query_name: имя DNS-запроса; ``None`` — не DNS, иначе непустое.
    """

    captured_at_us: int
    src_addr: str
    dst_addr: str
    dst_port: int | None
    byte_count: int
    dns_query_name: str | None

    def __post_init__(self) -> None:
        """Проверяет время, адреса, диапазон порта, байты и имя запроса.

        Raises:
            ValueError: ``captured_at_us`` не положителен, адрес некорректен,
                ``dst_port`` вне диапазона 0–``MAX_PORT``, ``byte_count``
                отрицателен или ``dns_query_name`` — пустая строка.
        """
        _check_positive(self.captured_at_us, "Момент захвата факта пакета")
        _check_ip(self.src_addr, "Адрес источника факта пакета")
        _check_ip(self.dst_addr, "Адрес назначения факта пакета")
        if self.dst_port is not None and not 0 <= self.dst_port <= MAX_PORT:
            msg = (
                f"Порт назначения факта пакета обязан быть в диапазоне "
                f"0–{MAX_PORT}, получено {self.dst_port}"
            )
            raise ValueError(msg)
        _check_non_negative(self.byte_count, "Число байтов факта пакета")
        if self.dns_query_name is not None:
            _check_text(self.dns_query_name, "Имя DNS-запроса факта пакета")


@dataclass(frozen=True, slots=True)
class NewFlowFact:
    """Факт нового потока для окон правил.

    Протокола нет (поправка D11): правила различают потоки по признаку
    ``first_is_syn`` и адресам, а не по протоколу. ``subject_addr`` — адрес
    субъекта (источника потенциальной атаки), а не обязательно ``src_addr``
    первого пакета.

    Attributes:
        flow_id: идентификатор потока; непустой.
        session_id: сессия захвата; непустая.
        subject_addr: адрес субъекта; каноническая IPv4/IPv6 запись.
        first_is_syn: первый пакет потока — SYN (``syn_count == 1``).
        captured_at_us: момент регистрации потока, микросекунды UNIX (UTC); > 0.
    """

    flow_id: str
    session_id: str
    subject_addr: str
    first_is_syn: bool
    captured_at_us: int

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, адрес субъекта и момент регистрации.

        Raises:
            ValueError: ``flow_id`` или ``session_id`` пуст, адрес субъекта
                некорректен или ``captured_at_us`` не положителен.
        """
        _check_text(self.flow_id, "Идентификатор потока факта нового потока")
        _check_text(self.session_id, "Сессия факта нового потока")
        _check_ip(self.subject_addr, "Адрес субъекта факта нового потока")
        _check_positive(self.captured_at_us, "Момент регистрации факта нового потока")


@dataclass(frozen=True, slots=True)
class FlowUpdateFact:
    """Факт перехода ``synack_seen`` потока (поправка D3).

    Создаётся один раз на переход ``not synack_seen → synack_seen`` —
    повторные обновления тем же переходом не порождаются.

    Attributes:
        flow_id: идентификатор потока; непустой.
        synack_seen: состояние после перехода; для факта — ``True`` по смыслу
            перехода, но поле несётся абсолютным, как в контракте.
        captured_at_us: момент пакета перехода, микросекунды UNIX (UTC); > 0.
    """

    flow_id: str
    synack_seen: bool
    captured_at_us: int

    def __post_init__(self) -> None:
        """Проверяет идентификатор потока и момент перехода.

        Raises:
            ValueError: ``flow_id`` пуст или ``captured_at_us`` не положителен.
        """
        _check_text(self.flow_id, "Идентификатор потока факта обновления")
        _check_positive(self.captured_at_us, "Момент перехода факта обновления")


@dataclass(frozen=True, slots=True)
class DetectionBatch:
    """Один батч конвейера, передаваемый правилам-оценщикам (контракт M11.1.1).

    Пустой батч корректен: правило обязано корректно переживать паузы
    движения. Факты не мутируются: батч хранит кортежи-ссылки, созданные
    рабочим.

    Поля ``flows`` и ``decoded_packets`` добавлены для production-окон правил
    и ML-инференса (план ML §4): факты не восстанавливают сущности без потерь
    (нет ``synack_seen``, ``session_id`` пакета, полного ``FlowKey``), поэтому
    рабочий передаёт активные потоки агрегатора и декодированные пакеты
    дополнительно к фактам. Значение по умолчанию ``()`` сохраняет совместимость
    существующих потребителей батча.

    Attributes:
        packets: факты пакетов батча.
        new_flows: факты новых потоков батча.
        flow_updates: факты переходов ``synack_seen`` батча.
        flows: активные потоки агрегатора (открытые плюс ещё не отправленные
            закрытые) на момент батча.
        decoded_packets: декодированные пакеты батча (те же, что и ``packets``
            факты, но полные сущности).
    """

    packets: tuple[PacketFact, ...]
    new_flows: tuple[NewFlowFact, ...]
    flow_updates: tuple[FlowUpdateFact, ...]
    flows: tuple[NetworkFlow, ...] = ()
    decoded_packets: tuple[NetworkPacket, ...] = ()


@dataclass(frozen=True, slots=True)
class RuleEvaluation:
    """Immutable result of evaluating one rule for one subject window.

    ``result`` is present for a successful evaluation. ``error_message`` is
    present when that rule failed; one failed evaluator must not stop the other
    rules in the same engine call.
    """

    rule_id: str
    subject_key: str
    result: DetectionResult | None = None
    error_message: str | None = None

    def __post_init__(self) -> None:
        """Require exactly one successful or failed evaluation outcome."""
        _check_text(self.rule_id, "Идентификатор результата правила")
        _check_text(self.subject_key, "Ключ субъекта результата правила")
        if (self.result is None) == (self.error_message is None):
            raise ValueError(
                "Результат правила обязан содержать ровно результат или сообщение ошибки"
            )
        if self.error_message is not None:
            _check_text(self.error_message, "Сообщение ошибки результата правила")


@dataclass(frozen=True, slots=True)
class DetectionEmission:
    """Immutable orchestration outcome for one new event or suppressed repeat."""

    rule_id: str
    event: SecurityEvent
    incident: SecurityIncident
    is_repeat: bool

    def __post_init__(self) -> None:
        """Validate the event/incident association at the application boundary."""
        _check_text(self.rule_id, "Идентификатор правила результата детектирования")
        if self.event.rule_id != self.rule_id:
            raise ValueError("Событие результата не соответствует идентификатору правила")
        if self.event.session_id != self.incident.session_id:
            raise ValueError("Событие и инцидент результата принадлежат разным сессиям")

    def to_command(self) -> EventIncidentCommand | RepeatIncidentCommand:
        """Convert this immutable Engine outcome to one composite Q2 command."""
        if self.is_repeat:
            return RepeatIncidentCommand(
                repeat=RepeatUpdateCommand(
                    event_id=self.event.id,
                    repeat_count=self.event.repeat_count,
                    evidence=self.event.evidence,
                    severity=self.event.severity,
                ),
                incident=self.incident,
            )
        return EventIncidentCommand(event=self.event, incident=self.incident)


@dataclass(frozen=True, slots=True)
class DetectionBatchResult:
    """Immutable Engine result containing evaluations and orchestrated outcomes."""

    evaluations: tuple[RuleEvaluation, ...]
    emissions: tuple[DetectionEmission, ...]

    @property
    def new_events(self) -> tuple[SecurityEvent, ...]:
        """Return only newly-created event rows from this batch."""
        return tuple(emission.event for emission in self.emissions if not emission.is_repeat)

    @property
    def repeat_events(self) -> tuple[SecurityEvent, ...]:
        """Return updated immutable event snapshots for suppressed repeats."""
        return tuple(emission.event for emission in self.emissions if emission.is_repeat)


class RepeatApplyOutcome(StrEnum):
    """Исход применения команды свёртки повтора к событию (поправка D6).

    Четыре штатных исхода — не исключения: отсутствие события и конфликт
    более нового значения обычны при обгоне повтором и лишь логируются.

    Attributes:
        APPLIED: строка обновлена (``rowcount == 1``).
        ALREADY_APPLIED: применено ранее — абсолютное значение уже достигнуто.
        EVENT_ABSENT: события с таким идентификатором нет.
        CONFLICT: в хранилище уже больше ожидаемого — более свежий повтор.
    """

    APPLIED = "applied"
    ALREADY_APPLIED = "already_applied"
    EVENT_ABSENT = "event_absent"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class RepeatUpdateCommand:
    """Команда Q2: свёртка повтора в существующее событие (поправки D6, D12).

    Это команда записи, а не новое событие: новое событие несёт
    :class:`~cybertraffic_analyzer.application.dto.network_dto.EventCommand`,
    а здесь обновляются ``repeat_count`` и ``evidence`` уже записанного
    события. Значения абсолютные, поэтому повторная доставка команды
    идемпотентна (план §13.4, ADR-4).

    Attributes:
        event_id: идентификатор события; непустой.
        repeat_count: абсолютное число повторов; ≥ 2 — первый повтор
            свёрткой не обновляется, он уже записан событием.
        evidence: улики на момент свёртки; непустой кортеж ``EvidenceItem``.
        severity: абсолютная значимость (поправка D12); член ``Severity`` —
            сравнение порядка только через доменный :func:`severity_rank`.
    """

    event_id: str
    repeat_count: int
    evidence: tuple[EvidenceItem, ...]
    severity: Severity

    def __post_init__(self) -> None:
        """Проверяет идентификатор, счётчик, улики и значимость.

        Raises:
            ValueError: ``event_id`` пуст, ``repeat_count`` меньше 2, улик нет,
                улика не ``EvidenceItem`` либо ``severity`` не член ``Severity``.
        """
        _check_text(self.event_id, "Идентификатор события команды свёртки")
        if self.repeat_count < _REPEAT_COUNT_MIN:
            msg = (
                f"Счётчик повторов команды {self.event_id} обязан быть не меньше "
                f"{_REPEAT_COUNT_MIN} (абсолютное значение), получено {self.repeat_count}"
            )
            raise ValueError(msg)
        if not self.evidence:
            msg = f"Команда свёртки события {self.event_id} без улик запрещена"
            raise ValueError(msg)
        for entry in self.evidence:
            item: object = entry
            if not isinstance(item, EvidenceItem):
                msg = (
                    f"Команда свёртки события {self.event_id} обязана содержать "
                    "улики типа EvidenceItem"
                )
                raise ValueError(msg)
        severity: object = self.severity
        if not isinstance(severity, Severity):
            msg = (
                f"Значимость команды {self.event_id} обязана быть членом Severity, "
                f"получено {type(self.severity).__name__}"
            )
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class EventIncidentCommand:
    """Atomic Q2 command carrying a new event and its incident snapshot."""

    event: SecurityEvent
    incident: SecurityIncident

    def __post_init__(self) -> None:
        """Validate that event and incident belong to one capture session."""
        if self.event.session_id != self.incident.session_id:
            raise ValueError("Событие и инцидент composite-команды принадлежат разным сессиям")


@dataclass(frozen=True, slots=True)
class RepeatIncidentCommand:
    """Atomic Q2 command carrying an absolute repeat update and incident."""

    repeat: RepeatUpdateCommand
    incident: SecurityIncident


class ModerationGatewayOutcome(StrEnum):
    """Immediate outcome of submitting a moderation command to the active Q2."""

    ACCEPTED = "accepted"
    QUEUE_FULL = "queue_full"
    WRITER_UNAVAILABLE = "writer_unavailable"


@dataclass(frozen=True, slots=True)
class AcknowledgeEventCommand:
    """Q2 command to acknowledge one event without waiting for COMMIT."""

    event_id: str
    comment: str = ""

    def __post_init__(self) -> None:
        """Validate the stable event identifier and textual comment."""
        _check_text(self.event_id, "Идентификатор события подтверждения")
        if not isinstance(self.comment, str):
            raise ValueError("Комментарий подтверждения должен быть строкой")


@dataclass(frozen=True, slots=True)
class CloseEventCommand:
    """Q2 command to close one event idempotently."""

    event_id: str

    def __post_init__(self) -> None:
        """Validate the stable event identifier."""
        _check_text(self.event_id, "Идентификатор события закрытия")
