"""Сущности контекста Security — правила, события, улики и инциденты.

Правило здесь — пассивное описание (``DetectionRule`` вместе с ``RuleConfig``):
окна-накопители и движок оценки появляются следующими этапами
(DETECTION_ENGINE.md §2), поэтому в этом модуле нет ни одной функции
детектирования. Домен не знает ни хранилище, ни GUI, ни часы реального мира:
метки времени — целые микросекунды UNIX (UTC), ``datetime`` запрещён
(CONTRACT §3.2).

Значимость (``Severity``) упорядочена по смыслу, а не по алфавиту. ``StrEnum``
наследует строковое сравнение, где ``"high" < "medium"``, поэтому порядок задаёт
явный кортеж ``SEVERITY_ORDER`` и сравнение идёт через :func:`severity_rank`;
операторы сравнения над членами перечисления использовать нельзя.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from cybertraffic_analyzer.domain.exceptions import DomainError


class Severity(StrEnum):
    """Значимость события безопасности.

    Порядок значимости зафиксован ``SEVERITY_ORDER`` и проверяется тестом;
    строковое сравнение членов перечисления порядку не соответствует.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: Final[tuple[Severity, ...]] = (
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)
"""Порядок значимости от меньшей к большей (NETWORK_DOMAIN.md §3.1)."""


class EventStatus(StrEnum):
    """Статус события безопасности.

    Переходы разрешены только вперёд по цепочке ``new → acknowledged → closed``:
    обратный переход означал бы подделку аудиторного следа.
    """

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"


EVENT_STATUS_ORDER: Final[tuple[EventStatus, ...]] = (
    EventStatus.NEW,
    EventStatus.ACKNOWLEDGED,
    EventStatus.CLOSED,
)
"""Цепочка статусов события; движение разрешено только по ней вперёд."""


def severity_rank(severity: Severity) -> int:
    """Возвращает порядковый номер значимости в цепочке.

    Args:
        severity: проверяемая значимость.

    Returns:
        Индекс в ``SEVERITY_ORDER``: чем значимее, тем больше.
    """
    return SEVERITY_ORDER.index(severity)


def max_severity(first: Severity, second: Severity) -> Severity:
    """Возвращает более значимую из двух значимостей.

    Args:
        first: первая значимость.
        second: вторая значимость.

    Returns:
        Более значимая; при равной значимости — ``first``.
    """
    return first if severity_rank(first) >= severity_rank(second) else second


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """Одна улика события — подписанное наблюдение.

    Минимальная структура из NETWORK_DOMAIN.md §3.1: подписи достаточно, детали
    правил описаны в DETECTION_ENGINE.md и в домен не выносятся.

    Attributes:
        label: подпись улики; непустая.
        value: значение наблюдения в текстовом виде.
    """

    label: str
    value: str

    def __post_init__(self) -> None:
        """Проверяет непустоту подписи улики.

        Raises:
            DomainError: подпись пуста — событие с безымянной уликой запрещено.
        """
        if not self.label:
            raise DomainError("Подпись улики не может быть пустой")


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Конфигурация правила: окно, порог, подавление и прочие параметры.

    Неизвестный ключ ``params`` не запрещён — это точка расширяемости правил
    (NETWORK_DOMAIN.md §3.1). Значения читаются только через интерфейс
    ``Mapping``, поэтому вызывающий обязан передать отображение, которое сам
    не будет изменять.

    Attributes:
        rule_id: стабильный идентификатор правила (M7.1 §3, ADOPTED-11).
        enabled: включено ли правило; отключённое правило не оценивается.
        window_ms: длина скользящего окна, миллисекунды; > 0.
        threshold: порог срабатывания; > 0.
        cooldown_ms: длительность подавления повторов, миллисекунды; ≥ 0.
        params: прочие именованные параметры правила.
    """

    rule_id: str
    enabled: bool
    window_ms: int
    threshold: int
    cooldown_ms: int
    params: Mapping[str, int | str]

    def __post_init__(self) -> None:
        """Проверяет идентификатор, границы окна, порога и подавления.

        Raises:
            DomainError: ``rule_id`` пуст, ``window_ms`` или ``threshold``
                неположительны, ``cooldown_ms`` отрицателен, либо ключ/значение
                ``params`` имеют неподдерживаемый вид.
        """
        if not self.rule_id:
            raise DomainError("Идентификатор правила конфигурации не может быть пустым")
        if self.window_ms <= 0:
            msg = (
                f"Окно правила {self.rule_id} должно быть положительным, получено {self.window_ms}"
            )
            raise DomainError(msg)
        if self.threshold <= 0:
            msg = (
                f"Порог правила {self.rule_id} должен быть положительным, получено {self.threshold}"
            )
            raise DomainError(msg)
        if self.cooldown_ms < 0:
            msg = f"Подавление правила {self.rule_id} не может быть отрицательным"
            raise DomainError(msg)
        self._check_params()

    def _check_params(self) -> None:
        """Проверяет ключи и значения дополнительных параметров.

        Raises:
            DomainError: ключ пуст либо значение не ``int`` и не ``str``.
        """
        for key, raw in self.params.items():
            value: object = raw
            if not key:
                msg = f"Ключ параметра правила {self.rule_id} не может быть пустым"
                raise DomainError(msg)
            if not isinstance(value, (int, str)):
                msg = (
                    f"Параметр {key!r} правила {self.rule_id} обязан быть целым числом или строкой"
                )
                raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Пассивное описание правила — идентификатор, заголовок, значимость, конфигурация.

    Уникальность ``rule_id`` обеспечивает реестр (следующий этап), а сущность
    проверяет локальный инвариант: правило и его конфигурация описывают один и
    тот же ``rule_id``, иначе конфигурация подсунута чужая.

    Attributes:
        rule_id: стабильный идентификатор правила.
        title: человекочитаемое название; непустое.
        severity: значимость событий правила по умолчанию.
        config: конфигурация правила с тем же ``rule_id``.
    """

    rule_id: str
    title: str
    severity: Severity
    config: RuleConfig

    def __post_init__(self) -> None:
        """Проверяет идентификатор, заголовок и согласованность с конфигурацией.

        Raises:
            DomainError: ``rule_id`` или ``title`` пусты либо ``title`` содержит
                только пробелы, либо ``config.rule_id`` отличается.
        """
        if not self.rule_id:
            raise DomainError("Идентификатор правила не может быть пустым")
        if not self.title.strip():
            msg = f"Название правила {self.rule_id} не может быть пустым"
            raise DomainError(msg)
        if self.config.rule_id != self.rule_id:
            msg = (
                f"Конфигурация правила {self.config.rule_id} не соответствует "
                f"правилу {self.rule_id}"
            )
            raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    """Событие безопасности — зафиксированное срабатывание правила.

    Завершённое событие неизменяемо: меняется только копия (``bump_repeat``,
    переход статуса). ``suppression_key`` детерминирован и одинаков для
    повторных срабатываний одного субъекта, поэтому повтор опознаётся без
    обращения к хранилищу (DETECTION_ENGINE.md §4).

    Attributes:
        id: идентификатор события.
        session_id: сессия захвата, в которой найдено событие.
        rule_id: идентификатор породившего правила.
        severity: значимость события.
        title: название события; непустое.
        detected_at_us: момент обнаружения, микросекунды UNIX (UTC).
        evidence: улики; непустой кортеж — событие без улик запрещено.
        suppression_key: детерминированный ключ подавления повторов; непустой.
        repeat_count: число срабатываний, свёрнутых в это событие; ≥ 1.
        status: статус разбора события.
    """

    id: str
    session_id: str
    rule_id: str
    severity: Severity
    title: str
    detected_at_us: int
    evidence: tuple[EvidenceItem, ...]
    suppression_key: str
    repeat_count: int
    status: EventStatus

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, время, улики, ключ и счётчик повторов.

        Raises:
            DomainError: любой идентификатор пуст, ``title`` пуст или из пробелов,
                ``detected_at_us`` не положителен, улик нет либо улика не
                ``EvidenceItem``, ``suppression_key`` пуст, ``repeat_count`` < 1.
        """
        for name, value in (
            ("идентификатор", self.id),
            ("сессия", self.session_id),
            ("правило", self.rule_id),
            ("ключ подавления", self.suppression_key),
        ):
            if not value:
                msg = f"{name.capitalize()} события безопасности не может быть пустым"
                raise DomainError(msg)
        if not self.title.strip():
            msg = f"Название события {self.id} не может быть пустым"
            raise DomainError(msg)
        if self.detected_at_us <= 0:
            msg = f"Момент события {self.id} должен быть положительным"
            raise DomainError(msg)
        if not self.evidence:
            msg = f"Событие {self.id} без улик запрещено"
            raise DomainError(msg)
        for entry in self.evidence:
            item: object = entry
            if not isinstance(item, EvidenceItem):
                msg = f"Событие {self.id} обязано содержать улики типа EvidenceItem"
                raise DomainError(msg)
        if self.repeat_count < 1:
            msg = (
                f"Число повторов события {self.id} обязано быть не меньше одного, "
                f"получено {self.repeat_count}"
            )
            raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class SecurityIncident:
    """Инцидент — группировка связанных событий сессии.

    Пересчитывается ``escalate_incident`` при каждом новом событии или повторе
    (DETECTION_ENGINE.md §4): ``event_count``, ``max_severity``,
    ``updated_at_us``.

    Attributes:
        id: идентификатор инцидента.
        session_id: сессия захвата.
        summary: краткое описание; непустое.
        opened_at_us: момент открытия, микросекунды UNIX (UTC).
        updated_at_us: момент последней эскалации; ≥ ``opened_at_us``.
        event_count: число учтённых событий; ≥ 1.
        max_severity: максимальная значимость среди событий инцидента.
    """

    id: str
    session_id: str
    summary: str
    opened_at_us: int
    updated_at_us: int
    event_count: int
    max_severity: Severity

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, время, счётчик и описание.

        Raises:
            DomainError: ``id``/``session_id``/``summary`` пусты, время не
                положительно, ``updated_at_us`` раньше ``opened_at_us`` либо
                ``event_count`` меньше 1.
        """
        for name, value in (("идентификатор", self.id), ("сессия", self.session_id)):
            if not value:
                msg = f"{name.capitalize()} инцидента не может быть пустым"
                raise DomainError(msg)
        if not self.summary.strip():
            msg = f"Описание инцидента {self.id} не может быть пустым"
            raise DomainError(msg)
        if self.opened_at_us <= 0:
            msg = f"Момент открытия инцидента {self.id} должен быть положительным"
            raise DomainError(msg)
        if self.updated_at_us < self.opened_at_us:
            msg = (
                f"Момент обновления инцидента {self.id} {self.updated_at_us} раньше "
                f"момента открытия {self.opened_at_us}"
            )
            raise DomainError(msg)
        if self.event_count < 1:
            msg = (
                f"Инцидент {self.id} обязан содержать хотя бы одно событие, "
                f"получено {self.event_count}"
            )
            raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Итог оценки одного правила за батч конвейера.

    ``triggered`` отражает наличие любого результата: порождённого события либо
    подавленного повтора — подавление тоже факт срабатывания и попадает в
    статистику (NETWORK_DOMAIN.md §3.1).

    Attributes:
        rule_id: идентификатор оценённого правила.
        triggered: было ли срабатывание.
        events: порождённые события; пусты при подавлении.
        suppressed_count: число подавленных повторов; ≥ 0.
    """

    rule_id: str
    triggered: bool
    events: tuple[SecurityEvent, ...]
    suppressed_count: int

    def __post_init__(self) -> None:
        """Проверяет идентификатор правила и согласованность ``triggered``.

        Raises:
            DomainError: ``rule_id`` пуст, ``suppressed_count`` отрицателен либо
                ``triggered`` не равен факту наличия событий/подавлений.
        """
        if not self.rule_id:
            raise DomainError("Идентификатор правила результата не может быть пустым")
        if self.suppressed_count < 0:
            msg = (
                f"Число подавлений результата {self.rule_id} не может быть "
                f"отрицательным, получено {self.suppressed_count}"
            )
            raise DomainError(msg)
        has_output = bool(self.events) or self.suppressed_count > 0
        if self.triggered is not has_output:
            msg = (
                f"Результат правила {self.rule_id}: triggered={self.triggered} "
                "не согласован с числом событий и подавлений"
            )
            raise DomainError(msg)
