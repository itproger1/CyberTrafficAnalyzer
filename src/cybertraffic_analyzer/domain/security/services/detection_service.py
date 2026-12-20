"""Сервисы контекста Security — подавление повторов, эскалация и статусы.

Здесь нет ни одного правила детектирования: правила оцениваются движком
(DETECTION_ENGINE.md, этап M11), а домен поставляет общие для всех правил чистые
операции над уже порождёнными событиями и инцидентами — подавление повторов,
свёртка повтора, эскалация инцидента и переход статуса события
(NETWORK_DOMAIN.md §3.2).

Все функции неизменяемы: возвращают новый экземпляр, входные данные не
мутируются. Время — только целые микросекунды UNIX (UTC) из пакетов, часы
реального мира домену недоступны (CONTRACT §3.2, DETECTION_ENGINE.md §5).
"""

from dataclasses import replace
from typing import Final

from cybertraffic_analyzer.domain.exceptions import DomainError, InvalidEventStateError
from cybertraffic_analyzer.domain.security.entities.detection import (
    EVENT_STATUS_ORDER,
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    SecurityIncident,
    max_severity,
)

_MICROSECONDS_IN_MILLISECOND: Final[int] = 1000
"""Пересчёт миллисекунд конфигурации правила в микросекунды событий."""

NO_PREVIOUS_EVENT: Final[int] = 0
"""Признак «предыдущего события нет» для :func:`should_suppress`.

Настоящее событие имеет ``detected_at_us > 0`` (инвариант ``SecurityEvent``),
поэтому ноль не может быть реальным моментом и безопасен как различимый
sentinel: вызывающему не нужно ветвиться до вызова.
"""


def build_suppression_key(rule_id: str, subject: str) -> str:
    """Строит детерминированный ключ подавления повторов.

    Формат ``<rule_id>:<субъект>`` (NETWORK_DOMAIN.md §3.1, DETECTION_ENGINE.md
    §4.1): один и тот же вход всегда даёт один и тот же ключ, поэтому повтор
    того же правила на том же субъекте опознаётся без обращения к хранилищу.
    Субъект выбирает правило — инициатор, получатель или пара ``src:dst``
    (M7_1_ARCHITECTURE_CLARIFICATIONS.md §3).

    Args:
        rule_id: стабильный идентификатор правила; непустой.
        subject: идентификатор субъекта; непустой.

    Returns:
        Ключ подавления.

    Raises:
        DomainError: ``rule_id`` или ``subject`` пусты.
    """
    if not rule_id:
        raise DomainError("Идентификатор правила ключа подавления не может быть пустым")
    if not subject:
        msg = f"Субъект ключа подавления правила {rule_id} не может быть пустым"
        raise DomainError(msg)
    return f"{rule_id}:{subject}"


def should_suppress(last_event_at_us: int, now_us: int, cooldown_ms: int) -> bool:
    """Определяет, попадает ли срабатывание в окно подавления.

    Правило (DETECTION_ENGINE.md §4.2): повтор внутри cooldown не создаёт новое
    событие, а увеличивает ``repeat_count`` существующего. Окно отсчитывается от
    ``detected_at_us`` живого события, которое при свёртке повтора не
    сдвигается, поэтому длительная атака даёт новое событие не чаще, чем раз в
    ``cooldown_ms`` от первого срабатывания.

    Args:
        last_event_at_us: момент последнего события с тем же ключом, микросекунды;
            :data:`NO_PREVIOUS_EVENT` — предыдущего события нет.
        now_us: момент текущего срабатывания, микросекунды.
        cooldown_ms: длительность подавления, миллисекунды; ≥ 0.

    Returns:
        ``True`` — срабатывание подавляется; ``False`` — порождаётся новое событие.

    Raises:
        DomainError: отрицательные моменты времени или подавление, либо ``now_us``
            раньше ``last_event_at_us`` — время в конвейере не идёт назад.
    """
    if last_event_at_us < 0:
        msg = f"Момент последнего события {last_event_at_us} не может быть отрицательным"
        raise DomainError(msg)
    if now_us < 0:
        msg = f"Момент срабатывания {now_us} не может быть отрицательным"
        raise DomainError(msg)
    if cooldown_ms < 0:
        msg = f"Подавление {cooldown_ms} мс не может быть отрицательным"
        raise DomainError(msg)
    if now_us < last_event_at_us:
        msg = f"Момент срабатывания {now_us} раньше момента последнего события {last_event_at_us}"
        raise DomainError(msg)
    if last_event_at_us == NO_PREVIOUS_EVENT:
        return False
    elapsed_ms = (now_us - last_event_at_us) // _MICROSECONDS_IN_MILLISECOND
    return elapsed_ms <= cooldown_ms


def bump_repeat(
    event: SecurityEvent, evidence: tuple[EvidenceItem, ...] | None = None
) -> SecurityEvent:
    """Возвращает копию события с увеличенным числом повторов.

    Повтор не создаёт новое событие (NETWORK_DOMAIN.md §3.2): GUI и хранилище
    видят одно «живое» событие на связку правило×субъект, а рост активности
    отражён числом повторов. Момент обнаружения сохраняется — это момент первого
    срабатывания, от которого считается окно подавления.

    Args:
        event: свёртываемое событие.
        evidence: снимок улик последнего срабатывания; ``None`` — улики
            остаются прежними (DETECTION_ENGINE.md §4.2).

    Returns:
        Новый экземпляр с ``repeat_count + 1``.

    Raises:
        DomainError: передан пустой снимок улик — событие без улик запрещено.
    """
    new_evidence = event.evidence if evidence is None else evidence
    if not new_evidence:
        msg = f"Снимок улик повтора события {event.id} не может быть пустым"
        raise DomainError(msg)
    return replace(event, repeat_count=event.repeat_count + 1, evidence=new_evidence)


def escalate_incident(incident: SecurityIncident, event: SecurityEvent) -> SecurityIncident:
    """Пересчитывает инцидент по новому событию или повтору.

    Инварианты NETWORK_DOMAIN.md §3.1 после пересчёта: ``event_count`` на
    единицу больше, ``max_severity`` — максимум по событиям инцидента,
    ``updated_at_us`` не раньше ``opened_at_us`` (проверяет конструктор
    ``SecurityIncident``).

    Args:
        incident: эскалируемый инцидент.
        event: событие, учтённое в инциденте.

    Returns:
        Новый экземпляр инцидента.

    Raises:
        DomainError: событие из другой сессии либо его момент раньше момента
            открытия инцидента.
    """
    if incident.session_id != event.session_id:
        msg = (
            f"Событие {event.id} из сессии {event.session_id} не относится к "
            f"инциденту {incident.id} сессии {incident.session_id}"
        )
        raise DomainError(msg)
    return replace(
        incident,
        updated_at_us=event.detected_at_us,
        event_count=incident.event_count + 1,
        max_severity=max_severity(incident.max_severity, event.severity),
    )


def advance_event_status(event: SecurityEvent, target: EventStatus) -> SecurityEvent:
    """Возвращает копию события с новым статусом разбора.

    Цепочка ``new → acknowledged → closed`` проходима только вперёд: обратный
    переход или переход в тот же статус означал бы подделку аудиторного следа
    (NETWORK_DOMAIN.md §3.2). Пропуск ``acknowledged`` разрешён — автозакрытие
    события, не требующего разбора, назад не идёт.

    Args:
        event: событие, статус которого меняется.
        target: целевой статус.

    Returns:
        Новый экземпляр события с ``status == target``.

    Raises:
        InvalidEventStateError: целевой статус не позже текущего.
    """
    current_index = EVENT_STATUS_ORDER.index(event.status)
    target_index = EVENT_STATUS_ORDER.index(target)
    if target_index <= current_index:
        raise InvalidEventStateError(str(event.status), str(target))
    return replace(event, status=target)
