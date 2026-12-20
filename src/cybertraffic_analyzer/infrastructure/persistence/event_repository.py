"""Адаптер SQLite-хранения событий безопасности (CONTRACT §14, план M10 §13.4).

Реализует :class:`~cybertraffic_analyzer.application.ports.SecurityEventRepositoryPort`:
запись — на писательском соединении (коммит принадлежит владельцу соединения),
идемпотентность доставки — ``ON CONFLICT(id) DO NOTHING`` (план §13.4: повтор
пачки после сбоя — no-op, а не второе событие); выборки — на отдельных
соединениях ``mode=ro``, закрываемых до возврата (M7.1 §4, ADR-4).

``suppression_key`` берётся непосредственно из доменного
:class:`~cybertraffic_analyzer.domain.security.entities.detection.SecurityEvent`
и никогда не вычисляется здесь: детерминация ключа — ответственность домена
(DETECTION_ENGINE.md §4). Поля ``incident_id`` и ``suppressed_until_us`` схемы у
доменного события отсутствуют и пишутся ``NULL`` — группировку в инциденты и
сворачивание повторов обеспечивает писатель вместе с движком детекции (M11);
расхождение зафиксировано в отчёте Шага 3. ``sqlite3.Error``/``DatabaseError``
наружу не выпускаются — отображаются на :class:`PersistenceError` (ADR-8).
"""

from __future__ import annotations

import json
import sqlite3
from typing import Final

from cybertraffic_analyzer.application.dto.detection_dto import (
    RepeatApplyOutcome,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import EventQuery, EventRecord
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.infrastructure.persistence.database import Database, DatabaseError

#: Колонки выборки событий в порядке разбора :meth:`SqliteSecurityEventRepository._to_record`.
_EVENT_COLUMNS: Final[str] = (
    '"id", "session_id", "rule_id", "incident_id", "severity", "title", '
    '"evidence_json", "detected_at_us", "repeat_count", "suppressed_until_us", '
    '"status", "ack_comment"'
)


class SqliteSecurityEventRepository:
    """Хранение событий безопасности в SQLite."""

    def __init__(self, writer: sqlite3.Connection, database: Database) -> None:
        """Сохраняет писательское соединение и конфигурацию базы.

        Args:
            writer: писательское соединение, открытое в потоке-писателе.
            database: открытая база — источник соединений только для чтения.
        """
        self._writer = writer
        self._database = database

    def add_event(self, event: SecurityEvent) -> str:
        """Сохраняет событие; повторная доставка того же ``id`` — no-op.

        Args:
            event: событие; идентификатор стабилен между повторами доставки.

        Returns:
            Идентификатор сохранённого (или уже существовавшего) события.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        return self._insert_event(event, incident_id=None)

    def add_event_with_incident(self, event: SecurityEvent, incident_id: str) -> str:
        """Insert an event while retaining its incident link atomically."""
        return self._insert_event(event, incident_id=incident_id)

    def update_repeat(self, command: RepeatUpdateCommand) -> RepeatApplyOutcome:
        """Apply an absolute repeat snapshot and classify its outcome."""
        try:
            row = self._writer.execute(
                'SELECT "repeat_count", "evidence_json", "severity" '
                'FROM "SECURITY_EVENT" WHERE "id" = ?',
                (command.event_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            msg = f"Не удалось прочитать событие для повтора {command.event_id}"
            raise PersistenceError(msg) from exc

        if row is None:
            return RepeatApplyOutcome.EVENT_ABSENT

        try:
            current_count = int(str(row[0]))
        except ValueError as exc:
            msg = f"В базе повреждённый счётчик повторов события {command.event_id}"
            raise PersistenceError(msg) from exc
        if current_count > command.repeat_count:
            return RepeatApplyOutcome.CONFLICT

        current_evidence = self._parse_evidence(command.event_id, row[1])
        try:
            current_severity = Severity(str(row[2]))
        except ValueError as exc:
            msg = f"В базе повреждённая значимость события {command.event_id}"
            raise PersistenceError(msg) from exc

        if (
            current_count == command.repeat_count
            and current_evidence == command.evidence
            and current_severity is command.severity
        ):
            return RepeatApplyOutcome.ALREADY_APPLIED

        try:
            cursor = self._writer.execute(
                'UPDATE "SECURITY_EVENT" SET "repeat_count" = ?, '
                '"evidence_json" = ?, "severity" = ? '
                'WHERE "id" = ? AND "repeat_count" <= ?',
                (
                    command.repeat_count,
                    self._dump_evidence_items(command.evidence),
                    command.severity.value,
                    command.event_id,
                    command.repeat_count,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось обновить повтор события {command.event_id}"
            raise PersistenceError(msg) from exc
        if cursor.rowcount != 1:
            return RepeatApplyOutcome.CONFLICT
        return RepeatApplyOutcome.APPLIED

    def _insert_event(self, event: SecurityEvent, incident_id: str | None) -> str:
        """Insert an event and optionally establish its incident link."""
        conflict_clause = (
            'ON CONFLICT("id") DO NOTHING'
            if incident_id is None
            else 'ON CONFLICT("id") DO UPDATE SET '
            '"incident_id" = COALESCE("SECURITY_EVENT"."incident_id", excluded."incident_id")'
        )
        try:
            self._writer.execute(
                'INSERT INTO "SECURITY_EVENT" ("id", "session_id", "rule_id", "incident_id", '
                '"severity", "title", "evidence_json", "detected_at_us", "repeat_count", '
                '"suppressed_until_us", "suppression_key", "status", "ack_comment") '
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                f"{conflict_clause}",
                (
                    event.id,
                    event.session_id,
                    event.rule_id,
                    incident_id,
                    event.severity.value,
                    event.title,
                    self._dump_evidence(event),
                    event.detected_at_us,
                    event.repeat_count,
                    None,
                    event.suppression_key,
                    event.status.value,
                    None,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось сохранить событие безопасности {event.id}"
            raise PersistenceError(msg) from exc
        return event.id

    def events(self, query: EventQuery) -> tuple[EventRecord, ...]:
        """Возвращает строки событий в порядке убывания момента обнаружения.

        Args:
            query: фильтр по сессии, статусам, значимостям и ограничению.

        Returns:
            Строки событий, удовлетворяющие запросу.

        Raises:
            PersistenceError: хранилище недоступно для чтения либо строки
                содержат повреждённые данные.
        """
        conditions: list[str] = []
        parameters: list[object] = []
        if query.session_id is not None:
            conditions.append('"session_id" = ?')
            parameters.append(query.session_id)
        if query.statuses:
            placeholders = ", ".join("?" for _ in query.statuses)
            conditions.append(f'"status" IN ({placeholders})')
            parameters.extend(status.value for status in query.statuses)
        if query.severities:
            placeholders = ", ".join("?" for _ in query.severities)
            conditions.append(f'"severity" IN ({placeholders})')
            parameters.extend(severity.value for severity in query.severities)

        statement = f'SELECT {_EVENT_COLUMNS} FROM "SECURITY_EVENT"'
        if conditions:
            statement = f"{statement} WHERE {' AND '.join(conditions)}"
        statement += ' ORDER BY "detected_at_us" DESC, "id" ASC'
        if query.limit is not None:
            statement += " LIMIT ?"
            parameters.append(query.limit)

        rows = self._read(statement, tuple(parameters))
        return tuple(self._to_record(row) for row in rows)

    def acknowledge(self, event_id: str, comment: str) -> None:
        """Подтверждает событие с комментарием разбора.

        Args:
            event_id: идентификатор события.
            comment: комментарий подтверждения; пустой разрешён.

        Raises:
            PersistenceError: операция не удалась или событие не найдено.
        """
        try:
            cursor = self._writer.execute(
                'UPDATE "SECURITY_EVENT" SET "status" = ?, "ack_comment" = ? '
                'WHERE "id" = ? AND "status" != ?',
                (EventStatus.ACKNOWLEDGED.value, comment, event_id, EventStatus.CLOSED.value),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось подтвердить событие {event_id}"
            raise PersistenceError(msg) from exc
        if cursor.rowcount == 0 and not self._event_exists(event_id):
            raise PersistenceError(f"Событие {event_id} не найдено для подтверждения")

    def close(self, event_id: str) -> None:
        """Closes an event without downgrading or failing repeated closes."""
        try:
            cursor = self._writer.execute(
                'UPDATE "SECURITY_EVENT" SET "status" = ? WHERE "id" = ? AND "status" != ?',
                (EventStatus.CLOSED.value, event_id, EventStatus.CLOSED.value),
            )
        except sqlite3.Error as exc:
            raise PersistenceError(f"Не удалось закрыть событие {event_id}") from exc
        if cursor.rowcount == 0 and not self._event_exists(event_id):
            raise PersistenceError(f"Событие {event_id} не найдено для закрытия")

    def _event_exists(self, event_id: str) -> bool:
        """Distinguish an idempotent terminal update from a missing event."""
        try:
            row = self._writer.execute(
                'SELECT 1 FROM "SECURITY_EVENT" WHERE "id" = ?', (event_id,)
            ).fetchone()
        except sqlite3.Error as exc:
            raise PersistenceError(f"Не удалось проверить событие {event_id}") from exc
        return row is not None

    @staticmethod
    def _dump_evidence(event: SecurityEvent) -> str:
        """Сериализует улики события в ``evidence_json`` схемы.

        Args:
            event: событие с непустым кортежем улик (инвариант домена).

        Returns:
            JSON-массив объектов ``{"label": ..., "value": ...}``.
        """
        return SqliteSecurityEventRepository._dump_evidence_items(event.evidence)

    @staticmethod
    def _dump_evidence_items(evidence: tuple[EvidenceItem, ...]) -> str:
        """Serialize an immutable evidence snapshot for event or repeat writes."""
        return json.dumps(
            [{"label": item.label, "value": item.value} for item in evidence],
            ensure_ascii=False,
        )

    @staticmethod
    def _parse_evidence(event_id: str, raw: object) -> tuple[EvidenceItem, ...]:
        """Разбирает ``evidence_json`` строки схемы в кортеж улик.

        Args:
            event_id: идентификатор события — для сообщения об ошибке.
            raw: значение колонки ``evidence_json``.

        Returns:
            Кортеж улик.

        Raises:
            PersistenceError: JSON повреждён, массив пуст, элемент не объект или
                его поля не строки.
        """
        try:
            parsed: object = json.loads(str(raw))
        except json.JSONDecodeError as exc:
            msg = f"В базе повреждённые улики события {event_id}"
            raise PersistenceError(msg) from exc
        if not isinstance(parsed, list) or not parsed:
            msg = f"В базе улики события {event_id} не являются непустым списком"
            raise PersistenceError(msg)
        items: list[EvidenceItem] = []
        for entry in parsed:
            if not isinstance(entry, dict):
                msg = f"В базе улика события {event_id} не является объектом"
                raise PersistenceError(msg)
            label = entry.get("label")
            value = entry.get("value")
            if not isinstance(label, str) or not isinstance(value, str):
                msg = f"В базе поля улики события {event_id} не строки"
                raise PersistenceError(msg)
            items.append(EvidenceItem(label=label, value=value))
        return tuple(items)

    def _to_record(self, row: tuple[object, ...]) -> EventRecord:
        """Собирает DTO-строку события из кортежа результата.

        Args:
            row: одна строка выборки в колонках :data:`_EVENT_COLUMNS`.

        Returns:
            Строка события для прикладного слоя.

        Raises:
            PersistenceError: строка содержит повреждённое значение перечисления.
        """
        try:
            severity = Severity(str(row[4]))
            status = EventStatus(str(row[10]))
        except ValueError as exc:
            msg = f"В базе повреждённое значение статуса или значимости события {row[0]!r}"
            raise PersistenceError(msg) from exc
        incident_id = row[3]
        suppressed_until = row[9]
        ack_comment = row[11]
        return EventRecord(
            id=str(row[0]),
            session_id=str(row[1]),
            rule_id=str(row[2]),
            incident_id=None if incident_id is None else str(incident_id),
            severity=severity,
            title=str(row[5]),
            evidence=self._parse_evidence(str(row[0]), row[6]),
            detected_at_us=int(str(row[7])),
            repeat_count=int(str(row[8])),
            suppressed_until_us=None if suppressed_until is None else int(str(suppressed_until)),
            status=status,
            ack_comment="" if ack_comment is None else str(ack_comment),
        )

    def _read(self, statement: str, parameters: tuple[object, ...]) -> list[tuple[object, ...]]:
        """Выполняет запрос на коротком соединении только для чтения.

        Args:
            statement: SQL-запрос.
            parameters: параметры подстановки.

        Returns:
            Строки результата.

        Raises:
            PersistenceError: соединение не открылось либо запрос не выполнился.
        """
        try:
            connection = self._database.open_read_only()
        except DatabaseError as exc:
            msg = "Хранилище недоступно для чтения"
            raise PersistenceError(msg) from exc
        try:
            return list(connection.execute(statement, parameters))
        except sqlite3.Error as exc:
            msg = "Не удалось прочитать данные хранилища"
            raise PersistenceError(msg) from exc
        finally:
            connection.close()
