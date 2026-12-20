"""Read-only SQLite query adapters for M12.

All adapters in this module share one ``mode=ro`` connection owned by a query
scope. They never open a writer connection and never execute mutating SQL.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NoReturn, TypeVar

from cybertraffic_analyzer.application.dto.detection_dto import (
    RepeatApplyOutcome,
    RepeatUpdateCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    AnalyticsIncidentTotal,
    AnalyticsProtocolSeriesPoint,
    AnalyticsProtocolTotal,
    AnalyticsQuery,
    AnalyticsRuleTotal,
    AnalyticsSeriesPoint,
    AnalyticsSessionComparison,
    AnalyticsSessionProtocolTotal,
    AnalyticsSeverityTotal,
    AnalyticsSnapshot,
    DashboardQuery,
    DashboardSnapshot,
    EventQuery,
    EventRecord,
    EventSort,
    FlowDetailQuery,
    FlowQuery,
    FlowRecord,
    FlowSort,
    IncidentQuery,
    IncidentRecord,
    IncidentSort,
    ProtocolAggregate,
    ProtocolSeriesPoint,
    ProtocolSeriesQuery,
    SessionQuery,
    SessionRecord,
)
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.application.ports import (
    AnalyticsQueryPort,
    CaptureSessionQueryPort,
    DashboardQueryPort,
    DetectionRuleRepositoryPort,
    FlowRepositoryPort,
    ProtocolSeriesQueryPort,
    QueryRepositoryScopePort,
    SecurityEventRepositoryPort,
    SecurityIncidentQueryPort,
)
from cybertraffic_analyzer.domain.network.entities.capture import CaptureKind, SessionState
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowState,
    NetworkFlow,
    ProtocolTotal,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol

_EnumT = TypeVar("_EnumT", bound=StrEnum)

_SESSION_COLUMNS: Final[str] = (
    '"id", "source_kind", "source_ref", "state", "started_at_us", "finished_at_us", '
    '"frames_received", "frames_dropped", "decode_errors", "last_error"'
)
_FLOW_COLUMNS: Final[str] = (
    '"id", "session_id", "src_addr", "dst_addr", "src_port", "dst_port", '
    '"protocol", "first_seen_us", "last_seen_us", "packets_up", "packets_down", '
    '"bytes_up", "bytes_down", "state"'
)
_EVENT_COLUMNS: Final[str] = (
    '"id", "session_id", "rule_id", "incident_id", "severity", "title", '
    '"evidence_json", "detected_at_us", "repeat_count", "suppressed_until_us", '
    '"status", "ack_comment"'
)
_RULE_COLUMNS: Final[str] = (
    '"rule_id", "enabled", "window_ms", "threshold", "cooldown_ms", "params_json"'
)


def _paginate(
    statement: str,
    parameters: list[object],
    *,
    limit: int | None,
    offset: int,
) -> str:
    """Append compatible LIMIT/OFFSET pagination to one read-only query."""
    if limit is not None:
        statement += " LIMIT ?"
        parameters.append(limit)
    if offset:
        if limit is None:
            statement += " LIMIT -1"
        statement += " OFFSET ?"
        parameters.append(offset)
    return statement


def _read_only_write(operation: str) -> NoReturn:
    """Reject a writer operation at the read-only adapter boundary."""
    raise PersistenceError(f"Операция {operation} запрещена read-only адаптером")


def _enum(enum_type: type[_EnumT], value: object, field: str) -> _EnumT:
    """Parse a persisted StrEnum value with a persistence error boundary."""
    try:
        return enum_type(str(value))
    except ValueError as exc:
        raise PersistenceError(f"В базе повреждённое значение {field}: {value!r}") from exc


def _integer(value: object, field: str) -> int:
    """Parse an integer persisted value with a persistence error boundary."""
    try:
        return int(str(value))
    except (TypeError, ValueError) as exc:
        raise PersistenceError(f"В базе повреждённое числовое поле {field}") from exc


def _parse_evidence(event_id: str, raw: object) -> tuple[EvidenceItem, ...]:
    """Parse the immutable evidence projection stored as JSON."""
    try:
        parsed: object = json.loads(str(raw))
    except json.JSONDecodeError as exc:
        raise PersistenceError(f"В базе повреждённые улики события {event_id}") from exc
    if not isinstance(parsed, list) or not parsed:
        raise PersistenceError(f"В базе улики события {event_id} не являются непустым списком")
    items: list[EvidenceItem] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            raise PersistenceError(f"В базе улика события {event_id} не является объектом")
        label = entry.get("label")
        value = entry.get("value")
        if not isinstance(label, str) or not isinstance(value, str):
            raise PersistenceError(f"В базе поля улики события {event_id} не строки")
        items.append(EvidenceItem(label=label, value=value))
    return tuple(items)


class _ReadOnlySqliteAdapter:
    """Common query execution boundary for one read-only SQLite connection."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def _read(self, statement: str, parameters: tuple[object, ...]) -> list[tuple[object, ...]]:
        """Execute one parameterized SELECT and map SQLite failures."""
        try:
            return list(self._connection.execute(statement, parameters))
        except sqlite3.Error as exc:
            raise PersistenceError("Не удалось прочитать данные хранилища") from exc


class SqliteCaptureSessionQueryAdapter(_ReadOnlySqliteAdapter, CaptureSessionQueryPort):
    """Read-only capture-session projections."""

    def sessions(self, query: SessionQuery) -> tuple[SessionRecord, ...]:
        """Return sessions ordered by start time and stable identifier."""
        conditions: list[str] = []
        parameters: list[object] = []
        if query.states:
            placeholders = ", ".join("?" for _ in query.states)
            conditions.append(f'"state" IN ({placeholders})')
            parameters.extend(state.value for state in query.states)
        if query.source_kind is not None:
            conditions.append('"source_kind" = ?')
            parameters.append(query.source_kind.value)
        statement = f'SELECT {_SESSION_COLUMNS} FROM "CAPTURE_SESSION"'
        if conditions:
            statement += f" WHERE {' AND '.join(conditions)}"
        statement += ' ORDER BY "started_at_us" DESC, "id" ASC'
        statement = _paginate(statement, parameters, limit=query.limit, offset=query.offset)
        return tuple(self._to_record(row) for row in self._read(statement, tuple(parameters)))

    @staticmethod
    def _to_record(row: tuple[object, ...]) -> SessionRecord:
        """Convert one schema row to an immutable session projection."""
        finished_at = None if row[5] is None else _integer(row[5], "finished_at_us")
        try:
            return SessionRecord(
                id=str(row[0]),
                source_kind=_enum(CaptureKind, row[1], "source_kind"),
                source_ref=str(row[2]),
                state=_enum(SessionState, row[3], "state"),
                started_at_us=_integer(row[4], "started_at_us"),
                finished_at_us=finished_at,
                frames_received=_integer(row[6], "frames_received"),
                frames_dropped=_integer(row[7], "frames_dropped"),
                decode_errors=_integer(row[8], "decode_errors"),
                last_error=None if row[9] is None else str(row[9]),
            )
        except ValueError as exc:
            raise PersistenceError("В базе повреждённая запись сессии") from exc


class SqliteSecurityIncidentQueryAdapter(_ReadOnlySqliteAdapter, SecurityIncidentQueryPort):
    """Read-only security-incident projections."""

    def incidents(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]:
        """Return incidents ordered by latest update and stable identifier."""
        conditions: list[str] = []
        parameters: list[object] = []
        if query.session_id is not None:
            conditions.append('"session_id" = ?')
            parameters.append(query.session_id)
        if query.severities:
            placeholders = ", ".join("?" for _ in query.severities)
            conditions.append(f'"max_severity" IN ({placeholders})')
            parameters.extend(severity.value for severity in query.severities)
        if query.statuses:
            placeholders = ", ".join("?" for _ in query.statuses)
            conditions.append(
                'EXISTS (SELECT 1 FROM "SECURITY_EVENT" AS "linked_event" '
                'WHERE "linked_event"."incident_id" = "SECURITY_INCIDENT"."id" '
                f'AND "linked_event"."status" IN ({placeholders}))'
            )
            parameters.extend(status.value for status in query.statuses)
        statement = (
            'SELECT "id", "session_id", "summary", "opened_at_us", "updated_at_us", '
            '"event_count", "max_severity" FROM "SECURITY_INCIDENT"'
        )
        if conditions:
            statement += f" WHERE {' AND '.join(conditions)}"
        order_by = {
            IncidentSort.UPDATED_DESC: '"updated_at_us" DESC, "id" ASC',
            IncidentSort.UPDATED_ASC: '"updated_at_us" ASC, "id" ASC',
            IncidentSort.SEVERITY_DESC: (
                "CASE \"max_severity\" WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
                "WHEN 'medium' THEN 1 ELSE 0 END DESC, \"id\" ASC"
            ),
            IncidentSort.ID_ASC: '"id" ASC',
        }[query.sort_by]
        statement += f" ORDER BY {order_by}"
        statement = _paginate(statement, parameters, limit=query.limit, offset=query.offset)
        return tuple(self._to_record(row) for row in self._read(statement, tuple(parameters)))

    @staticmethod
    def _to_record(row: tuple[object, ...]) -> IncidentRecord:
        """Convert one schema row to an immutable incident projection."""
        try:
            return IncidentRecord(
                id=str(row[0]),
                session_id=str(row[1]),
                summary=str(row[2]),
                opened_at_us=_integer(row[3], "opened_at_us"),
                updated_at_us=_integer(row[4], "updated_at_us"),
                event_count=_integer(row[5], "event_count"),
                max_severity=_enum(Severity, row[6], "max_severity"),
            )
        except ValueError as exc:
            raise PersistenceError("В базе повреждённая запись инцидента") from exc


class SqliteFlowQueryAdapter(_ReadOnlySqliteAdapter, FlowRepositoryPort):
    """Read-only implementation of the existing flow repository query surface."""

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        """Reject flow writes from a query scope."""
        _read_only_write("upsert_flows")

    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        """Return filtered flow rows with a stable SQL order and bounded page."""
        conditions = ['"session_id" = ?']
        parameters: list[object] = [query.session_id]
        if query.states:
            placeholders = ", ".join("?" for _ in query.states)
            conditions.append(f'"state" IN ({placeholders})')
            parameters.extend(state.value for state in query.states)
        if query.protocols:
            placeholders = ", ".join("?" for _ in query.protocols)
            conditions.append(f'"protocol" IN ({placeholders})')
            parameters.extend(protocol.value for protocol in query.protocols)
        for field, value in (("src_addr", query.src_endpoint), ("dst_addr", query.dst_endpoint)):
            if value is not None:
                conditions.append(f"LOWER(\"{field}\") LIKE LOWER(?) ESCAPE '\\'")
                parameters.append(self._contains_pattern(value))
        order_by = {
            FlowSort.LAST_SEEN_DESC: '"last_seen_us" DESC, "id" ASC',
            FlowSort.LAST_SEEN_ASC: '"last_seen_us" ASC, "id" ASC',
            FlowSort.FIRST_SEEN_DESC: '"first_seen_us" DESC, "id" ASC',
            FlowSort.FIRST_SEEN_ASC: '"first_seen_us" ASC, "id" ASC',
            FlowSort.PACKETS_DESC: '("packets_up" + "packets_down") DESC, "id" ASC',
            FlowSort.BYTES_DESC: '("bytes_up" + "bytes_down") DESC, "id" ASC',
            FlowSort.ID_ASC: '"id" ASC',
        }[query.sort_by]
        statement = (
            f'SELECT {_FLOW_COLUMNS} FROM "FLOW" WHERE {" AND ".join(conditions)} '
            f"ORDER BY {order_by}"
        )
        statement = _paginate(statement, parameters, limit=query.limit, offset=query.offset)
        return tuple(self._to_record(row) for row in self._read(statement, tuple(parameters)))

    @staticmethod
    def _contains_pattern(value: str) -> str:
        """Build a literal case-insensitive address substring pattern."""
        escaped = value.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    def flow_detail(self, query: FlowDetailQuery) -> FlowRecord | None:
        """Return one session-scoped flow without reconstructing ``NetworkFlow``."""
        rows = self._read(
            f'SELECT {_FLOW_COLUMNS} FROM "FLOW" WHERE "session_id" = ? AND "id" = ? LIMIT 1',
            (query.session_id, query.flow_id),
        )
        return None if not rows else self._to_record(rows[0])

    def protocol_aggregates(self, session_id: str) -> tuple[ProtocolAggregate, ...]:
        """Return SQL-computed flow/packet/byte distribution and byte share."""
        rows = self._read(
            'WITH "aggregate" AS ('
            ' SELECT "protocol", COUNT(*) AS "flow_count", '
            ' SUM("packets_up" + "packets_down") AS "packet_count", '
            ' SUM("bytes_up" + "bytes_down") AS "byte_count" FROM "FLOW" '
            ' WHERE "session_id" = ? GROUP BY "protocol"), "totals" AS ('
            ' SELECT COALESCE(SUM("byte_count"), 0) AS "all_bytes" FROM "aggregate") '
            'SELECT "aggregate"."protocol", "aggregate"."flow_count", '
            '"aggregate"."packet_count", "aggregate"."byte_count", '
            'CASE WHEN "totals"."all_bytes" = 0 THEN 0.0 ELSE '
            'CAST("aggregate"."byte_count" AS REAL) / "totals"."all_bytes" END '
            'FROM "aggregate" CROSS JOIN "totals" ORDER BY "aggregate"."protocol" ASC',
            (session_id,),
        )
        return tuple(
            ProtocolAggregate(
                protocol=_enum(TransportProtocol, row[0], "protocol"),
                flows=_integer(row[1], "protocol flows"),
                packets=_integer(row[2], "protocol packets"),
                bytes=_integer(row[3], "protocol bytes"),
                share=float(str(row[4])),
            )
            for row in rows
        )

    def protocol_totals(self, session_id: str) -> tuple[ProtocolTotal, ...]:
        """Return SQL protocol aggregates for one session."""
        rows = self._read(
            'SELECT "protocol", SUM("packets_up" + "packets_down"), '
            'SUM("bytes_up" + "bytes_down") FROM "FLOW" '
            'WHERE "session_id" = ? GROUP BY "protocol" ORDER BY "protocol" ASC',
            (session_id,),
        )
        totals: list[ProtocolTotal] = []
        for row in rows:
            totals.append(
                ProtocolTotal(
                    protocol=_enum(TransportProtocol, row[0], "protocol"),
                    packets=_integer(row[1], "protocol packets"),
                    bytes=_integer(row[2], "protocol bytes"),
                )
            )
        return tuple(totals)

    @staticmethod
    def _port(value: object) -> int:
        """Map historical NULL ports to the DTO's zero sentinel."""
        return 0 if value is None else _integer(value, "port")

    @staticmethod
    def _to_record(row: tuple[object, ...]) -> FlowRecord:
        """Convert one schema row to an immutable flow projection."""
        try:
            return FlowRecord(
                id=str(row[0]),
                session_id=str(row[1]),
                src_addr=str(row[2]),
                dst_addr=str(row[3]),
                src_port=SqliteFlowQueryAdapter._port(row[4]),
                dst_port=SqliteFlowQueryAdapter._port(row[5]),
                protocol=_enum(TransportProtocol, row[6], "protocol"),
                first_seen_us=_integer(row[7], "first_seen_us"),
                last_seen_us=_integer(row[8], "last_seen_us"),
                packets_up=_integer(row[9], "packets_up"),
                packets_down=_integer(row[10], "packets_down"),
                bytes_up=_integer(row[11], "bytes_up"),
                bytes_down=_integer(row[12], "bytes_down"),
                state=_enum(FlowState, row[13], "state"),
            )
        except ValueError as exc:
            raise PersistenceError("В базе повреждённая запись потока") from exc


class SqliteProtocolSeriesQueryAdapter(_ReadOnlySqliteAdapter, ProtocolSeriesQueryPort):
    """Read-only SQL aggregate adapter for flow-last-seen time buckets."""

    def protocol_series(self, query: ProtocolSeriesQuery) -> tuple[ProtocolSeriesPoint, ...]:
        """Return only non-empty buckets; the use case supplies empty buckets."""
        conditions = ['"session_id" = ?', '"last_seen_us" >= ?', '"last_seen_us" < ?']
        parameters: list[object] = [query.session_id, query.start_us, query.end_us]
        if query.protocol is not None:
            conditions.append('"protocol" = ?')
            parameters.append(query.protocol.value)
        statement = (
            'SELECT (("last_seen_us" - ?) / ?) AS "bucket_index", COUNT(*), '
            'SUM("packets_up" + "packets_down"), SUM("bytes_up" + "bytes_down") '
            'FROM "FLOW" WHERE '
            f'{" AND ".join(conditions)} GROUP BY "bucket_index" ORDER BY "bucket_index" ASC'
        )
        rows = self._read(
            statement,
            (query.start_us, query.bucket_size_us, *parameters),
        )
        return tuple(
            ProtocolSeriesPoint(
                bucket_start_us=(
                    query.start_us + _integer(row[0], "series bucket") * query.bucket_size_us
                ),
                bucket_end_us=min(
                    query.end_us,
                    query.start_us + (_integer(row[0], "series bucket") + 1) * query.bucket_size_us,
                ),
                protocol=query.protocol,
                flows=_integer(row[1], "series flows"),
                packets=_integer(row[2], "series packets"),
                bytes=_integer(row[3], "series bytes"),
            )
            for row in rows
        )


class SqliteAnalyticsQueryAdapter(_ReadOnlySqliteAdapter, AnalyticsQueryPort):
    """Read-only SQL aggregate adapter for bounded Overview Analytics."""

    def analytics(self, query: AnalyticsQuery) -> AnalyticsSnapshot:
        """Return all requested aggregate families from one read-only scope."""
        return AnalyticsSnapshot(
            series=self._series(query),
            protocol_series=self._protocol_series(query),
            protocols=self._protocols(query),
            severities=self._severities(query),
            rules=self._rules(query),
            incidents=self._incidents(query),
            sessions=self._sessions(query),
            session_protocols=self._session_protocols(query),
        )

    @staticmethod
    def _session_condition(
        column: str, session_ids: tuple[str, ...]
    ) -> tuple[str, tuple[object, ...]]:
        """Build one safe optional session predicate and its parameters."""
        if not session_ids:
            return "", ()
        placeholders = ", ".join("?" for _ in session_ids)
        return f' AND "{column}" IN ({placeholders})', tuple(session_ids)

    def _series(self, query: AnalyticsQuery) -> tuple[AnalyticsSeriesPoint, ...]:
        """Aggregate traffic and detection events into factual non-empty buckets."""
        flow_session, flow_ids = self._session_condition("session_id", query.session_ids)
        event_session, event_ids = self._session_condition("session_id", query.session_ids)
        statement = (
            'WITH "traffic" AS ('
            ' SELECT (("last_seen_us" - ?) / ?) AS "bucket_index", COUNT(*) AS "flows", '
            ' SUM("packets_up" + "packets_down") AS "packets", '
            ' SUM("bytes_up" + "bytes_down") AS "bytes" FROM "FLOW" '
            f' WHERE "last_seen_us" >= ? AND "last_seen_us" < ?{flow_session}'
            ' GROUP BY "bucket_index"), "detection" AS ('
            ' SELECT (("detected_at_us" - ?) / ?) AS "bucket_index", COUNT(*) AS "events" '
            ' FROM "SECURITY_EVENT" WHERE "detected_at_us" >= ? AND "detected_at_us" < ?'
            f'{event_session} GROUP BY "bucket_index"), "buckets" AS ('
            ' SELECT "bucket_index" FROM "traffic" UNION SELECT "bucket_index" FROM "detection") '
            'SELECT "buckets"."bucket_index", COALESCE("traffic"."flows", 0), '
            'COALESCE("traffic"."packets", 0), COALESCE("traffic"."bytes", 0), '
            'COALESCE("detection"."events", 0) FROM "buckets" '
            'LEFT JOIN "traffic" USING ("bucket_index") '
            'LEFT JOIN "detection" USING ("bucket_index") '
            'ORDER BY "buckets"."bucket_index" ASC LIMIT ?'
        )
        parameters = (
            query.start_us,
            query.bucket_size_us,
            query.start_us,
            query.end_us,
            *flow_ids,
            query.start_us,
            query.bucket_size_us,
            query.start_us,
            query.end_us,
            *event_ids,
            query.max_buckets,
        )
        rows = self._read(statement, parameters)
        return tuple(
            AnalyticsSeriesPoint(
                bucket_start_us=query.start_us
                + _integer(row[0], "analytics bucket") * query.bucket_size_us,
                bucket_end_us=min(
                    query.end_us,
                    query.start_us
                    + (_integer(row[0], "analytics bucket") + 1) * query.bucket_size_us,
                ),
                flows=_integer(row[1], "analytics flows"),
                packets=_integer(row[2], "analytics packets"),
                bytes=_integer(row[3], "analytics bytes"),
                events=_integer(row[4], "analytics events"),
            )
            for row in rows
        )

    def _protocols(self, query: AnalyticsQuery) -> tuple[AnalyticsProtocolTotal, ...]:
        """Aggregate protocol traffic and byte share entirely in SQL."""
        session_sql, session_ids = self._session_condition("session_id", query.session_ids)
        rows = self._read(
            'WITH "aggregate" AS ('
            ' SELECT "protocol", COUNT(*) AS "flows", '
            ' SUM("packets_up" + "packets_down") AS "packets", '
            ' SUM("bytes_up" + "bytes_down") AS "bytes" FROM "FLOW" '
            ' WHERE "last_seen_us" >= ? AND "last_seen_us" < ?'
            f'{session_sql} GROUP BY "protocol"), "totals" AS ('
            ' SELECT COALESCE(SUM("bytes"), 0) AS "all_bytes" FROM "aggregate") '
            'SELECT "aggregate"."protocol", "aggregate"."flows", "aggregate"."packets", '
            '"aggregate"."bytes", CASE WHEN "totals"."all_bytes" = 0 THEN 0.0 ELSE '
            'CAST("aggregate"."bytes" AS REAL) / "totals"."all_bytes" END '
            'FROM "aggregate" CROSS JOIN "totals" ORDER BY "aggregate"."protocol" ASC LIMIT ?',
            (query.start_us, query.end_us, *session_ids, query.max_breakdown_rows),
        )
        return tuple(
            AnalyticsProtocolTotal(
                protocol=_enum(TransportProtocol, row[0], "analytics protocol"),
                flows=_integer(row[1], "analytics protocol flows"),
                packets=_integer(row[2], "analytics protocol packets"),
                bytes=_integer(row[3], "analytics protocol bytes"),
                share=float(str(row[4])),
            )
            for row in rows
        )

    def _protocol_series(self, query: AnalyticsQuery) -> tuple[AnalyticsProtocolSeriesPoint, ...]:
        """Aggregate protocol traffic trends in SQL without synthetic buckets."""
        session_sql, session_ids = self._session_condition("session_id", query.session_ids)
        rows = self._read(
            'SELECT (("last_seen_us" - ?) / ?) AS "bucket_index", "protocol", '
            'COUNT(*), SUM("packets_up" + "packets_down"), '
            'SUM("bytes_up" + "bytes_down") FROM "FLOW" '
            'WHERE "last_seen_us" >= ? AND "last_seen_us" < ?'
            f'{session_sql} GROUP BY "bucket_index", "protocol" '
            'ORDER BY "bucket_index" ASC, "protocol" ASC LIMIT ?',
            (
                query.start_us,
                query.bucket_size_us,
                query.start_us,
                query.end_us,
                *session_ids,
                query.max_breakdown_rows,
            ),
        )
        return tuple(
            AnalyticsProtocolSeriesPoint(
                bucket_start_us=query.start_us
                + _integer(row[0], "analytics protocol bucket") * query.bucket_size_us,
                bucket_end_us=min(
                    query.end_us,
                    query.start_us
                    + (_integer(row[0], "analytics protocol bucket") + 1) * query.bucket_size_us,
                ),
                protocol=_enum(TransportProtocol, row[1], "analytics protocol trend"),
                flows=_integer(row[2], "analytics protocol trend flows"),
                packets=_integer(row[3], "analytics protocol trend packets"),
                bytes=_integer(row[4], "analytics protocol trend bytes"),
            )
            for row in rows
        )

    def _severities(self, query: AnalyticsQuery) -> tuple[AnalyticsSeverityTotal, ...]:
        """Count persisted events by semantic severity order."""
        session_sql, session_ids = self._session_condition("session_id", query.session_ids)
        rows = self._read(
            'SELECT "severity", COUNT(*) FROM "SECURITY_EVENT" '
            'WHERE "detected_at_us" >= ? AND "detected_at_us" < ?'
            f'{session_sql} GROUP BY "severity" '
            "ORDER BY CASE \"severity\" WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
            "WHEN 'medium' THEN 1 ELSE 0 END DESC, \"severity\" ASC LIMIT ?",
            (query.start_us, query.end_us, *session_ids, query.max_breakdown_rows),
        )
        return tuple(
            AnalyticsSeverityTotal(
                severity=_enum(Severity, row[0], "analytics severity"),
                events=_integer(row[1], "analytics severity events"),
            )
            for row in rows
        )

    def _rules(self, query: AnalyticsQuery) -> tuple[AnalyticsRuleTotal, ...]:
        """Count persisted events by detection rule identifier."""
        session_sql, session_ids = self._session_condition("session_id", query.session_ids)
        rows = self._read(
            'SELECT "rule_id", COUNT(*) FROM "SECURITY_EVENT" '
            'WHERE "detected_at_us" >= ? AND "detected_at_us" < ?'
            f'{session_sql} GROUP BY "rule_id" ORDER BY "rule_id" ASC LIMIT ?',
            (query.start_us, query.end_us, *session_ids, query.max_breakdown_rows),
        )
        return tuple(
            AnalyticsRuleTotal(
                rule_id=str(row[0]), events=_integer(row[1], "analytics rule events")
            )
            for row in rows
        )

    def _incidents(self, query: AnalyticsQuery) -> tuple[AnalyticsIncidentTotal, ...]:
        """Count incidents by maximum severity using existing incident timestamps."""
        session_sql, session_ids = self._session_condition("session_id", query.session_ids)
        rows = self._read(
            'SELECT "max_severity", COUNT(*) FROM "SECURITY_INCIDENT" '
            'WHERE "opened_at_us" >= ? AND "opened_at_us" < ?'
            f'{session_sql} GROUP BY "max_severity" '
            "ORDER BY CASE \"max_severity\" WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
            "WHEN 'medium' THEN 1 ELSE 0 END DESC, \"max_severity\" ASC LIMIT ?",
            (query.start_us, query.end_us, *session_ids, query.max_breakdown_rows),
        )
        return tuple(
            AnalyticsIncidentTotal(
                severity=_enum(Severity, row[0], "analytics incident severity"),
                incidents=_integer(row[1], "analytics incidents"),
            )
            for row in rows
        )

    def _sessions(self, query: AnalyticsQuery) -> tuple[AnalyticsSessionComparison, ...]:
        """Compare only explicitly selected sessions with factual persisted rows."""
        if not query.session_ids:
            return ()
        placeholders = ", ".join("(?)" for _ in query.session_ids)
        rows = self._read(
            'WITH "selected"("session_id") AS (VALUES '
            f'{placeholders}), "flows" AS ('
            ' SELECT "session_id", COUNT(*) AS "flows", '
            ' SUM("packets_up" + "packets_down") AS "packets", '
            ' SUM("bytes_up" + "bytes_down") AS "bytes" FROM "FLOW" '
            ' WHERE "last_seen_us" >= ? AND "last_seen_us" < ? GROUP BY "session_id"), '
            '"events" AS ('
            ' SELECT "session_id", COUNT(*) AS "events" FROM "SECURITY_EVENT" '
            ' WHERE "detected_at_us" >= ? AND "detected_at_us" < ? GROUP BY "session_id"), '
            '"incidents" AS ('
            ' SELECT "session_id", COUNT(*) AS "incidents" FROM "SECURITY_INCIDENT" '
            ' WHERE "opened_at_us" >= ? AND "opened_at_us" < ? GROUP BY "session_id") '
            'SELECT "selected"."session_id", "flows"."flows", "flows"."packets", '
            '"flows"."bytes", COALESCE("events"."events", 0), '
            'COALESCE("incidents"."incidents", 0) FROM "selected" '
            'JOIN "flows" USING ("session_id") LEFT JOIN "events" USING ("session_id") '
            'LEFT JOIN "incidents" USING ("session_id") ORDER BY "selected"."session_id" ASC',
            (
                *query.session_ids,
                query.start_us,
                query.end_us,
                query.start_us,
                query.end_us,
                query.start_us,
                query.end_us,
            ),
        )
        return tuple(
            AnalyticsSessionComparison(
                session_id=str(row[0]),
                flows=_integer(row[1], "analytics session flows"),
                packets=_integer(row[2], "analytics session packets"),
                bytes=_integer(row[3], "analytics session bytes"),
                events=_integer(row[4], "analytics session events"),
                incidents=_integer(row[5], "analytics session incidents"),
            )
            for row in rows
        )

    def _session_protocols(
        self, query: AnalyticsQuery
    ) -> tuple[AnalyticsSessionProtocolTotal, ...]:
        """Aggregate protocol distribution separately for selected sessions."""
        if not query.session_ids:
            return ()
        placeholders = ", ".join("?" for _ in query.session_ids)
        rows = self._read(
            'SELECT "session_id", "protocol", COUNT(*), '
            'SUM("packets_up" + "packets_down"), SUM("bytes_up" + "bytes_down") '
            'FROM "FLOW" WHERE "last_seen_us" >= ? AND "last_seen_us" < ? '
            f'AND "session_id" IN ({placeholders}) GROUP BY "session_id", "protocol" '
            'ORDER BY "session_id" ASC, "protocol" ASC LIMIT ?',
            (
                query.start_us,
                query.end_us,
                *query.session_ids,
                query.max_breakdown_rows,
            ),
        )
        return tuple(
            AnalyticsSessionProtocolTotal(
                session_id=str(row[0]),
                protocol=_enum(TransportProtocol, row[1], "analytics session protocol"),
                flows=_integer(row[2], "analytics session protocol flows"),
                packets=_integer(row[3], "analytics session protocol packets"),
                bytes=_integer(row[4], "analytics session protocol bytes"),
            )
            for row in rows
        )


class SqliteSecurityEventQueryAdapter(_ReadOnlySqliteAdapter, SecurityEventRepositoryPort):
    """Read-only implementation of the existing event query surface."""

    def add_event(self, event: object) -> str:
        """Reject event writes from a query scope."""
        _read_only_write("add_event")

    def add_event_with_incident(self, event: object, incident_id: str) -> str:
        """Reject composite event writes from a query scope."""
        _read_only_write("add_event_with_incident")

    def update_repeat(self, command: RepeatUpdateCommand) -> RepeatApplyOutcome:
        """Reject repeat writes from a query scope."""
        _read_only_write("update_repeat")

    def acknowledge(self, event_id: str, comment: str) -> None:
        """Reject moderation writes from a query scope."""
        _read_only_write("acknowledge")

    def close(self, event_id: str) -> None:
        """Reject moderation writes from a query scope."""
        _read_only_write("close")

    def events(self, query: EventQuery) -> tuple[EventRecord, ...]:
        """Return events ordered by detection time and stable identifier."""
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
        for field, value in (
            ("rule_id", query.rule_id),
            ("incident_id", query.incident_id),
            ("id", query.event_id),
        ):
            if value is not None:
                conditions.append(f'"{field}" = ?')
                parameters.append(value)
        if query.start_us is not None:
            conditions.append('"detected_at_us" >= ?')
            parameters.append(query.start_us)
        if query.end_us is not None:
            conditions.append('"detected_at_us" < ?')
            parameters.append(query.end_us)
        statement = f'SELECT {_EVENT_COLUMNS} FROM "SECURITY_EVENT"'
        if conditions:
            statement += f" WHERE {' AND '.join(conditions)}"
        order_by = {
            EventSort.DETECTED_DESC: '"detected_at_us" DESC, "id" ASC',
            EventSort.DETECTED_ASC: '"detected_at_us" ASC, "id" ASC',
            EventSort.SEVERITY_DESC: (
                "CASE \"severity\" WHEN 'critical' THEN 3 WHEN 'high' THEN 2 "
                "WHEN 'medium' THEN 1 ELSE 0 END DESC, \"id\" ASC"
            ),
            EventSort.ID_ASC: '"id" ASC',
        }[query.sort_by]
        statement += f" ORDER BY {order_by}"
        statement = _paginate(statement, parameters, limit=query.limit, offset=query.offset)
        return tuple(self._to_record(row) for row in self._read(statement, tuple(parameters)))

    @staticmethod
    def _to_record(row: tuple[object, ...]) -> EventRecord:
        """Convert one event row and its JSON evidence to an immutable DTO."""
        try:
            return EventRecord(
                id=str(row[0]),
                session_id=str(row[1]),
                rule_id=str(row[2]),
                incident_id=None if row[3] is None else str(row[3]),
                severity=_enum(Severity, row[4], "event severity"),
                title=str(row[5]),
                evidence=_parse_evidence(str(row[0]), row[6]),
                detected_at_us=_integer(row[7], "detected_at_us"),
                repeat_count=_integer(row[8], "repeat_count"),
                suppressed_until_us=(
                    None if row[9] is None else _integer(row[9], "suppressed_until_us")
                ),
                status=_enum(EventStatus, row[10], "event status"),
                ack_comment="" if row[11] is None else str(row[11]),
            )
        except ValueError as exc:
            raise PersistenceError("В базе повреждённая запись события") from exc


class SqliteDetectionRuleQueryAdapter(_ReadOnlySqliteAdapter, DetectionRuleRepositoryPort):
    """Read-only implementation of the existing detection-rule query surface."""

    def load_all(self) -> tuple[RuleConfig, ...]:
        """Return persisted rule configurations in stable identifier order."""
        rows = self._read(
            f'SELECT {_RULE_COLUMNS} FROM "DETECTION_RULE" ORDER BY "rule_id" ASC', ()
        )
        return tuple(self._to_config(row) for row in rows)

    def save(self, config: RuleConfig) -> None:
        """Reject rule writes from a query scope."""
        _read_only_write("save")

    @staticmethod
    def _to_config(row: tuple[object, ...]) -> RuleConfig:
        """Convert one detection-rule row to a domain configuration."""
        rule_id = str(row[0])
        try:
            parsed: object = json.loads(str(row[5]))
        except json.JSONDecodeError as exc:
            raise PersistenceError(f"В базе повреждённые параметры правила {rule_id}") from exc
        if not isinstance(parsed, dict):
            raise PersistenceError(f"Параметры правила {rule_id} не являются объектом")
        params: dict[str, int | str] = {}
        for key, value in parsed.items():
            if (
                not isinstance(key, str)
                or isinstance(value, bool)
                or not isinstance(value, (int, str))
            ):
                raise PersistenceError(f"В базе неподдерживаемый параметр правила {rule_id}")
            params[key] = value
        try:
            return RuleConfig(
                rule_id=rule_id,
                enabled=bool(_integer(row[1], "enabled")),
                window_ms=_integer(row[2], "window_ms"),
                threshold=_integer(row[3], "threshold"),
                cooldown_ms=_integer(row[4], "cooldown_ms"),
                params=params,
            )
        except ValueError as exc:
            raise PersistenceError(f"В базе повреждённая конфигурация правила {rule_id}") from exc


class SqliteDashboardQueryAdapter(_ReadOnlySqliteAdapter, DashboardQueryPort):
    """SQL aggregate adapter for immutable dashboard snapshots."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        events: SqliteSecurityEventQueryAdapter,
    ) -> None:
        """Retain the shared read-only connection and event adapter."""
        super().__init__(connection)
        self._events = events

    def snapshot(self, query: DashboardQuery) -> DashboardSnapshot:
        """Build one dashboard snapshot without loading full tables."""
        session_filter = query.session_id
        sessions_total = self._count("CAPTURE_SESSION", session_filter)
        sessions_active = self._count(
            "CAPTURE_SESSION",
            session_filter,
            extra=('"state" IN (?, ?)', (SessionState.OPEN.value, SessionState.CLOSING.value)),
        )
        flows_total = self._count("FLOW", session_filter)
        events_total = self._count("SECURITY_EVENT", session_filter)
        incidents_total = self._count("SECURITY_INCIDENT", session_filter)
        protocol_totals = self._protocol_totals(session_filter)
        recent_events = (
            ()
            if query.recent_events_limit == 0
            else self._events.events(
                EventQuery(session_id=session_filter, limit=query.recent_events_limit)
            )
        )
        return DashboardSnapshot(
            sessions_total=sessions_total,
            sessions_active=sessions_active,
            flows_total=flows_total,
            events_total=events_total,
            incidents_total=incidents_total,
            protocol_totals=protocol_totals,
            recent_events=recent_events,
            pipeline=None,
        )

    def _count(
        self,
        table: str,
        session_id: str | None,
        *,
        extra: tuple[str, tuple[object, ...]] | None = None,
    ) -> int:
        """Execute a bounded COUNT aggregate for one schema table."""
        conditions: list[str] = []
        parameters: list[object] = []
        if session_id is not None:
            filter_column = "id" if table == "CAPTURE_SESSION" else "session_id"
            conditions.append(f'"{filter_column}" = ?')
            parameters.append(session_id)
        if extra is not None:
            conditions.append(extra[0])
            parameters.extend(extra[1])
        statement = f'SELECT COUNT(*) FROM "{table}"'
        if conditions:
            statement += f" WHERE {' AND '.join(conditions)}"
        rows = self._read(statement, tuple(parameters))
        return _integer(rows[0][0], f"COUNT({table})")

    def _protocol_totals(self, session_id: str | None) -> tuple[ProtocolTotal, ...]:
        """Execute the dashboard protocol aggregate in Infrastructure."""
        statement = (
            'SELECT "protocol", SUM("packets_up" + "packets_down"), '
            'SUM("bytes_up" + "bytes_down") FROM "FLOW"'
        )
        parameters: tuple[object, ...] = ()
        if session_id is not None:
            statement += ' WHERE "session_id" = ?'
            parameters = (session_id,)
        statement += ' GROUP BY "protocol" ORDER BY "protocol" ASC'
        rows = self._read(statement, parameters)
        return tuple(
            ProtocolTotal(
                protocol=_enum(TransportProtocol, row[0], "protocol"),
                packets=_integer(row[1], "protocol packets"),
                bytes=_integer(row[2], "protocol bytes"),
            )
            for row in rows
        )


@dataclass(frozen=True, slots=True)
class SqliteQueryRepositoryScope(QueryRepositoryScopePort):
    """Read-only adapter bundle owned by one factory context."""

    sessions: SqliteCaptureSessionQueryAdapter
    flows: SqliteFlowQueryAdapter
    events: SqliteSecurityEventQueryAdapter
    incidents: SqliteSecurityIncidentQueryAdapter
    dashboard: SqliteDashboardQueryAdapter
    rules: SqliteDetectionRuleQueryAdapter

    @property
    def flow_details(self) -> SqliteFlowQueryAdapter:
        """Expose the additive detail surface over the existing flow adapter."""
        return self.flows

    @property
    def protocol_aggregates(self) -> SqliteFlowQueryAdapter:
        """Expose additive aggregates over the existing flow adapter."""
        return self.flows

    @property
    def protocol_series(self) -> SqliteProtocolSeriesQueryAdapter:
        """Build the additive series adapter over the same read-only connection."""
        return SqliteProtocolSeriesQueryAdapter(self.flows._connection)

    @property
    def analytics(self) -> SqliteAnalyticsQueryAdapter:
        """Build the additive analytics adapter over the same read-only connection."""
        return SqliteAnalyticsQueryAdapter(self.flows._connection)

    @classmethod
    def from_connection(cls, connection: sqlite3.Connection) -> SqliteQueryRepositoryScope:
        """Build all query adapters over one already-opened read-only connection."""
        events = SqliteSecurityEventQueryAdapter(connection)
        flows = SqliteFlowQueryAdapter(connection)
        return cls(
            sessions=SqliteCaptureSessionQueryAdapter(connection),
            flows=flows,
            events=events,
            incidents=SqliteSecurityIncidentQueryAdapter(connection),
            dashboard=SqliteDashboardQueryAdapter(connection, events),
            rules=SqliteDetectionRuleQueryAdapter(connection),
        )
