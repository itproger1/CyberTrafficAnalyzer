"""SQLite persistence for atomic security-incident snapshots."""

from __future__ import annotations

import sqlite3

from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.security.entities.detection import SecurityIncident


class SqliteSecurityIncidentRepository:
    """Store incident snapshots on the writer-owned SQLite connection."""

    def __init__(self, writer: sqlite3.Connection) -> None:
        """Retain the connection whose owner controls transaction boundaries."""
        self._writer = writer

    def upsert(self, incident: SecurityIncident) -> None:
        """Insert or replace one incident snapshot by its stable identifier."""
        try:
            self._writer.execute(
                'INSERT INTO "SECURITY_INCIDENT" '
                '("id", "session_id", "summary", "opened_at_us", "updated_at_us", '
                '"event_count", "max_severity") VALUES (?, ?, ?, ?, ?, ?, ?) '
                'ON CONFLICT("id") DO UPDATE SET '
                '"session_id" = excluded."session_id", '
                '"summary" = excluded."summary", '
                '"opened_at_us" = excluded."opened_at_us", '
                '"updated_at_us" = excluded."updated_at_us", '
                '"event_count" = excluded."event_count", '
                '"max_severity" = excluded."max_severity"',
                (
                    incident.id,
                    incident.session_id,
                    incident.summary,
                    incident.opened_at_us,
                    incident.updated_at_us,
                    incident.event_count,
                    incident.max_severity.value,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось сохранить инцидент безопасности {incident.id}"
            raise PersistenceError(msg) from exc
