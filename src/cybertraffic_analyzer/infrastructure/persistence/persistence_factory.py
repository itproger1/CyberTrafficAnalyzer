"""Scoped persistence contexts for startup and the SQLite writer thread."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from cybertraffic_analyzer.application.ports import (
    DetectionRuleRepositoryPort,
    FlowRepositoryPort,
    QueryRepositoryScopePort,
    SecurityEventRepositoryPort,
    SecurityIncidentRepositoryPort,
    SessionRepositoryPort,
    WriterRepositoriesPort,
)
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.event_repository import (
    SqliteSecurityEventRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.flow_repository import SqliteFlowRepository
from cybertraffic_analyzer.infrastructure.persistence.incident_repository import (
    SqliteSecurityIncidentRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.query_repositories import (
    SqliteQueryRepositoryScope,
)
from cybertraffic_analyzer.infrastructure.persistence.rule_repository import (
    SqliteDetectionRuleRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.session_repository import (
    SqliteSessionRepository,
)


@dataclass(frozen=True, slots=True)
class _WriterRepositories(WriterRepositoriesPort):
    connection: sqlite3.Connection
    database: Database
    sessions: SessionRepositoryPort
    flows: FlowRepositoryPort
    events: SecurityEventRepositoryPort
    incidents: SecurityIncidentRepositoryPort
    rules: DetectionRuleRepositoryPort

    def commit(self) -> None:
        self.connection.commit()

    def rollback(self) -> None:
        self.connection.rollback()

    def checkpoint(self) -> bool:
        return self.database.wal_checkpoint_on(self.connection)

    def prune_retention(self, retention_days: int, retention_sessions: int, now_us: int) -> int:
        return self.database.prune_retention(
            self.connection,
            retention_days=retention_days,
            retention_sessions=retention_sessions,
            now_us=now_us,
        )

    def within_size_limit(self) -> bool:
        return self.database.size_bytes() <= self.database.limit_bytes


class SqlitePersistenceFactory:
    """Opens and closes each connection in the thread that owns its context."""

    def __init__(self, database: Database) -> None:
        """Retain the already opened Database lifecycle owner."""
        self._database = database

    @contextmanager
    def startup_repository(self) -> Iterator[SessionRepositoryPort]:
        """Yield a short-lived startup repository and close its connection."""
        connection = self._database.open_writer()
        try:
            yield SqliteSessionRepository(connection, self._database)
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def writer_repositories(self) -> Iterator[WriterRepositoriesPort]:
        """Yield all writer repositories on a connection opened in this thread."""
        connection = self._database.open_writer()
        try:
            yield _WriterRepositories(
                connection=connection,
                database=self._database,
                sessions=SqliteSessionRepository(connection, self._database),
                flows=SqliteFlowRepository(connection, self._database),
                events=SqliteSecurityEventRepository(connection, self._database),
                incidents=SqliteSecurityIncidentRepository(connection),
                rules=SqliteDetectionRuleRepository(connection, self._database),
            )
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def query_repositories(self) -> Iterator[QueryRepositoryScopePort]:
        """Yield one read-only query scope and close its connection afterwards."""
        connection = self._database.open_read_only()
        try:
            yield SqliteQueryRepositoryScope.from_connection(connection)
        finally:
            connection.close()
