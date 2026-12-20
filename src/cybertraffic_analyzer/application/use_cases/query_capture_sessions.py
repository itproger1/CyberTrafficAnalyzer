"""Application query use case for capture-session projections."""

from cybertraffic_analyzer.application.dto.network_dto import SessionQuery, SessionRecord
from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort


class QueryCaptureSessionsUseCase:
    """Load capture sessions through one bounded read-only query scope."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: SessionQuery) -> tuple[SessionRecord, ...]:
        """Return sessions; empty storage returns an empty tuple."""
        with self._repositories.query_repositories() as scope:
            return scope.sessions.sessions(query)
