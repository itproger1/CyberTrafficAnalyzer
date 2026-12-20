"""Application query use case for security-event projections."""

from cybertraffic_analyzer.application.dto.network_dto import EventQuery, EventRecord
from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort


class QuerySecurityEventsUseCase:
    """Load security events through the existing event query contract."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: EventQuery) -> tuple[EventRecord, ...]:
        """Return events for the immutable query."""
        with self._repositories.query_repositories() as scope:
            return scope.events.events(query)
