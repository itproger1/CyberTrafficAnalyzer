"""Application query use case for security-incident projections."""

from cybertraffic_analyzer.application.dto.network_dto import IncidentQuery, IncidentRecord
from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort


class QuerySecurityIncidentsUseCase:
    """Load security incidents through the dedicated read-only port."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: IncidentQuery) -> tuple[IncidentRecord, ...]:
        """Return incidents for the immutable query."""
        with self._repositories.query_repositories() as scope:
            return scope.incidents.incidents(query)
