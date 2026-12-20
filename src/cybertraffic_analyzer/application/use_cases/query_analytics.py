"""Application query use case for bounded analytics aggregates."""

from typing import cast

from cybertraffic_analyzer.application.dto.network_dto import AnalyticsQuery, AnalyticsSnapshot
from cybertraffic_analyzer.application.ports import (
    M13QueryRepositoryScopePort,
    QueryRepositoryFactoryPort,
)


class QueryAnalyticsUseCase:
    """Load one SQL-backed analytics snapshot through a read-only scope."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: AnalyticsQuery) -> AnalyticsSnapshot:
        """Return bounded aggregate rows without transferring raw tables."""
        with self._repositories.query_repositories() as scope:
            extended = cast(M13QueryRepositoryScopePort, scope)
            return extended.analytics.analytics(query)
