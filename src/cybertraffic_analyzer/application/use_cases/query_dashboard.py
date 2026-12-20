"""Application query use case for the immutable dashboard snapshot."""

from cybertraffic_analyzer.application.dto.network_dto import DashboardQuery, DashboardSnapshot
from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort


class QueryDashboardUseCase:
    """Load SQL aggregate dashboard data through a read-only scope."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: DashboardQuery) -> DashboardSnapshot:
        """Return one immutable dashboard snapshot."""
        with self._repositories.query_repositories() as scope:
            return scope.dashboard.snapshot(query)
