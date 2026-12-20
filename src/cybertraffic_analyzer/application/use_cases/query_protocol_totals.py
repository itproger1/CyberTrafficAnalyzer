"""Application query use case for protocol aggregates."""

from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort
from cybertraffic_analyzer.domain.traffic.entities.flow import ProtocolTotal


class QueryProtocolTotalsUseCase:
    """Load SQL-computed protocol totals without re-aggregating in Application."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, session_id: str) -> tuple[ProtocolTotal, ...]:
        """Return protocol totals for one capture session."""
        with self._repositories.query_repositories() as scope:
            return scope.flows.protocol_totals(session_id)
