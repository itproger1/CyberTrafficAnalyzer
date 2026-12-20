"""Application query use case for persisted network flows."""

from cybertraffic_analyzer.application.dto.network_dto import FlowQuery, FlowRecord
from cybertraffic_analyzer.application.ports import QueryRepositoryFactoryPort


class QueryFlowsUseCase:
    """Load flow projections through the existing flow query contract."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        """Return flows for the immutable query."""
        with self._repositories.query_repositories() as scope:
            return scope.flows.flows(query)
