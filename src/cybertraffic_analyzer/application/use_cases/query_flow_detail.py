"""Application query use case for one persisted flow projection."""

from typing import cast

from cybertraffic_analyzer.application.dto.network_dto import FlowDetailQuery, FlowRecord
from cybertraffic_analyzer.application.ports import (
    M13QueryRepositoryScopePort,
    QueryRepositoryFactoryPort,
)


class QueryFlowDetailUseCase:
    """Load one session-scoped flow detail through a read-only query scope."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: FlowDetailQuery) -> FlowRecord | None:
        """Return the immutable projection or ``None`` when absent."""
        with self._repositories.query_repositories() as scope:
            extended = cast(M13QueryRepositoryScopePort, scope)
            return extended.flow_details.flow_detail(query)
