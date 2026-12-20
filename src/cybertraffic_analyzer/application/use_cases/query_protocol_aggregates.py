"""Application query use case for SQL-computed protocol distribution."""

from typing import cast

from cybertraffic_analyzer.application.dto.network_dto import ProtocolAggregate
from cybertraffic_analyzer.application.ports import (
    M13QueryRepositoryScopePort,
    QueryRepositoryFactoryPort,
)


class QueryProtocolAggregatesUseCase:
    """Load protocol flow/packet/byte aggregates without Python re-aggregation."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, session_id: str) -> tuple[ProtocolAggregate, ...]:
        """Return SQL-computed protocol distribution for one session."""
        with self._repositories.query_repositories() as scope:
            extended = cast(M13QueryRepositoryScopePort, scope)
            return extended.protocol_aggregates.protocol_aggregates(session_id)
