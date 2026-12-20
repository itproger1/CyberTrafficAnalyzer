"""Application query use case for bounded protocol time-series buckets."""

from typing import cast

from cybertraffic_analyzer.application.dto.network_dto import (
    ProtocolSeriesPoint,
    ProtocolSeriesQuery,
)
from cybertraffic_analyzer.application.ports import (
    M13QueryRepositoryScopePort,
    QueryRepositoryFactoryPort,
)


class QueryProtocolSeriesUseCase:
    """Load SQL buckets and explicitly materialise bounded empty buckets."""

    def __init__(self, repositories: QueryRepositoryFactoryPort) -> None:
        """Store the application query-repository factory."""
        self._repositories = repositories

    def execute(self, query: ProtocolSeriesQuery) -> tuple[ProtocolSeriesPoint, ...]:
        """Return every requested bucket in ascending deterministic order."""
        with self._repositories.query_repositories() as scope:
            extended = cast(M13QueryRepositoryScopePort, scope)
            non_empty = extended.protocol_series.protocol_series(query)
        by_start = {point.bucket_start_us: point for point in non_empty}
        bucket_count = (
            query.end_us - query.start_us + query.bucket_size_us - 1
        ) // query.bucket_size_us
        return tuple(
            by_start.get(
                start,
                ProtocolSeriesPoint(
                    bucket_start_us=start,
                    bucket_end_us=min(query.end_us, start + query.bucket_size_us),
                    protocol=query.protocol,
                    flows=0,
                    packets=0,
                    bytes=0,
                ),
            )
            for start in (
                query.start_us + index * query.bucket_size_us for index in range(bucket_count)
            )
        )
