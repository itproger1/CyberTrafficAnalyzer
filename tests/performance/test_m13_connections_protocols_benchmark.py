"""Deterministic M13 Step 4 LIMIT/OFFSET benchmark on a real SQLite fixture."""

from __future__ import annotations

import sqlite3
import time
import tracemalloc

from cybertraffic_analyzer.application.dto.network_dto import FlowQuery
from cybertraffic_analyzer.infrastructure.persistence.query_repositories import (
    SqliteFlowQueryAdapter,
)


def _percentile(values: list[float], percentile: float) -> float:
    """Return a nearest-rank percentile in milliseconds."""
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(len(ordered) * percentile + 0.999999) - 1)
    return ordered[index]


def test_m13_connections_offset_benchmark() -> None:
    """Measure p50/p95/p99, peak traced memory and offset degradation."""
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE FLOW (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            src_addr TEXT NOT NULL,
            dst_addr TEXT NOT NULL,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT NOT NULL,
            first_seen_us INTEGER NOT NULL,
            last_seen_us INTEGER NOT NULL,
            packets_up INTEGER NOT NULL,
            packets_down INTEGER NOT NULL,
            bytes_up INTEGER NOT NULL,
            bytes_down INTEGER NOT NULL,
            state TEXT NOT NULL
        )
        """
    )
    rows = [
        (
            f"flow-{volume}-{index:06d}",
            f"bench-{volume}",
            f"10.{index // 65_536}.{(index // 256) % 256}.{index % 256}",
            f"192.0.{(index // 256) % 256}.{index % 256}",
            1000 + index % 50000,
            80 if index % 2 else 443,
            "tcp" if index % 3 else "udp",
            1_700_000_000_000_000 + index,
            1_700_000_000_000_000 + index,
            1 + index % 10,
            index % 5,
            100 + index % 1000,
            index % 500,
            "open" if index % 4 else "closed",
        )
        for volume in (1_000, 5_000, 10_000)
        for index in range(volume)
    ]
    connection.executemany(
        "INSERT INTO FLOW VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows
    )
    connection.execute(
        "CREATE INDEX idx_bench_session_time ON FLOW (session_id, last_seen_us DESC)"
    )
    connection.commit()
    adapter = SqliteFlowQueryAdapter(connection)
    measurements: list[tuple[int, int, float, float, float, int]] = []
    tracemalloc.start()
    try:
        for volume in (1_000, 5_000, 10_000):
            for offset in (0, 100, min(1_000, volume - 50)):
                query = FlowQuery(f"bench-{volume}", limit=50, offset=offset)
                timings: list[float] = []
                first_page = tuple(row.id for row in adapter.flows(query))
                for _repeat in range(15):
                    started = time.perf_counter_ns()
                    current_page = tuple(row.id for row in adapter.flows(query))
                    timings.append((time.perf_counter_ns() - started) / 1_000_000)
                    assert current_page == first_page
                peak_bytes = tracemalloc.get_traced_memory()[1]
                measurements.append(
                    (
                        volume,
                        offset,
                        _percentile(timings, 0.50),
                        _percentile(timings, 0.95),
                        _percentile(timings, 0.99),
                        peak_bytes,
                    )
                )
    finally:
        tracemalloc.stop()
        connection.close()
    assert max(item[3] for item in measurements) < 200.0
    print(
        "M13 benchmark rows(volume, offset, p50_ms, p95_ms, p99_ms, peak_bytes):",
        measurements,
    )
