"""M13 Step 6 bounded SQL aggregate benchmark on several fixture volumes."""

from __future__ import annotations

import sqlite3
import time
import tracemalloc

from cybertraffic_analyzer.application.dto.network_dto import AnalyticsQuery, DashboardQuery
from cybertraffic_analyzer.infrastructure.persistence.query_repositories import (
    SqliteAnalyticsQueryAdapter,
    SqliteDashboardQueryAdapter,
    SqliteSecurityEventQueryAdapter,
)

BASE_US = 1_700_000_000_000_000


def _percentile(values: list[float], percentile: float) -> float:
    """Return a nearest-rank percentile in milliseconds."""
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(len(ordered) * percentile + 0.999999) - 1)
    return ordered[index]


def _fixture(volume: int) -> sqlite3.Connection:
    """Create only the schema-v2 aggregate sources needed by the adapter."""
    connection = sqlite3.connect(":memory:")
    connection.executescript(
        """
        CREATE TABLE FLOW (
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, protocol TEXT NOT NULL,
            last_seen_us INTEGER NOT NULL, packets_up INTEGER NOT NULL,
            packets_down INTEGER NOT NULL, bytes_up INTEGER NOT NULL,
            bytes_down INTEGER NOT NULL
        );
        CREATE TABLE SECURITY_EVENT (
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, rule_id TEXT NOT NULL,
            severity TEXT NOT NULL, detected_at_us INTEGER NOT NULL
        );
        CREATE TABLE SECURITY_INCIDENT (
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, opened_at_us INTEGER NOT NULL,
            max_severity TEXT NOT NULL
        );
        """
    )
    flow_rows = [
        (
            f"flow-{index:06d}",
            f"session-{index % 8}",
            "tcp" if index % 3 else "udp",
            BASE_US + index,
            2,
            3,
            20,
            30,
        )
        for index in range(volume)
    ]
    event_rows = [
        (
            f"event-{index:06d}",
            f"session-{index % 8}",
            f"rule-{index % 5}",
            ("critical", "high", "medium", "low")[index % 4],
            BASE_US + index,
        )
        for index in range(0, volume, 10)
    ]
    incident_rows = [
        (
            f"incident-{index:06d}",
            f"session-{index % 8}",
            BASE_US + index,
            ("critical", "high", "medium", "low")[index % 4],
        )
        for index in range(0, volume, 100)
    ]
    connection.executemany("INSERT INTO FLOW VALUES (?, ?, ?, ?, ?, ?, ?, ?)", flow_rows)
    connection.executemany("INSERT INTO SECURITY_EVENT VALUES (?, ?, ?, ?, ?)", event_rows)
    connection.executemany("INSERT INTO SECURITY_INCIDENT VALUES (?, ?, ?, ?)", incident_rows)
    connection.executescript(
        """
        CREATE INDEX idx_bench_flow_time ON FLOW(last_seen_us);
        CREATE INDEX idx_bench_event_time ON SECURITY_EVENT(detected_at_us);
        CREATE INDEX idx_bench_incident_time ON SECURITY_INCIDENT(opened_at_us);
        """
    )
    connection.commit()
    return connection


def _dashboard_fixture(volume: int) -> sqlite3.Connection:
    """Create bounded dashboard source tables for the Overview target."""
    connection = _fixture(volume)
    connection.executescript(
        """
        CREATE TABLE CAPTURE_SESSION (id TEXT PRIMARY KEY, state TEXT NOT NULL);
        ALTER TABLE SECURITY_EVENT ADD COLUMN incident_id TEXT;
        ALTER TABLE SECURITY_EVENT ADD COLUMN title TEXT NOT NULL DEFAULT 'test';
        ALTER TABLE SECURITY_EVENT ADD COLUMN evidence_json TEXT NOT NULL
            DEFAULT '[{"label":"bench","value":"fixture"}]';
        ALTER TABLE SECURITY_EVENT ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE SECURITY_EVENT ADD COLUMN suppressed_until_us INTEGER;
        ALTER TABLE SECURITY_EVENT ADD COLUMN suppression_key TEXT NOT NULL DEFAULT 'test';
        ALTER TABLE SECURITY_EVENT ADD COLUMN status TEXT NOT NULL DEFAULT 'new';
        ALTER TABLE SECURITY_EVENT ADD COLUMN ack_comment TEXT;
        """
    )
    connection.executemany(
        "INSERT INTO CAPTURE_SESSION VALUES (?, ?)",
        [(f"session-{index % 8}", "open") for index in range(8)],
    )
    connection.commit()
    return connection


def test_m13_analytics_aggregate_benchmark() -> None:
    """Measure p50/p95/p99, peak memory, bucket count and range expansion."""
    measurements: list[tuple[int, str, float, float, float, int, int]] = []
    tracemalloc.start()
    try:
        for volume in (1_000, 5_000, 10_000):
            connection = _fixture(volume)
            try:
                adapter = SqliteAnalyticsQueryAdapter(connection)
                tracemalloc.reset_peak()
                for label, end_offset in (
                    ("narrow", max(100, volume // 2)),
                    ("wide", volume * 2),
                ):
                    query = AnalyticsQuery(
                        session_ids=(),
                        start_us=BASE_US,
                        end_us=BASE_US + end_offset,
                        bucket_size_us=100,
                        max_buckets=10_000,
                    )
                    first = adapter.analytics(query)
                    timings: list[float] = []
                    for _repeat in range(12):
                        started = time.perf_counter_ns()
                        current = adapter.analytics(query)
                        timings.append((time.perf_counter_ns() - started) / 1_000_000)
                        assert current == first
                    peak_bytes = tracemalloc.get_traced_memory()[1]
                    measurements.append(
                        (
                            volume,
                            label,
                            _percentile(timings, 0.50),
                            _percentile(timings, 0.95),
                            _percentile(timings, 0.99),
                            peak_bytes,
                            len(first.series),
                        )
                    )
            finally:
                connection.close()
    finally:
        tracemalloc.stop()

    assert max(item[3] for item in measurements) < 500.0
    assert max(item[5] for item in measurements) < 500.0 * 1024 * 1024
    print(
        "M13 analytics benchmark rows(volume, range, p50_ms, p95_ms, p99_ms, peak_bytes, buckets):",
        measurements,
    )


def test_m13_overview_dashboard_benchmark() -> None:
    """Measure Overview dashboard p50/p95/p99 on the same fixture volumes."""
    measurements: list[tuple[int, float, float, float, int]] = []
    tracemalloc.start()
    try:
        for volume in (1_000, 5_000, 10_000):
            connection = _dashboard_fixture(volume)
            try:
                adapter = SqliteDashboardQueryAdapter(
                    connection,
                    SqliteSecurityEventQueryAdapter(connection),
                )
                query = DashboardQuery(recent_events_limit=10)
                first = adapter.snapshot(query)
                tracemalloc.reset_peak()
                timings: list[float] = []
                for _repeat in range(12):
                    started = time.perf_counter_ns()
                    current = adapter.snapshot(query)
                    timings.append((time.perf_counter_ns() - started) / 1_000_000)
                    assert current == first
                measurements.append(
                    (
                        volume,
                        _percentile(timings, 0.50),
                        _percentile(timings, 0.95),
                        _percentile(timings, 0.99),
                        tracemalloc.get_traced_memory()[1],
                    )
                )
            finally:
                connection.close()
    finally:
        tracemalloc.stop()

    assert max(item[2] for item in measurements) < 200.0
    print(
        "M13 overview benchmark rows(volume, p50_ms, p95_ms, p99_ms, peak_bytes):",
        measurements,
    )
