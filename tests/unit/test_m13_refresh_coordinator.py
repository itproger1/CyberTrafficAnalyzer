"""Targeted tests for the bounded M13 query executor and refresh coordinator."""

from __future__ import annotations

import threading
import time

import pytest

from cybertraffic_analyzer.presentation.components.page_state import PageStatus
from cybertraffic_analyzer.presentation.components.query_executor import (
    PENDING_CAPACITY,
    WORKER_COUNT,
    QueryExecutor,
    QueryShutdownStatus,
    QuerySubmissionStatus,
)
from cybertraffic_analyzer.presentation.components.refresh_coordinator import (
    RefreshCoordinator,
)


def _wait_until(predicate, timeout_s: float = 1.0) -> None:
    """Wait on a deterministic synchronization predicate."""
    deadline = time.monotonic() + timeout_s
    while not predicate():
        if time.monotonic() >= deadline:
            pytest.fail("Состояние не достигнуто за bounded timeout")
        time.sleep(0.005)


def _blocking_operation(started: threading.Event, release: threading.Event, value: object):
    """Build one operation controlled by events rather than arbitrary timing."""

    def operation():
        started.set()
        release.wait(2.0)
        return value

    return operation


def test_executor_has_two_workers_and_capacity_eight() -> None:
    executor = QueryExecutor()
    started = (threading.Event(), threading.Event())
    releases = (threading.Event(), threading.Event())
    try:
        for index in range(WORKER_COUNT):
            submission = executor.submit(
                f"active-{index}",
                _blocking_operation(started[index], releases[index], index),
            )
            assert submission.status is QuerySubmissionStatus.ACCEPTED
        _wait_until(lambda: all(event.is_set() for event in started))

        queued = tuple(
            executor.submit(f"queued-{index}", lambda index=index: index)
            for index in range(PENDING_CAPACITY)
        )
        assert all(item.status is QuerySubmissionStatus.ACCEPTED for item in queued)
        assert executor.pending_count == PENDING_CAPACITY
        saturated = executor.submit("overflow", lambda: None)
        assert saturated.status is QuerySubmissionStatus.SATURATED
    finally:
        for release in releases:
            release.set()
        outcome = executor.shutdown(2.0)
    assert outcome.status is QueryShutdownStatus.COMPLETED


def test_same_resource_replaces_pending_and_never_runs_in_parallel() -> None:
    executor = QueryExecutor()
    started = threading.Event()
    release = threading.Event()
    try:
        active = executor.submit("resource", _blocking_operation(started, release, "active"))
        _wait_until(started.is_set)
        first_pending = executor.submit("resource", lambda: "old")
        second_pending = executor.submit("resource", lambda: "new")
        assert first_pending.future.cancelled()
        assert second_pending.status is QuerySubmissionStatus.ACCEPTED
        assert executor.pending_count == 1
        release.set()
        assert second_pending.future.result(timeout=1.0) == "new"
        assert active.future.result(timeout=1.0) == "active"
    finally:
        release.set()
        executor.shutdown(2.0)


def test_running_cancellation_is_cooperative_and_sql_scope_can_close() -> None:
    executor = QueryExecutor()
    started = threading.Event()
    release = threading.Event()
    scope_closed = threading.Event()

    def operation() -> str:
        try:
            started.set()
            release.wait(2.0)
            return "completed"
        finally:
            scope_closed.set()

    try:
        submission = executor.submit("scope", operation)
        _wait_until(started.is_set)
        assert executor.cancel("scope")
        release.set()
        assert submission.future.result(timeout=1.0) == "completed"
        assert scope_closed.is_set()
    finally:
        release.set()
        executor.shutdown(2.0)


def test_executor_rejects_after_admission_close_and_reports_timeout() -> None:
    executor = QueryExecutor()
    started = threading.Event()
    release = threading.Event()
    submission = executor.submit("slow", _blocking_operation(started, release, "done"))
    _wait_until(started.is_set)

    first = executor.shutdown(0.01)
    assert first.status is QueryShutdownStatus.INCOMPLETE_TIMEOUT
    assert first.active_tasks == 1
    rejected = executor.submit("after-shutdown", lambda: None)
    assert rejected.status is QuerySubmissionStatus.REJECTED

    release.set()
    second = executor.shutdown(2.0)
    assert second.status is QueryShutdownStatus.COMPLETED
    assert submission.future.result(timeout=1.0) == "done"


def test_executor_propagates_operation_exception() -> None:
    executor = QueryExecutor()
    try:
        submission = executor.submit("error", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        with pytest.raises(RuntimeError, match="boom"):
            submission.future.result(timeout=1.0)
    finally:
        outcome = executor.shutdown(2.0)
    assert outcome.status is QueryShutdownStatus.COMPLETED


def test_refresh_rejects_stale_generation_and_preserves_last_value() -> None:
    executor = QueryExecutor()
    coordinator = RefreshCoordinator(executor)
    started = threading.Event()
    release = threading.Event()
    try:
        first = coordinator.request(
            "flows",
            _blocking_operation(started, release, ("old",)),
        )
        _wait_until(started.is_set)
        second = coordinator.request("flows", lambda: ("new",))
        release.set()
        assert second.status is QuerySubmissionStatus.ACCEPTED
        assert second.submission.future.result(timeout=1.0) == ("new",)
        _wait_until(
            lambda: (
                coordinator.state("flows") is not None
                and coordinator.state("flows").status is PageStatus.READY
            )
        )
        state = coordinator.state("flows")
        assert state is not None
        assert state.value == ("new",)
        assert state.generation == second.generation
        assert first.generation < second.generation
    finally:
        release.set()
        outcome = coordinator.shutdown(2.0)
    assert outcome.status is QueryShutdownStatus.COMPLETED
