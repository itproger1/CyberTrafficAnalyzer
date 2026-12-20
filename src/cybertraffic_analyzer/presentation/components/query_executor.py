"""Bounded, coalescing executor for read-only Presentation queries."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import Future
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Generic, TypeVar, cast

_T = TypeVar("_T")

WORKER_COUNT: Final = 2
PENDING_CAPACITY: Final = 8


class QuerySubmissionStatus(StrEnum):
    """Admission result for a query task."""

    ACCEPTED = "accepted"
    SATURATED = "saturated"
    REJECTED = "rejected"


class QueryShutdownStatus(StrEnum):
    """Bounded executor shutdown result."""

    COMPLETED = "completed"
    INCOMPLETE_TIMEOUT = "incomplete_timeout"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class QuerySubmission(Generic[_T]):
    """Immutable admission result and task future."""

    status: QuerySubmissionStatus
    generation: int
    future: Future[_T]


@dataclass(frozen=True, slots=True)
class QueryShutdownOutcome:
    """Explicit result of the bounded executor shutdown."""

    status: QueryShutdownStatus
    pending_cancelled: int
    active_tasks: int


class _Task(Generic[_T]):
    """Internal task record; it is never exposed outside the executor."""

    def __init__(
        self,
        resource: str,
        generation: int,
        operation: Callable[[], _T],
        future: Future[_T],
    ) -> None:
        """Store one operation and its immutable admission metadata."""
        self.resource = resource
        self.generation = generation
        self.operation = operation
        self.future = future
        self.cancel_requested = False


@dataclass
class _ResourceSlot:
    """Active and pending task references for one coalescing resource."""

    generation: int = 0
    active: _Task[object] | None = None
    pending: _Task[object] | None = None


class QueryExecutor:
    """Exactly two-worker, capacity-eight query executor.

    Operations are expected to call an Application query use case whose own
    repository context opens and closes the read-only SQLite scope inside this
    task. This executor never receives a SQLite connection.
    """

    def __init__(self) -> None:
        """Start the fixed worker set and open task admission."""
        self._condition = threading.Condition()
        self._pending: deque[_Task[object]] = deque()
        self._slots: dict[str, _ResourceSlot] = {}
        self._admission_open = True
        self._workers: list[threading.Thread] = []
        for index in range(WORKER_COUNT):
            worker = threading.Thread(
                target=self._worker_loop,
                name=f"m13-query-{index + 1}",
                daemon=True,
            )
            self._workers.append(worker)
            worker.start()

    def submit(
        self,
        resource: str,
        operation: Callable[[], _T],
    ) -> QuerySubmission[_T]:
        """Submit without blocking, coalescing only the same resource."""
        future: Future[_T] = Future()
        if not resource or not callable(operation):
            future.cancel()
            return QuerySubmission(QuerySubmissionStatus.REJECTED, 0, future)

        with self._condition:
            if not self._admission_open:
                future.cancel()
                return QuerySubmission(QuerySubmissionStatus.REJECTED, 0, future)

            slot = self._slots.setdefault(resource, _ResourceSlot())
            generation = slot.generation + 1
            pending = slot.pending
            if pending is None and len(self._pending) >= PENDING_CAPACITY:
                future.cancel()
                return QuerySubmission(QuerySubmissionStatus.SATURATED, generation, future)

            task = _Task(resource, generation, operation, future)
            slot.generation = generation
            if pending is not None:
                pending.cancel_requested = True
                pending.future.cancel()
                self._remove_pending(pending)
            slot.pending = cast(_Task[object], task)
            self._pending.append(cast(_Task[object], task))
            self._condition.notify()
            return QuerySubmission(QuerySubmissionStatus.ACCEPTED, generation, future)

    def cancel(self, resource: str) -> bool:
        """Cancel queued work or mark running work for stale-result discard."""
        with self._condition:
            slot = self._slots.get(resource)
            if slot is None:
                return False
            if slot.pending is not None:
                task = slot.pending
                task.cancel_requested = True
                task.future.cancel()
                self._remove_pending(task)
                slot.pending = None
                self._cleanup_slot(resource, slot)
                self._condition.notify_all()
                return True
            if slot.active is not None:
                slot.active.cancel_requested = True
                return True
            return False

    def shutdown(self, timeout_s: float) -> QueryShutdownOutcome:
        """Close admission and drain workers within a bounded timeout."""
        if timeout_s < 0:
            raise ValueError("Таймаут executor не может быть отрицательным")
        pending_cancelled = self.close_admission()
        deadline = time.monotonic() + timeout_s
        for worker in self._workers:
            remaining = max(0.0, deadline - time.monotonic())
            worker.join(remaining)
        active_tasks = self.active_count
        if active_tasks:
            return QueryShutdownOutcome(
                QueryShutdownStatus.INCOMPLETE_TIMEOUT,
                pending_cancelled,
                active_tasks,
            )
        return QueryShutdownOutcome(QueryShutdownStatus.COMPLETED, pending_cancelled, 0)

    def close_admission(self) -> int:
        """Atomically reject new work and cancel queued tasks without waiting."""
        with self._condition:
            self._admission_open = False
            pending_cancelled = len(self._pending)
            for task in self._pending:
                task.cancel_requested = True
                task.future.cancel()
                slot = self._slots.get(task.resource)
                if slot is not None and slot.pending is task:
                    slot.pending = None
            self._pending.clear()
            self._condition.notify_all()
            return pending_cancelled

    @property
    def admission_open(self) -> bool:
        """Return whether new tasks may be admitted."""
        with self._condition:
            return self._admission_open

    @property
    def pending_count(self) -> int:
        """Return the number of queued, not-running tasks."""
        with self._condition:
            return len(self._pending)

    @property
    def active_count(self) -> int:
        """Return the number of currently running tasks."""
        with self._condition:
            return sum(slot.active is not None for slot in self._slots.values())

    def _worker_loop(self) -> None:
        """Run queued operations and always release their resource slot."""
        while True:
            with self._condition:
                task = self._take_runnable()
                while task is None:
                    if not self._admission_open and not self._pending:
                        return
                    self._condition.wait()
                    task = self._take_runnable()
                slot = self._slots[task.resource]
                slot.active = task

            try:
                result = task.operation()
            except Exception as exc:
                if not task.future.cancelled():
                    task.future.set_exception(exc)
            else:
                if not task.future.cancelled():
                    task.future.set_result(result)
            finally:
                with self._condition:
                    current_slot = self._slots.get(task.resource)
                    if current_slot is not None and current_slot.active is task:
                        current_slot.active = None
                        self._cleanup_slot(task.resource, current_slot)
                    self._condition.notify_all()

    def _take_runnable(self) -> _Task[object] | None:
        """Take the first queued task whose resource is not already active."""
        for _ in range(len(self._pending)):
            task = self._pending.popleft()
            slot = self._slots[task.resource]
            if slot.active is None:
                if slot.pending is task:
                    slot.pending = None
                return task
            self._pending.append(task)
        return None

    def _remove_pending(self, task: _Task[object]) -> None:
        """Remove one queued task while the condition lock is held."""
        with suppress(ValueError):
            self._pending.remove(task)

    def _cleanup_slot(self, resource: str, slot: _ResourceSlot) -> None:
        """Remove an idle resource slot while the condition lock is held."""
        if slot.active is None and slot.pending is None:
            self._slots.pop(resource, None)
