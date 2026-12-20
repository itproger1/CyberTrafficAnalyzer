"""Coalescing refresh orchestration for query-backed Presentation pages."""

from __future__ import annotations

from collections.abc import Callable, Collection
from concurrent.futures import Future
from dataclasses import dataclass
from threading import RLock
from typing import Generic, TypeVar

from PySide6.QtCore import QObject, Signal

from cybertraffic_analyzer.presentation.components.page_state import PageState
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryExecutor,
    QueryShutdownOutcome,
    QuerySubmission,
    QuerySubmissionStatus,
)

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class RefreshRequest(Generic[_T]):
    """Immutable result of one refresh admission attempt."""

    submission: QuerySubmission[_T]

    @property
    def status(self) -> QuerySubmissionStatus:
        """Expose the typed executor admission status."""
        return self.submission.status

    @property
    def generation(self) -> int:
        """Expose the generation used for stale-result rejection."""
        return self.submission.generation


class RefreshCoordinator(QObject):
    """Keep one active and one coalesced request per resource."""

    state_changed = Signal(str, object)

    def __init__(self, executor: QueryExecutor, parent: QObject | None = None) -> None:
        """Bind one shared executor; the coordinator never creates another."""
        super().__init__(parent)
        self._executor = executor
        self._lock = RLock()
        self._generations: dict[str, int] = {}
        self._states: dict[str, PageState[object]] = {}
        self._last_values: dict[str, object] = {}

    def request(
        self,
        resource: str,
        operation: Callable[[], _T],
        *,
        empty_predicate: Callable[[_T], bool] | None = None,
    ) -> RefreshRequest[_T]:
        """Request a refresh without blocking the caller."""
        with self._lock:
            generation = self._generations.get(resource, 0) + 1
            self._generations[resource] = generation
            self._publish(resource, PageState.loading(generation))

        submission = self._executor.submit(resource, operation)
        if submission.status is not QuerySubmissionStatus.ACCEPTED:
            message = (
                "Очередь запросов переполнена"
                if submission.status is QuerySubmissionStatus.SATURATED
                else "Запрос отклонён executor"
            )
            self._publish_failure(resource, generation, message)
            return RefreshRequest(submission)

        with self._lock:
            self._generations[resource] = submission.generation
            self._publish(resource, PageState.loading(submission.generation))
        submission.future.add_done_callback(
            lambda future: self._complete(
                resource,
                submission.generation,
                future,
                empty_predicate,
            )
        )
        return RefreshRequest(submission)

    def cancel(self, resource: str) -> bool:
        """Invalidate the current generation and cancel executor work."""
        cancelled = self._executor.cancel(resource)
        if not cancelled:
            return False
        with self._lock:
            generation = self._generations.get(resource, 0) + 1
            self._generations[resource] = generation
            last = self._last_values.get(resource)
            if last is None:
                state: PageState[object] = PageState.error(
                    "Запрос отменён",
                    generation,
                )
            else:
                state = PageState.stale(last, generation, error_message="Запрос отменён")
            self._publish(resource, state)
        return True

    def state(self, resource: str) -> PageState[object] | None:
        """Return the latest immutable state for one resource."""
        with self._lock:
            return self._states.get(resource)

    def shutdown(self, timeout_s: float) -> QueryShutdownOutcome:
        """Close the shared executor through its bounded shutdown contract."""
        return self._executor.shutdown(timeout_s)

    def _complete(
        self,
        resource: str,
        generation: int,
        future: Future[_T],
        empty_predicate: Callable[[_T], bool] | None,
    ) -> None:
        """Apply a result only when its generation is still current."""
        with self._lock:
            if self._generations.get(resource) != generation:
                return
        if future.cancelled():
            return
        try:
            value = future.result()
        except Exception as exc:
            self._publish_failure(resource, generation, self._error_text(exc))
            return

        is_empty = (
            empty_predicate(value)
            if empty_predicate is not None
            else isinstance(value, Collection) and len(value) == 0
        )
        with self._lock:
            self._last_values[resource] = value
            state: PageState[object] = (
                PageState.empty(generation) if is_empty else PageState.ready(value, generation)
            )
            self._publish(resource, state)

    def _publish_failure(self, resource: str, generation: int, message: str) -> None:
        """Preserve a valid snapshot when a refresh cannot complete."""
        with self._lock:
            last = self._last_values.get(resource)
            if last is None:
                state: PageState[object] = PageState.error(message, generation)
            else:
                state = PageState.stale(last, generation, error_message=message)
            self._publish(resource, state)

    def _publish(self, resource: str, state: PageState[object]) -> None:
        """Store and emit one immutable state."""
        self._states[resource] = state
        self.state_changed.emit(resource, state)

    @staticmethod
    def _error_text(error: Exception) -> str:
        """Return a non-empty query error."""
        return str(error) or type(error).__name__
