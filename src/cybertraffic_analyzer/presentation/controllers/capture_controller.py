"""Presentation controller for the M13 PCAP Analyzer lifecycle."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Generic, TypeVar

from PySide6.QtCore import QObject, Signal

from cybertraffic_analyzer.application.dto.capture_dto import PcapPreparation
from cybertraffic_analyzer.application.dto.investigation_dto import (
    AttackInvestigationQuery,
    AttackInvestigationReport,
)
from cybertraffic_analyzer.application.dto.network_dto import EventQuery, FlowQuery
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    SessionStartResult,
    ShutdownReport,
)
from cybertraffic_analyzer.application.ports import PcapImportLifecyclePort
from cybertraffic_analyzer.application.use_cases.investigate_pcap import InvestigatePcapUseCase
from cybertraffic_analyzer.application.use_cases.query_flows import QueryFlowsUseCase
from cybertraffic_analyzer.application.use_cases.query_protocol_totals import (
    QueryProtocolTotalsUseCase,
)
from cybertraffic_analyzer.application.use_cases.query_security_events import (
    QuerySecurityEventsUseCase,
)
from cybertraffic_analyzer.presentation.components.query_executor import (
    QueryExecutor,
    QuerySubmission,
    QuerySubmissionStatus,
)
from cybertraffic_analyzer.presentation.components.refresh_coordinator import RefreshCoordinator

_T = TypeVar("_T")
RESULT_PAGE_LIMIT = 1000


@dataclass(frozen=True, slots=True)
class CaptureOutcome(Generic[_T]):
    """Typed asynchronous outcome at the Presentation boundary."""

    ok: bool
    error_message: str
    value: _T | None = None


@dataclass(frozen=True, slots=True)
class PcapResultsSummary:
    """Read-only result counts obtained after persistence confirmation."""

    session_id: str
    flows_count: int
    protocols_count: int
    events_count: int
    event_rule_ids: tuple[str, ...] = ()


class CaptureController(QObject):
    """Adapt the file-import Application boundary without owning a pipeline."""

    operation_finished = Signal(str, object)

    def __init__(
        self,
        lifecycle: PcapImportLifecyclePort,
        query_flows: QueryFlowsUseCase,
        query_protocol_totals: QueryProtocolTotalsUseCase,
        query_security_events: QuerySecurityEventsUseCase,
        executor: QueryExecutor,
        investigate_pcap: InvestigatePcapUseCase | None = None,
        parent: QObject | None = None,
    ) -> None:
        """Store lifecycle/query boundaries and the shared bounded executor."""
        super().__init__(parent)
        self._lifecycle = lifecycle
        self._query_flows = query_flows
        self._query_protocol_totals = query_protocol_totals
        self._query_security_events = query_security_events
        self._executor = executor
        self._investigate_pcap = investigate_pcap
        self.refresh_coordinator = RefreshCoordinator(executor, self)
        self._operation_lock = Lock()
        self._in_flight: set[str] = set()

    def prepare(self, path: Path | str) -> QuerySubmission[CaptureOutcome[PcapPreparation]]:
        """Validate and inspect a file without starting capture."""
        return self._submit_outcome("pcap-prepare", lambda: self._lifecycle.prepare(path))

    def start(self, path: Path | str) -> QuerySubmission[CaptureOutcome[SessionStartResult]]:
        """Start one import operation without blocking the GUI thread."""
        return self._submit_outcome("pcap-start", lambda: self._lifecycle.start(path))

    def stop(self) -> QuerySubmission[CaptureOutcome[ShutdownReport]]:
        """Request bounded stop without waiting in a Qt callback."""
        return self._submit_outcome("pcap-stop", self._lifecycle.stop)

    def refresh_status(self) -> None:
        """Request one coalesced status projection."""
        self.refresh_coordinator.request(
            "pcap-status",
            lambda: CaptureOutcome(ok=True, error_message="", value=self._lifecycle.status()),
            empty_predicate=lambda _outcome: False,
        )

    def query_results(self, session_id: str) -> QuerySubmission[CaptureOutcome[PcapResultsSummary]]:
        """Query bounded read projections only after persistence is confirmed."""

        def operation() -> PcapResultsSummary:
            status = self._lifecycle.status()
            if not status.persistence_confirmed or status.session_id != session_id:
                raise RuntimeError("Результаты недоступны до подтверждения persistence")
            flows = self._query_flows.execute(
                FlowQuery(session_id=session_id, limit=RESULT_PAGE_LIMIT)
            )
            protocols = self._query_protocol_totals.execute(session_id)
            events = tuple(
                self._query_security_events.execute(
                    EventQuery(session_id=session_id, limit=RESULT_PAGE_LIMIT)
                )
            )
            return PcapResultsSummary(
                session_id=session_id,
                flows_count=len(tuple(flows)),
                protocols_count=len(tuple(protocols)),
                events_count=len(events),
                event_rule_ids=tuple(
                    sorted(
                        {
                            rule_id
                            for event in events
                            if isinstance(rule_id := getattr(event, "rule_id", None), str)
                        }
                    )
                ),
            )

        return self._submit_outcome("pcap-results", operation)

    def investigate(
        self, path: Path | str, query: AttackInvestigationQuery
    ) -> QuerySubmission[CaptureOutcome[AttackInvestigationReport]]:
        """Run the guided PCAP investigation without blocking the GUI thread."""

        def operation() -> AttackInvestigationReport:
            if self._investigate_pcap is None:
                raise RuntimeError("Расследование PCAP не настроено")
            return self._investigate_pcap.execute(path, query)

        return self._submit_outcome("pcap-investigation", operation)

    def _submit_outcome(
        self,
        resource: str,
        operation: Callable[[], _T],
    ) -> QuerySubmission[CaptureOutcome[_T]]:
        """Submit one typed operation and reject parallel duplicate work."""
        with self._operation_lock:
            if resource in self._in_flight:
                submission: QuerySubmission[CaptureOutcome[_T]] = self._rejected(
                    resource, "Операция уже выполняется"
                )
                self.operation_finished.emit(resource, submission.future.result())
                return submission
            self._in_flight.add(resource)

        submission = self._executor.submit(resource, lambda: self._outcome(operation))
        if submission.status is not QuerySubmissionStatus.ACCEPTED:
            with self._operation_lock:
                self._in_flight.discard(resource)
            rejected: QuerySubmission[CaptureOutcome[_T]] = self._rejected(
                resource, "Запрос отклонён executor"
            )
            self.operation_finished.emit(resource, rejected.future.result())
            return rejected
        submission.future.add_done_callback(
            lambda future: self._publish_operation(resource, future)
        )
        return submission

    def _publish_operation(
        self,
        resource: str,
        future: Future[CaptureOutcome[_T]],
    ) -> None:
        """Publish completion and release the per-operation admission guard."""
        with self._operation_lock:
            self._in_flight.discard(resource)
        if future.cancelled():
            result: CaptureOutcome[_T] = CaptureOutcome(False, "Операция отменена")
        else:
            try:
                result = future.result()
            except Exception as error:
                result = CaptureOutcome(False, self._error_text(error))
        self.operation_finished.emit(resource, result)

    @staticmethod
    def _outcome(operation: Callable[[], _T]) -> CaptureOutcome[_T]:
        """Convert Application exceptions into explicit typed outcomes."""
        try:
            return CaptureOutcome(ok=True, error_message="", value=operation())
        except Exception as error:
            return CaptureOutcome(ok=False, error_message=CaptureController._error_text(error))

    @staticmethod
    def _rejected(resource: str, message: str) -> QuerySubmission[CaptureOutcome[_T]]:
        """Create a completed typed rejection without blocking admission."""
        del resource
        future: Future[CaptureOutcome[_T]] = Future()
        future.set_result(CaptureOutcome(ok=False, error_message=message))
        return QuerySubmission(QuerySubmissionStatus.REJECTED, 0, future)

    @staticmethod
    def _error_text(error: Exception) -> str:
        """Return a non-empty user-facing error message."""
        return str(error) or type(error).__name__
