"""Unit tests for M12 moderation DTOs, use cases, and Q2 admission."""

import dataclasses
import threading
from pathlib import Path
from typing import cast

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import (
    AcknowledgeEventCommand,
    CloseEventCommand,
    ModerationGatewayOutcome,
)
from cybertraffic_analyzer.application.dto.network_dto import SessionFinishCommand
from cybertraffic_analyzer.application.pipeline.queueing import create_command_queue
from cybertraffic_analyzer.application.pipeline.session_pipeline import CapturePipeline
from cybertraffic_analyzer.application.ports import SecurityModerationCommandGatewayPort
from cybertraffic_analyzer.application.use_cases.acknowledge_security_event import (
    AcknowledgeSecurityEventUseCase,
)
from cybertraffic_analyzer.application.use_cases.close_security_event import (
    CloseSecurityEventUseCase,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import EventStatus


class FakeGateway:
    """Typed gateway double returning an immediate configured outcome."""

    def __init__(self, outcome: ModerationGatewayOutcome) -> None:
        self.outcome = outcome
        self.acknowledgements: list[AcknowledgeEventCommand] = []
        self.closures: list[CloseEventCommand] = []

    def acknowledge(self, command: AcknowledgeEventCommand) -> ModerationGatewayOutcome:
        self.acknowledgements.append(command)
        return self.outcome

    def close(self, command: CloseEventCommand) -> ModerationGatewayOutcome:
        self.closures.append(command)
        return self.outcome


class FakeWriter:
    """Writer availability double for the pipeline gateway boundary."""

    def __init__(self, running: bool) -> None:
        self.running = running

    def is_running(self) -> bool:
        return self.running


def active_pipeline(maxsize: int = 2, *, writer_running: bool = True) -> CapturePipeline:
    """Build only the initialized fields used by the real moderation boundary."""
    pipeline = object.__new__(CapturePipeline)
    pipeline._commands = create_command_queue(maxsize)
    pipeline._writer = FakeWriter(writer_running)
    pipeline._started = True
    pipeline._shutdown_report = None
    pipeline._moderation_lock = threading.Lock()
    pipeline._moderation_closed = False
    return pipeline


def test_moderation_commands_are_frozen_and_slot_based() -> None:
    acknowledge = AcknowledgeEventCommand("event-1", "reviewed")
    close = CloseEventCommand("event-1")

    with pytest.raises(dataclasses.FrozenInstanceError):
        acknowledge.comment = "changed"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        close.event_id = "changed"  # type: ignore[misc]
    assert not hasattr(acknowledge, "__dict__")
    assert not hasattr(close, "__dict__")


@pytest.mark.parametrize("command", [AcknowledgeEventCommand, CloseEventCommand])
def test_moderation_commands_reject_empty_event_ids(command: type[object]) -> None:
    with pytest.raises(ValueError, match="Идентификатор события"):
        command("")  # type: ignore[call-arg]


def test_use_cases_forward_immutable_commands_and_all_immediate_outcomes() -> None:
    for outcome in ModerationGatewayOutcome:
        gateway = FakeGateway(outcome)
        acknowledge_result = AcknowledgeSecurityEventUseCase(
            cast(SecurityModerationCommandGatewayPort, gateway)
        ).execute("event-1", "reviewed")
        close_result = CloseSecurityEventUseCase(
            cast(SecurityModerationCommandGatewayPort, gateway)
        ).execute("event-1")

        assert acknowledge_result is outcome
        assert close_result is outcome
        assert gateway.acknowledgements == [AcknowledgeEventCommand("event-1", "reviewed")]
        assert gateway.closures == [CloseEventCommand("event-1")]


def test_pipeline_gateway_returns_unavailable_without_active_writer() -> None:
    pipeline = active_pipeline(writer_running=False)

    assert pipeline.acknowledge(AcknowledgeEventCommand("event-1")) is (
        ModerationGatewayOutcome.WRITER_UNAVAILABLE
    )
    assert pipeline.close(CloseEventCommand("event-1")) is (
        ModerationGatewayOutcome.WRITER_UNAVAILABLE
    )
    assert pipeline._commands.qsize() == 0


def test_pipeline_gateway_preserves_fifo_and_reports_queue_full() -> None:
    pipeline = active_pipeline(maxsize=1)
    first = AcknowledgeEventCommand("event-1")
    second = CloseEventCommand("event-1")

    assert pipeline.acknowledge(first) is ModerationGatewayOutcome.ACCEPTED
    assert pipeline.close(second) is ModerationGatewayOutcome.QUEUE_FULL
    assert pipeline._commands.get_nowait() is first
    accounting = pipeline._commands.accounting_snapshot()
    assert accounting.not_written.commands == 1
    assert accounting.not_written.events == 0
    assert accounting.not_written.repeat_updates == 0
    assert accounting.repeat_updates_not_written == 0


def test_pipeline_gateway_rejects_moderation_after_terminal_command_admission() -> None:
    pipeline = active_pipeline()
    terminal = CaptureSession(
        id="session-1",
        kind=CaptureKind.LIVE,
        source_ref="eth0",
        state=SessionState.OPEN,
        started_at_us=1_000,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )
    pipeline._commands.put(SessionFinishCommand(terminal, 2_000))

    assert pipeline.close(CloseEventCommand("event-1")) is (
        ModerationGatewayOutcome.WRITER_UNAVAILABLE
    )
    assert pipeline._commands.qsize() == 1
    assert pipeline._commands.accounting_snapshot().not_written.commands == 1


def test_moderation_and_shutdown_admission_are_serialized_without_deadlock() -> None:
    pipeline = active_pipeline(maxsize=64)
    barrier = threading.Barrier(9)
    results: list[ModerationGatewayOutcome] = []
    result_lock = threading.Lock()

    def submit(index: int) -> None:
        barrier.wait()
        outcome = pipeline.acknowledge(AcknowledgeEventCommand(f"event-{index}"))
        with result_lock:
            results.append(outcome)

    def shutdown() -> None:
        barrier.wait()
        pipeline._started = False
        pipeline._reader = None
        pipeline._worker = None
        pipeline.shutdown(timeout_s=0.0)

    threads = [threading.Thread(target=submit, args=(index,)) for index in range(8)]
    threads.append(threading.Thread(target=shutdown))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2.0)
        assert not thread.is_alive()

    assert len(results) == 8
    assert set(results) <= {
        ModerationGatewayOutcome.ACCEPTED,
        ModerationGatewayOutcome.WRITER_UNAVAILABLE,
    }
    accounting = pipeline._commands.accounting_snapshot()
    assert accounting.queued.commands == sum(
        outcome is ModerationGatewayOutcome.ACCEPTED for outcome in results
    )
    assert accounting.queued.events == 0
    assert accounting.queued.repeat_updates == 0


def test_pipeline_gateway_admission_is_closed_before_shutdown_drain() -> None:
    pipeline = active_pipeline()
    pipeline._moderation_closed = True

    assert pipeline.acknowledge(AcknowledgeEventCommand("event-1")) is (
        ModerationGatewayOutcome.WRITER_UNAVAILABLE
    )
    assert pipeline._commands.qsize() == 0


def test_pipeline_shutdown_closes_moderation_for_historical_events() -> None:
    pipeline = active_pipeline()
    pipeline._started = False
    pipeline._reader = None
    pipeline._worker = None

    report = pipeline.shutdown(timeout_s=0.0)

    assert report.status.value == "failed"
    assert pipeline.close(CloseEventCommand("event-1")) is (
        ModerationGatewayOutcome.WRITER_UNAVAILABLE
    )


def test_pipeline_is_a_security_moderation_gateway_port() -> None:
    assert isinstance(active_pipeline(), SecurityModerationCommandGatewayPort)


def test_moderation_use_cases_do_not_import_infrastructure() -> None:
    for name in ("acknowledge_security_event.py", "close_security_event.py"):
        path = (
            Path(__file__).parents[2]
            / "src"
            / "cybertraffic_analyzer"
            / "application"
            / "use_cases"
            / name
        )
        source = path.read_text(encoding="utf-8").lower()
        assert "infrastructure" not in source
        assert "sqlite" not in source
        assert "scapy" not in source


def test_event_status_order_remains_forward_only() -> None:
    assert tuple(EventStatus) == (
        EventStatus.NEW,
        EventStatus.ACKNOWLEDGED,
        EventStatus.CLOSED,
    )
