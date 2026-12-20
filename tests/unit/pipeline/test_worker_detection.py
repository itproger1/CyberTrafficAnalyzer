"""Worker-owned Detection Engine integration tests for M11.4 Step 7."""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionBatch,
    EventIncidentCommand,
)
from cybertraffic_analyzer.application.dto.network_dto import (
    PipelineConfig,
    PipelineSnapshot,
    SessionProgressCommand,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    CommandQueue,
    FrameQueue,
    SnapshotSlot,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
    deliver_close,
    is_close,
)
from cybertraffic_analyzer.application.pipeline.worker import (
    DetectionWindowFactory,
    ProcessingWorker,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EventStatus,
    EvidenceItem,
    RuleConfig,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket, TransportProtocol

SESSION = "worker-detection"
START_US = 1_700_000_000_000_000


class Logger:
    """Collect Worker log calls without introducing synchronization."""

    def __init__(self) -> None:
        self.errors: list[tuple[str, dict[str, object]]] = []

    def info(self, message: str, /, **fields: object) -> None:
        del message, fields

    def warning(self, message: str, /, **fields: object) -> None:
        del message, fields

    def error(self, message: str, /, **fields: object) -> None:
        self.errors.append((message, fields))


class Source:
    """Minimal source statistics provider used by the Worker."""

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics(frames_received=1)


class Decoder:
    """Decode one deterministic TCP packet."""

    def decode(self, frame: RawFrame) -> NetworkPacket:
        return NetworkPacket(
            seq=frame.seq,
            session_id=SESSION,
            captured_at_us=frame.captured_at_us,
            src_addr="10.0.0.1",
            dst_addr="10.0.0.2",
            protocol=TransportProtocol.TCP,
            src_port=40000,
            dst_port=80,
            flags=(),
            payload_bytes=0,
            wire_bytes=64,
            dns_query_name=None,
        )


def session() -> CaptureSession:
    """Build a non-terminal session for the Worker."""
    return CaptureSession(
        id=SESSION,
        kind=CaptureKind.FILE,
        source_ref="capture.pcap",
        state=SessionState.OPEN,
        started_at_us=START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def rule(rule_id: str = "test_rule") -> DetectionRule:
    """Build a threshold-one rule for deterministic integration tests."""
    return DetectionRule(
        rule_id=rule_id,
        title="Test detection",
        severity=Severity.HIGH,
        config=RuleConfig(
            rule_id=rule_id,
            enabled=True,
            window_ms=1_000,
            threshold=1,
            cooldown_ms=1_000,
            params={},
        ),
    )


def event(rule_id: str, event_id: str = "event-1") -> SecurityEvent:
    """Build a stable event emitted by a fake domain evaluator."""
    return SecurityEvent(
        id=event_id,
        session_id=SESSION,
        rule_id=rule_id,
        severity=Severity.HIGH,
        title="Test detection",
        detected_at_us=START_US + 1,
        evidence=(EvidenceItem(label="source", value="10.0.0.1"),),
        suppression_key=f"{rule_id}:10.0.0.1",
        repeat_count=1,
        status=EventStatus.NEW,
    )


def make_engine(
    rules: tuple[DetectionRule, ...],
    *,
    failing_rule: str | None = None,
    evaluator_thread_ids: list[int] | None = None,
) -> DetectionEngine:
    """Compose an Engine whose evaluators are deterministic test doubles."""
    evaluators = {}
    for current_rule in rules:
        if current_rule.rule_id == failing_rule:

            def fail(_rule: DetectionRule, _window: RuleWindow) -> DetectionResult:
                raise RuntimeError("synthetic evaluator failure")

            evaluators[current_rule.rule_id] = fail
            continue

        def evaluate(current: DetectionRule, _window: RuleWindow) -> DetectionResult:
            if evaluator_thread_ids is not None:
                evaluator_thread_ids.append(threading.get_ident())
            return DetectionResult(
                rule_id=current.rule_id,
                triggered=True,
                events=(event(current.rule_id, f"event-{current.rule_id}"),),
                suppressed_count=0,
            )

        evaluators[current_rule.rule_id] = evaluate
    return DetectionEngine(SESSION, rules, domain_evaluators=evaluators)


def window_factory(
    batch: DetectionBatch,
    rules: tuple[DetectionRule, ...],
) -> Mapping[str, Sequence[RuleWindow]]:
    """Project the Worker batch into deterministic evaluator windows."""
    assert batch.packets
    now_us = batch.packets[-1].captured_at_us
    return {current.rule_id: (RuleWindow(SESSION, "10.0.0.1", now_us),) for current in rules}


def make_worker(
    commands: CommandQueue,
    engine: DetectionEngine,
    factory: DetectionWindowFactory,
    logger: Logger,
) -> ProcessingWorker:
    """Construct one Worker with the Engine owned by its thread."""
    frames: FrameQueue = create_frame_queue(8)
    frames.put(
        RawFrame(
            seq=1,
            captured_at_us=START_US + 1,
            link_layer=LinkLayer.ETHERNET,
            payload=b"packet",
            truncated=False,
        )
    )
    assert deliver_close(frames, timeout_s=0.01, keep_going=lambda: True)
    return ProcessingWorker(
        session_id=SESSION,
        session=session(),
        source=Source(),
        decoder=Decoder(),
        frames=frames,
        commands=commands,
        reports=create_report_queue(),
        snapshots=SnapshotSlot(
            PipelineSnapshot(
                session_id=SESSION,
                session_state=SessionState.OPEN,
                statistics=CaptureStatistics(),
            )
        ),
        config=PipelineConfig(read_timeout_ms=10, shutdown_timeout_ms=150),
        logger=logger,
        clock=lambda: START_US + 10,
        downstream_alive=lambda: True,
        detection_engine=engine,
        detection_window_factory=factory,
    )


def drain(commands: CommandQueue) -> list[object]:
    """Drain all commands after Worker completion."""
    items: list[object] = []
    while not commands.empty():
        item = commands.get_nowait()
        items.append(item)
        if is_close(item):
            break
    return items


def test_worker_runs_engine_in_worker_thread_and_delivers_composite_command() -> None:
    """Engine emissions become EventIncidentCommand before FIFO close."""
    thread_ids: list[int] = []
    rules = (rule(),)
    engine = make_engine(rules, evaluator_thread_ids=thread_ids)
    commands = create_command_queue(100)
    logger = Logger()
    worker = make_worker(commands, engine, lambda batch: window_factory(batch, rules), logger)

    worker.start()
    assert worker.wait_done(5.0)
    items = drain(commands)

    event_commands = [item for item in items if isinstance(item, EventIncidentCommand)]
    assert len(event_commands) == 1
    assert thread_ids == [worker._thread.ident]
    assert is_close(items[-1])
    assert not logger.errors


def test_worker_isolates_evaluator_error_and_keeps_other_emission() -> None:
    """One evaluator error is logged while another rule still reaches Q2."""
    rules = (rule("bad_rule"), rule("good_rule"))
    engine = make_engine(rules, failing_rule="bad_rule")
    commands = create_command_queue(100)
    logger = Logger()
    worker = make_worker(commands, engine, lambda batch: window_factory(batch, rules), logger)

    worker.start()
    assert worker.wait_done(5.0)
    items = drain(commands)

    event_commands = [item for item in items if isinstance(item, EventIncidentCommand)]
    assert [command.event.rule_id for command in event_commands] == ["good_rule"]
    assert any(fields["rule_id"] == "bad_rule" for _, fields in logger.errors)


def test_worker_engine_backpressure_is_bounded_and_accounted() -> None:
    """A full Q2 stops delivery within the shutdown budget without extra threads."""
    rules = (rule(),)
    engine = make_engine(rules)
    commands = create_command_queue(1)
    commands.put_nowait(SessionProgressCommand(CaptureStatistics()))
    logger = Logger()
    worker = make_worker(commands, engine, lambda batch: window_factory(batch, rules), logger)

    worker.start()
    assert worker.wait_done(5.0)
    ledger = commands.accounting_snapshot()

    assert ledger.not_written.events == 1
    assert ledger.not_written.commands >= 1
    assert worker.worker_drained.is_set()
