"""Тесты очередей конвейера, флага остановки и слота снимка (план §6.3).

Тесты однопоточны, как требует план: проверяется контракт функций, а не
планирование ОС. Реальное ожидание встречается только там, где проверяется
таймаут, и везде ограничено миллисекундами.
"""

import queue
from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.dto.detection_dto import RepeatUpdateCommand
from cybertraffic_analyzer.application.dto.network_dto import (
    EventCommand,
    PipelineSnapshot,
    SessionProgressCommand,
)
from cybertraffic_analyzer.application.pipeline.queueing import (
    _CLOSE,
    _MAX_LIVE_ATTEMPTS,
    CommandCounts,
    DeliveryOutcome,
    PutResult,
    ReaderReport,
    SnapshotSlot,
    StopCause,
    StopRequest,
    await_frame,
    command_counts,
    create_command_queue,
    create_frame_queue,
    create_report_queue,
    deliver_batch,
    deliver_close,
    deliver_command,
    deliver_frame,
    drain_frames,
    is_close,
    publish_report,
    take_report,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)

TINY_TIMEOUT_S = 0.01
"""Ожидание для проверок таймаута: очередь гарантированно не успеет наполниться."""


class Gate:
    """Предикат продолжения, который разрешает доставку ограниченное число раз.

    Нужен вместо потоков и снов: детерминированно имитирует и живой downstream,
    и запрос остановки посреди пачки.

    Attributes:
        allowed: число вызовов, на которых доставка ещё разрешена.
        calls: сколько раз предикат реально спросили.
    """

    def __init__(self, allowed: int) -> None:
        """Запоминает лимит разрешённых вызовов."""
        self.allowed = allowed
        self.calls = 0

    def __call__(self) -> bool:
        """Возвращает ``True`` первые ``allowed`` вызовов подряд."""
        self.calls += 1
        return self.calls <= self.allowed


def make_frame(seq: int) -> RawFrame:
    """Возвращает корректный кадр с указанным номером."""
    return RawFrame(
        seq=seq,
        captured_at_us=1_000_000 + seq,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )


def make_snapshot(frames_read: int = 0) -> PipelineSnapshot:
    """Возвращает снимок конвейера с указанным числом прочитанных кадров."""
    return PipelineSnapshot(
        session_id="s-1",
        session_state=SessionState.OPEN,
        statistics=CaptureStatistics(),
        frames_read=frames_read,
    )


def make_command() -> SessionProgressCommand:
    """Возвращает команду прогресса с нулевыми счётчиками."""
    return SessionProgressCommand(stats=CaptureStatistics())


def make_repeat_command() -> RepeatUpdateCommand:
    """Return one valid repeat-update command for Q2 ledger tests."""
    return RepeatUpdateCommand(
        event_id="e-1",
        repeat_count=2,
        evidence=(EvidenceItem(label="field", value="value"),),
        severity=Severity.HIGH,
    )


def make_event_command() -> EventCommand:
    """Return one valid Event command for Q2 ledger tests."""
    return EventCommand(
        event=SecurityEvent(
            id="e-1",
            session_id="s-1",
            rule_id="rule-1",
            severity=Severity.HIGH,
            title="test event",
            detected_at_us=1,
            evidence=(EvidenceItem(label="field", value="value"),),
            suppression_key="s-1:rule-1",
            repeat_count=1,
            status=EventStatus.NEW,
        )
    )


def test_is_close_recognizes_only_the_sentinel():
    assert is_close(_CLOSE)
    assert not is_close(make_frame(0))
    assert not is_close(None)
    assert not is_close(object())


def test_sentinel_repr_is_service_name():
    assert repr(_CLOSE) == "<CTA_CLOSE>"


def test_create_frame_queue_is_bounded():
    target = create_frame_queue(2)
    assert target.maxsize == 2
    target.put_nowait(make_frame(0))
    target.put_nowait(make_frame(1))
    assert target.full()
    with pytest.raises(queue.Full):
        target.put_nowait(make_frame(2))


def test_create_command_queue_is_bounded():
    target = create_command_queue(1)
    assert target.maxsize == 1
    target.put_nowait(make_command())
    with pytest.raises(queue.Full):
        target.put_nowait(make_command())


@pytest.mark.parametrize("factory", [create_frame_queue, create_command_queue])
@pytest.mark.parametrize("maxsize", [0, -1])
def test_queues_reject_unbounded_depth(factory, maxsize):
    with pytest.raises(ValueError, match="не меньше 1"):
        factory(maxsize)


def test_stop_request_starts_unset():
    stop = StopRequest()
    assert not stop.stopped()
    assert stop.reason() is None
    assert not stop.wait(0)


def test_stop_request_records_cause_and_detail():
    stop = StopRequest()
    stop.request(StopCause.SOURCE_FAILED, "файл повреждён")
    assert stop.stopped()
    assert stop.reason() == (StopCause.SOURCE_FAILED, "файл повреждён")
    assert stop.wait(0)


def test_stop_request_detail_defaults_to_none():
    stop = StopRequest()
    stop.request(StopCause.CANCELLED)
    assert stop.reason() == (StopCause.CANCELLED, None)


def test_stop_request_first_cause_wins():
    stop = StopRequest()
    stop.request(StopCause.CANCELLED, "отменено пользователем")
    stop.request(StopCause.SOURCE_FAILED, "поздняя причина")
    assert stop.reason() == (StopCause.CANCELLED, "отменено пользователем")


def test_deliver_frame_accepts_into_free_queue():
    target = create_frame_queue(1)
    result = deliver_frame(
        make_frame(0),
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=Gate(10),
    )
    assert result is PutResult.ACCEPTED
    assert target.qsize() == 1


def test_deliver_frame_reports_stopped_before_touching_queue():
    target = create_frame_queue(1)
    gate = Gate(0)
    result = deliver_frame(
        make_frame(0),
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=gate,
    )
    assert result is PutResult.STOPPED
    assert target.qsize() == 0


def test_deliver_frame_drops_for_live_after_fixed_attempts():
    target = create_frame_queue(1)
    target.put_nowait(make_frame(0))
    gate = Gate(10)
    result = deliver_frame(
        make_frame(1),
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=gate,
    )
    assert result is PutResult.DROPPED
    assert gate.calls == _MAX_LIVE_ATTEMPTS
    assert target.qsize() == 1


def test_deliver_frame_for_file_waits_for_space_instead_of_dropping():
    target = create_frame_queue(1)
    target.put_nowait(make_frame(0))
    calls = 0

    def keep_going() -> bool:
        nonlocal calls
        calls += 1
        if calls > 1:
            target.get_nowait()
        return True

    result = deliver_frame(
        make_frame(1),
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=False,
        keep_going=keep_going,
    )
    assert result is PutResult.ACCEPTED
    assert calls == 2
    assert target.get_nowait() is not _CLOSE


def test_deliver_batch_accounts_every_frame_of_the_batch():
    target = create_frame_queue(4)
    frames = tuple(make_frame(index) for index in range(3))
    outcome = deliver_batch(
        frames,
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=Gate(10),
    )
    assert outcome == DeliveryOutcome(accepted=3)
    assert outcome.total == len(frames)
    assert target.qsize() == 3


def test_deliver_batch_empty_batch_is_zero_everywhere():
    target = create_frame_queue(1)
    outcome = deliver_batch(
        (),
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=Gate(10),
    )
    assert outcome.total == 0
    assert target.qsize() == 0


def test_deliver_batch_drops_the_rest_of_batch_at_once_for_live():
    target = create_frame_queue(1)
    frames = tuple(make_frame(index) for index in range(4))
    outcome = deliver_batch(
        frames,
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=Gate(10),
    )
    assert outcome.accepted == 1
    assert outcome.dropped == 3
    assert outcome.abandoned == 0
    assert outcome.total == len(frames)
    assert target.qsize() == 1


def test_deliver_batch_abandons_the_rest_when_stop_is_requested():
    target = create_frame_queue(2)
    frames = tuple(make_frame(index) for index in range(4))
    gate = Gate(3)
    outcome = deliver_batch(
        frames,
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=False,
        keep_going=gate,
    )
    assert outcome.accepted == 2
    assert outcome.dropped == 0
    assert outcome.abandoned == 2
    assert outcome.total == len(frames)
    assert target.qsize() == 2


def test_deliver_batch_keeps_dropped_and_abandoned_apart():
    target = create_frame_queue(1)
    frames = tuple(make_frame(index) for index in range(3))
    outcome = deliver_batch(
        frames,
        target,
        timeout_s=TINY_TIMEOUT_S,
        drop_on_full=True,
        keep_going=Gate(0),
    )
    assert outcome.accepted == 0
    assert outcome.dropped == 0
    assert outcome.abandoned == 3
    assert outcome.total == len(frames)


def test_await_frame_returns_none_on_timeout_without_losing_the_queue():
    target = create_frame_queue(1)
    assert await_frame(target, timeout_s=TINY_TIMEOUT_S) is None
    assert target.empty()


def test_await_frame_hands_over_stored_frame_and_sentinel():
    target = create_frame_queue(2)
    target.put_nowait(make_frame(7))
    target.put_nowait(_CLOSE)
    assert await_frame(target, timeout_s=TINY_TIMEOUT_S) == make_frame(7)
    taken = await_frame(target, timeout_s=TINY_TIMEOUT_S)
    assert taken is not None and is_close(taken)


def test_drain_frames_respects_the_limit():
    target = create_frame_queue(4)
    for index in range(4):
        target.put_nowait(make_frame(index))
    taken = drain_frames(target, max_items=2)
    assert [frame.seq for frame in taken] == [0, 1]
    assert target.qsize() == 2


def test_drain_frames_returns_empty_list_for_empty_queue():
    target = create_frame_queue(1)
    assert drain_frames(target, max_items=8) == []


def test_drain_frames_keeps_sentinel_in_the_list():
    target = create_frame_queue(2)
    target.put_nowait(make_frame(0))
    target.put_nowait(_CLOSE)
    taken = drain_frames(target, max_items=8)
    assert len(taken) == 2
    assert is_close(taken[1])


@pytest.mark.parametrize("max_items", [0, -1])
def test_drain_frames_rejects_non_positive_limit(max_items):
    target = create_frame_queue(1)
    target.put_nowait(make_frame(0))
    assert drain_frames(target, max_items=max_items) == []
    assert target.qsize() == 1


def test_deliver_command_accepts_into_free_queue():
    target = create_command_queue(1)
    command = make_command()
    assert deliver_command(
        command,
        target,
        timeout_s=TINY_TIMEOUT_S,
        keep_going=Gate(10),
    )
    assert target.get_nowait() is command


def test_q2_take_into_moves_same_command_to_pending_once():
    target = create_command_queue(2)
    command = make_command()
    target.put_nowait(command)
    batch = []

    assert target.take_into(batch) is command
    assert batch == [command]
    assert target.empty()
    ledger = target.accounting_snapshot()
    assert ledger.queued.commands == 0
    assert ledger.pending.commands == 1


def test_q2_queue_task_accounting_remains_queue_compatible():
    target = create_command_queue(1)
    command = make_command()
    target.put_nowait(command)
    batch = []
    assert target.take_into(batch) is command
    target.task_done()
    target.join()
    assert target.unfinished_tasks == 0


def test_q2_failed_delivery_offer_is_closed_once():
    target = create_command_queue(1)
    target.put_nowait(make_command())
    command = make_command()

    assert not deliver_command(
        command,
        target,
        timeout_s=TINY_TIMEOUT_S,
        keep_going=Gate(1),
    )
    ledger = target.accounting_snapshot()
    assert ledger.offered.commands == 0
    assert ledger.not_written.commands == 1


def test_q2_batch_append_failure_leaves_command_queued():
    target = create_command_queue(1)
    command = make_command()
    target.put_nowait(command)

    class FailingBatch(list):
        def append(self, item):
            del item
            raise MemoryError("controlled append failure")

    with pytest.raises(MemoryError, match="controlled append failure"):
        target.take_into(FailingBatch())

    assert target.qsize() == 1
    assert target.accounting_snapshot().queued.commands == 1


def test_q2_rollback_retry_and_commit_transitions_are_exact_once():
    target = create_command_queue(1)
    command = make_command()
    target.put_nowait(command)
    assert target.take_into([]) is command
    counts = CommandCounts(commands=1)

    target.mark_committing(counts)
    target.mark_retryable(counts)
    assert target.accounting_snapshot().pending.commands == 1
    target.mark_committing(counts)
    target.mark_committed(counts)

    ledger = target.accounting_snapshot()
    assert ledger.committed.commands == 1
    assert ledger.pending.commands == ledger.committing.commands == 0
    assert ledger.flows_not_persisted == ledger.events_not_written == 0


def test_q2_outcome_unknown_is_not_reported_as_not_written():
    target = create_command_queue(1)
    command = make_command()
    target.put_nowait(command)
    target.take_into([])
    counts = CommandCounts(commands=1)

    target.mark_committing(counts)
    target.mark_outcome_unknown(counts)

    ledger = target.accounting_snapshot()
    assert ledger.outcome_unknown.commands == 1
    assert ledger.not_written.commands == 0


def test_q2_event_timeout_keeps_unknown_separate_from_not_written():
    target = create_command_queue(1)
    command = make_event_command()
    target.put_nowait(command)
    batch = []
    assert target.take_into(batch) is command
    counts = CommandCounts(commands=1, events=1)
    target.mark_committing(counts)
    target.mark_outcome_unknown(counts)

    ledger = target.accounting_snapshot()
    assert ledger.outcome_unknown.events == 1
    assert ledger.events_not_written == 0


def test_q2_repeat_update_command_counts_as_command_only():
    assert command_counts(make_repeat_command()) == CommandCounts(
        commands=1,
        flow_rows=0,
        events=0,
        repeat_updates=1,
    )


def test_q2_ledger_passes_repeat_update_command_through_whitelist():
    target = create_command_queue(1)
    command = make_repeat_command()
    target.put_nowait(command)
    batch = []
    assert target.take_into(batch) is command
    counts = command_counts(command)
    target.mark_committing(counts)
    target.mark_committed(counts)

    ledger = target.accounting_snapshot()
    assert ledger.committed.commands == 1
    assert ledger.pending.commands == ledger.committing.commands == 0
    assert ledger.flows_not_persisted == ledger.events_not_written == 0


def test_deliver_command_accepts_repeat_update_command():
    target = create_command_queue(1)
    command = make_repeat_command()
    assert deliver_command(
        command,
        target,
        timeout_s=TINY_TIMEOUT_S,
        keep_going=Gate(10),
    )
    assert target.get_nowait() is command


def test_deliver_command_is_not_silently_dropped_when_downstream_is_dead():
    target = create_command_queue(1)
    target.put_nowait(make_command())
    gate = Gate(2)
    command = make_command()
    assert not deliver_command(
        command,
        target,
        timeout_s=TINY_TIMEOUT_S,
        keep_going=gate,
    )
    assert target.qsize() == 1


def test_deliver_command_waits_for_space_and_then_delivers():
    target = create_command_queue(1)
    target.put_nowait(make_command())
    calls = 0

    def keep_going() -> bool:
        nonlocal calls
        calls += 1
        if calls > 1:
            target.get_nowait()
        return True

    command = make_command()
    assert deliver_command(
        command,
        target,
        timeout_s=TINY_TIMEOUT_S,
        keep_going=keep_going,
    )
    assert target.get_nowait() is command


def test_deliver_close_puts_sentinel_into_command_queue():
    target = create_command_queue(1)
    assert deliver_close(target, timeout_s=TINY_TIMEOUT_S, keep_going=Gate(10))
    assert is_close(target.get_nowait())


def test_deliver_close_puts_sentinel_into_frame_queue():
    target = create_frame_queue(1)
    assert deliver_close(target, timeout_s=TINY_TIMEOUT_S, keep_going=Gate(10))
    assert is_close(target.get_nowait())


def test_deliver_close_reports_failure_when_stop_is_requested():
    target = create_command_queue(1)
    target.put_nowait(make_command())
    assert not deliver_close(target, timeout_s=TINY_TIMEOUT_S, keep_going=Gate(2))
    assert target.qsize() == 1


def test_report_queue_is_single_slot():
    target = create_report_queue()
    assert target.maxsize == 1
    assert take_report(target) is None


def test_report_round_trip_preserves_counters():
    target = create_report_queue()
    report = ReaderReport(
        frames_delivered=10,
        frames_dropped_queue=2,
        frames_not_delivered=1,
        frames_received=13,
        frames_dropped_driver=4,
        cause=StopCause.CANCELLED,
        detail="отменено пользователем",
    )
    publish_report(target, report)
    assert take_report(target) == report
    assert take_report(target) is None


def test_report_defaults_describe_a_clean_end_of_file():
    report = ReaderReport()
    assert report.cause is StopCause.SOURCE_EXHAUSTED
    assert report.detail is None
    assert (
        report.frames_delivered
        == report.frames_dropped_queue
        == report.frames_not_delivered
        == report.frames_received
        == report.frames_dropped_driver
        == 0
    )


def test_publishing_report_twice_is_a_bug_and_raises():
    target = create_report_queue()
    publish_report(target, ReaderReport())
    with pytest.raises(queue.Full):
        publish_report(target, ReaderReport())


def test_snapshot_slot_starts_with_initial_snapshot():
    initial = make_snapshot(0)
    slot = SnapshotSlot(initial)
    assert slot.current_snapshot() is initial


def test_snapshot_slot_publish_replaces_snapshot_whole():
    slot = SnapshotSlot(make_snapshot(0))
    published = make_snapshot(42)
    slot.publish_snapshot(published)
    assert slot.current_snapshot() is published
    assert slot.current_snapshot().frames_read == 42


def test_snapshot_latest_is_immutable():
    snapshot = make_snapshot(1)
    with pytest.raises(FrozenInstanceError):
        snapshot.frames_read = 5
