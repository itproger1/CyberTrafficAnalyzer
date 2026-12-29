"""Тесты сервиса захвата — конечный автомат сессии и учёт кадров."""

import pytest

from cybertraffic_analyzer.domain.exceptions import (
    DomainError,
    InvalidCaptureStateError,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.network.services.capture_service import (
    ALLOWED_TRANSITIONS,
    begin_close,
    complete_close,
    mark_failed,
    open_session,
    record_batch,
)

TERMINAL_FINISH_US = 2_000_000


def make_session(state=SessionState.OPEN, finished_at_us=None):
    return CaptureSession(
        id="s-1",
        kind=CaptureKind.FILE,
        source_ref="capture.pcap",
        state=state,
        started_at_us=1_000_000,
        finished_at_us=finished_at_us,
        statistics=CaptureStatistics(),
    )


def session_in(state):
    """Возвращает корректную сессию в указанном состоянии."""
    finished = TERMINAL_FINISH_US if state in (SessionState.CLOSED, SessionState.FAILED) else None
    return make_session(state=state, finished_at_us=finished)


def test_allowed_transitions_table_shape():
    expected = {
        SessionState.OPEN: frozenset({SessionState.CLOSING, SessionState.FAILED}),
        SessionState.CLOSING: frozenset({SessionState.CLOSED}),
        SessionState.CLOSED: frozenset(),
        SessionState.FAILED: frozenset(),
    }
    assert expected == ALLOWED_TRANSITIONS


def test_open_session_starts_open_with_zero_counters():
    session = open_session("s-1", CaptureKind.LIVE, "eth0", 1_000_000)
    assert session.state is SessionState.OPEN
    assert session.finished_at_us is None
    assert not session.is_terminal
    assert session.statistics == CaptureStatistics()


def test_open_session_rejects_invalid_invariants():
    with pytest.raises(DomainError):
        open_session("", CaptureKind.FILE, "capture.pcap", 1_000_000)
    with pytest.raises(DomainError):
        open_session("s-1", CaptureKind.FILE, "capture.pcap", 0)


def test_happy_path_open_closing_closed():
    session = open_session("s-1", CaptureKind.FILE, "capture.pcap", 1_000_000)
    closing = begin_close(session)
    assert closing.state is SessionState.CLOSING
    assert not closing.is_terminal
    closed = complete_close(closing, 2_000_000)
    assert closed.state is SessionState.CLOSED
    assert closed.finished_at_us == 2_000_000
    assert closed.is_terminal


def test_open_to_failed():
    session = open_session("s-1", CaptureKind.LIVE, "eth0", 1_000_000)
    failed = mark_failed(session, 2_000_000)
    assert failed.state is SessionState.FAILED
    assert failed.finished_at_us == 2_000_000
    assert failed.is_terminal


def test_transitions_do_not_mutate_source_session():
    session = open_session("s-1", CaptureKind.FILE, "capture.pcap", 1_000_000)
    begin_close(session)
    mark_failed(session, 2_000_000)
    assert session.state is SessionState.OPEN


@pytest.mark.parametrize(
    ("state", "current"),
    [
        (SessionState.CLOSING, SessionState.CLOSING),
        (SessionState.CLOSED, SessionState.CLOSED),
        (SessionState.FAILED, SessionState.FAILED),
    ],
)
def test_begin_close_rejects_non_open(state, current):
    with pytest.raises(InvalidCaptureStateError) as exc_info:
        begin_close(session_in(state))
    assert exc_info.value.current == current.value
    assert exc_info.value.target == SessionState.CLOSING.value


@pytest.mark.parametrize("state", [SessionState.OPEN, SessionState.CLOSED, SessionState.FAILED])
def test_complete_close_rejects_non_closing(state):
    with pytest.raises(InvalidCaptureStateError) as exc_info:
        complete_close(session_in(state), 3_000_000)
    assert exc_info.value.current == state.value
    assert exc_info.value.target == SessionState.CLOSED.value


@pytest.mark.parametrize(
    "state",
    [SessionState.CLOSING, SessionState.CLOSED, SessionState.FAILED],
)
def test_mark_failed_rejects_non_open(state):
    with pytest.raises(InvalidCaptureStateError) as exc_info:
        mark_failed(session_in(state), 3_000_000)
    assert exc_info.value.current == state.value
    assert exc_info.value.target == SessionState.FAILED.value


def test_close_rejects_finish_before_start():
    with pytest.raises(DomainError):
        complete_close(session_in(SessionState.CLOSING), 999_999)


def test_mark_failed_rejects_finish_before_start():
    with pytest.raises(DomainError):
        mark_failed(session_in(SessionState.OPEN), 999_999)


def test_record_batch_accumulates_from_zero():
    stats = record_batch(CaptureStatistics(), 10, 1, 2, decode_errors=3)
    assert stats.frames_received == 10
    assert stats.frames_dropped_driver == 1
    assert stats.frames_dropped_queue == 2
    assert stats.decode_errors == 3


def test_record_batch_keeps_real_byte_volume_when_source_exposes_it():
    """Raw frame volume is monotonic and remains available to Live Monitor."""
    stats = record_batch(CaptureStatistics(), 10, 0, 0, bytes_received=4096)

    assert stats.bytes_received == 4096


def test_record_batch_preserves_unknown_byte_volume():
    """Sources without byte telemetry stay explicitly unavailable."""
    stats = record_batch(CaptureStatistics(), 10, 0, 0)

    assert stats.bytes_received is None


def test_record_batch_keeps_decode_errors_when_none():
    stats = CaptureStatistics(frames_received=5, decode_errors=7)
    updated = record_batch(stats, 8, 0, 0)
    assert updated.decode_errors == 7
    assert updated.frames_received == 8


def test_record_batch_allows_equal_counters():
    stats = CaptureStatistics(frames_received=4, frames_dropped_driver=1, frames_dropped_queue=2)
    updated = record_batch(stats, 4, 1, 2)
    assert updated.frames_received == 4
    assert updated.decode_errors == 0


@pytest.mark.parametrize(
    "values",
    [(9, 5, 4, 2), (10, 4, 4, 2), (10, 5, 3, 2), (10, 5, 4, 1)],
)
def test_record_batch_rejects_decreasing_counters(values):
    stats = CaptureStatistics(
        frames_received=10,
        frames_dropped_driver=5,
        frames_dropped_queue=4,
        decode_errors=2,
    )
    with pytest.raises(DomainError):
        record_batch(stats, values[0], values[1], values[2], decode_errors=values[3])


@pytest.mark.parametrize("values", [(-1, 0, 0, 0), (0, -1, 0, 0), (0, 0, -1, 0), (0, 0, 0, -1)])
def test_record_batch_rejects_negative_counters(values):
    with pytest.raises(DomainError):
        record_batch(CaptureStatistics(), values[0], values[1], values[2], decode_errors=values[3])
