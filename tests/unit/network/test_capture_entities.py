"""Тесты сущностей контекста Network — сессия, кадры, метаданные источника."""

import pytest

from cybertraffic_analyzer.domain.exceptions import DomainError
from cybertraffic_analyzer.domain.network.entities.capture import (
    TERMINAL_SESSION_STATES,
    BatchRead,
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    NetworkInterface,
    RawFrame,
    SessionState,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)


def make_interface(**overrides):
    params = {
        "id": "eth0",
        "name": "Ethernet",
        "description": "Основной интерфейс",
        "is_loopback": False,
        "is_up": True,
        "addresses": ("192.168.0.10", "fe80::1"),
    }
    params.update(overrides)
    return NetworkInterface(**params)


def make_frame(**overrides):
    params = {
        "seq": 0,
        "captured_at_us": 1_000_000,
        "link_layer": LinkLayer.ETHERNET,
        "payload": b"\x01\x02",
        "truncated": False,
    }
    params.update(overrides)
    return RawFrame(**params)


def make_session(**overrides):
    params = {
        "id": "s-1",
        "kind": CaptureKind.FILE,
        "source_ref": "capture.pcap",
        "state": SessionState.OPEN,
        "started_at_us": 1_000_000,
        "finished_at_us": None,
        "statistics": CaptureStatistics(),
    }
    params.update(overrides)
    return CaptureSession(**params)


def make_metadata(**overrides):
    params = {
        "kind": SourceKind.FILE,
        "source_ref": "capture.pcap",
        "link_layer": LinkLayer.ETHERNET,
        "description": "Файл",
        "file_name": "capture.pcap",
        "file_bytes": 128,
        "file_sha256": "ab" * 32,
    }
    params.update(overrides)
    return SourceMetadata(**params)


def make_live_metadata(**overrides):
    params = {
        "kind": SourceKind.LIVE,
        "source_ref": "eth0",
        "link_layer": LinkLayer.ETHERNET,
        "description": "Live",
        "file_name": "",
        "file_bytes": 0,
        "file_sha256": "",
    }
    params.update(overrides)
    return SourceMetadata(**params)


def test_interface_accepts_ipv4_and_ipv6_addresses():
    interface = make_interface(
        addresses=("192.168.0.10", "fe80::1", "2001:db8::192.168.0.1", "::1"),
    )
    assert len(interface.addresses) == 4


@pytest.mark.parametrize("field", ["id", "name"])
def test_interface_rejects_empty_identifiers(field):
    with pytest.raises(DomainError):
        make_interface(**{field: ""})


@pytest.mark.parametrize(
    "address",
    [
        "",
        "1.2.3",
        "256.0.0.1",
        "01.2.3.4",
        "gg::1",
        ":::1",
        "fe80::1::2",
        "1:2:3:4:5:6:7:8:9",
        "2001:1.2.3.4::80",
        "::1.2.3",
    ],
)
def test_interface_rejects_invalid_address(address):
    with pytest.raises(DomainError):
        make_interface(addresses=(address,))


def test_frame_rejects_negative_seq():
    with pytest.raises(DomainError):
        make_frame(seq=-1)


def test_frame_rejects_non_positive_timestamp():
    with pytest.raises(DomainError):
        make_frame(captured_at_us=0)


def test_frame_rejects_non_bytes_payload():
    with pytest.raises(DomainError):
        make_frame(payload=bytearray(b"\x01"))


def test_frame_rejects_empty_payload():
    with pytest.raises(DomainError):
        make_frame(payload=b"")


def test_statistics_defaults_are_zero():
    stats = CaptureStatistics()
    assert (
        stats.frames_received
        == stats.frames_dropped_driver
        == stats.frames_dropped_queue
        == stats.decode_errors
        == 0
    )


@pytest.mark.parametrize(
    "field",
    ["frames_received", "frames_dropped_driver", "frames_dropped_queue", "decode_errors"],
)
def test_statistics_reject_negative_counters(field):
    with pytest.raises(DomainError):
        CaptureStatistics(**{field: -1})


def test_session_open_has_no_finish_and_is_not_terminal():
    session = make_session()
    assert not session.is_terminal


@pytest.mark.parametrize("state", [SessionState.CLOSED, SessionState.FAILED])
def test_terminal_states_set_matches_enum(state):
    assert state in TERMINAL_SESSION_STATES


@pytest.mark.parametrize("field", ["id", "source_ref"])
def test_session_rejects_empty_identifiers(field):
    with pytest.raises(DomainError):
        make_session(**{field: ""})


def test_session_rejects_non_positive_start():
    with pytest.raises(DomainError):
        make_session(started_at_us=0)


@pytest.mark.parametrize("state", [SessionState.CLOSED, SessionState.FAILED])
def test_terminal_session_requires_finish_moment(state):
    with pytest.raises(DomainError):
        make_session(state=state, finished_at_us=None)


@pytest.mark.parametrize("state", [SessionState.OPEN, SessionState.CLOSING])
def test_non_terminal_session_forbids_finish_moment(state):
    with pytest.raises(DomainError):
        make_session(state=state, finished_at_us=2_000_000)


def test_session_rejects_finish_before_start():
    with pytest.raises(DomainError):
        make_session(state=SessionState.CLOSED, finished_at_us=999_999)


def test_capabilities_for_live_and_file():
    live = SourceCapabilities.for_live()
    file_caps = SourceCapabilities.for_file()
    assert live.kind is SourceKind.LIVE
    assert live.reports_driver_drops and not live.supports_pacing
    assert file_caps.kind is SourceKind.FILE
    assert not file_caps.reports_driver_drops and file_caps.supports_pacing


def test_metadata_accepts_file_source():
    assert make_metadata().file_sha256 == "ab" * 32


def test_metadata_accepts_live_source():
    assert make_live_metadata().kind is SourceKind.LIVE


def test_metadata_rejects_empty_source_ref():
    with pytest.raises(DomainError):
        make_metadata(source_ref="")


def test_metadata_rejects_negative_file_bytes():
    with pytest.raises(DomainError):
        make_metadata(file_bytes=-1)


@pytest.mark.parametrize(
    "override",
    [{"file_name": "x.pcap"}, {"file_bytes": 10}, {"file_sha256": "aa"}],
)
def test_live_metadata_forbids_file_fields(override):
    with pytest.raises(DomainError):
        make_live_metadata(**override)


def test_file_metadata_requires_name_and_hash():
    with pytest.raises(DomainError):
        make_metadata(file_name="")
    with pytest.raises(DomainError):
        make_metadata(file_sha256="")


def test_batch_read_accepts_increasing_seq_with_eof():
    batch = BatchRead(frames=(make_frame(seq=0), make_frame(seq=1)), eof=True)
    assert batch.eof
    assert len(batch.frames) == 2


def test_batch_read_accepts_empty_eof_batch():
    assert BatchRead(frames=(), eof=True).frames == ()


@pytest.mark.parametrize("seqs", [(1, 1), (2, 1)])
def test_batch_read_requires_strictly_increasing_seqs(seqs):
    frames = tuple(make_frame(seq=value) for value in seqs)
    with pytest.raises(DomainError):
        BatchRead(frames=frames, eof=False)
