"""Юнит-тесты файлового источника PCAP/PCAPNG — побайтово настоящие файлы.

Файлы собираются через ``struct.pack`` во временных каталогах pytest: разбор
проверяется на уровне байт, без моков на месте чтения (ТЗ M9 шаг 4).
"""

import hashlib
import struct
import time
from pathlib import Path

import pytest

from cybertraffic_analyzer.domain.exceptions import CaptureError, DomainError, PcapFormatError
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, SourceKind
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource

PCAP_US_LE = b"\xd4\xc3\xb2\xa1"
PCAP_NS_LE = b"\x4d\x3c\xb2\xa1"
PCAP_US_BE = b"\xa1\xb2\xc3\xd4"
PCAP_NS_BE = b"\xa1\xb2\x3c\x4d"

PAYLOAD_A = b"\x01\x02\x03\x04"
PAYLOAD_B = b"\xff" * 8


def pcap_global(
    magic: bytes = PCAP_US_LE,
    network: int = 1,
    major: int = 2,
    snaplen: int = 65535,
) -> bytes:
    endian = "<" if magic in (PCAP_US_LE, PCAP_NS_LE) else ">"
    return magic + struct.pack(endian + "HHIIII", major, 4, 0, 0, snaplen, network)


def pcap_record(
    sec: int,
    frac: int,
    payload: bytes,
    orig_len: int | None = None,
    endian: str = "<",
) -> bytes:
    captured = len(payload)
    original = captured if orig_len is None else orig_len
    return struct.pack(endian + "IIII", sec, frac, captured, original) + payload


def ng_opt(code: int, value: bytes, endian: str = "<") -> bytes:
    return struct.pack(endian + "HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def ng_block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    total = 8 + len(body) + 4
    return struct.pack(endian + "II", block_type, total) + body + struct.pack(endian + "I", total)


def ng_shb(endian: str = "<", major: int = 1) -> bytes:
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    body = bom + struct.pack(endian + "HH", major, 0) + struct.pack(endian + "q", -1)
    return ng_block(0x0A0D0D0A, body, endian)


def ng_idb(linktype: int, tsresol: int | None = None, endian: str = "<") -> bytes:
    opts = b""
    if tsresol is not None:
        opts += ng_opt(9, bytes([tsresol]), endian)
    opts += ng_opt(0, b"", endian)
    body = struct.pack(endian + "HHI", linktype, 0, 0) + opts
    return ng_block(1, body, endian)


def ng_epb(
    iface: int,
    ticks: int,
    payload: bytes,
    orig_len: int | None = None,
    endian: str = "<",
) -> bytes:
    captured = len(payload)
    original = captured if orig_len is None else orig_len
    packet = payload + b"\x00" * (-len(payload) % 4)
    opts = ng_opt(0, b"", endian)
    body = (
        struct.pack(
            endian + "IIIII",
            iface,
            ticks >> 32,
            ticks & 0xFFFFFFFF,
            captured,
            original,
        )
        + packet
        + opts
    )
    return ng_block(6, body, endian)


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def two_frame_pcap() -> bytes:
    return (
        pcap_global()
        + pcap_record(1_000_000, 500, PAYLOAD_A)
        + pcap_record(1_000_001, 750, PAYLOAD_B)
    )


def read_all(source: PcapFileSource, max_frames: int = 100) -> list:
    frames: list = []
    while True:
        batch = source.read_batch(max_frames, 5.0)
        frames.extend(batch.frames)
        if batch.eof:
            return frames


# ---------------------------------------------------------------------------
# PCAP: базовое чтение, порядок байтов, разрешения меток
# ---------------------------------------------------------------------------


def test_open_returns_file_metadata(tmp_path):
    path = write(tmp_path, "simple.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.kind is SourceKind.FILE
    assert meta.file_name == "simple.pcap"
    assert meta.source_ref == str(path)
    assert meta.file_bytes == path.stat().st_size
    assert meta.link_layer is LinkLayer.ETHERNET
    assert meta.description == "PCAP, малый endian, микросекунды"
    source.close()


def test_reads_frames_little_endian(tmp_path):
    path = write(tmp_path, "le.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert [f.seq for f in frames] == [0, 1]
    assert [f.captured_at_us for f in frames] == [1_000_000_000_500, 1_000_001_000_750]
    assert [f.payload for f in frames] == [PAYLOAD_A, PAYLOAD_B]
    assert all(f.link_layer is LinkLayer.ETHERNET and not f.truncated for f in frames)
    source.close()


def test_reads_official_wireshark_little_endian_sample() -> None:
    """The bundled public capture exercises the real libpcap byte order."""
    sample = Path(__file__).parents[3] / "data" / "samples" / "wireshark-http.cap"
    source = PcapFileSource(sample)

    metadata = source.open()
    batch = source.read_batch(10_000, 0.1)
    source.close()

    assert metadata.file_sha256 == (
        "25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d"
    )
    assert metadata.file_bytes == 25_803
    assert metadata.description == "PCAP, малый endian, микросекунды"
    assert len(batch.frames) > 0
    assert batch.eof is True


def test_reads_frames_big_endian(tmp_path):
    data = (
        pcap_global(PCAP_US_BE)
        + pcap_record(2_000_000, 42, PAYLOAD_A, endian=">")
        + pcap_record(2_000_001, 43, PAYLOAD_B, endian=">")
    )
    path = write(tmp_path, "be.pcap", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.description == "PCAP, большой endian, микросекунды"
    frames = read_all(source)
    assert [f.captured_at_us for f in frames] == [2_000_000_000_042, 2_000_001_000_043]
    assert [f.payload for f in frames] == [PAYLOAD_A, PAYLOAD_B]
    source.close()


def test_nanosecond_resolution_truncates_to_microseconds(tmp_path):
    data = pcap_global(PCAP_NS_LE) + pcap_record(3_000_000, 1_234_567, PAYLOAD_A)
    path = write(tmp_path, "ns.pcap", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.description == "PCAP, малый endian, наносекунды"
    frames = read_all(source)
    assert frames[0].captured_at_us == 3_000_000_001_234
    source.close()


def test_big_endian_nanoseconds(tmp_path):
    data = pcap_global(PCAP_NS_BE) + pcap_record(4_000_000, 999_999, PAYLOAD_A, endian=">")
    path = write(tmp_path, "be-ns.pcap", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.description == "PCAP, большой endian, наносекунды"
    assert read_all(source)[0].captured_at_us == 4_000_000_000_999
    source.close()


@pytest.mark.parametrize(
    ("network", "expected"),
    [
        (1, LinkLayer.ETHERNET),
        (9, LinkLayer.PPP),
        (12, LinkLayer.RAW_IP),
        (101, LinkLayer.RAW_IP),
        (108, LinkLayer.LOOPBACK),
        (113, LinkLayer.LINUX_SLL),
    ],
)
def test_link_layer_mapping(tmp_path, network, expected):
    data = pcap_global(network=network) + pcap_record(1_000_000, 0, PAYLOAD_A)
    path = write(tmp_path, "link.pcap", data)
    source = PcapFileSource(path)
    assert source.open().link_layer is expected
    assert read_all(source)[0].link_layer is expected
    source.close()


def test_unknown_link_type_still_opens(tmp_path):
    data = pcap_global(network=276) + pcap_record(1_000_000, 0, PAYLOAD_A)
    path = write(tmp_path, "sll2.pcap", data)
    source = PcapFileSource(path)
    assert source.open().link_layer is LinkLayer.UNKNOWN
    frames = read_all(source)
    assert frames[0].link_layer is LinkLayer.UNKNOWN
    source.close()


def test_truncated_flag_from_original_length(tmp_path):
    data = (
        pcap_global()
        + pcap_record(1_000_000, 0, PAYLOAD_A, orig_len=100)
        + pcap_record(1_000_001, 0, PAYLOAD_B, orig_len=8)
    )
    path = write(tmp_path, "trunc.pcap", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert frames[0].truncated is True
    assert frames[1].truncated is False
    source.close()


def test_frame_exactly_at_snaplen_boundary(tmp_path):
    payload = b"\x7f" * 8
    data = pcap_global(snaplen=8) + pcap_record(1_000_000, 0, payload, orig_len=8)
    path = write(tmp_path, "snap.pcap", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert frames[0].payload == payload
    assert frames[0].truncated is False
    source.close()


# ---------------------------------------------------------------------------
# PCAP: батчи, конец файла, статистика
# ---------------------------------------------------------------------------


def test_empty_pcap_header_only_reports_eof(tmp_path):
    path = write(tmp_path, "empty.pcap", pcap_global())
    source = PcapFileSource(path)
    source.open()
    batch = source.read_batch(10, 1.0)
    assert batch.frames == ()
    assert batch.eof is True
    assert source.statistics().frames_received == 0
    source.close()


def test_batch_sizes_and_sequence_across_batches(tmp_path):
    data = pcap_global() + b"".join(pcap_record(1_000_000 + i, i, bytes([i]) * 4) for i in range(5))
    path = write(tmp_path, "five.pcap", data)
    source = PcapFileSource(path)
    source.open()
    first = source.read_batch(2, 1.0)
    second = source.read_batch(2, 1.0)
    third = source.read_batch(2, 1.0)
    assert [f.seq for f in first.frames] == [0, 1] and first.eof is False
    assert [f.seq for f in second.frames] == [2, 3] and second.eof is False
    assert [f.seq for f in third.frames] == [4] and third.eof is True
    assert source.statistics().frames_received == 5
    source.close()


def test_read_after_eof_is_idempotent(tmp_path):
    path = write(tmp_path, "one.pcap", pcap_global() + pcap_record(1_000_000, 0, PAYLOAD_A))
    source = PcapFileSource(path)
    source.open()
    read_all(source)
    for _ in range(3):
        batch = source.read_batch(10, 1.0)
        assert batch.frames == () and batch.eof is True
    assert source.statistics().frames_received == 1
    source.close()


def test_statistics_counts_received_without_driver_drops(tmp_path):
    path = write(tmp_path, "stats.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    stats = source.statistics()
    assert stats.frames_received == 0
    source.open()
    read_all(source)
    stats = source.statistics()
    assert stats.frames_received == 2
    assert stats.frames_dropped_driver == 0
    assert stats.frames_dropped_queue == 0
    assert stats.decode_errors == 0
    source.close()
    assert source.statistics().frames_received == 2


def test_capabilities_declared_before_open(tmp_path):
    path = write(tmp_path, "caps.pcap", pcap_global())
    caps = PcapFileSource(path).capabilities()
    assert caps.kind is SourceKind.FILE
    assert caps.reports_driver_drops is False
    assert caps.supports_pacing is True


# ---------------------------------------------------------------------------
# PCAP: валидация аргументов и жизненный цикл
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_frames", [0, -1])
def test_read_batch_rejects_bad_max_frames(tmp_path, max_frames):
    path = write(tmp_path, "args.pcap", pcap_global())
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(DomainError):
        source.read_batch(max_frames, 1.0)
    source.close()


@pytest.mark.parametrize("timeout_s", [0, -0.5])
def test_read_batch_rejects_bad_timeout(tmp_path, timeout_s):
    path = write(tmp_path, "args.pcap", pcap_global())
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(DomainError):
        source.read_batch(10, timeout_s)
    source.close()


def test_read_batch_requires_open(tmp_path):
    path = write(tmp_path, "closed.pcap", pcap_global())
    source = PcapFileSource(path)
    with pytest.raises(CaptureError):
        source.read_batch(10, 1.0)


def test_repeated_open_raises(tmp_path):
    path = write(tmp_path, "twice.pcap", pcap_global())
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(CaptureError):
        source.open()
    source.close()


def test_close_is_idempotent(tmp_path):
    path = write(tmp_path, "close.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()
    read_all(source)
    source.close()
    source.close()
    assert source.statistics().frames_received == 2


def test_reopen_after_close_restarts_numbering(tmp_path):
    path = write(tmp_path, "reopen.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()
    first = read_all(source)
    source.close()
    source.open()
    second = read_all(source)
    source.close()
    assert [f.seq for f in second] == [f.seq for f in first]
    assert [f.payload for f in second] == [f.payload for f in first]
    assert source.statistics().frames_received == 4


def test_missing_file_raises_capture_error(tmp_path):
    source = PcapFileSource(tmp_path / "absent.pcap")
    with pytest.raises(CaptureError) as excinfo:
        source.open()
    assert "недоступен" in str(excinfo.value)


def test_negative_pace_factor_rejected(tmp_path):
    with pytest.raises(DomainError):
        PcapFileSource(tmp_path / "x.pcap", pace_factor=-1.0)


# ---------------------------------------------------------------------------
# Повреждённые файлы
# ---------------------------------------------------------------------------


def test_empty_file_rejected(tmp_path):
    path = write(tmp_path, "zero-byte.pcap", b"")
    with pytest.raises(PcapFormatError, match="пуст"):
        PcapFileSource(path).open()


def test_unknown_magic_rejected(tmp_path):
    path = write(tmp_path, "junk.pcap", b"\xde\xad\xbe\xef" + b"\x00" * 20)
    with pytest.raises(PcapFormatError) as excinfo:
        PcapFileSource(path).open()
    assert "deadbeef" in str(excinfo.value)


def test_pcap_unsupported_major_rejected(tmp_path):
    path = write(tmp_path, "v3.pcap", pcap_global(major=3))
    with pytest.raises(PcapFormatError, match="версия PCAP"):
        PcapFileSource(path).open()


def test_truncated_global_header_rejected(tmp_path):
    path = write(tmp_path, "half-global.pcap", PCAP_US_LE + b"\x00" * 10)
    with pytest.raises(PcapFormatError, match="оборван"):
        PcapFileSource(path).open()


def test_truncated_record_header_rejected(tmp_path):
    data = pcap_global() + pcap_record(1_000_000, 0, PAYLOAD_A)[:9]
    path = write(tmp_path, "half-record.pcap", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="оборван"):
        source.read_batch(10, 1.0)


def test_truncated_record_payload_rejected(tmp_path):
    record = pcap_record(1_000_000, 0, PAYLOAD_A)[:-2]
    path = write(tmp_path, "half-payload.pcap", pcap_global() + record)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="оборван"):
        source.read_batch(10, 1.0)


def test_zero_length_record_rejected(tmp_path):
    data = pcap_global() + pcap_record(1_000_000, 0, b"")
    path = write(tmp_path, "zero-record.pcap", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="нулевой длины"):
        source.read_batch(10, 1.0)


def test_original_length_below_captured_rejected(tmp_path):
    data = pcap_global() + pcap_record(1_000_000, 0, PAYLOAD_A, orig_len=3)
    path = write(tmp_path, "bad-orig.pcap", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError) as excinfo:
        source.read_batch(10, 1.0)
    assert "испорчен" in str(excinfo.value)


def test_non_positive_timestamp_rejected(tmp_path):
    data = pcap_global() + pcap_record(0, 0, PAYLOAD_A)
    path = write(tmp_path, "zero-ts.pcap", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="метка времени") as excinfo:
        source.read_batch(10, 1.0)
    assert any(char.isalpha() and ord(char) > 0x400 for char in str(excinfo.value))


# ---------------------------------------------------------------------------
# PCAPNG: базовое чтение, интерфейсы, разрешения меток
# ---------------------------------------------------------------------------


def test_pcapng_metadata_and_frames(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_epb(0, 1_000_000, PAYLOAD_A) + ng_epb(0, 2_000_000, PAYLOAD_B)
    path = write(tmp_path, "simple.pcapng", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.description == "PCAPNG, малый endian"
    assert meta.link_layer is LinkLayer.ETHERNET
    frames = read_all(source)
    assert [f.captured_at_us for f in frames] == [1_000_000, 2_000_000]
    assert [f.payload for f in frames] == [PAYLOAD_A, PAYLOAD_B]
    source.close()


def test_pcapng_big_endian(tmp_path):
    data = ng_shb(">") + ng_idb(1, endian=">") + ng_epb(0, 1_500_000, PAYLOAD_A, endian=">")
    path = write(tmp_path, "be.pcapng", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.description == "PCAPNG, большой endian"
    assert read_all(source)[0].captured_at_us == 1_500_000
    source.close()


def test_pcapng_multiple_interfaces(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_idb(101)
        + ng_epb(0, 1_000_000, PAYLOAD_A)
        + ng_epb(1, 2_000_000, PAYLOAD_B)
        + ng_epb(0, 3_000_000, PAYLOAD_A)
    )
    path = write(tmp_path, "multi-if.pcapng", data)
    source = PcapFileSource(path)
    meta = source.open()
    assert meta.link_layer is LinkLayer.ETHERNET
    frames = read_all(source)
    assert [f.link_layer for f in frames] == [
        LinkLayer.ETHERNET,
        LinkLayer.RAW_IP,
        LinkLayer.ETHERNET,
    ]
    source.close()


def test_pcapng_if_tsresol_milliseconds(tmp_path):
    data = ng_shb() + ng_idb(1, tsresol=3) + ng_epb(0, 1_500, PAYLOAD_A)
    path = write(tmp_path, "resol-ms.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    assert read_all(source)[0].captured_at_us == 1_500_000
    source.close()


def test_pcapng_if_tsresol_nanoseconds(tmp_path):
    data = ng_shb() + ng_idb(1, tsresol=9) + ng_epb(0, 1_234_567_890, PAYLOAD_A)
    path = write(tmp_path, "resol-ns.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    assert read_all(source)[0].captured_at_us == 1_234_567
    source.close()


def test_pcapng_if_tsresol_power_of_two(tmp_path):
    data = ng_shb() + ng_idb(1, tsresol=0x80 | 10) + ng_epb(0, 1024, PAYLOAD_A)
    path = write(tmp_path, "resol-p2.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    assert read_all(source)[0].captured_at_us == 1_000_000
    source.close()


def test_pcapng_per_interface_resolution(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1, tsresol=3)
        + ng_idb(101)
        + ng_epb(0, 1_500, PAYLOAD_A)
        + ng_epb(1, 2_000_000, PAYLOAD_B)
    )
    path = write(tmp_path, "per-if-resol.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert [f.captured_at_us for f in frames] == [1_500_000, 2_000_000]
    source.close()


def test_pcapng_truncated_flag(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_epb(0, 1_000_000, PAYLOAD_A, orig_len=100)
        + ng_epb(0, 2_000_000, PAYLOAD_B, orig_len=8)
    )
    path = write(tmp_path, "trunc.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert frames[0].truncated is True
    assert frames[1].truncated is False
    source.close()


def test_pcapng_unknown_blocks_skipped(tmp_path):
    custom = ng_block(0x8001, b"\x11" * 8)
    data = (
        ng_shb()
        + ng_idb(1)
        + custom
        + ng_epb(0, 1_000_000, PAYLOAD_A)
        + custom
        + ng_epb(0, 2_000_000, PAYLOAD_B)
    )
    path = write(tmp_path, "custom-blocks.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    assert [f.payload for f in read_all(source)] == [PAYLOAD_A, PAYLOAD_B]
    source.close()


def test_pcapng_new_section_resets_interfaces(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_epb(0, 1_000_000, PAYLOAD_A)
        + ng_shb()
        + ng_idb(101)
        + ng_epb(0, 2_000_000, PAYLOAD_B)
    )
    path = write(tmp_path, "two-sections.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    assert [f.link_layer for f in frames] == [LinkLayer.ETHERNET, LinkLayer.RAW_IP]
    source.close()


def test_pcapng_empty_section_reports_eof(tmp_path):
    path = write(tmp_path, "no-epb.pcapng", ng_shb() + ng_idb(1))
    source = PcapFileSource(path)
    source.open()
    batch = source.read_batch(10, 1.0)
    assert batch.frames == () and batch.eof is True
    source.close()


# ---------------------------------------------------------------------------
# PCAPNG: повреждённые структуры
# ---------------------------------------------------------------------------


def test_pcapng_bad_bom_rejected(tmp_path):
    bom = b"\xde\xad\xbe\xef"
    body = bom + struct.pack("<HH", 1, 0) + struct.pack("<q", -1)
    path = write(tmp_path, "bad-bom.pcapng", ng_block(0x0A0D0D0A, body))
    with pytest.raises(PcapFormatError, match="порядка байтов"):
        PcapFileSource(path).open()


def test_pcapng_unsupported_major_rejected(tmp_path):
    path = write(tmp_path, "v2.pcapng", ng_shb(major=2))
    with pytest.raises(PcapFormatError, match="версия PCAPNG"):
        PcapFileSource(path).open()


def test_pcapng_shb_length_mismatch_rejected(tmp_path):
    block = ng_shb()
    bad = block[:4] + struct.pack("<I", 24) + block[8:]
    path = write(tmp_path, "shb-len.pcapng", bad)
    with pytest.raises(PcapFormatError, match="заголовка секции"):
        PcapFileSource(path).open()


def test_pcapng_block_length_mismatch_rejected(tmp_path):
    block = ng_epb(0, 1_000_000, PAYLOAD_A)
    bad = block[:-4] + struct.pack("<I", 999)
    data = ng_shb() + ng_idb(1) + bad
    path = write(tmp_path, "epb-tail.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="не совпадают"):
        source.read_batch(10, 1.0)


def test_pcapng_block_length_not_aligned_rejected(tmp_path):
    bad = struct.pack("<II", 0x8001, 21) + b"\x00" * 8 + struct.pack("<I", 21)
    data = ng_shb() + ng_idb(1) + bad
    path = write(tmp_path, "unaligned.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="длина блока"):
        source.read_batch(10, 1.0)


def test_pcapng_truncated_block_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_epb(0, 1_000_000, PAYLOAD_A)[:-4]
    path = write(tmp_path, "half-epb.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="оборван"):
        source.read_batch(10, 1.0)


def test_pcapng_unknown_interface_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_epb(5, 1_000_000, PAYLOAD_A)
    path = write(tmp_path, "bad-iface.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="интерфейс"):
        source.read_batch(10, 1.0)


def test_pcapng_epb_without_idb_rejected(tmp_path):
    data = ng_shb() + ng_epb(0, 1_000_000, PAYLOAD_A)
    path = write(tmp_path, "no-idb.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="интерфейс"):
        source.read_batch(10, 1.0)


def test_pcapng_missing_payload_option_rejected(tmp_path):
    body = struct.pack("<IIIII", 0, 0, 1_000_000, 4, 4)
    data = ng_shb() + ng_idb(1) + ng_block(6, body)
    path = write(tmp_path, "no-payload.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="оборван"):
        source.read_batch(10, 1.0)


def test_pcapng_payload_length_mismatch_rejected(tmp_path):
    body = struct.pack("<IIIII", 0, 0, 1_000_000, 8, 8) + PAYLOAD_A
    data = ng_shb() + ng_idb(1) + ng_block(6, body)
    path = write(tmp_path, "cap-len.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="оборван"):
        source.read_batch(10, 1.0)


def test_pcapng_zero_length_epb_rejected(tmp_path):
    body = struct.pack("<IIIII", 0, 0, 1_000_000, 0, 0) + ng_opt(0, b"")
    data = ng_shb() + ng_idb(1) + ng_block(6, body)
    path = write(tmp_path, "zero-epb.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="нулевой длины"):
        source.read_batch(10, 1.0)


def test_pcapng_bad_tsresol_size_rejected(tmp_path):
    opts = ng_opt(9, b"\x06\x00") + ng_opt(0, b"")
    idb_body = struct.pack("<HHI", 1, 0, 0) + opts
    data = ng_shb() + ng_block(1, idb_body) + ng_epb(0, 1_000_000, PAYLOAD_A)
    path = write(tmp_path, "bad-tsresol.pcapng", data)
    with pytest.raises(PcapFormatError, match="if_tsresol"):
        source = PcapFileSource(path)
        source.open()


def test_pcapng_zero_timestamp_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_epb(0, 0, PAYLOAD_A)
    path = write(tmp_path, "zero-ts.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="метка времени"):
        source.read_batch(10, 1.0)


# ---------------------------------------------------------------------------
# Целостность файла и ошибки чтения
# ---------------------------------------------------------------------------


def test_sha256_matches_hashlib_reference(tmp_path):
    data = two_frame_pcap()
    path = write(tmp_path, "hash.pcap", data)
    meta = PcapFileSource(path).open()
    assert meta.file_sha256 == hashlib.sha256(data).hexdigest()
    assert meta.file_bytes == len(data)


def test_file_is_never_modified(tmp_path):
    data = two_frame_pcap()
    path = write(tmp_path, "readonly.pcap", data)
    source = PcapFileSource(path)
    source.open()
    read_all(source)
    source.close()
    assert path.read_bytes() == data


def test_read_error_becomes_capture_error(tmp_path, monkeypatch):
    path = write(tmp_path, "io-error.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()

    def boom() -> None:
        raise OSError("диск отвалился")

    monkeypatch.setattr(source._stream, "read_frame", boom)
    with pytest.raises(CaptureError, match="сорвалось"):
        source.read_batch(10, 1.0)


def test_read_after_close_raises_capture_error(tmp_path):
    path = write(tmp_path, "after-close.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()
    source.close()
    with pytest.raises(CaptureError):
        source.read_batch(10, 1.0)


# ---------------------------------------------------------------------------
# Воспроизведение таймингов (pace_factor)
# ---------------------------------------------------------------------------


def paced_pcap(interval_us: int, frames: int = 3) -> bytes:
    base = 1_000_000_000_000
    records = b"".join(
        pcap_record(
            (base + i * interval_us) // 1_000_000,
            (base + i * interval_us) % 1_000_000,
            bytes([i]) * 4,
        )
        for i in range(frames)
    )
    return pcap_global() + records


def test_pace_zero_has_no_delays(tmp_path):
    path = write(tmp_path, "pace0.pcap", paced_pcap(50_000))
    source = PcapFileSource(path, pace_factor=0.0)
    source.open()
    started = time.monotonic()
    frames = read_all(source)
    elapsed = time.monotonic() - started
    assert len(frames) == 3
    assert elapsed < 0.5
    source.close()


def test_pace_one_keeps_original_intervals(tmp_path):
    path = write(tmp_path, "pace1.pcap", paced_pcap(50_000))
    source = PcapFileSource(path, pace_factor=1.0)
    source.open()
    started = time.monotonic()
    read_all(source)
    elapsed = time.monotonic() - started
    assert 0.08 <= elapsed < 2.0
    source.close()


def test_pace_faster_shortens_intervals(tmp_path):
    path = write(tmp_path, "pace2.pcap", paced_pcap(50_000))
    source = PcapFileSource(path, pace_factor=2.0)
    source.open()
    started = time.monotonic()
    read_all(source)
    elapsed = time.monotonic() - started
    assert 0.035 <= elapsed < 2.0
    source.close()


def test_pace_slower_lengthens_intervals(tmp_path):
    path = write(tmp_path, "pace-half.pcap", paced_pcap(50_000))
    source = PcapFileSource(path, pace_factor=0.5)
    source.open()
    started = time.monotonic()
    read_all(source)
    elapsed = time.monotonic() - started
    assert elapsed >= 0.16
    source.close()


def test_pace_spans_batch_boundaries(tmp_path):
    path = write(tmp_path, "pace-batches.pcap", paced_pcap(50_000))
    source = PcapFileSource(path, pace_factor=1.0)
    source.open()
    started = time.monotonic()
    total = 0
    while True:
        batch = source.read_batch(1, 5.0)
        total += len(batch.frames)
        if batch.eof:
            break
    elapsed = time.monotonic() - started
    assert total == 3
    assert elapsed >= 0.08
    source.close()


# ---------------------------------------------------------------------------
# Детерминизм
# ---------------------------------------------------------------------------


def test_reopen_produces_identical_frames(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_idb(113, tsresol=3)
        + ng_epb(0, 1_000_000, PAYLOAD_A)
        + ng_epb(1, 2_500, PAYLOAD_B)
    )
    path = write(tmp_path, "determinism.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    first = [(f.captured_at_us, f.link_layer, f.payload) for f in read_all(source)]
    source.close()
    source.open()
    second = [(f.captured_at_us, f.link_layer, f.payload) for f in read_all(source)]
    source.close()
    assert first == second


# ---------------------------------------------------------------------------
# Граничные обрывы структур и отказ освобождения дескриптора
# ---------------------------------------------------------------------------


def test_pcap_record_header_without_payload_rejected(tmp_path):
    data = pcap_global() + struct.pack("<IIII", 1_000_000, 0, 4, 4)
    path = write(tmp_path, "no-payload.pcap", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="внутри записи"):
        read_all(source)
    source.close()


def test_pcap_global_header_only_magic_rejected(tmp_path):
    path = write(tmp_path, "only-magic.pcap", PCAP_US_LE)
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="внутри глобального заголовка"):
        source.open()


def test_pcapng_shb_without_length_rejected(tmp_path):
    path = write(tmp_path, "shb-magic.pcapng", b"\x0a\x0d\x0d\x0a")
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="заголовке секции"):
        source.open()


def test_pcapng_shb_without_version_rejected(tmp_path):
    data = b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28)
    path = write(tmp_path, "shb-len.pcapng", data)
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="заголовке секции"):
        source.open()


def test_pcapng_shb_without_tail_rejected(tmp_path):
    data = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack("<I", 28)
        + b"\x4d\x3c\x2b\x1a"
        + struct.pack("<HH", 1, 0)
        + struct.pack("<q", -1)
    )
    path = write(tmp_path, "shb-no-tail.pcapng", data)
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="заголовке секции"):
        source.open()


def test_pcapng_shb_tail_mismatch_rejected(tmp_path):
    data = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack("<I", 28)
        + b"\x4d\x3c\x2b\x1a"
        + struct.pack("<HH", 1, 0)
        + struct.pack("<q", -1)
        + struct.pack("<I", 999)
    )
    path = write(tmp_path, "shb-bad-tail.pcapng", data)
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="не совпадают"):
        source.open()


def test_pcapng_block_body_missing_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + struct.pack("<II", 6, 24)
    path = write(tmp_path, "no-body.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="теле блока"):
        read_all(source)
    source.close()


def test_pcapng_epb_too_short_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_block(6, b"")
    path = write(tmp_path, "short-epb.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="слишком короткий"):
        read_all(source)
    source.close()


def test_pcapng_epb_original_shorter_than_captured_rejected(tmp_path):
    data = ng_shb() + ng_idb(1) + ng_epb(0, 1_000_000, PAYLOAD_A, orig_len=2)
    path = write(tmp_path, "bad-orig.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="испорчен"):
        read_all(source)
    source.close()


def test_pcapng_option_value_runs_past_block_rejected(tmp_path):
    opts = struct.pack("<HH", 9, 8) + b"\x01\x02"
    body = struct.pack("<HHI", 1, 0, 0) + opts + b"\x00\x00"
    data = ng_shb() + ng_block(1, body)
    path = write(tmp_path, "cut-option.pcapng", data)
    source = PcapFileSource(path)
    with pytest.raises(PcapFormatError, match="обрезана"):
        source.open()


def test_pcapng_options_without_end_marker_rejected(tmp_path):
    opts = ng_opt(1, b"x")
    body = struct.pack("<IIIII", 0, 0, 1_000_000, 1, 1) + b"x\x00\x00\x00" + opts
    data = ng_shb() + ng_idb(1) + ng_block(6, body)
    path = write(tmp_path, "no-eoo.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    with pytest.raises(PcapFormatError, match="маркер конца"):
        read_all(source)
    source.close()


def test_idb_after_epb_registers_new_interface(tmp_path):
    data = (
        ng_shb()
        + ng_idb(1)
        + ng_epb(0, 1_000_000, PAYLOAD_A)
        + ng_idb(113)
        + ng_epb(1, 2_000_000, PAYLOAD_B)
    )
    path = write(tmp_path, "late-idb.pcapng", data)
    source = PcapFileSource(path)
    source.open()
    frames = read_all(source)
    source.close()
    assert [f.link_layer for f in frames] == [LinkLayer.ETHERNET, LinkLayer.LINUX_SLL]
    assert [f.captured_at_us for f in frames] == [1_000_000, 2_000_000]


def test_close_failure_raises_capture_error(tmp_path, monkeypatch):
    class _CloseFails:
        def close(self) -> None:
            raise OSError("дескриптор занят")

    path = write(tmp_path, "simple.pcap", two_frame_pcap())
    source = PcapFileSource(path)
    source.open()
    real_handle = source._handle
    monkeypatch.setattr(source, "_handle", _CloseFails())
    try:
        with pytest.raises(CaptureError, match="Не удалось закрыть"):
            source.close()
    finally:
        real_handle.close()


def test_pace_does_not_sleep_for_past_timestamps(tmp_path):
    data = (
        pcap_global() + pcap_record(2_000_000, 0, PAYLOAD_A) + pcap_record(1_000_000, 0, PAYLOAD_B)
    )
    path = write(tmp_path, "backwards.pcap", data)
    source = PcapFileSource(path, pace_factor=1.0)
    source.open()
    started = time.monotonic()
    frames = read_all(source)
    elapsed = time.monotonic() - started
    source.close()
    assert len(frames) == 2
    assert elapsed < 0.5
