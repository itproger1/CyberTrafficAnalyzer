"""Интеграционные тесты ``PcapFileSource``: pace, батчи, EOF и ошибки (M9, шаг 5).

Файлы PCAP собираются побайтово во временных каталогах pytest. Паузы
воспроизведения проверяются детерминированно: модуль ``pcap_reader`` временно
получает поддельные часы (``monotonic``/``sleep``), поэтому тесты не содержат
реальных ``sleep`` и не зависят от скорости машины. Общие фикстуры запрещены
(``conftest``), хелперы автономны.

Расхождение плана и платформы (план M9 §8.2 «файл удалён между open и
read_batch»): на Windows открытый дескриптор блокирует удаление файла
(``PermissionError`` WinError 32), а буферизованный ``BufferedReader`` делает
послеопеночное усечение невидимым для чтения. Сценарий «повреждение после
успешного открытия» проверяется наблюдаемыми на всех платформах способами:
обрыв записи внутри файла (``PcapFormatError``) и срыв чтения
(``OSError`` → ``CaptureError``).
"""

import struct
import time
from pathlib import Path

import pytest

from cybertraffic_analyzer.domain.exceptions import CaptureError, DomainError, PcapFormatError
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer
from cybertraffic_analyzer.infrastructure.capture import pcap_reader
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

SESSION = "s-source"
BASE_SEC = 1_700_000_000
BASE_US = BASE_SEC * 1_000_000
STEP_US = 500_000  # полсекунды между кадрами эталонного файла

PCAP_US_LE = b"\xd4\xc3\xb2\xa1"


def pcap_global(network: int = 1) -> bytes:
    return PCAP_US_LE + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, network)


def pcap_record(sec: int, frac: int, payload: bytes) -> bytes:
    return struct.pack("<IIII", sec, frac, len(payload), len(payload)) + payload


def timed_frames(count: int, payload: bytes = b"\xaa" * 16) -> bytes:
    """``count`` записей PCAP с метками BASE_US + STEP_US·i."""
    return b"".join(
        pcap_record(BASE_SEC + (STEP_US * i) // 1_000_000, (STEP_US * i) % 1_000_000, payload)
        for i in range(count)
    )


def pcap_file(count: int, payload: bytes = b"\xaa" * 16) -> bytes:
    return pcap_global() + timed_frames(count, payload)


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


class FakeClock:
    """Поддельные часы: ``sleep`` двигает время и записывает длительности."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def install_clock(monkeypatch: pytest.MonkeyPatch, start: float = 1000.0) -> FakeClock:
    clock = FakeClock(start)
    monkeypatch.setattr(pcap_reader, "time", clock)
    return clock


def read_all(source: PcapFileSource, max_frames: int = 100) -> list:
    frames = []
    while True:
        batch = source.read_batch(max_frames, 5.0)
        frames.extend(batch.frames)
        if batch.eof:
            return frames


# --- §3: pace 0 / 1 / быстрее / медленнее (контролируемые часы) -------------------------


@pytest.mark.parametrize(
    ("pace_factor", "expected_sleeps"),
    [
        (0.0, []),
        (1.0, [0.5, 0.5]),
        (2.0, [0.25, 0.25]),
        (0.5, [1.0, 1.0]),
    ],
)
def test_pace_factor_scales_intervals_deterministically(
    tmp_path, monkeypatch, pace_factor, expected_sleeps
):
    clock = install_clock(monkeypatch)
    source = PcapFileSource(write(tmp_path, "pace.pcap", pcap_file(3)), pace_factor=pace_factor)
    source.open()
    frames = read_all(source)
    source.close()
    assert len(frames) == 3
    assert clock.sleeps == expected_sleeps


def test_no_rewait_for_already_elapsed_timestamps(tmp_path, monkeypatch):
    clock = install_clock(monkeypatch)
    source = PcapFileSource(write(tmp_path, "late.pcap", pcap_file(4)), pace_factor=1.0)
    source.open()
    try:
        source.read_batch(1, 5.0)  # первый кадр задаёт опорную точку
        clock.now += 10.0  # «реальное» время сильно опередило метки файла
        frames = read_all(source)
    finally:
        source.close()
    assert len(frames) == 3
    assert clock.sleeps == []


def test_pace_keeps_single_origin_across_batches(tmp_path, monkeypatch):
    clock = install_clock(monkeypatch)
    source = PcapFileSource(write(tmp_path, "origin.pcap", pcap_file(3)), pace_factor=1.0)
    source.open()
    try:
        for _ in range(3):
            source.read_batch(1, 5.0)
    finally:
        source.close()
    # Если бы опора сбрасывалась на каждом батче, пауз не было бы вовсе.
    assert clock.sleeps == [0.5, 0.5]


def test_elapsed_targets_skipped_between_batches(tmp_path, monkeypatch):
    clock = install_clock(monkeypatch)
    source = PcapFileSource(write(tmp_path, "gaps.pcap", pcap_file(3)), pace_factor=1.0)
    source.open()
    try:
        source.read_batch(1, 5.0)
        clock.now += 5.0  # пауза между батчами дольше интервалов файла
        read_all(source)
    finally:
        source.close()
    assert clock.sleeps == []


def test_pace_zero_is_the_fast_default(tmp_path, monkeypatch):
    clock = install_clock(monkeypatch)
    source = PcapFileSource(write(tmp_path, "fast.pcap", pcap_file(50)))
    opened_at = time.monotonic()
    source.open()
    frames = read_all(source)
    source.close()
    assert len(frames) == 50
    assert clock.sleeps == []
    assert time.monotonic() - opened_at < 5.0


# --- §3: последовательные батчи, timeout_s, EOF ------------------------------------------


def test_sequential_batches_cover_file_in_order(tmp_path):
    source = PcapFileSource(write(tmp_path, "batches.pcap", pcap_file(10)))
    source.open()
    batches = []
    try:
        while True:
            batch = source.read_batch(3, 5.0)
            batches.append(batch)
            if batch.eof:
                break
    finally:
        source.close()
    assert [len(b.frames) for b in batches] == [3, 3, 3, 1]
    assert [b.eof for b in batches] == [False, False, False, True]
    frames = [f for b in batches for f in b.frames]
    assert [f.seq for f in frames] == list(range(10))
    assert [f.captured_at_us for f in frames] == [BASE_US + STEP_US * i for i in range(10)]
    assert source.statistics().frames_received == 10


def test_timeout_s_validated_before_open_check(tmp_path):
    source = PcapFileSource(write(tmp_path, "valid.pcap", pcap_file(1)))
    with pytest.raises(DomainError, match="не менее 1"):
        source.read_batch(0, 5.0)
    with pytest.raises(DomainError, match="не менее 1"):
        source.read_batch(-5, 5.0)
    with pytest.raises(DomainError, match="положительным"):
        source.read_batch(1, 0.0)
    with pytest.raises(DomainError, match="положительным"):
        source.read_batch(1, -2.0)
    # Валидные аргументы невалидного состояния — уже CaptureError.
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(1, 5.0)


def test_timeout_s_does_not_gate_file_reading(tmp_path):
    source = PcapFileSource(write(tmp_path, "tiny.pcap", pcap_file(50)))
    source.open()
    try:
        batch = source.read_batch(50, 0.001)  # заведомо меньше времени чтения
    finally:
        source.close()
    assert len(batch.frames) == 50
    # Контракт: eof фиксируется чтением, которое увидело конец потока.
    assert not batch.eof


def test_eof_and_repeated_read_after_eof_are_idempotent(tmp_path):
    source = PcapFileSource(write(tmp_path, "eof.pcap", pcap_file(2)))
    source.open()
    first = source.read_batch(10, 5.0)
    assert first.eof and len(first.frames) == 2
    repeated = [source.read_batch(10, 5.0) for _ in range(3)]
    stats = source.statistics()
    source.close()
    assert all(b.frames == () and b.eof for b in repeated)
    assert stats.frames_received == 2


# --- §4: ошибки и жизненный цикл ----------------------------------------------------------


def test_negative_pace_factor_rejected_in_constructor():
    with pytest.raises(DomainError, match="отрицательным"):
        PcapFileSource(Path("unused.pcap"), pace_factor=-0.5)


def test_repeat_open_without_close_is_rejected(tmp_path):
    source = PcapFileSource(write(tmp_path, "twice.pcap", pcap_file(1)))
    source.open()
    try:
        with pytest.raises(CaptureError, match="уже открыт"):
            source.open()
    finally:
        source.close()


def test_open_missing_file_is_capture_error(tmp_path):
    source = PcapFileSource(tmp_path / "absent.pcap")
    with pytest.raises(CaptureError, match="недоступен"):
        source.open()


def test_read_error_mid_stream_becomes_capture_error(tmp_path, monkeypatch):
    source = PcapFileSource(write(tmp_path, "break.pcap", pcap_file(6)))
    source.open()
    completed = source.read_batch(2, 5.0)
    assert len(completed.frames) == 2

    stream = source._stream
    original = type(stream).read_frame
    calls = 0

    def failing_read_frame(self):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("имитация сбоя диска")
        return original(self)

    monkeypatch.setattr(type(stream), "read_frame", failing_read_frame)
    try:
        with pytest.raises(CaptureError, match="сорвалось"):
            source.read_batch(2, 5.0)
        # Кадры прерванного батча в статистику не попадают — учтены только завершённые.
        assert source.statistics().frames_received == 2
    finally:
        source.close()


def test_corruption_inside_file_detected_after_successful_open(tmp_path):
    # Успешное открытие, один целый кадр, затем запись с обрезанным телом.
    whole = pcap_record(BASE_SEC, 0, b"\xaa" * 16)
    broken_header = struct.pack("<IIII", BASE_SEC, 1000, 64, 64) + b"\xbb" * 8
    source = PcapFileSource(write(tmp_path, "rot.pcap", pcap_global() + whole + broken_header))
    meta = source.open()
    assert meta.link_layer is LinkLayer.ETHERNET
    try:
        first = source.read_batch(1, 5.0)
        assert len(first.frames) == 1 and not first.eof
        with pytest.raises(PcapFormatError, match="оборван"):
            source.read_batch(1, 5.0)
    finally:
        source.close()


def test_decode_error_is_caller_problem_and_source_keeps_working(tmp_path):
    garbage = b"\xde\xad\xbe\xef" * 8
    source = PcapFileSource(write(tmp_path, "decode.pcap", pcap_file(3, garbage)))
    source.open()
    decoder = ScapyPacketDecoder(SESSION)
    frames = read_all(source)
    decoded = [decoder.decode(f) for f in frames]
    stats = source.statistics()
    source.close()
    assert decoded == [None, None, None]
    assert stats.frames_received == 3
    assert stats.decode_errors == 0  # счётчик ведёт вызывающая сторона


def test_close_during_operation_then_read_is_rejected(tmp_path):
    source = PcapFileSource(write(tmp_path, "midclose.pcap", pcap_file(6)))
    source.open()
    held = source.read_batch(2, 5.0).frames
    source.close()
    # Уже прочитанные кадры остаются валидными неизменяемыми снимками.
    assert [f.seq for f in held] == [0, 1]
    assert held[0].payload == b"\xaa" * 16
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(2, 5.0)


def test_repeated_close_is_safe_and_keeps_statistics(tmp_path):
    source = PcapFileSource(write(tmp_path, "repeat.pcap", pcap_file(2)))
    source.open()
    read_all(source)
    source.close()
    source.close()
    source.close()
    assert source.statistics().frames_received == 2


def test_read_impossible_before_open_and_after_close(tmp_path):
    source = PcapFileSource(write(tmp_path, "gated.pcap", pcap_file(1)))
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(1, 5.0)
    source.open()
    read_all(source)
    source.close()
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(1, 5.0)


def test_close_failure_becomes_capture_error(tmp_path, monkeypatch):
    source = PcapFileSource(write(tmp_path, "badclose.pcap", pcap_file(1)))
    source.open()

    def failing_close():
        raise OSError("имитация отказа освобождения дескриптора")

    monkeypatch.setattr(source._handle, "close", failing_close)
    with pytest.raises(CaptureError, match="Не удалось закрыть"):
        source.close()
    # Состояние сброшено до попытки close — повторное закрытие ничего не ждёт.
    source.close()


def test_reopen_after_close_restarts_frame_numbering(tmp_path):
    source = PcapFileSource(write(tmp_path, "reopen.pcap", pcap_file(3)))
    source.open()
    first = read_all(source)
    source.close()
    source.open()
    second = read_all(source)
    stats = source.statistics()
    source.close()
    assert [f.seq for f in first] == [0, 1, 2]
    assert [f.seq for f in second] == [0, 1, 2]
    assert stats.frames_received == 6  # статистика накопительная между открытиями
