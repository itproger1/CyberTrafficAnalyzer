"""Юнит-тесты живого источника Windows — фиктивные сокеты, без реальных сетей.

Npcap на машине разработки отсутствует, а тесты не должны требовать
привилегий и интерфейсов: scapy подменяется на границе адаптера —
``_open_live_socket`` (план §8.4), статистика драйвера — на
``_driver_stats_supported``/``_read_driver_drops`` (шаг 6 §3).
"""

import ctypes
import sys
import threading
import time
from collections import deque
from types import SimpleNamespace

import pytest

from cybertraffic_analyzer.domain.exceptions import (
    CaptureError,
    DomainError,
    PlatformCapabilityError,
)
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, SourceKind
from cybertraffic_analyzer.infrastructure.capture import live_source_windows as lsw
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import (
    _LINKTYPE_MAP as PCAP_LINKTYPE_MAP,
)

PAYLOAD_A = b"\x01\x02\x03\x04"
PAYLOAD_B = b"\xff" * 6
TS_A = 1_700_000_000.5
TS_B = 1_700_000_001.25


class FakeEndpoint:
    """Кольцо захвата scapy по скрипту: ``(метка, байты)`` либо ``(None, None)``."""

    def __init__(self, packets=(), datalink: int = 1) -> None:
        self.pcap = object()
        self._queue = deque(packets)
        self._datalink = datalink
        self.error: Exception | None = None

    def next(self):
        if self.error is not None:
            raise self.error
        if not self._queue:
            return None, None
        return self._queue.popleft()

    def datalink(self) -> int:
        return self._datalink


class FakeSocket:
    """Захват-сокет scapy: управляемая готовность, счётчик закрытий."""

    def __init__(self, packets=(), datalink: int = 1, ready: bool = True) -> None:
        self.pcap_fd = FakeEndpoint(packets=packets, datalink=datalink)
        self.ready = ready
        self.select_calls = 0
        self.close_calls = 0
        self.select_error: Exception | None = None
        self.close_error: Exception | None = None

    def select(self, sockets, remain=None):
        self.select_calls += 1
        if self.select_error is not None:
            raise self.select_error
        return list(sockets) if self.ready else []

    def close(self) -> None:
        if self.close_error is not None:
            raise self.close_error
        self.close_calls += 1


class FakeClock:
    """Часы с детерминированным шагом — проверка таймаута без реального ожидания."""

    def __init__(self, step: float = 0.05) -> None:
        self.step = step
        self.now = 0.0

    def monotonic(self) -> float:
        value = self.now
        self.now += self.step
        return value


def install_fake_windows_api(monkeypatch, rows: object) -> None:
    """Подменяет Windows system interface API at the Scapy adapter boundary."""
    monkeypatch.setattr(lsw, "_windows_if_list", lambda: rows)


def make_source(
    monkeypatch,
    device: str = "eth0",
    packets=(),
    datalink: int = 1,
    ready: bool = True,
    stats_supported: bool = True,
    drops: int = 0,
    drops_error: str | None = None,
):
    """Собирает источник с подменёнными точками scapy и статистики драйвера.

    Возвращает источник, сокет и журнал обращений к статистике драйвера;
    величина ``drops`` мутабельна через ``holder`` — снимки после close().
    """
    socket = FakeSocket(packets=packets, datalink=datalink, ready=ready)
    monkeypatch.setattr(lsw, "_open_live_socket", lambda used: socket)
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: stats_supported)
    holder = {"drops": drops}
    calls: list[object] = []

    def fake_drops(handle):
        calls.append(handle)
        if drops_error is not None:
            raise OSError(drops_error)
        return holder["drops"]

    monkeypatch.setattr(lsw, "_read_driver_drops", fake_drops)
    source = lsw.WindowsLiveSource(device)
    return source, socket, calls


# ---------------------------------------------------------------------------
# Перечисление интерфейсов (шаг 6 §2: обнаружение и выбор)
# ---------------------------------------------------------------------------


def test_available_interfaces_sorts_maps_fields_and_filters_addresses(monkeypatch):
    install_fake_windows_api(
        monkeypatch,
        [
            {
                "name": "Ethernet 2",
                "guid": "GUID-b",
                "description": "Realtek PCIe GbE",
                "type": 6,
                "ips": ["192.168.0.10", "fe80::1%eth2", "2001:db8::1", "не-адрес"],
            },
            {
                "name": "Loopback",
                "guid": "GUID-a",
                "type": 24,
                "ips": ["127.0.0.1"],
            },
        ],
    )
    interfaces = lsw.available_interfaces()
    assert [item.id for item in interfaces] == ["GUID-b", "GUID-a"]
    ethernet, loopback = interfaces
    assert not ethernet.is_loopback and ethernet.is_up
    assert ethernet.description == "Realtek PCIe GbE"
    assert ethernet.addresses == ("192.168.0.10", "2001:db8::1")
    assert loopback.is_loopback and loopback.is_up
    assert loopback.description == "Loopback"


def test_available_interfaces_falls_back_and_skips_invalid_rows(monkeypatch):
    install_fake_windows_api(
        monkeypatch,
        [
            {"name": "OnlyName", "ips": ["10.0.0.1"]},
            {"guid": "GUID-only", "description": "Adapter without friendly name"},
            {"description": "no stable identity"},
            None,
            "malformed",
        ],
    )
    interfaces = lsw.available_interfaces()
    assert [item.id for item in interfaces] == ["OnlyName", "GUID-only"]
    assert interfaces[0].name == "OnlyName"
    assert interfaces[0].description == "OnlyName"
    assert interfaces[0].is_up
    assert not interfaces[1].is_up


def test_available_interfaces_accepts_missing_optional_fields(monkeypatch):
    install_fake_windows_api(monkeypatch, [{"name": "Wi-Fi"}])

    interfaces = lsw.available_interfaces()

    assert interfaces[0].id == "Wi-Fi"
    assert interfaces[0].description == "Wi-Fi"
    assert interfaces[0].addresses == ()


def test_available_interfaces_skips_service_rows_from_windows_api(monkeypatch):
    """Фильтры NDIS, WAN Miniport'ы и туннели не должны заслонять адаптер.

    Набор повторяет реальное перечисление Windows: на машине из 35 записей
    осмысленных адаптеров три, остальные — служебные обёртки.
    """
    install_fake_windows_api(
        monkeypatch,
        [
            {
                "name": "Ethernet 2",
                "guid": "GUID-adapter",
                "description": "Realtek PCIe GbE Family Controller",
                "type": 6,
                "ips": ["192.168.238.101"],
            },
            {
                "name": "Ethernet 2 - Kaspersky Lab NDIS 6 Filter-0000",
                "guid": "GUID-ndis-filter",
                "description": "Ethernet 2 - Kaspersky Lab NDIS 6 Filter-0000",
                "type": 6,
                "ips": [],
            },
            {
                "name": "Ethernet 2 - QoS Packet Scheduler-0000",
                "guid": "GUID-qos",
                "description": "Ethernet 2 - QoS Packet Scheduler-0000",
                "type": 6,
                "ips": [],
            },
            {
                "name": "Подключение по локальной сети* 1",
                "guid": "GUID-wan",
                "description": "WAN Miniport (SSTP)",
                "type": 23,
                "ips": [],
            },
            {
                "name": "Teredo Tunneling Pseudo-Interface",
                "guid": "GUID-teredo",
                "description": "Microsoft Teredo Tunneling Adapter",
                "type": 131,
                "ips": [],
            },
            {
                "name": "Ethernet (отладчик ядра)",
                "guid": "GUID-kd",
                "description": "Microsoft Kernel Debug Network Adapter",
                "type": 6,
                "ips": [],
            },
            {
                "name": "Ethernet",
                "guid": "GUID-vpn",
                "description": (
                    "Cisco AnyConnect Secure Mobility Client Virtual Miniport "
                    "Adapter for Windows x64"
                ),
                "type": 6,
                "ips": [],
            },
        ],
    )

    interfaces = lsw.available_interfaces()

    assert [item.id for item in interfaces] == ["GUID-adapter", "GUID-vpn"]
    assert interfaces[0].is_up
    assert not interfaces[1].is_up


def test_available_interfaces_keeps_addressed_row_with_binding_suffix(monkeypatch):
    """Суффикс привязки не прячет интерфейс, уже получивший адрес."""
    install_fake_windows_api(
        monkeypatch,
        [{"name": "Ethernet 2 - Custom Filter-0000", "guid": "GUID-x", "ips": ["10.0.0.5"]}],
    )

    interfaces = lsw.available_interfaces()

    assert [item.id for item in interfaces] == ["GUID-x"]
    assert interfaces[0].is_up


def test_available_interfaces_detects_loopback_by_if_type(monkeypatch):
    install_fake_windows_api(
        monkeypatch,
        [{"name": "Localhost", "guid": "GUID-lo", "type": 24, "ips": ["127.0.0.1"]}],
    )

    interfaces = lsw.available_interfaces()

    assert interfaces[0].is_loopback
    assert interfaces[0].is_up


@pytest.mark.parametrize("rows", [[], None])
def test_available_interfaces_returns_empty_for_empty_or_invalid_api_result(monkeypatch, rows):
    install_fake_windows_api(monkeypatch, rows)

    assert lsw.available_interfaces() == ()


def test_available_interfaces_without_scapy_raises_platform_error(monkeypatch):
    def unavailable():
        raise PlatformCapabilityError("Scapy Windows interface enumeration is unavailable")

    monkeypatch.setattr(lsw, "_windows_if_list", unavailable)
    with pytest.raises(PlatformCapabilityError, match="Scapy"):
        lsw.available_interfaces()


def test_available_interfaces_on_non_windows_raises_platform_error(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(PlatformCapabilityError, match="Windows"):
        lsw.available_interfaces()


# ---------------------------------------------------------------------------
# Конструктор и возможности
# ---------------------------------------------------------------------------


def test_constructor_rejects_empty_device(monkeypatch):
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: True)
    with pytest.raises(DomainError, match="пустым"):
        lsw.WindowsLiveSource("")


def test_constructor_on_non_windows_raises_platform_error(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(PlatformCapabilityError, match="Windows"):
        lsw.WindowsLiveSource("eth0")


def test_capabilities_available_before_open_and_reflect_probe(monkeypatch):
    source, _, _ = make_source(monkeypatch, stats_supported=True)
    caps = source.capabilities()
    assert caps.kind is SourceKind.LIVE
    assert caps.reports_driver_drops is True
    assert caps.supports_pacing is False
    quiet, _, _ = make_source(monkeypatch, stats_supported=False)
    assert quiet.capabilities().reports_driver_drops is False


# ---------------------------------------------------------------------------
# Открытие / чтение / закрытие (шаг 6 §2, §4)
# ---------------------------------------------------------------------------


def test_open_returns_live_metadata_and_close_is_idempotent(monkeypatch):
    source, socket, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)])
    meta = source.open()
    assert meta.kind is SourceKind.LIVE
    assert meta.source_ref == "eth0"
    assert meta.link_layer is LinkLayer.ETHERNET
    assert meta.description == "живой захват Npcap на устройстве eth0"
    assert meta.file_name == "" and meta.file_bytes == 0 and meta.file_sha256 == ""
    source.close()
    source.close()
    assert socket.close_calls == 1


def test_open_twice_raises_capture_error(monkeypatch):
    source, _, _ = make_source(monkeypatch)
    source.open()
    with pytest.raises(CaptureError, match="уже открыт"):
        source.open()


def test_read_batch_before_open_raises_capture_error(monkeypatch):
    source, _, _ = make_source(monkeypatch)
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(10, 1.0)


def test_read_batch_rejects_bad_arguments_before_state_check(monkeypatch):
    source, _, _ = make_source(monkeypatch)
    with pytest.raises(DomainError, match="не менее 1"):
        source.read_batch(0, 1.0)
    with pytest.raises(DomainError, match="положительным"):
        source.read_batch(5, 0.0)


def test_read_close_reopen_resets_frame_numbering(monkeypatch):
    source, socket, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)])
    source.open()
    first = source.read_batch(1, 0.05)
    assert [frame.seq for frame in first.frames] == [0]
    source.close()
    socket.pcap_fd._queue.append((TS_A, PAYLOAD_A))
    source.open()
    second = source.read_batch(1, 0.05)
    assert [frame.seq for frame in second.frames] == [0]


def test_read_batch_returns_frames_with_domain_fields(monkeypatch):
    source, _, _ = make_source(
        monkeypatch,
        packets=[(TS_A, PAYLOAD_A), (TS_B, PAYLOAD_B)],
        datalink=113,
    )
    source.open()
    batch = source.read_batch(10, 0.05)
    assert batch.eof is False
    assert [frame.seq for frame in batch.frames] == [0, 1]
    assert [frame.captured_at_us for frame in batch.frames] == [
        1_700_000_000_500_000,
        1_700_000_001_250_000,
    ]
    assert [frame.payload for frame in batch.frames] == [PAYLOAD_A, PAYLOAD_B]
    assert all(frame.link_layer is LinkLayer.LINUX_SLL for frame in batch.frames)
    assert all(frame.truncated is False for frame in batch.frames)


def test_unknown_datalink_maps_to_unknown_link_layer(monkeypatch):
    source, _, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)], datalink=999)
    assert source.open().link_layer is LinkLayer.UNKNOWN
    batch = source.read_batch(1, 0.05)
    assert batch.frames[0].link_layer is LinkLayer.UNKNOWN


@pytest.mark.parametrize("datalink", [228, 229])
def test_raw_ip_datalink_maps_to_raw_ip_link_layer(monkeypatch, datalink):
    """LINKTYPE_IPV4/LINKTYPE_IPV6 обязаны совпадать с таблицей pcap_reader.

    Расхождение таблиц файлового и живого источника молча превращает каждый
    кадр raw-захвата в UNKNOWN, и декодер отбраковывает весь трафик.
    """
    source, _, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)], datalink=datalink)
    assert source.open().link_layer is LinkLayer.RAW_IP
    assert PCAP_LINKTYPE_MAP[datalink] is LinkLayer.RAW_IP
    batch = source.read_batch(1, 0.05)
    assert batch.frames[0].link_layer is LinkLayer.RAW_IP


def test_live_and_file_linktype_tables_do_not_diverge():
    """Одна таблица LINKTYPE на оба источника — именованный контракт модуля."""
    assert lsw._LINKTYPE_MAP == PCAP_LINKTYPE_MAP


def test_empty_payload_frames_are_skipped(monkeypatch):
    source, _, _ = make_source(
        monkeypatch,
        packets=[(TS_A, b""), (TS_B, PAYLOAD_B)],
    )
    source.open()
    batch = source.read_batch(1, 0.05)
    assert [frame.payload for frame in batch.frames] == [PAYLOAD_B]


def test_non_positive_timestamp_raises_capture_error(monkeypatch):
    source, _, _ = make_source(monkeypatch, packets=[(0.0, PAYLOAD_A)])
    source.open()
    with pytest.raises(CaptureError, match="метка времени"):
        source.read_batch(1, 0.05)


# ---------------------------------------------------------------------------
# Таймаут, границы партии, последовательные чтения (шаг 6 §4)
# ---------------------------------------------------------------------------


def test_timeout_returns_empty_batch_without_error(monkeypatch):
    clock = FakeClock(step=0.05)
    monkeypatch.setattr(lsw, "time", SimpleNamespace(monotonic=clock.monotonic))
    source, socket, _ = make_source(monkeypatch, ready=False, stats_supported=False)
    source.open()
    batch = source.read_batch(5, 0.2)
    assert batch.frames == ()
    assert batch.eof is False
    assert socket.select_calls > 0


def test_batch_never_exceeds_max_frames_and_numbering_continues(monkeypatch):
    clock = FakeClock(step=0.05)
    monkeypatch.setattr(lsw, "time", SimpleNamespace(monotonic=clock.monotonic))
    packets = [(TS_A + index, bytes([index])) for index in range(1, 6)]
    source, _, _ = make_source(monkeypatch, packets=packets, stats_supported=False)
    source.open()
    first = source.read_batch(2, 0.2)
    second = source.read_batch(2, 0.2)
    third = source.read_batch(2, 0.2)
    assert [frame.seq for frame in first.frames] == [0, 1]
    assert [frame.seq for frame in second.frames] == [2, 3]
    assert [frame.seq for frame in third.frames] == [4]
    tail = source.read_batch(2, 0.2)
    assert tail.frames == () and tail.eof is False


def test_close_during_waiting_read_returns_empty_batch_promptly(monkeypatch):
    source, socket, _ = make_source(monkeypatch, ready=False, stats_supported=False)
    source.open()
    outcome: dict = {}

    def worker() -> None:
        try:
            outcome["batch"] = source.read_batch(5, 10.0)
        except Exception as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=worker)
    thread.start()
    deadline = time.monotonic() + 2.0
    while socket.select_calls == 0 and time.monotonic() < deadline:
        time.sleep(0.005)
    started = time.monotonic()
    source.close()
    thread.join(timeout=5.0)
    assert not thread.is_alive(), "read_batch не вернулся после close()"
    assert "error" not in outcome
    assert outcome["batch"].frames == ()
    assert time.monotonic() - started < 10.0


# ---------------------------------------------------------------------------
# Ошибки окружения и scapy (шаг 6 §2, §4)
# ---------------------------------------------------------------------------


def test_missing_npcap_raises_platform_capability_error(monkeypatch):
    def factory(device: str):
        raise ImportError("cannot load wpcap.dll")

    monkeypatch.setattr(lsw, "_open_live_socket", factory)
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: False)
    source = lsw.WindowsLiveSource("eth0")
    with pytest.raises(PlatformCapabilityError, match="Npcap"):
        source.open()
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(1, 1.0)


def test_missing_privileges_raises_platform_capability_error(monkeypatch):
    def factory(device: str):
        raise OSError("DPCAP_OPEN_FAILED: Permission denied")

    monkeypatch.setattr(lsw, "_open_live_socket", factory)
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: True)
    source = lsw.WindowsLiveSource("eth0")
    with pytest.raises(PlatformCapabilityError, match="администратора"):
        source.open()


def test_unavailable_device_raises_capture_error(monkeypatch):
    def factory(device: str):
        raise OSError("No such device exists")

    monkeypatch.setattr(lsw, "_open_live_socket", factory)
    monkeypatch.setattr(lsw, "_driver_stats_supported", lambda: True)
    source = lsw.WindowsLiveSource("eth0")
    with pytest.raises(CaptureError, match="недоступен"):
        source.open()


def test_interface_disconnect_detected_via_stats_probe(monkeypatch):
    source, _, calls = make_source(
        monkeypatch,
        ready=False,
        stats_supported=True,
        drops_error="interface went away",
    )
    source.open()
    with pytest.raises(CaptureError, match="Статистика драйвера"):
        source.read_batch(5, 0.05)
    assert calls, "пустая партия не пробила статистику драйвера"


def test_scapy_read_error_becomes_capture_error(monkeypatch):
    source, socket, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)])
    source.open()
    socket.pcap_fd.error = ValueError("malformed frame")
    with pytest.raises(CaptureError, match="Ошибка scapy"):
        source.read_batch(5, 0.05)


def test_select_oserror_becomes_capture_error(monkeypatch):
    source, socket, _ = make_source(monkeypatch)
    source.open()
    socket.select_error = OSError("device dropped during select")
    with pytest.raises(CaptureError, match="сорвалось"):
        source.read_batch(5, 0.05)


def test_close_failure_raises_capture_error(monkeypatch):
    source, socket, _ = make_source(monkeypatch, stats_supported=False)
    source.open()
    socket.close_error = OSError("pcap_close failed")
    with pytest.raises(CaptureError, match="Не удалось закрыть"):
        source.close()


# ---------------------------------------------------------------------------
# Статистика потерь: раздельный учёт (шаг 6 §3)
# ---------------------------------------------------------------------------


def test_statistics_before_open_are_zeroed(monkeypatch):
    source, _, calls = make_source(monkeypatch)
    stats = source.statistics()
    assert stats.frames_received == 0
    assert stats.frames_dropped_driver == 0
    assert stats.frames_dropped_queue == 0
    assert stats.decode_errors == 0
    assert calls == []


def test_statistics_separate_received_and_driver_drops(monkeypatch):
    source, _, _ = make_source(
        monkeypatch,
        packets=[(TS_A, PAYLOAD_A), (TS_B, PAYLOAD_B)],
        drops=7,
    )
    source.open()
    batch = source.read_batch(10, 0.05)
    stats = source.statistics()
    assert len(batch.frames) == 2
    assert stats.frames_received == 2
    assert stats.frames_dropped_driver == 7
    assert stats.frames_dropped_queue == 0
    assert stats.decode_errors == 0


def test_close_snapshots_final_driver_drops_and_later_stats_are_stable(monkeypatch):
    source, _, calls = make_source(monkeypatch, drops=7)
    holder = {"value": 7}

    def fake_drops(handle):
        calls.append(handle)
        return holder["value"]

    monkeypatch.setattr(lsw, "_read_driver_drops", fake_drops)
    source.open()
    assert source.statistics().frames_dropped_driver == 7
    holder["value"] = 9
    source.close()
    calls.clear()
    stats = source.statistics()
    assert stats.frames_dropped_driver == 9
    assert calls == [], "после close() драйвер опрашивать нельзя"


def test_without_driver_stats_no_probe_and_zero_drops(monkeypatch):
    source, _, calls = make_source(monkeypatch, ready=False, stats_supported=False)
    source.open()
    batch = source.read_batch(5, 0.02)
    assert batch.frames == ()
    stats = source.statistics()
    assert stats.frames_dropped_driver == 0
    assert calls == [], "источник без статистики не должен звать pcap_stats"


def test_statistics_skips_probe_when_close_wins_the_race(monkeypatch):
    source, _, _ = make_source(monkeypatch)
    source.open()

    class ClosingOnFirstAcquire:
        """Замок-обёртка: первый вход закрывает источник — детерминированная
        имитация гонки, когда сокет исчезает между проверкой ``statistics()``
        и захватом замка (ветка «сокет уже None под замком»)."""

        def __init__(self, inner, on_first_acquire):
            self._inner = inner
            self._on_first_acquire = on_first_acquire
            self._fired = False

        def __enter__(self):
            if not self._fired:
                self._fired = True
                self._on_first_acquire()
            return self._inner.__enter__()

        def __exit__(self, *exc):
            return self._inner.__exit__(*exc)

    source._lock = ClosingOnFirstAcquire(source._lock, source.close)
    stats = source.statistics()
    assert stats.frames_received == 0
    assert stats.frames_dropped_driver == 0


# ---------------------------------------------------------------------------
# Нативные функции модуля: winpcapy/libpcap через инъекцию sys.modules (§8.4)
# ---------------------------------------------------------------------------


class FakeStat(ctypes.Structure):
    """Аналог структуры ``pcap_stat`` winpcapy в объёме чтения адаптера.

    Наследование от ``ctypes.Structure`` обязательно: адаптер передаёт
    экземпляр в ``ctypes.byref``.
    """

    _fields_ = [
        ("ps_recv", ctypes.c_uint),
        ("ps_drop", ctypes.c_uint),
        ("ps_ifdrop", ctypes.c_uint),
    ]


def install_fake_winpcapy(monkeypatch, stats_value: int = 0, stats_result: int = 0) -> dict:
    """Подменяет ``scapy.libs.winpcapy`` в sys.modules — нативный путь статистики.

    Возвращает журнал вызовов ``pcap_stats`` с переданными дескрипторами;
    ``stats_result`` — код возврата драйвера (ненулевой имитирует отказ).
    """
    journal: dict = {"handles": []}

    def pcap_stat():
        return FakeStat(ps_recv=0, ps_drop=stats_value, ps_ifdrop=0)

    def pcap_stats(handle, out):
        journal["handles"].append(handle)
        return stats_result

    monkeypatch.setitem(
        sys.modules,
        "scapy.libs.winpcapy",
        SimpleNamespace(pcap_stat=pcap_stat, pcap_stats=pcap_stats),
    )
    return journal


def test_driver_stats_supported_true_when_winpcapy_importable(monkeypatch):
    install_fake_winpcapy(monkeypatch)
    assert lsw._driver_stats_supported() is True


def test_driver_stats_supported_false_without_winpcapy(monkeypatch):
    monkeypatch.setitem(sys.modules, "scapy.libs.winpcapy", None)
    assert lsw._driver_stats_supported() is False


def test_read_driver_drops_returns_ps_drop_only(monkeypatch):
    journal = install_fake_winpcapy(monkeypatch, stats_value=5)
    handle = object()
    assert lsw._read_driver_drops(handle) == 5
    assert journal["handles"] == [handle]


def test_read_driver_drops_nonzero_code_raises_oserror(monkeypatch):
    install_fake_winpcapy(monkeypatch, stats_result=-1)
    with pytest.raises(OSError, match="pcap_stats вернул код -1"):
        lsw._read_driver_drops(object())


def test_open_live_socket_builds_scapy_socket_for_device(monkeypatch):
    journal: dict = {}
    sentinel = FakeSocket()

    def factory(*, iface):
        journal["iface"] = iface
        return sentinel

    monkeypatch.setitem(
        sys.modules,
        "scapy.arch.libpcap",
        SimpleNamespace(L2pcapListenSocket=factory),
    )
    assert lsw._open_live_socket("{GUID-адаптер}") is sentinel
    assert journal["iface"] == r"\Device\NPF_{GUID-адаптер}"


def test_open_live_socket_resolves_friendly_windows_name(monkeypatch):
    journal: dict = {}
    sentinel = FakeSocket()

    def factory(*, iface):
        journal["iface"] = iface
        return sentinel

    monkeypatch.setitem(
        sys.modules,
        "scapy.arch.libpcap",
        SimpleNamespace(L2pcapListenSocket=factory),
    )
    monkeypatch.setitem(
        sys.modules,
        "scapy.all",
        SimpleNamespace(
            conf=SimpleNamespace(
                ifaces=SimpleNamespace(
                    dev_from_name=lambda value: (
                        r"\Device\NPF_{73335D0B-E778-4C95-86C5-2A56350BB517}"
                    )
                )
            )
        ),
    )
    assert lsw._open_live_socket("Ethernet") is sentinel
    assert journal["iface"] == r"\Device\NPF_{73335D0B-E778-4C95-86C5-2A56350BB517}"
