"""Юнит-тесты живого источника Linux — фиктивные сокеты, без Linux-хоста.

Тесты исполняются на машине разработки (Windows): платформа подменяется на
``linux`` точечно, а отказ нерабочей платформы проверяется нативно — без
подмены (шаг 7 §6, план §10). libpcap/scapy подменяются на границе адаптера —
``_open_live_socket`` (план §8.4), статистика драйвера — на
``_driver_stats_supported``/``_read_driver_drops`` (шаг 7 §5).
"""

import ctypes
import sys
import threading
import time
from collections import defaultdict, deque
from types import SimpleNamespace

import pytest

from cybertraffic_analyzer.domain.exceptions import (
    CaptureError,
    DomainError,
    PlatformCapabilityError,
)
from cybertraffic_analyzer.domain.network.entities.capture import LinkLayer, SourceKind
from cybertraffic_analyzer.infrastructure.capture import live_source_linux as lsl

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


class FakeIface:
    """Интерфейс scapy (``conf.ifaces``) в объёме, который читает перечислитель."""

    def __init__(self, name="", network_name="", description="", flags="", ips4=(), ips6=()):
        self.name = name
        self.network_name = network_name
        self.description = description
        self.flags = flags
        self.ips = defaultdict(list, {4: list(ips4), 6: list(ips6)})


def as_linux(monkeypatch) -> None:
    """Точечно объявляет платформу Linux — тесты идут на машине разработки."""
    monkeypatch.setattr(sys, "platform", "linux")


def install_fake_conf(monkeypatch, ifaces: dict) -> None:
    """Подменяет ``scapy.config`` в sys.modules — перечисление без scapy."""
    conf = SimpleNamespace(ifaces=ifaces)
    monkeypatch.setitem(sys.modules, "scapy.config", SimpleNamespace(conf=conf))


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
    """Собирает источник Linux с подменёнными платформой, scapy и статистикой.

    Возвращает источник, сокет и журнал обращений к статистике драйвера;
    величина ``drops`` мутабельна через ``holder`` — снимки после close().
    """
    as_linux(monkeypatch)
    socket = FakeSocket(packets=packets, datalink=datalink, ready=ready)
    monkeypatch.setattr(lsl, "_open_live_socket", lambda used: socket)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: stats_supported)
    holder = {"drops": drops}
    calls: list[object] = []

    def fake_drops(handle):
        calls.append(handle)
        if drops_error is not None:
            raise OSError(drops_error)
        return holder["drops"]

    monkeypatch.setattr(lsl, "_read_driver_drops", fake_drops)
    source = lsl.LinuxLiveSource(device)
    return source, socket, calls


# ---------------------------------------------------------------------------
# Перечисление интерфейсов (шаг 7 §2: обнаружение и выбор)
# ---------------------------------------------------------------------------


def test_available_interfaces_sorts_maps_flags_and_filters_addresses(monkeypatch):
    as_linux(monkeypatch)
    install_fake_conf(
        monkeypatch,
        {
            "eth0": FakeIface(
                name="eth0",
                network_name="eth0",
                description="eth0",
                flags="UP|RUNNING",
                ips4=["192.168.0.10"],
                ips6=["fe80::1%eth0", "2001:db8::1", "не-адрес"],
            ),
            "lo": FakeIface(
                name="lo",
                network_name="lo",
                flags="LOOPBACK|UP",
                ips4=["127.0.0.1"],
            ),
        },
    )
    interfaces = lsl.available_interfaces()
    assert [item.id for item in interfaces] == ["eth0", "lo"]
    ethernet, loopback = interfaces
    assert loopback.is_loopback and loopback.is_up
    assert loopback.description == "lo"
    assert not ethernet.is_loopback and ethernet.is_up
    assert ethernet.description == "eth0"
    assert ethernet.addresses == ("192.168.0.10", "2001:db8::1")


def test_available_interfaces_falls_back_and_skips_nameless(monkeypatch):
    as_linux(monkeypatch)
    install_fake_conf(
        monkeypatch,
        {
            "wlan0": FakeIface(name="wlan0", network_name="", ips4=["10.0.0.1"]),
            "bad": FakeIface(name="", network_name="", description="мусор"),
        },
    )
    interfaces = lsl.available_interfaces()
    assert [item.id for item in interfaces] == ["wlan0"]
    assert interfaces[0].name == "wlan0"
    assert interfaces[0].description == "wlan0"
    assert not interfaces[0].is_up


def test_available_interfaces_without_scapy_raises_platform_error(monkeypatch):
    as_linux(monkeypatch)
    monkeypatch.setitem(sys.modules, "scapy.config", None)
    with pytest.raises(PlatformCapabilityError, match="libpcap"):
        lsl.available_interfaces()


def test_available_interfaces_on_non_linux_raises_platform_error():
    """Нативная проверка на машине разработки (не Linux) — план §10."""
    with pytest.raises(PlatformCapabilityError, match="Linux"):
        lsl.available_interfaces()


# ---------------------------------------------------------------------------
# Конструктор и возможности
# ---------------------------------------------------------------------------


def test_constructor_rejects_empty_device(monkeypatch):
    as_linux(monkeypatch)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: True)
    with pytest.raises(DomainError, match="пустым"):
        lsl.LinuxLiveSource("")


def test_constructor_on_non_linux_raises_platform_error():
    """Нативная проверка на машине разработки (не Linux) — план §10."""
    with pytest.raises(PlatformCapabilityError, match="Linux"):
        lsl.LinuxLiveSource("eth0")


def test_capabilities_available_before_open_and_reflect_probe(monkeypatch):
    source, _, _ = make_source(monkeypatch, stats_supported=True)
    caps = source.capabilities()
    assert caps.kind is SourceKind.LIVE
    assert caps.reports_driver_drops is True
    assert caps.supports_pacing is False
    quiet, _, _ = make_source(monkeypatch, stats_supported=False)
    assert quiet.capabilities().reports_driver_drops is False


# ---------------------------------------------------------------------------
# Открытие / чтение / закрытие (шаг 7 §2, §4)
# ---------------------------------------------------------------------------


def test_open_returns_live_metadata_and_close_is_idempotent(monkeypatch):
    source, socket, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)])
    meta = source.open()
    assert meta.kind is SourceKind.LIVE
    assert meta.source_ref == "eth0"
    assert meta.link_layer is LinkLayer.ETHERNET
    assert meta.description == "живой захват libpcap на устройстве eth0"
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


def test_sll2_datalink_stays_unknown_until_fixture_confirms(monkeypatch):
    """LINKTYPE_LINUX_SLL2 (276) не маппится намеренно — план §5.5."""
    source, _, _ = make_source(monkeypatch, packets=[(TS_A, PAYLOAD_A)], datalink=276)
    assert source.open().link_layer is LinkLayer.UNKNOWN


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
# Таймаут, границы партии, последовательные чтения (шаг 7 §4)
# ---------------------------------------------------------------------------


def test_timeout_returns_empty_batch_without_error(monkeypatch):
    clock = FakeClock(step=0.05)
    monkeypatch.setattr(lsl, "time", SimpleNamespace(monotonic=clock.monotonic))
    source, socket, _ = make_source(monkeypatch, ready=False, stats_supported=False)
    source.open()
    batch = source.read_batch(5, 0.2)
    assert batch.frames == ()
    assert batch.eof is False
    assert socket.select_calls > 0


def test_batch_never_exceeds_max_frames_and_numbering_continues(monkeypatch):
    clock = FakeClock(step=0.05)
    monkeypatch.setattr(lsl, "time", SimpleNamespace(monotonic=clock.monotonic))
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
# Ошибки окружения и scapy (шаг 7 §2, §3, §4)
# ---------------------------------------------------------------------------


def test_missing_libpcap_raises_platform_capability_error(monkeypatch):
    """Без libpcap.so scapy не строит классы захвата — ImportError на импорте."""

    def factory(device: str):
        raise ImportError("cannot import name 'L2pcapListenSocket' from 'scapy.arch.libpcap'")

    monkeypatch.setattr(lsl, "_open_live_socket", factory)
    as_linux(monkeypatch)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: False)
    source = lsl.LinuxLiveSource("eth0")
    with pytest.raises(PlatformCapabilityError, match="libpcap"):
        source.open()
    with pytest.raises(CaptureError, match="не открыт"):
        source.read_batch(1, 1.0)


def test_missing_cap_net_raw_raises_platform_capability_error(monkeypatch):
    """pcap_activate → PCAP_ERROR_PERM_DENIED → strerror-формулировка libpcap."""

    def factory(device: str):
        raise OSError("eth0: Error activating sniffer: Operation not permitted")

    monkeypatch.setattr(lsl, "_open_live_socket", factory)
    as_linux(monkeypatch)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: True)
    source = lsl.LinuxLiveSource("eth0")
    with pytest.raises(PlatformCapabilityError, match="setcap"):
        source.open()


def test_permission_denied_wording_also_maps_to_privileges_hint(monkeypatch):
    def factory(device: str):
        raise OSError("interface is down: permission denied")

    monkeypatch.setattr(lsl, "_open_live_socket", factory)
    as_linux(monkeypatch)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: True)
    source = lsl.LinuxLiveSource("eth0")
    with pytest.raises(PlatformCapabilityError, match="CAP_NET_RAW"):
        source.open()


def test_unavailable_device_raises_capture_error(monkeypatch):
    def factory(device: str):
        raise OSError("No such device exists")

    monkeypatch.setattr(lsl, "_open_live_socket", factory)
    as_linux(monkeypatch)
    monkeypatch.setattr(lsl, "_driver_stats_supported", lambda: True)
    source = lsl.LinuxLiveSource("eth0")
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
# Статистика потерь: раздельный учёт (шаг 7 §5)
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

    monkeypatch.setattr(lsl, "_read_driver_drops", fake_drops)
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


def test_driver_stats_supported_true_when_libpcap_importable(monkeypatch):
    install_fake_winpcapy(monkeypatch)
    assert lsl._driver_stats_supported() is True


def test_driver_stats_supported_false_without_libpcap(monkeypatch):
    """Без libpcap.so winpcapy падает OSError на загрузке CDLL — возможность снимается."""
    monkeypatch.setitem(sys.modules, "scapy.libs.winpcapy", None)
    assert lsl._driver_stats_supported() is False


def test_read_driver_drops_returns_ps_drop_only(monkeypatch):
    journal = install_fake_winpcapy(monkeypatch, stats_value=5)
    handle = object()
    assert lsl._read_driver_drops(handle) == 5
    assert journal["handles"] == [handle]


def test_read_driver_drops_nonzero_code_raises_oserror(monkeypatch):
    install_fake_winpcapy(monkeypatch, stats_result=-1)
    with pytest.raises(OSError, match="pcap_stats вернул код -1"):
        lsl._read_driver_drops(object())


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
    assert lsl._open_live_socket("eth0") is sentinel
    assert journal["iface"] == "eth0"
