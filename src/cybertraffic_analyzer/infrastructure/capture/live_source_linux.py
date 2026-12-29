"""Живой источник кадров для Linux — адаптер ``PacketSourcePort`` (план §5.5).

Захват открывается на одном интерфейсе, выбранном из :func:`available_interfaces`,
и читается «PcapReader-стилем» — партиями через ``read_batch``: ``sniff`` с
колбэками запрещён, память не должна накапливать кадры в стороне от
контракта. Чтение ограничено ``max_frames`` и ``timeout_s``; ``eof`` живого
источника никогда не ``True`` (план §5.5) — источник остановлен, когда закрыт.

Механизм захвата — libpcap-путь scapy (``L2pcapListenSocket``), а не нативный
``PF_PACKET``-сокет: последний требует root/CAP_NET_RAW на каждом запуске, а
запуск от root запрещён проектом; libpcap же при настроенных правах
(группа ``pcap`` либо ``setcap``) работает без root (план §5.5). Наличие
Scapy не означает наличие libpcap: без ``libpcap.so`` scapy отключает
``conf.use_pcap`` и классы libpcap не строит — это ``PlatformCapabilityError``
с инструкцией установки, а не ``CaptureError``.

Scapy импортируется только внутри функций этого модуля: это единственное место
проекта, которое знает libpcap на Linux, и единственная точка подмены в тестах
(план §8.4). Недостаточные права (нет CAP_NET_RAW и настроенной группы) —
:class:`PlatformCapabilityError` с русской инструкцией про ``setcap``/группу
``pcap``; запуск от root не предлагается и не выполняется автоматически.
Срыв захвата в процессе — :class:`CaptureError`.

Потери драйвера читаются из ``pcap_stats`` по счётчику ``ps_drop`` (кадры,
отброшенные до доставки захвату); ``ps_ifdrop`` на Linux не суммируется — он
перекрыт с ``ps_drop`` и на многих драйверах вовсе не заполняется, суммарная
запись была бы двойным счётом (шаг 7 §5). Потери очереди приложения —
юрисдикция M10: здесь всегда 0. Статистика недоступна (нет libpcap) —
возможности объявляют ``reports_driver_drops=False``, нуль за неизвестное не
выдаётся.
"""

import contextlib
import ctypes
import ipaddress
import sys
import threading
import time
from collections.abc import Sequence
from typing import Final, Protocol, cast

from cybertraffic_analyzer.domain.exceptions import (
    CaptureError,
    DomainError,
    PlatformCapabilityError,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureStatistics,
    LinkLayer,
    NetworkInterface,
    RawFrame,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)

_US_PER_S: Final[int] = 1_000_000
_LIBPCAP_HINT: Final[str] = (
    "libpcap не установлен или его библиотека недоступна: живой захват на Linux "
    "через Scapy работает поверх libpcap (libpcap.so). Установите libpcap "
    "пакетом вашего дистрибутива (например apt install libpcap-dev) и "
    "перезапустите приложение. Scapy без libpcap классы захвата не строит."
)
_PRIVILEGES_HINT: Final[str] = (
    "Недостаточно прав для живого захвата: для чтения сырых пакетов нужны "
    "CAP_NET_RAW (и CAP_NET_ADMIN для смешанного режима). Запуск от root "
    "проектом запрещён. Выдайте права интерпретатору один раз: "
    "sudo setcap cap_net_raw,cap_net_admin+eip <путь к python> — либо добавьте "
    "пользователя в группу pcap, если libpcap собран с её поддержкой "
    "(план §5.5)."
)
_NON_LINUX_HINT: Final[str] = (
    "Живой захват через libpcap реализован только для Linux; платформа "
    "{platform} поддерживается отдельным источником (план §5.4)."
)
_PERMISSION_MARKERS: Final[tuple[str, ...]] = (
    "operation not permitted",
    "permission denied",
    "отказано",
)

# LINKTYPE-коды, которые домен моделирует явно; всё остальное — UNKNOWN (ADR-9.4).
# Значения совпадают с таблицей pcap_reader.py; общий импорт закрыт слоем
# (файловый читатель намеренно не знает про живой захват), дублирование узкое.
# LINKTYPE_LINUX_SLL2 (276) не маппится до появления подтверждающего фикстуры
# образца (план §5.5) — такие кадры идут как UNKNOWN, а не ошибочно.
_LINKTYPE_MAP: Final[dict[int, LinkLayer]] = {
    1: LinkLayer.ETHERNET,
    9: LinkLayer.PPP,
    12: LinkLayer.RAW_IP,
    101: LinkLayer.RAW_IP,
    108: LinkLayer.LOOPBACK,
    113: LinkLayer.LINUX_SLL,
}


def _link_layer(code: int) -> LinkLayer:
    """Маппит LINKTYPE-код на доменный :class:`LinkLayer` (неизвестный — UNKNOWN)."""
    return _LINKTYPE_MAP.get(code, LinkLayer.UNKNOWN)


def _require_linux() -> None:
    """Проверяет, что живой захват через libpcap запускается на Linux.

    Raises:
        PlatformCapabilityError: платформа не Linux.
    """
    if sys.platform != "linux":
        raise PlatformCapabilityError(_NON_LINUX_HINT.format(platform=sys.platform))


def _is_permission_error(exc: OSError) -> bool:
    """Отличает отказ доступа от прочих рабочих отказов libpcap.

    Args:
        exc: исключение, поднятое scapy при открытии или чтении.

    Returns:
        ``True`` для сообщений об отказе прав — libpcap переводит
        ``PCAP_ERROR_PERM_DENIED`` в ``strerror``-формулировку драйвера.
    """
    text = str(exc).lower()
    return any(marker in text for marker in _PERMISSION_MARKERS)


def _is_ip_text(value: str) -> bool:
    """Проверяет, что строка — IP-адрес, который примет доменный ``NetworkInterface``.

    Args:
        value: текстовый адрес из перечисления scapy.

    Returns:
        ``False`` для пустых строк, адресов с зоной видимости (``%``) и
        некорректных адресов; доменный валидатор строже — его ошибка
        означала бы потерю всего интерфейса.
    """
    if not value or "%" in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _driver_stats_supported() -> bool:
    """Пробует, доступна ли статистика драйвера ``pcap_stats`` через winpcapy.

    На Linux модуль ``winpcapy`` грузит ``libpcap.so``; без библиотеки импорт
    падает ``OSError`` ещё на загрузке CDLL. Результат пробивается один раз в
    конструкторе и остаётся неизменным (порт требует неизменных возможностей).

    Returns:
        ``True``, если ``pcap_stats`` импортируется; ``False`` при отсутствии
        libpcap либо библиотеки scapy.
    """
    try:
        from scapy.libs.winpcapy import pcap_stat, pcap_stats
    except (ImportError, OSError, AttributeError):
        return False
    return callable(pcap_stats) and callable(pcap_stat)


def _read_driver_drops(pcap_handle: object) -> int:
    """Читает счётчик кадров, отброшенных драйвером захвата (``ps_drop``).

    Args:
        pcap_handle: низкоуровневый дескриптор libpcap открытого захвата.

    Returns:
        Накопительный числом отброшенных драйвером кадров (монотонен).

    Raises:
        OSError: библиотека недоступна либо драйвер отверг запрос
            (например, интерфейс отключён).
    """
    from scapy.libs.winpcapy import pcap_stat, pcap_stats

    stats = pcap_stat()
    result = pcap_stats(pcap_handle, ctypes.byref(stats))
    if result != 0:
        msg = f"pcap_stats вернул код {result} — статистика драйвера недоступна"
        raise OSError(msg)
    return int(stats.ps_drop)


def _open_live_socket(device: str) -> "_LiveSocket":
    """Открывает слушающий захват-сокет scapy поверх libpcap на интерфейсе.

    Единственная точка касания libpcap на Linux и единственная точка подмены
    в тестах (план §8.4). Нативный ``PF_PACKET``-путь scapy сознательно не
    используется: он требует привилегий на каждом запуске (план §5.5).

    Args:
        device: имя интерфейса (``network_name`` из перечисления).

    Returns:
        Сокет с открытым кольцом захвата libpcap (внутренний таймаут scapy
        100 мс ограничивает ожидание ``select``).

    Raises:
        ImportError: libpcap не установлен — scapy не построил классы libpcap.
        OSError: интерфейс недоступен, права недостаточны.
    """
    from scapy.arch.libpcap import L2pcapListenSocket

    return cast("_LiveSocket", L2pcapListenSocket(iface=device))


def available_interfaces() -> tuple[NetworkInterface, ...]:
    """Перечисляет сетевые интерфейсы, доступные для захвата на Linux.

    Работает и без libpcap: scapy регистрирует нативный поставщик интерфейсов
    (``/proc/net``-перечисление) независимо от ``conf.use_pcap``, но флаги
    состояния без libpcap не заполняет (у всех ``is_up=False``). Адреса с
    зоной видимости и иные, которые не примет доменный валидатор, отбрасываются,
    не роняя перечисление.

    Returns:
        Кортеж интерфейсов, отсортированный по идентификатору.

    Raises:
        PlatformCapabilityError: платформа не Linux либо scapy недоступен.
    """
    _require_linux()
    try:
        from scapy.config import conf
    except ImportError as exc:
        raise PlatformCapabilityError(_LIBPCAP_HINT) from exc
    interfaces: list[NetworkInterface] = []
    for iface in conf.ifaces.values():
        identifier = str(iface.network_name or iface.name)
        name = str(iface.name or iface.network_name)
        if not identifier or not name:
            continue
        flags = str(iface.flags)
        addresses = tuple(
            str(address) for address in (*iface.ips[4], *iface.ips[6]) if _is_ip_text(str(address))
        )
        interfaces.append(
            NetworkInterface(
                id=identifier,
                name=name,
                description=str(iface.description or name),
                is_loopback="LOOPBACK" in flags,
                is_up="UP" in flags,
                addresses=addresses,
            )
        )
    return tuple(sorted(interfaces, key=lambda item: item.id))


class _PcapEndpoint(Protocol):
    """Низкоуровневая обёртка кольца захвата scapy (``pcap_fd`` сокета)."""

    pcap: object
    """Дескриптор libpcap для запросов статистики драйвера."""

    def next(self) -> tuple[float | None, bytes | None]:
        """Отдаёт следующий кадр ``(метка_сек, байты)`` либо ``(None, None)``.

        Returns:
            Пару метка/байты либо ``(None, None)``, если кадры кончились
            (ожидание ограничено внутренним таймаутом scapy).
        """
        ...

    def datalink(self) -> int:
        """Возвращает LINKTYPE-код канального типа захвата."""
        ...


class _LiveSocket(Protocol):
    """Слушающий захват-сокет scapy в объёме, который нужен адаптеру."""

    pcap_fd: _PcapEndpoint
    """Кольцо захвата с низкоуровневым чтением и дескриптором."""

    def select(
        self, sockets: Sequence["_LiveSocket"], remain: float | None = None
    ) -> Sequence[object]:
        """Ждёт готовности сокетов не дольше ``remain`` секунд.

        На Linux готовность определяется через ``pcap_get_selectable_fd`` —
        ``select`` пробуждается внутренним таймаутом libpcap (100 мс).

        Args:
            sockets: сокеты-кандидаты.
            remain: предельное ожидание в секундах.

        Returns:
            Подсписок готовых сокетов; пустой — таймаут.
        """
        ...

    def close(self) -> None:
        """Освобождает кольцо захвата; повторный вызов безопасен."""
        ...


class LinuxLiveSource:
    """Живой источник кадров на Linux через Scapy/libpcap — ``PacketSourcePort``.

    Интерфейс выбирается вызывающей стороной из :func:`available_interfaces`
    и передаётся конструктору (перечисление — не метод порта, план §5.5).
    ``read_batch`` ждёт кадры не дольше ``timeout_s`` и возвращает меньшую или
    пустую партию; ``eof`` никогда не ``True``. ``close()`` останавливает
    ожидающий ``read_batch``: сокет scapy открывается с внутренним таймаутом
    100 мс, поэтому ожидание прерывается много быстрее любого контрактного
    ``timeout_s``; дескриптор освобождается под тем же замком, что и чтение,
    — гонки «чтение по закрытому кольцу» нет.

    ``frames_received`` считает кадры, реально переданные вызывающей стороне;
    потери драйвера читаются отдельно из ``ps_drop`` и никогда не смешиваются
    с ним (шаг 7 §5). Потери очереди приложения — M10: всегда 0.

    Attributes:
        device: имя интерфейса захвата (``network_name`` платформы).
    """

    def __init__(self, device: str) -> None:
        """Проверяет платформу и интерфейс, пробует доступность статистики драйвера.

        Args:
            device: непустое имя интерфейса из ``available_interfaces()``.

        Raises:
            DomainError: имя интерфейса пустое.
            PlatformCapabilityError: платформа не Linux.
        """
        if not device:
            raise DomainError("Имя устройства живого захвата не может быть пустым")
        _require_linux()
        self.device = device
        # for_live() не используется: он жёстко обещает reports_driver_drops=True,
        # а без грузящегося libpcap это было бы ложью; возможность — факт проб.
        self._capabilities = SourceCapabilities(
            kind=SourceKind.LIVE,
            reports_driver_drops=_driver_stats_supported(),
            supports_pacing=False,
        )
        self._socket: _LiveSocket | None = None
        self._link_layer = LinkLayer.UNKNOWN
        self._seq = 0
        self._received = 0
        self._bytes_received = 0
        self._driver_drops = 0
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def capabilities(self) -> SourceCapabilities:
        """Возвращает возможности live-источника; доступны до открытия.

        Returns:
            ``kind=LIVE``, ``supports_pacing=False``;
            ``reports_driver_drops`` — результат проб ``pcap_stats`` и неизменен
            за время жизни источника.
        """
        return self._capabilities

    def open(self) -> SourceMetadata:
        """Открывает живой захват на интерфейсе.

        Returns:
            Метаданные: ``kind=LIVE``, ссылка — имя интерфейса, канальный тип
            из ``datalink()``; файловых полей у live нет.

        Raises:
            CaptureError: источник уже открыт либо интерфейс недоступен.
            PlatformCapabilityError: libpcap не установлен или прав
                недостаточно (инструкция про ``setcap``/группу ``pcap``).
        """
        if self._socket is not None:
            msg = f"Источник {self.device} уже открыт — повторный open без close запрещён"
            raise CaptureError(msg)
        try:
            socket = _open_live_socket(self.device)
        except ImportError as exc:
            raise PlatformCapabilityError(_LIBPCAP_HINT) from exc
        except OSError as exc:
            if _is_permission_error(exc):
                raise PlatformCapabilityError(_PRIVILEGES_HINT) from exc
            msg = f"Живой захват на устройстве {self.device} недоступен: {exc}"
            raise CaptureError(msg) from exc
        self._socket = socket
        self._link_layer = _link_layer(socket.pcap_fd.datalink())
        self._seq = 0
        self._stop.clear()
        return SourceMetadata(
            kind=SourceKind.LIVE,
            source_ref=self.device,
            link_layer=self._link_layer,
            description=f"живой захват libpcap на устройстве {self.device}",
            file_name="",
            file_bytes=0,
            file_sha256="",
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        """Ждёт следующую партию кадров не дольше ``timeout_s``.

        Кадры читаются по одному из кольца захвата до ``max_frames`` либо
        до истечения ожидания; пустая партия по таймауту — норма живого
        источника. Пустая партия при обещанной статистике драйвера служит
        также пробой живости: отвергнутый драйвером запрос означает, что
        интерфейс отвалился.

        Args:
            max_frames: максимальное число кадров партии, >= 1.
            timeout_s: максимальное ожидание, > 0.

        Returns:
            Партия кадров; ``eof`` живого источника — всегда ``False``.

        Raises:
            DomainError: ``max_frames < 1`` или ``timeout_s <= 0``.
            CaptureError: источник не открыт, захват сорвался, интерфейс
                отключён или метка кадра не выражаема доменом.
        """
        if max_frames < 1:
            raise DomainError(f"Размер партии должен быть не менее 1, получено {max_frames}")
        if timeout_s <= 0:
            raise DomainError(f"Ожидание должно быть положительным, получено {timeout_s}")
        with self._lock:
            socket = self._socket
            if socket is None:
                raise CaptureError("Источник не открыт — read_batch невозможен")
            frames: list[RawFrame] = []
            deadline = time.monotonic() + timeout_s
            try:
                while len(frames) < max_frames and not self._stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if not socket.select((socket,), remaining):
                        continue
                    captured_at, payload = socket.pcap_fd.next()
                    if captured_at is None or payload is None:
                        continue
                    if not payload:
                        continue
                    captured_at_us = round(float(captured_at) * _US_PER_S)
                    if captured_at_us <= 0:
                        msg = (
                            f"Некорректная метка времени захвата на устройстве "
                            f"{self.device}: {captured_at}"
                        )
                        raise CaptureError(msg)
                    frames.append(
                        RawFrame(
                            seq=self._seq,
                            captured_at_us=captured_at_us,
                            link_layer=self._link_layer,
                            payload=payload,
                            truncated=False,
                        )
                    )
                    self._seq += 1
                if (
                    not frames
                    and not self._stop.is_set()
                    and self._capabilities.reports_driver_drops
                ):
                    self._refresh_driver_drops(socket)
            except DomainError:
                raise
            except OSError as exc:
                msg = f"Чтение живого захвата на устройстве {self.device} сорвалось: {exc}"
                raise CaptureError(msg) from exc
            except Exception as exc:
                msg = f"Ошибка scapy при живом захвате на устройстве {self.device}: {exc}"
                raise CaptureError(msg) from exc
            self._received += len(frames)
            self._bytes_received += sum(len(frame.payload) for frame in frames)
        return BatchRead(frames=tuple(frames), eof=False)

    def statistics(self) -> CaptureStatistics:
        """Возвращает накопленную статистику; доступна до открытия и после закрытия.

        После закрытия возвращаются последние достоверные значения: у
        закрытого кольца драйвер статистику уже не отдаёт.

        Returns:
            Переданные кадры, потери драйвера (``ps_drop``), нули очереди
            (M10) и декодера (ведёт вызывающая сторона).

        Raises:
            CaptureError: статистика обещана, но драйвер отверг запрос —
                нуль за неизвестное не выдаётся.
        """
        if self._socket is not None and self._capabilities.reports_driver_drops:
            with self._lock:
                socket = self._socket
                if socket is not None:
                    self._refresh_driver_drops(socket)
        return CaptureStatistics(
            frames_received=self._received,
            bytes_received=self._bytes_received,
            frames_dropped_driver=self._driver_drops,
        )

    def close(self) -> None:
        """Останавливает захват. Идемпотенен: повторный вызов безопасен.

        Сначала выставляется флаг остановки — ожидающий ``read_batch``
        выходит сам (ожидание scapy прерывается внутренним таймаутом 100 мс);
        затем дескриптор освобождается под замком чтения. Статистика
        сохраняется: последний достоверный снимок ``ps_drop`` остаётся в
        счётчике.

        Raises:
            CaptureError: кольцо захвата не удалось освободить.
        """
        self._stop.set()
        with self._lock:
            socket, self._socket = self._socket, None
        if socket is None:
            return
        if self._capabilities.reports_driver_drops:
            with contextlib.suppress(OSError):
                self._driver_drops = _read_driver_drops(socket.pcap_fd.pcap)
        try:
            socket.close()
        except OSError as exc:
            msg = f"Не удалось закрыть живой захват на устройстве {self.device}: {exc}"
            raise CaptureError(msg) from exc

    def _refresh_driver_drops(self, socket: _LiveSocket) -> None:
        """Обновляет снимок потерь драйвера; отказ переводит в ``CaptureError``.

        Args:
            socket: открытый сокет захвата.

        Raises:
            CaptureError: драйвер отверг запрос статистики (например,
                интерфейс отключён).
        """
        try:
            self._driver_drops = _read_driver_drops(socket.pcap_fd.pcap)
        except OSError as exc:
            msg = f"Статистика драйвера захвата на устройстве {self.device} недоступна: {exc}"
            raise CaptureError(msg) from exc
