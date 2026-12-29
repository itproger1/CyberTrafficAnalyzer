"""Живой источник кадров для Windows — адаптер ``PacketSourcePort`` (план §5.4).

Захват открывается на одном устройстве, выбранном из :func:`available_interfaces`,
и читается «PcapReader-стилем» — партиями через ``read_batch``: ``sniff`` с
колбэками запрещён, память не должна накапливать кадры в стороне от
контракта. Чтение ограничено ``max_frames`` и ``timeout_s``; ``eof`` живого
источника никогда не ``True`` (план §5.4) — источник остановлен, когда закрыт.

Scapy импортируется только внутри функций этого модуля: это единственное место
проекта, которое знает Npcap/libpcap, и единственная точка подмены в тестах
(план §8.4). Отсутствие Npcap, недостаточные права и недоступная статистика
драйвера — :class:`PlatformCapabilityError` с русской инструкцией; срыв
захвата в процессе — :class:`CaptureError`.

Потери драйвера читаются из ``pcap_stats`` по счётчику ``ps_drop`` (кадры,
отброшенные до доставки захвату); ``ps_ifdrop`` не суммируется — Npcap отдаёт
его перекрытым с ``ps_drop``, суммарная запись была бы двойным счётом
(шаг 6 §3). Потери очереди приложения — юрисдикция M10: здесь всегда 0.
Статистика ``ps_drop`` недоступна (нет Npcap) — возможности объявляют
``reports_driver_drops=False``, нуль за неизвестное не выдаётся.
"""

import contextlib
import ctypes
import ipaddress
import sys
import threading
import time
from collections.abc import Mapping, Sequence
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
_NPCAP_HINT: Final[str] = (
    "Npcap не установлен или его библиотека недоступна: живой захват на Windows "
    "требует Npcap (wpcap.dll). Установите Npcap с https://npcap.com и "
    "перезапустите приложение."
)
_SCAPY_INTERFACE_HINT: Final[str] = (
    "Scapy Windows interface enumeration is unavailable: get_windows_if_list() could not be loaded."
)
_PRIVILEGES_HINT: Final[str] = (
    "Недостаточно прав для живого захвата: Npcap на Windows разрешает захват "
    "только привилегированным пользователям. Запустите приложение от имени "
    "администратора."
)
_NON_WINDOWS_HINT: Final[str] = (
    "Живой захват через Npcap реализован только для Windows; платформа "
    "{platform} поддерживается отдельным источником (план §5.5)."
)
_PERMISSION_MARKERS: Final[tuple[str, ...]] = (
    "permission denied",
    "access is denied",
    "отказано",
)

# LINKTYPE-коды, которые домен моделирует явно; всё остальное — UNKNOWN (ADR-9.4).
# Значения совпадают с таблицей pcap_reader.py; общий импорт закрыт слоем
# (файловый читатель намеренно не знает про живой захват), дублирование узкое.
_LINKTYPE_MAP: Final[dict[int, LinkLayer]] = {
    1: LinkLayer.ETHERNET,
    9: LinkLayer.PPP,
    12: LinkLayer.RAW_IP,
    101: LinkLayer.RAW_IP,
    108: LinkLayer.LOOPBACK,
    113: LinkLayer.LINUX_SLL,
    # LINKTYPE_IPV4/LINKTYPE_IPV6 — «голый» IP без канального заголовка; без них
    # захват с raw-интерфейса давал бы UNKNOWN и декодер отбраковывал бы каждый кадр.
    228: LinkLayer.RAW_IP,
    229: LinkLayer.RAW_IP,
}


def _link_layer(code: int) -> LinkLayer:
    """Маппит LINKTYPE-код на доменный :class:`LinkLayer` (неизвестный — UNKNOWN)."""
    return _LINKTYPE_MAP.get(code, LinkLayer.UNKNOWN)


_IF_TYPE_SOFTWARE_LOOPBACK: Final[int] = 24
_IF_TYPE_TUNNEL: Final[int] = 131
"""Значения IANA ``ifType`` из поля ``type`` записи перечисления scapy."""

_NDIS_BINDING_SUFFIX: Final[str] = "-0000"
"""Суффикс экземпляра привязки NDIS — его добавляют имена фильтров-обёрток."""

_PSEUDO_ADAPTER_MARKERS: Final[tuple[str, ...]] = (
    "lightweight filter",
    "ndis 6 filter",
    "packet scheduler",
    "virtual switch extension filter",
    "wan miniport",
    "kernel debug network adapter",
)
"""Подстроки (casefold), однозначно помечающие служебную запись, а не адаптер."""


def _require_windows() -> None:
    """Проверяет, что живой захват через Npcap запускается на Windows.

    Raises:
        PlatformCapabilityError: платформа не Windows.
    """
    if sys.platform != "win32":
        raise PlatformCapabilityError(_NON_WINDOWS_HINT.format(platform=sys.platform))


def _is_permission_error(exc: OSError) -> bool:
    """Отличает отказ доступа от прочих рабочих отказов libpcap.

    Args:
        exc: исключение, поднятое scapy при открытии или чтении.

    Returns:
        ``True`` для сообщений об отказе прав (ENpcap/локали Windows разные).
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


def _text_value(value: object) -> str:
    """Возвращает непустое текстовое поле системной записи интерфейса."""
    if not isinstance(value, str):
        return ""
    return value.strip()


def _windows_if_list() -> object:
    """Получает системные Windows-интерфейсы через Scapy без pcap manager."""
    try:
        from scapy.arch.windows import get_windows_if_list

        return get_windows_if_list()
    except ImportError as exc:
        raise PlatformCapabilityError(_SCAPY_INTERFACE_HINT) from exc


def _driver_stats_supported() -> bool:
    """Пробует, доступна ли статистика драйвера ``pcap_stats`` через winpcapy.

    Результат пробивается один раз в конструкторе и остаётся неизменным
    (порт требует неизменных возможностей).

    Returns:
        ``True``, если ``pcap_stats`` импортируется; ``False`` при отсутствии
        Npcap (wpcap.dll не грузится) или библиотеки scapy.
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
    """Открывает слушающий захват-сокет scapy на устройстве.

    Единственная точка касания Npcap/libpcap и единственная точка подмены
    в тестах (план §8.4).

    Args:
        device: имя устройства (``network_name`` из перечисления).

    Returns:
        Сокет с открытым кольцом захвата Npcap (внутренний таймаут scapy
        100 мс ограничивает ожидание ``select``).

    Raises:
        ImportError: Npcap не установлен — scapy не построил классы libpcap.
        OSError: устройство недоступно, права недостаточны.
    """
    from scapy.arch.libpcap import L2pcapListenSocket

    # ``get_windows_if_list`` exposes the stable Windows GUID, while Scapy's
    # libpcap socket expects a friendly name or the NPF device path. Passing the
    # bare GUID makes Npcap reject an otherwise valid adapter with
    # ``Interface '{...}' not found`` before the pipeline can start.
    pcap_device = device
    if device.startswith("{") and device.endswith("}"):
        pcap_device = rf"\Device\NPF_{device}"
    else:
        try:
            from scapy.all import conf

            pcap_device = str(conf.ifaces.dev_from_name(device))
        except (ImportError, ValueError):
            # Keep the original value so libpcap can produce its own explicit
            # device error for unusual platform/test adapters.
            pcap_device = device

    return cast("_LiveSocket", L2pcapListenSocket(iface=pcap_device))


def _if_type(row: "Mapping[str, object]") -> int:
    """Читает IANA ``ifType`` системной записи (отсутствует или не целое — 0)."""
    value = row.get("type")
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def _is_pseudo_adapter(name: str, description: str, if_type: int, has_address: bool) -> bool:
    """Определяет служебную запись, на которой захват невозможен.

    ``GetAdaptersAddresses`` отдаёт фильтры-обёртки NDIS, WAN Miniport'ы и
    туннельные адаптеры наравне с реальными адаптерами; открыть на них кольцо
    захвата нельзя, а в списке они выглядят как «ещё один интерфейс» и
    перекрывают пользователю настоящий адаптер. Суффикс экземпляра привязки
    ``-0000`` учитывается только при отсутствии адреса, чтобы не скрыть реальный
    адаптер, который ещё не получил адрес.

    Args:
        name: дружественное имя интерфейса.
        description: описание адаптера.
        if_type: IANA ``ifType`` записи.
        has_address: назначен ли хотя бы один валидный адрес.

    Returns:
        ``True`` для служебной записи, которую не нужно показывать.
    """
    if if_type == _IF_TYPE_TUNNEL:
        return True

    haystack = f"{name} {description}".casefold()
    if any(marker in haystack for marker in _PSEUDO_ADAPTER_MARKERS):
        return True

    return not has_address and haystack.endswith(_NDIS_BINDING_SUFFIX)


def _selection_key(item: NetworkInterface) -> tuple[int, str, str]:
    """Ключ порядка предложения интерфейса пользователю.

    Ранг 0 — рабочий непетлевой интерфейс, 1 — рабочий петлевой, 2 — без
    назначенного адреса. Внутри ранга сортировка по имени, а не по GUID:
    идентификатор — служебный GUID вида ``{8E7E...}``, который ничего не
    говорит человеку и делает порядок произвольным.
    """
    if item.is_up and not item.is_loopback:
        rank = 0
    elif item.is_up:
        rank = 1
    else:
        rank = 2
    return (rank, item.name.casefold(), item.id)


def available_interfaces() -> tuple[NetworkInterface, ...]:
    """Перечисляет интерфейсы Windows, которые можно предложить для захвата.

    Работает и без Npcap: Scapy получает записи через Windows
    ``GetAdaptersAddresses``. Служебные записи (фильтры NDIS, WAN Miniport'ы,
    туннели) отсекаются. ``is_up`` выводится из наличия назначенного адреса:
    это признак работающего сетевого стека, но не подтверждение готовности к
    захвату — её подтверждает только успешно открытый :class:`WindowsLiveSource`
    (без Npcap он обязан возразиться). Адреса с зоной видимости и иные, которые
    не примет доменный валидатор, отбрасываются, не роняя перечисление.

    Returns:
        Кортеж интерфейсов: сначала рабочие непетлевые, затем рабочие
        петлевые, после них — без адреса; внутри группы — по имени и id.

    Raises:
        PlatformCapabilityError: платформа не Windows либо scapy недоступен.
    """
    _require_windows()
    raw_rows = _windows_if_list()
    if not isinstance(raw_rows, Sequence) or isinstance(raw_rows, (str, bytes, bytearray)):
        return ()

    interfaces: list[NetworkInterface] = []
    for raw_row in raw_rows:
        if not isinstance(raw_row, Mapping):
            continue

        row = cast("Mapping[str, object]", raw_row)
        identifier = _text_value(row.get("guid")) or _text_value(row.get("name"))
        name = _text_value(row.get("name")) or identifier
        if not identifier or not name:
            continue

        description = _text_value(row.get("description")) or name
        raw_addresses = row.get("ips")
        addresses: list[str] = []
        if isinstance(raw_addresses, Sequence) and not isinstance(
            raw_addresses, (str, bytes, bytearray)
        ):
            for raw_address in raw_addresses:
                if not isinstance(raw_address, str):
                    continue
                address = raw_address.strip()
                if _is_ip_text(address):
                    addresses.append(address)

        if_type = _if_type(row)
        if _is_pseudo_adapter(name, description, if_type, bool(addresses)):
            continue

        interfaces.append(
            NetworkInterface(
                id=identifier,
                name=name,
                description=description,
                is_loopback=(
                    "loopback" in f"{name} {description}".casefold()
                    or if_type == _IF_TYPE_SOFTWARE_LOOPBACK
                ),
                is_up=bool(addresses),
                addresses=tuple(addresses),
            )
        )
    return tuple(sorted(interfaces, key=_selection_key))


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


class WindowsLiveSource:
    """Живой источник кадров на Windows через Scapy/Npcap — ``PacketSourcePort``.

    Устройство выбирается вызывающей стороной из :func:`available_interfaces`
    и передаётся конструктору (перечисление — не метод порта, план §5.4).
    ``read_batch`` ждёт кадры не дольше ``timeout_s`` и возвращает меньшую или
    пустую партию; ``eof`` никогда не ``True``. ``close()`` остановливает
    ожидающий ``read_batch``: сокет scapy открывается с внутренним таймаутом
    100 мс, поэтому ожидание прерывается много быстрее любого контрактного
    ``timeout_s``; дескриптор освобождается под тем же замком, что и чтение,
    — гонки «чтение по закрытому кольцу» нет.

    ``frames_received`` считает кадры, реально переданные вызывающей стороне;
    потери драйвера читаются отдельно из ``ps_drop`` и никогда не смешиваются
    с ним (шаг 6 §3). Потери очереди приложения — M10: всегда 0.

    Attributes:
        device: имя устройства захвата (``network_name`` платформы).
    """

    def __init__(self, device: str) -> None:
        """Проверяет платформу и устройство, пробует доступность статистики драйвера.

        Args:
            device: непустое имя устройства из ``available_interfaces()``.

        Raises:
            DomainError: имя устройства пустое.
            PlatformCapabilityError: платформа не Windows.
        """
        if not device:
            raise DomainError("Имя устройства живого захвата не может быть пустым")
        _require_windows()
        self.device = device
        # for_live() не используется: он жёстко обещает reports_driver_drops=True,
        # а без грузящегося winpcapy это было бы ложью; возможность — факт проб.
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
        """Открывает живой захват на устройстве.

        Returns:
            Метаданные: ``kind=LIVE``, ссылка — имя устройства, канальный тип
            из ``datalink()``; файловых полей у live нет.

        Raises:
            CaptureError: источник уже открыт либо устройство недоступно.
            PlatformCapabilityError: Npcap не установлен или прав недостаточно.
        """
        if self._socket is not None:
            msg = f"Источник {self.device} уже открыт — повторный open без close запрещён"
            raise CaptureError(msg)
        try:
            socket = _open_live_socket(self.device)
        except ImportError as exc:
            raise PlatformCapabilityError(_NPCAP_HINT) from exc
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
            description=f"живой захват Npcap на устройстве {self.device}",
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
