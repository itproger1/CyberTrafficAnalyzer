"""Сущности контекста Network — «источник пакетов».

Контекст отвечает за перечисление интерфейсов, открытие и закрытие live-захвата
и файла, учёт принятого и потерянного. Пакетную семантику контекст не знает:
видит только «сырой кадр» — байты плюс метаданные. Метки времени — целые
микросекунды UNIX (UTC); ``datetime`` домену запрещён (CONTRACT §3.2).

``LinkLayer`` в документах этапа M7 только упоминался как тип поля, но не был
определён; определение зафиксировано здесь как единственное в проекте.
"""

from dataclasses import dataclass
from enum import StrEnum

from cybertraffic_analyzer.domain.exceptions import DomainError

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _is_ipv4_text(value: str) -> bool:
    """Проверяет, что строка — канонический текстовый IPv4-адрес.

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для четырёх десятичных групп 0–255 без ведущих нулей.
    """
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        if int(part) > 255:
            return False
    return True


def _is_hextet(part: str) -> bool:
    """Проверяет, что строка — одна шестнадцатеричная группа IPv6 (1–4 цифры).

    Args:
        part: проверяемая группа.

    Returns:
        ``True`` для непустой строки длиной до четырёх шестнадцатеричных цифр.
    """
    return 1 <= len(part) <= 4 and all(char in _HEX_DIGITS for char in part)


def _ipv6_group_count(parts: list[str]) -> int | None:
    """Считает группы IPv6, допуская встроенный IPv4 в последней позиции.

    Args:
        parts: части адреса без учёта сжатия ``::``.

    Returns:
        Число эквивалентных 16-битных групп либо ``None``, если части некорректны.
    """
    count = 0
    for index, part in enumerate(parts):
        if "." in part:
            if index != len(parts) - 1 or not _is_ipv4_text(part):
                return None
            count += 2
        else:
            if not _is_hextet(part):
                return None
            count += 1
    return count


def _is_ipv6_text(value: str) -> bool:
    """Проверяет, что строка — текстовый IPv6-адрес (сжатие ``::`` допустимо).

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для корректного IPv6-представления.
    """
    if ":" not in value:
        return False
    halves = value.split("::")
    if len(halves) > 2:
        return False
    compressed = len(halves) == 2
    parts: list[str] = []
    for half in halves:
        if half == "":
            continue
        if half.startswith(":") or half.endswith(":"):
            return False
        parts.extend(half.split(":"))
    group_count = _ipv6_group_count(parts)
    if group_count is None:
        return False
    return group_count <= 8 if compressed else group_count == 8


def _is_ip_text(value: str) -> bool:
    """Проверяет, что строка — корректный текстовый IPv4- или IPv6-адрес.

    Args:
        value: проверяемая строка.

    Returns:
        ``True`` для корректного адреса любого из двух семейств.
    """
    return _is_ipv4_text(value) or _is_ipv6_text(value)


class LinkLayer(StrEnum):
    """Тип канального инкапсулирования сырого кадра.

    Значения соответствуют LINKTYPE-семейству заголовков PCAP; перечень покрывает
    каналы, которые встречаются в типовых учебных захватах, и ``UNKNOWN`` для
    всего остального — домен не моделирует редкие ссылки.
    """

    ETHERNET = "ethernet"
    LINUX_SLL = "linux_sll"
    LOOPBACK = "loopback"
    RAW_IP = "raw_ip"
    PPP = "ppp"
    UNKNOWN = "unknown"


class CaptureKind(StrEnum):
    """Род захвата сессии: живой интерфейс либо файл."""

    LIVE = "live"
    FILE = "file"


class SessionState(StrEnum):
    """Состояние сессии захвата.

    Терминальные состояния — ``closed`` и ``failed``; из них переходы запрещены.
    """

    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"
    FAILED = "failed"


class SourceKind(StrEnum):
    """Род источника пакетов в контракте порта ``PacketSourcePort``.

    Совпадает по написанию со :class:`CaptureKind`, но принадлежит контракту
    порта (M7.1 §1.2) и живёт отдельно от жизненного цикла сессии.
    """

    LIVE = "live"
    FILE = "file"


@dataclass(frozen=True, slots=True)
class NetworkInterface:
    """Сетевой интерфейс машины, доступный для захвата.

    Attributes:
        id: стабильный идентификатор интерфейса у платформы.
        name: отображаемое имя.
        description: человекочитаемое описание платформы.
        is_loopback: интерфейс петлевого адреса.
        is_up: интерфейс поднят и может отдавать кадры.
        addresses: текстовые IP-адреса интерфейса.
    """

    id: str
    name: str
    description: str
    is_loopback: bool
    is_up: bool
    addresses: tuple[str, ...]

    def __post_init__(self) -> None:
        """Проверяет инварианты: непустые id/name и корректные текстовые IP.

        Raises:
            DomainError: id или name пусты либо адрес не является текстовым IP.
        """
        if not self.id:
            raise DomainError("Идентификатор сетевого интерфейса не может быть пустым")
        if not self.name:
            raise DomainError(f"Имя сетевого интерфейса {self.id} не может быть пустым")
        for address in self.addresses:
            if not _is_ip_text(address):
                msg = f"Адрес {address!r} интерфейса {self.name} не является корректным IP"
                raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class RawFrame:
    """Сырой кадр, отданный источником, без разбора заголовков.

    Attributes:
        seq: номер кадра в рамках источника; строго возрастает.
        captured_at_us: момент захвата, микросекунды UNIX (UTC).
        link_layer: тип канального инкапсулирования кадра.
        payload: байты кадра вместе с заголовками канала.
        truncated: кадр урезан снаффлером до длины захвата.
    """

    seq: int
    captured_at_us: int
    link_layer: LinkLayer
    payload: bytes
    truncated: bool

    def __post_init__(self) -> None:
        """Проверяет инварианты номера, времени метки и непустого байта.

        Raises:
            DomainError: seq отрицательный, метка не положительна, payload пуст
                или имеет тип, отличный от ``bytes``.
        """
        if self.seq < 0:
            raise DomainError(f"Номер кадра не может быть отрицательным, получено {self.seq}")
        if self.captured_at_us <= 0:
            msg = f"Метка времени кадра должна быть положительной, получено {self.captured_at_us}"
            raise DomainError(msg)
        payload: object = self.payload
        if not isinstance(payload, bytes):
            msg = f"Байты кадра должны иметь тип bytes, получен {type(payload).__name__}"
            raise DomainError(msg)
        if not payload:
            raise DomainError(f"Кадр {self.seq} не может иметь пустое содержимое")


@dataclass(frozen=True, slots=True)
class CaptureStatistics:
    """Счётчики принятого и потерянного сессии захвата.

    Все счётчики накопительные: никогда не уменьшаются, а ``frames_received``
    никогда не меньше числа реально переданных конвейеру кадров.

    Attributes:
        frames_received: кадров принято источником.
        bytes_received: объём сырых кадров, принятых источником.
        frames_dropped_driver: кадров потеряно драйвером захвата.
        frames_dropped_queue: кадров потеряно очередью приложения.
        decode_errors: кадров отбраковано декодером.
    """

    frames_received: int = 0
    bytes_received: int | None = None
    frames_dropped_driver: int = 0
    frames_dropped_queue: int = 0
    decode_errors: int = 0

    def __post_init__(self) -> None:
        """Проверяет неотрицательность всех счётчиков.

        Raises:
            DomainError: любой счётчик отрицательный.
        """
        for name in (
            "frames_received",
            "bytes_received",
            "frames_dropped_driver",
            "frames_dropped_queue",
            "decode_errors",
        ):
            value: int | None = getattr(self, name)
            if value is None:
                continue
            if value < 0:
                raise DomainError(f"Счётчик {name} не может быть отрицательным, получено {value}")


TERMINAL_SESSION_STATES = frozenset({SessionState.CLOSED, SessionState.FAILED})
"""Терминальные состояния сессии: выход из них запрещён."""


@dataclass(frozen=True, slots=True)
class CaptureSession:
    """Сессия захвата — живой интерфейс либо файл.

    Attributes:
        id: идентификатор сессии.
        kind: род захвата.
        source_ref: ссылка на источник (имя интерфейса или путь к файлу).
        state: текущее состояние конечного автомата сессии.
        started_at_us: момент открытия, микросекунды UNIX (UTC).
        finished_at_us: момент закрытия; заполнен ⟺ состояние терминальное.
        statistics: накопительные счётчики сессии.
    """

    id: str
    kind: CaptureKind
    source_ref: str
    state: SessionState
    started_at_us: int
    finished_at_us: int | None
    statistics: CaptureStatistics

    def __post_init__(self) -> None:
        """Проверяет инварианты идентификаторов, времени и соответствия состояния.

        Raises:
            DomainError: id/source_ref пусты, время открытия не положительно,
                ``finished_at_us`` не соответствует терминальности состояния либо
                меньше момента открытия.
        """
        if not self.id:
            raise DomainError("Идентификатор сессии захвата не может быть пустым")
        if not self.source_ref:
            raise DomainError(f"Ссылка на источник сессии {self.id} не может быть пустой")
        if self.started_at_us <= 0:
            msg = f"Момент открытия сессии должен быть положительным, получено {self.started_at_us}"
            raise DomainError(msg)
        terminal = self.state in TERMINAL_SESSION_STATES
        if terminal and self.finished_at_us is None:
            msg = f"Сессия {self.id} в состоянии {self.state} обязана иметь момент закрытия"
            raise DomainError(msg)
        if not terminal and self.finished_at_us is not None:
            msg = f"Сессия {self.id} в состоянии {self.state} не может иметь момент закрытия"
            raise DomainError(msg)
        if self.finished_at_us is not None and self.finished_at_us < self.started_at_us:
            msg = (
                f"Момент закрытия сессии {self.id} {self.finished_at_us} меньше "
                f"момента открытия {self.started_at_us}"
            )
            raise DomainError(msg)

    @property
    def is_terminal(self) -> bool:
        """Завершена ли сессия (терминальное состояние)."""
        return self.state in TERMINAL_SESSION_STATES


@dataclass(frozen=True, slots=True)
class SourceCapabilities:
    """Возможности источника пакетов, объявленные до открытия (M7.1 §1.3).

    Attributes:
        kind: род источника.
        reports_driver_drops: источник отдаёт статистику потерь драйвера.
        supports_pacing: источник умеет воспроизводить файл с ускорением.
    """

    kind: SourceKind
    reports_driver_drops: bool
    supports_pacing: bool

    @classmethod
    def for_live(cls) -> "SourceCapabilities":
        """Возможности live-источника: потери драйвера видны, pace не применим."""
        return cls(
            kind=SourceKind.LIVE,
            reports_driver_drops=True,
            supports_pacing=False,
        )

    @classmethod
    def for_file(cls) -> "SourceCapabilities":
        """Возможности файла: потерь драйвера нет, воспроизведение с pace."""
        return cls(
            kind=SourceKind.FILE,
            reports_driver_drops=False,
            supports_pacing=True,
        )


@dataclass(frozen=True, slots=True)
class SourceMetadata:
    """Метаданные открытого источника, возвращаемые ``open()`` (M7.1 §1.3).

    Attributes:
        kind: род источника.
        source_ref: ссылка на источник; непустая всегда.
        link_layer: канальный тип кадров источника.
        description: описание (для live — имя описания платформы).
        file_name: имя файла; пусто у live.
        file_bytes: размер файла в байтах; 0 у live.
        file_sha256: SHA-256 файла шестнадцатеричной строкой; пусто у live.
    """

    kind: SourceKind
    source_ref: str
    link_layer: LinkLayer
    description: str
    file_name: str
    file_bytes: int
    file_sha256: str

    def __post_init__(self) -> None:
        """Проверяет согласованность полей с родом источника.

        Raises:
            DomainError: source_ref пуст; у live заполнены файловые поля; у файла
                пусто имя или хеш; размер файла отрицательный.
        """
        if not self.source_ref:
            raise DomainError("Ссылка на источник метаданных не может быть пустой")
        if self.file_bytes < 0:
            msg = f"Размер файла не может быть отрицательным, получено {self.file_bytes}"
            raise DomainError(msg)
        if self.kind is SourceKind.LIVE:
            if self.file_name or self.file_bytes != 0 or self.file_sha256:
                msg = f"Live-источник {self.source_ref} не может нести файловые метаданные"
                raise DomainError(msg)
        else:
            if not self.file_name:
                raise DomainError("Файловый источник обязан передать имя файла")
            if not self.file_sha256:
                msg = f"Файловый источник {self.file_name} обязан передать SHA-256"
                raise DomainError(msg)


@dataclass(frozen=True, slots=True)
class BatchRead:
    """Очередной батч кадров, отданный ``read_batch`` (M7.1 §1.3).

    ``eof=True`` означает, что источник больше не отдаст кадров; допустим батч,
    в котором есть кадры и одновременно ``eof=True`` (последний частичный батч).
    После eof источник идемпотентно отдаёт пустой батч с ``eof=True``.

    Attributes:
        frames: кадры батча; номера строго возрастают внутри батча.
        eof: источник исчерпан.
    """

    frames: tuple[RawFrame, ...]
    eof: bool

    def __post_init__(self) -> None:
        """Проверяет строгую возрастаемость номеров кадров внутри батча.

        Raises:
            DomainError: номера внутри батча не строго возрастают.
        """
        for previous, current in zip(self.frames, self.frames[1:], strict=False):
            if current.seq <= previous.seq:
                msg = (
                    f"Номера кадров внутри батча должны строго возрастать: "
                    f"{current.seq} идёт после {previous.seq}"
                )
                raise DomainError(msg)
