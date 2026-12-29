"""Файловый источник кадров PCAP/PCAPNG — адаптер ``PacketSourcePort`` (план §5.3).

Разбор заголовков — чистый Python на ``struct``: без Npcap/libpcap, без прав
администратора и без Scapy (Scapy нужен только декодеру кадров). Формат файла
определяется по магическому числу: PCAP (микросекунды и наносекунды, малый и
большой порядок байтов) и PCAPNG (блоки SHB/IDB/EPB, несколько интерфейсов и
секций, опция ``if_tsresol``).

Неизвестный ``LINKTYPE_*`` — не битый файл: читатель маппит его на
``LinkLayer.UNKNOWN`` и отдаёт кадры дальше (ADR-9.4). Битая структура
(неверное магическое число, оборванный заголовок или запись, несовместимые
длины) — :class:`PcapFormatError` с русским сообщением; рабочий отказ
(файл недоступен, чтение сорвалось) — :class:`CaptureError`.

Файл открывается только на чтение и читается потоково: целиком в память не
загружается, контрольная сумма SHA-256 считается чанками при ``open()``.
"""

import hashlib
import io
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cybertraffic_analyzer.domain.exceptions import CaptureError, DomainError, PcapFormatError
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)

_US_PER_S: Final[int] = 1_000_000
_SHA_CHUNK: Final[int] = 1 << 20
_PCAP_GLOBAL_REST: Final[str] = "HHIIII"
_PCAP_RECORD_HEADER: Final[str] = "IIII"
_PCAP_RECORD_LEN: Final[int] = 16
_PCAP_SUPPORTED_MAJOR: Final[int] = 2
_PCAPNG_SUPPORTED_MAJOR: Final[int] = 1
_PCAPNG_BLOCK_MIN_LEN: Final[int] = 12
_PCAPNG_SHB_MIN_LEN: Final[int] = 28
_PCAPNG_EPB_FIELDS_LEN: Final[int] = 20

_PCAP_MAGICS: Final[dict[bytes, tuple[str, bool]]] = {
    # The magic is stored in file byte order.  The canonical A1 B2 C3 D4
    # sequence is therefore big-endian; the reversed D4 C3 B2 A1 sequence is
    # the little-endian form used by common libpcap writers.
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\xa1\xb2\x3c\x4d": (">", True),
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
}

# LINKTYPE-коды, которые домен моделирует явно; всё остальное — UNKNOWN (ADR-9.4).
# 228/229 — голый IPv4/IPv6 без канальной обёртки (LINKTYPE_IPV4/LINKTYPE_IPV6):
# тот же доменный RAW_IP, чей билдер выбирает IP/IPv6 по версии из первого полубайта.
_LINKTYPE_MAP: Final[dict[int, LinkLayer]] = {
    1: LinkLayer.ETHERNET,
    9: LinkLayer.PPP,
    12: LinkLayer.RAW_IP,
    101: LinkLayer.RAW_IP,
    108: LinkLayer.LOOPBACK,
    113: LinkLayer.LINUX_SLL,
    228: LinkLayer.RAW_IP,
    229: LinkLayer.RAW_IP,
}

_SHB_TYPE: Final[int] = 0x0A0D0D0A
_IDB_TYPE: Final[int] = 0x00000001
_EPB_TYPE: Final[int] = 0x00000006
_SHB_MAGIC_BYTES: Final[bytes] = b"\x0a\x0d\x0d\x0a"
# PCAPNG writes the byte-order magic as 0x1A2B3C4D in the section's
# byte order.  Therefore little-endian files carry 4D 3C 2B 1A and
# big-endian files carry 1A 2B 3C 4D.
_BOM_LE: Final[bytes] = b"\x4d\x3c\x2b\x1a"
_BOM_BE: Final[bytes] = b"\x1a\x2b\x3c\x4d"
_OPT_ENDOFOPTS: Final[int] = 0
_OPT_IF_TSRESOL: Final[int] = 9
_TSRESOL_POWER2_FLAG: Final[int] = 0x80
_TSRESOL_DEFAULT: Final[int] = 6


def _link_layer(code: int) -> LinkLayer:
    """Маппит LINKTYPE-код на доменный :class:`LinkLayer` (неизвестный — UNKNOWN)."""
    return _LINKTYPE_MAP.get(code, LinkLayer.UNKNOWN)


def _endian_name(endian: str) -> str:
    """Русское название порядка байтов для описания источника."""
    return "малый" if endian == "<" else "большой"


def _ticks_to_us(ticks: int, resolution: int) -> int:
    """Переводит тики метки PCAPNG в целые микросекунды без плавающей точки.

    Args:
        ticks: значение метки из EPB (64 бита).
        resolution: байт ``if_tsresol``: молчаливый бит — степень 2, иначе
            степень 10 (по умолчанию ``6`` — микросекунды).

    Returns:
        Микросекунды UNIX (округление вниз — субмикросекундные доли отбрасываются
        в единственном допустимом домене месте).
    """
    if resolution & _TSRESOL_POWER2_FLAG:
        return ticks * _US_PER_S >> (resolution & ~_TSRESOL_POWER2_FLAG)
    # int() сужает Any из typeshed: int ** int там типизирован неточно.
    if resolution >= 6:
        return int(ticks // 10 ** (resolution - 6))
    return int(ticks * 10 ** (6 - resolution))


def _frame_us(seconds: int, fraction: int, nano: bool) -> int:
    """Собирает микросекунды UNIX из пары (секунды, доля) записи PCAP.

    Raises:
        PcapFormatError: метка не положительна — домен такие кадры не выражает.
    """
    us = seconds * _US_PER_S + (fraction // 1000 if nano else fraction)
    if us <= 0:
        msg = f"Некорректная метка времени кадра PCAP: {seconds} с + {fraction}"
        raise PcapFormatError(msg)
    return us


def _read_exact(handle: io.BufferedReader, size: int) -> bytes | None:
    """Читает ровно ``size`` байт; пустое чтение — чистый конец файла.

    Raises:
        PcapFormatError: файл оборван посреди структуры (прочитано меньше,
            чем запрошено).
        OSError: ошибка чтения — источник решает, во что её переводить.
    """
    data = handle.read(size)
    if not data:
        return None
    if len(data) < size:
        msg = f"Файл оборван: ожидалось {size} байт, прочитано {len(data)}"
        raise PcapFormatError(msg)
    return data


@dataclass(frozen=True, slots=True)
class _FrameData:
    """Кадр, разобранный потоком, до обёртки ``RawFrame`` (номер даёт источник)."""

    captured_at_us: int
    link_layer: LinkLayer
    payload: bytes
    truncated: bool


class _PcapStream:
    """Поток записей классического PCAP; глобальный заголовок уже прочитан."""

    def __init__(self, handle: io.BufferedReader, endian: str, nano: bool, network: int) -> None:
        """Запоминает разобранный глобальный заголовок и поток данных."""
        self._handle = handle
        self._endian = endian
        self._nano = nano
        self.link_layer = _link_layer(network)
        self.description = (
            f"PCAP, {_endian_name(endian)} endian, {'наносекунды' if nano else 'микросекунды'}"
        )

    def read_frame(self) -> _FrameData | None:
        """Читает следующую запись; ``None`` — чистый конец файла."""
        header = _read_exact(self._handle, _PCAP_RECORD_LEN)
        if header is None:
            return None
        seconds, fraction, incl_len, orig_len = struct.unpack(
            self._endian + _PCAP_RECORD_HEADER, header
        )
        if incl_len == 0:
            raise PcapFormatError("Запись PCAP нулевой длины — кадр без байтов недопустим")
        if orig_len < incl_len:
            msg = (
                f"Длина на канале {orig_len} меньше захваченной {incl_len} — "
                "заголовок записи испорчен"
            )
            raise PcapFormatError(msg)
        payload = _read_exact(self._handle, incl_len)
        if payload is None:
            msg = f"Файл оборван внутри записи PCAP: ожидалось {incl_len} байт данных"
            raise PcapFormatError(msg)
        return _FrameData(
            captured_at_us=_frame_us(seconds, fraction, self._nano),
            link_layer=self.link_layer,
            payload=payload,
            truncated=incl_len < orig_len,
        )


class _PcapNgStream:
    """Поток блоков PCAPNG: SHB задаёт endian и версию, IDB — интерфейсы, EPB — кадры."""

    def __init__(self, handle: io.BufferedReader) -> None:
        """Читает заголовок секции и следующий за ним блок интерфейсов.

        Raises:
            PcapFormatError: SHB битый, версия неподдерживаемая или файл оборван.
        """
        self._handle = handle
        self._endian = "<"
        self._interfaces: list[tuple[LinkLayer, int]] = []
        self._pending: bytes | None = None
        self._read_shb(None)
        self._load_interfaces()
        self.link_layer = self._interfaces[0][0] if self._interfaces else LinkLayer.UNKNOWN
        self.description = f"PCAPNG, {_endian_name(self._endian)} endian"

    def read_frame(self) -> _FrameData | None:
        """Читает следующий EPB; неизвестные блоки пропускаются (формат расширяемый)."""
        while True:
            header = self._next_header()
            if header is None:
                return None
            block_type = struct.unpack(self._endian + "I", header[:4])[0]
            if block_type == _SHB_TYPE:
                self._read_shb(header[4:8])
                self._load_interfaces()
                continue
            body = self._read_body(header)
            if block_type == _IDB_TYPE:
                self._interfaces.append(self._parse_idb(body))
            elif block_type == _EPB_TYPE:
                return self._parse_epb(body)

    def _next_header(self) -> bytes | None:
        """Возвращает заголовок следующего блока (8 байт) или ``None`` на EOF."""
        if self._pending is not None:
            header, self._pending = self._pending, None
            return header
        return _read_exact(self._handle, 8)

    def _read_shb(self, length_prefix: bytes | None) -> None:
        """Разбирает SHB; при смене секции сбрасывает таблицу интерфейсов.

        Args:
            length_prefix: 4 байта длины, уже прочитанные диспетчером при
                смене секции, либо ``None`` при первом SHB (магическое число
                съеден диспетчером формата).
        """
        if length_prefix is None:
            length_prefix = _read_exact(self._handle, 4)
            if length_prefix is None:
                raise PcapFormatError("Файл оборван на заголовке секции PCAPNG")
        rest = _read_exact(self._handle, 16)
        if rest is None:
            raise PcapFormatError("Файл оборван на заголовке секции PCAPNG")
        endian = self._section_endian(rest[:4])
        total_len = struct.unpack(endian + "I", length_prefix)[0]
        if total_len < _PCAPNG_SHB_MIN_LEN or total_len % 4:
            msg = f"Некорректная длина заголовка секции PCAPNG: {total_len}"
            raise PcapFormatError(msg)
        major = struct.unpack(endian + "H", rest[4:6])[0]
        if major != _PCAPNG_SUPPORTED_MAJOR:
            raise PcapFormatError(f"Неподдерживаемая версия PCAPNG: {major}.x")
        tail = _read_exact(self._handle, total_len - 24)
        if tail is None:
            raise PcapFormatError("Файл оборван на заголовке секции PCAPNG")
        if struct.unpack(endian + "I", tail[-4:])[0] != total_len:
            raise PcapFormatError("Длина заголовка секции PCAPNG в начале и в конце не совпадают")
        self._endian = endian
        self._interfaces = []

    @staticmethod
    def _section_endian(bom: bytes) -> str:
        """Определяет порядок байтов секции по маркеру byte-order.

        Raises:
            PcapFormatError: маркер не совпадает ни с одним из двух.
        """
        if bom == _BOM_LE:
            return "<"
        if bom == _BOM_BE:
            return ">"
        raise PcapFormatError(f"Некорректный маркер порядка байтов PCAPNG: {bom.hex()}")

    def _load_interfaces(self) -> None:
        """Читает IDB сразу после SHB; первый не-IDB блок остаётся в ``_pending``."""
        while True:
            header = _read_exact(self._handle, 8)
            if header is None:
                self._pending = None
                return
            block_type = struct.unpack(self._endian + "I", header[:4])[0]
            if block_type != _IDB_TYPE:
                self._pending = header
                return
            self._interfaces.append(self._parse_idb(self._read_body(header)))

    def _read_body(self, header: bytes) -> bytes:
        """Читает тело блока по длине из заголовка и сверяет длину в хвосте.

        Raises:
            PcapFormatError: длина нереалистична, файл оборван или хвостовая
                длина не совпадает с головной.
        """
        total_len = struct.unpack(self._endian + "I", header[4:8])[0]
        if total_len < _PCAPNG_BLOCK_MIN_LEN or total_len % 4:
            msg = f"Некорректная длина блока PCAPNG: {total_len}"
            raise PcapFormatError(msg)
        body = _read_exact(self._handle, total_len - 8)
        if body is None:
            msg = f"Файл оборван на теле блока PCAPNG: ожидалось {total_len - 8} байт"
            raise PcapFormatError(msg)
        if struct.unpack(self._endian + "I", body[-4:])[0] != total_len:
            raise PcapFormatError("Длина блока PCAPNG в начале и в конце не совпадают")
        return body

    def _parse_idb(self, body: bytes) -> tuple[LinkLayer, int]:
        """Разбирает IDB: LINKTYPE и разрешение метки ``if_tsresol``."""
        linktype = struct.unpack(self._endian + "H", body[:2])[0]
        resolution = _TSRESOL_DEFAULT
        for code, value in self._options(body[8:-4]):
            if code == _OPT_IF_TSRESOL:
                if len(value) != 1:
                    msg = f"Некорректный размер опции if_tsresol: {len(value)} байт"
                    raise PcapFormatError(msg)
                resolution = value[0]
        return _link_layer(linktype), resolution

    def _parse_epb(self, body: bytes) -> _FrameData:
        """Разбирает EPB в кадр; метку пересчитывает по разрешению интерфейса."""
        if len(body) < _PCAPNG_EPB_FIELDS_LEN + 4:
            raise PcapFormatError("Блок EPB слишком короткий")
        iface, ts_high, ts_low, cap_len, orig_len = struct.unpack(
            self._endian + "IIIII", body[:_PCAPNG_EPB_FIELDS_LEN]
        )
        if iface >= len(self._interfaces):
            msg = f"Блок EPB ссылается на неизвестный интерфейс {iface}"
            raise PcapFormatError(msg)
        if cap_len == 0:
            raise PcapFormatError("Кадр EPB нулевой длины — кадр без байтов недопустим")
        if orig_len < cap_len:
            msg = f"Длина на канале {orig_len} меньше захваченной {cap_len} — блок EPB испорчен"
            raise PcapFormatError(msg)
        padded_cap_len = (cap_len + 3) // 4 * 4
        packet_start = _PCAPNG_EPB_FIELDS_LEN
        packet_end = packet_start + padded_cap_len
        if packet_end > len(body) - 4:
            raise PcapFormatError(f"Блок EPB оборван: ожидалось {cap_len} байт захваченных данных")
        # EPB packet data is a fixed field, not an option with code 3.  The
        # packet is padded to a 32-bit boundary before any optional fields.
        payload = body[packet_start : packet_start + cap_len]
        option_bytes = body[packet_end:-4]
        if option_bytes:
            tuple(self._options(option_bytes))
        link_layer, resolution = self._interfaces[iface]
        us = _ticks_to_us((ts_high << 32) | ts_low, resolution)
        if us <= 0:
            raise PcapFormatError(f"Некорректная метка времени кадра PCAPNG: {ts_high}:{ts_low}")
        return _FrameData(
            captured_at_us=us,
            link_layer=link_layer,
            payload=payload,
            truncated=cap_len < orig_len,
        )

    def _options(self, data: bytes) -> Iterator[tuple[int, bytes]]:
        """Итерирует опции блока до EndOfOptions (выравнивание значения — 4 байта).

        Raises:
            PcapFormatError: значение опции не помещается в теле блока.
        """
        pos = 0
        ended = False
        while pos + 4 <= len(data):
            code, length = struct.unpack(self._endian + "HH", data[pos : pos + 4])
            pos += 4
            value = data[pos : pos + length]
            if len(value) < length:
                raise PcapFormatError("Опция блока PCAPNG обрезана")
            pos += (length + 3) // 4 * 4
            yield code, value
            if code == _OPT_ENDOFOPTS and length == 0:
                ended = True
                return
        if pos != len(data) or not ended:
            raise PcapFormatError("Опции блока PCAPNG не содержат маркер конца")


def _open_stream(handle: io.BufferedReader) -> _PcapStream | _PcapNgStream:
    """Определяет формат по магическому числу и разбирает заголовок формата.

    Raises:
        PcapFormatError: файл пуст, неизвестен или имеет битый заголовок.
    """
    magic = _read_exact(handle, 4)
    if magic is None:
        raise PcapFormatError("Файл пуст — заголовок PCAP/PCAPNG отсутствует")
    pcap = _PCAP_MAGICS.get(magic)
    if pcap is not None:
        endian, nano = pcap
        rest = _read_exact(handle, 20)
        if rest is None:
            raise PcapFormatError("Файл оборван внутри глобального заголовка PCAP")
        major, _minor, _thiszone, _sigfigs, _snaplen, network = struct.unpack(
            endian + _PCAP_GLOBAL_REST, rest
        )
        if major != _PCAP_SUPPORTED_MAJOR:
            raise PcapFormatError(f"Неподдерживаемая версия PCAP: {major}.x")
        return _PcapStream(handle, endian, nano, network)
    if magic == _SHB_MAGIC_BYTES:
        return _PcapNgStream(handle)
    raise PcapFormatError(f"Файл не является PCAP или PCAPNG: магическое число 0x{magic.hex()}")


def _stream_sha256(path: Path) -> tuple[str, int]:
    """Считает SHA-256 и размер файла потоково (целиком в память не загружает).

    Raises:
        OSError: файл недоступен для чтения.
    """
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(_SHA_CHUNK):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


class PcapFileSource:
    """Источник кадров из файла PCAP/PCAPNG — реализация ``PacketSourcePort``.

    Файл открывается строго на чтение и читается потоково: целиком в память не
    загружается, исходные байты не изменяются. ``pace_factor`` — аргумент
    конструктора (ADR-9.3): ``0.0`` — режим анализа без пауз (по умолчанию),
    ``1.0`` — исходные интервалы захвата, иное положительное — масштабирование
    интервалов (2.0 быстрее, 0.5 медленнее). Паузы считаются по
    ``time.monotonic()``, а не по wall-clock (план §9).

    Атрибут ``frames_dropped_driver`` для файла всегда 0: потерь драйвера у
    файла нет (M7.1 §1.4).

    Attributes:
        path: путь к файлу захвата.
        pace_factor: коэффициент воспроизведения таймингов (0 — без пауз).
    """

    def __init__(self, path: Path | str, pace_factor: float = 0.0) -> None:
        """Запоминает путь и режим воспроизведения; файловых операций не делает.

        Args:
            path: путь к файлу PCAP/PCAPNG.
            pace_factor: коэффициент пауз между кадрами; отрицательный запрещён.

        Raises:
            DomainError: ``pace_factor`` отрицательный.
        """
        if pace_factor < 0:
            msg = f"Коэффициент воспроизведения не может быть отрицательным, получено {pace_factor}"
            raise DomainError(msg)
        self.path = Path(path)
        self.pace_factor = pace_factor
        self._handle: io.BufferedReader | None = None
        self._stream: _PcapStream | _PcapNgStream | None = None
        self._seq = 0
        self._eof = False
        self._received = 0
        self._bytes_received = 0
        self._pace_origin: float | None = None
        self._pace_base = 0

    def capabilities(self) -> SourceCapabilities:
        """Возвращает возможности файла: потерь драйвера нет, воспроизведение с pace.

        Returns:
            ``SourceCapabilities.for_file()`` — доступно до открытия.
        """
        return SourceCapabilities.for_file()

    def open(self) -> SourceMetadata:
        """Открывает файл, определяет формат и считает SHA-256 потоково.

        Returns:
            Метаданные: имя, размер, SHA-256, канальный тип первого интерфейса
            (у PCAPNG с несколькими интерфейсами остальные кадры несут свой
            ``link_layer`` сами — см. ``RawFrame``).

        Raises:
            CaptureError: файл уже открыт либо недоступен для чтения.
            PcapFormatError: файл не является корректным PCAP/PCAPNG.
        """
        if self._handle is not None:
            msg = f"Источник {self.path.name} уже открыт — повторный open без close запрещён"
            raise CaptureError(msg)
        try:
            digest, size = _stream_sha256(self.path)
            handle = self.path.open("rb")
        except OSError as exc:
            msg = f"Файл захвата {self.path} недоступен: {exc}"
            raise CaptureError(msg) from exc
        try:
            stream = _open_stream(handle)
        except Exception:
            handle.close()
            raise
        self._handle = handle
        self._stream = stream
        self._eof = False
        self._seq = 0
        self._pace_origin = None
        self._pace_base = 0
        return SourceMetadata(
            kind=SourceKind.FILE,
            source_ref=str(self.path),
            link_layer=stream.link_layer,
            description=stream.description,
            file_name=self.path.name,
            file_bytes=size,
            file_sha256=digest,
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        """Читает следующую партию кадров; после конца файла — пустой батч с ``eof``.

        Для файла ``timeout_s`` не используется по назначению: чтение с диска не
        ждёт данных; проверка аргумента обязательна контрактом. Паузы pace
        соблюдаются и между батчами (общая опорная точка monotonic).

        Args:
            max_frames: максимальное число кадров партии, >= 1.
            timeout_s: максимальное ожидание, > 0.

        Returns:
            Партия кадров; ``eof=True`` на исчерпании файла.

        Raises:
            DomainError: ``max_frames < 1`` или ``timeout_s <= 0``.
            CaptureError: источник не открыт или чтение сорвалось.
            PcapFormatError: структура файла битая (в т. ч. оборванная запись).
        """
        if max_frames < 1:
            raise DomainError(f"Размер партии должен быть не менее 1, получено {max_frames}")
        if timeout_s <= 0:
            raise DomainError(f"Ожидание должно быть положительным, получено {timeout_s}")
        stream = self._stream
        if self._handle is None or stream is None:
            raise CaptureError("Источник не открыт — read_batch невозможен")
        if self._eof:
            return BatchRead(frames=(), eof=True)
        frames: list[RawFrame] = []
        try:
            while len(frames) < max_frames:
                data = stream.read_frame()
                if data is None:
                    self._eof = True
                    break
                self._pace(data.captured_at_us)
                frames.append(
                    RawFrame(
                        seq=self._seq,
                        captured_at_us=data.captured_at_us,
                        link_layer=data.link_layer,
                        payload=data.payload,
                        truncated=data.truncated,
                    )
                )
                self._seq += 1
        except OSError as exc:
            msg = f"Чтение файла захвата {self.path} сорвалось: {exc}"
            raise CaptureError(msg) from exc
        self._received += len(frames)
        self._bytes_received += sum(len(frame.payload) for frame in frames)
        return BatchRead(frames=tuple(frames), eof=self._eof)

    def statistics(self) -> CaptureStatistics:
        """Возвращает накопленную статистику; доступна до открытия и после закрытия.

        Returns:
            Счётчик принятых кадров; потери драйвера и очереди у файла нулевые,
            ``decode_errors`` ведёт вызывающая сторона.
        """
        return CaptureStatistics(
            frames_received=self._received,
            bytes_received=self._bytes_received,
        )

    def close(self) -> None:
        """Закрывает файл. Идемпотентен: повторный вызов безопасен.

        Статистика сохраняется; повторное ``open`` допускалось контрактом
        только после закрытия и начинает нумерацию кадров заново.

        Raises:
            CaptureError: дескриптор не удалось освободить.
        """
        handle, self._handle = self._handle, None
        self._stream = None
        if handle is None:
            return
        try:
            handle.close()
        except OSError as exc:
            msg = f"Не удалось закрыть файл захвата {self.path}: {exc}"
            raise CaptureError(msg) from exc

    def _pace(self, captured_at_us: int) -> None:
        """Выдерживает паузу перед кадром согласно ``pace_factor`` (0 — без пауз)."""
        if self.pace_factor <= 0:
            return
        now = time.monotonic()
        if self._pace_origin is None:
            self._pace_origin = now
            self._pace_base = captured_at_us
            return
        target = self._pace_origin + (captured_at_us - self._pace_base) / (
            _US_PER_S * self.pace_factor
        )
        if target > now:
            time.sleep(target - now)
