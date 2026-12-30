"""Human-readable formatting shared by Presentation views."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime


def format_timestamp_us(value_us: int | None) -> str:
    """Format a Unix timestamp in local time for a non-technical user."""
    if value_us is None or value_us <= 0:
        return "—"
    return datetime.fromtimestamp(value_us / 1_000_000).strftime("%d.%m.%Y %H:%M:%S")


def format_timestamp_utc_us(value_us: int | None) -> str:
    """Format a Unix timestamp explicitly in UTC for incident timelines."""
    if value_us is None or value_us <= 0:
        return "—"
    return datetime.fromtimestamp(value_us / 1_000_000, tz=UTC).strftime("%d.%m.%Y %H:%M:%S UTC")


def format_count(value: int) -> str:
    """Format large counters with a readable thousands separator."""
    return f"{value:,}".replace(",", " ")


def format_bytes(value: int | None) -> str:
    """Format a byte counter using units a non-technical user can scan."""
    if value is None:
        return "Нет данных"
    if value < 1024:
        return f"{value} Б"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} КБ"
    if value < 1024 * 1024 * 1024:
        return f"{value / (1024 * 1024):.1f} МБ"
    return f"{value / (1024 * 1024 * 1024):.2f} ГБ"


def humanize_capture_error(detail: object) -> str:
    """Turn infrastructure failures into an actionable capture message."""
    text = str(detail).strip()
    normalized = text.casefold()
    if any(marker in normalized for marker in ("npcap", "winpcap", "wpcap", "l2pcap")):
        return (
            "Захват недоступен: Npcap не найден или не запущен. "
            "Установите Npcap, выберите активный интерфейс и нажмите «Проверить снова»."
        )
    if any(
        marker in normalized
        for marker in ("permission", "access is denied", "отказано", "administrator")
    ):
        return (
            "Захват недоступен: не хватает прав администратора. Запустите приложение "
            "и нажмите «Проверить снова»."
        )
    if any(marker in normalized for marker in ("interface", "device", "устройство", "интерфейс")):
        return (
            "Захват недоступен: выбранный интерфейс не отвечает. Выберите интерфейс со статусом "
            "«Активен» и нажмите «Проверить снова»."
        )
    return "Захват не запущен. Проверьте Npcap, активный интерфейс и права администратора."


def parse_ioc_input(value: str, default_port: int | None) -> tuple[str, int | None]:
    """Split an IPv4/IPv6-free IOC field such as ``107.175.82.242:9000``."""
    text = value.strip()
    if not text:
        raise ValueError("Введите внешний IP-адрес или индикатор")
    if ":" in text and text.rsplit(":", 1)[1].isdigit():
        address, port_text = text.rsplit(":", 1)
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("Порт цели должен быть в диапазоне 1–65535")
        ipaddress.ip_address(address)
        return address, port
    ipaddress.ip_address(text)
    return text, default_port
