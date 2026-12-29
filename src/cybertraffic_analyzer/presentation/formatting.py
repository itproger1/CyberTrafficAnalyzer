"""Human-readable formatting shared by Presentation views."""

from __future__ import annotations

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


def humanize_capture_error(detail: object) -> str:
    """Turn infrastructure failures into an actionable capture message."""
    text = str(detail).strip()
    technical_markers = (
        "CapturePipeline",
        "AppContainer",
        "Npcap",
        "WinPcap",
        "L2pcap",
        "PermissionError",
    )
    if any(marker.lower() in text.lower() for marker in technical_markers):
        return (
            "Захват трафика недоступен: проверьте, что установлен Npcap, "
            "выбран рабочий интерфейс и приложение запущено с правами администратора."
        )
    return f"Захват трафика не запущен: {text or 'проверьте выбранный интерфейс и права доступа.'}"
