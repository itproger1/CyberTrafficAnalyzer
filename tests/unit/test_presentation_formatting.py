"""Tests for human-readable Presentation formatting helpers."""

from cybertraffic_analyzer.presentation.formatting import format_bytes, humanize_capture_error


def test_format_bytes_uses_readable_units() -> None:
    assert format_bytes(31_077_208) == "29.6 МБ"
    assert format_bytes(None) == "Нет данных"


def test_humanize_capture_error_explains_npcap_and_permissions() -> None:
    assert "Npcap не найден" in humanize_capture_error("wpcap.dll not found")
    assert "прав администратора" in humanize_capture_error("Access is denied")
