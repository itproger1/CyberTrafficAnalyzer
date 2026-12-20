"""Regression checks for the centralized Russian Presentation vocabulary."""

from __future__ import annotations

import ast
from pathlib import Path

from cybertraffic_analyzer.presentation.i18n import ENUM_RU, RU, display_enum, tr

PRESENTATION_ROOT = Path(__file__).parents[2] / "src" / "cybertraffic_analyzer" / "presentation"


def _literal_translation_keys() -> set[str]:
    keys: set[str] = set()
    for path in PRESENTATION_ROOT.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id != "tr" or not node.args:
                continue
            key = node.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                keys.add(key.value)
    return keys


def test_every_literal_translation_key_exists() -> None:
    """A typo in a tr() key must fail CI instead of reaching the UI."""
    assert _literal_translation_keys() <= set(RU)


def test_russian_vocabulary_has_explicit_core_states() -> None:
    """Core status and navigation labels must not fall back to raw identifiers."""
    for key in ("all", "unavailable", "no_events", "settings_title", "start_capture"):
        assert key in RU
        assert tr(key) != key
    for key in ("healthy", "degraded", "critical", "updated_desc", "tcp"):
        assert key in ENUM_RU
        assert display_enum(key) != key
