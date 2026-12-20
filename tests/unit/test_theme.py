"""Тесты дизайн-системы (контракт §2: pure-string проверки, без QApplication).

`theme.py` намеренно не импортирует PySide6, поэтому палитру, типографику, отступы
и таблицу стилей можно проверять без `QApplication` и без окна.
"""

import ast
import pathlib
import re

import pytest

from cybertraffic_analyzer.presentation.styles import theme

THEME_SOURCE = pathlib.Path(theme.__file__).read_text(encoding="utf-8")

#: Цвета и значения, зафиксированные контрактом §7.
REQUIRED_COLORS = {
    "bg": "#0E1116",
    "surface": "#141A22",
    "surface_alt": "#1B2430",
    "border": "#26313F",
    "text": "#E6EDF3",
    "text_muted": "#8B98A8",
    "accent": "#43C49A",
    "ok": "#50B87A",
    "warn": "#D7A64A",
    "error": "#D95C5C",
}

HEX_PATTERN = re.compile(r"^#[0-9A-Fa-f]{6}$")
HEX_SEARCH = re.compile(r"#[0-9A-Fa-f]{6}")


def _palette_hex_values():
    """Возвращает цвета палитры темы в нижнем регистре без дубликатов."""
    return tuple(dict.fromkeys(value.lower() for value in theme.COLORS.values()))


def _stylesheet_hex_values(stylesheet):
    """Извлекает из таблицы стилей все шестнадцатеричные цвета.

    Аудит живёт в тесте: production-код темы не занимается самоанализом и не
    импортирует ``re`` (матрица зависимостей контракта §3.2).
    """
    return tuple(match.group(0).lower() for match in HEX_SEARCH.finditer(stylesheet))


def luminance(value: str) -> float:
    """Возвращает относительную яркость цвета по компонентам RGB."""
    digits = value.lstrip("#")
    red, green, blue = (int(digits[index : index + 2], 16) for index in (0, 2, 4))
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def test_theme_module_does_not_import_pyside():
    tree = ast.parse(THEME_SOURCE)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)

    assert not [name for name in imported if name.startswith("PySide6")]


@pytest.mark.parametrize(("name", "value"), sorted(REQUIRED_COLORS.items()))
def test_palette_contains_contract_color(name, value):
    assert theme.COLORS[name].upper() == value


def test_every_palette_value_is_six_digit_hex():
    assert theme.COLORS
    for name, value in theme.COLORS.items():
        assert HEX_PATTERN.match(value), f"цвет {name} вне формата #RRGGBB: {value}"


def test_theme_is_dark_scheme():
    assert luminance(theme.COLORS["bg"]) < luminance(theme.COLORS["text"])
    assert luminance(theme.COLORS["surface"]) < luminance(theme.COLORS["text"])
    assert luminance(theme.COLORS["surface_alt"]) < luminance(theme.COLORS["text"])
    assert luminance(theme.COLORS["text_muted"]) < luminance(theme.COLORS["text"])


def test_status_colors_are_distinct():
    assert len({theme.COLORS["ok"], theme.COLORS["warn"], theme.COLORS["error"]}) == 3


@pytest.mark.parametrize(
    "key",
    ["family", "family_mono", "size_sm", "size_md", "size_lg", "size_xl", "weight_medium"],
)
def test_fonts_have_required_keys(key):
    assert key in theme.FONTS


@pytest.mark.parametrize("key", ["xs", "sm", "md", "lg", "xl", "xxl"])
def test_spacing_has_required_keys(key):
    assert key in theme.SPACING


@pytest.mark.parametrize("key", ["sm", "md", "lg"])
def test_radius_has_required_keys(key):
    assert key in theme.RADIUS


def test_spacing_is_an_increasing_scale():
    scale = [int(theme.SPACING[key]) for key in ("xs", "sm", "md", "lg", "xl", "xxl")]
    assert scale == sorted(scale)
    assert len(set(scale)) == len(scale)


def test_spacing_is_multiples_of_grid_unit():
    assert theme.SPACE_UNIT > 0
    for key, value in theme.SPACING.items():
        assert int(value) % theme.SPACE_UNIT == 0, f"отступ {key} вне сетки"


def test_numeric_tokens_are_positive():
    for name, value in theme.FONTS.items():
        if name.startswith("size_"):
            assert int(value) > 0, name
    for name, value in theme.RADIUS.items():
        assert int(value) > 0, name


def test_color_helper_returns_palette_value():
    assert theme.color("accent") == theme.COLORS["accent"]


def test_color_helper_rejects_unknown_name():
    with pytest.raises(KeyError):
        theme.color("nesuschestvuyushchiy")


def test_px_radius_and_font_size_helpers_format_pixels():
    assert theme.px("lg") == "16px"
    assert theme.px("lg", 2) == "32px"
    assert theme.radius("md") == "10px"
    assert theme.font_size("size_md") == "14px"


def test_stylesheet_is_non_empty_text():
    stylesheet = theme.build_stylesheet()
    assert isinstance(stylesheet, str)
    assert len(stylesheet) > 500


def test_stylesheet_uses_every_palette_color():
    stylesheet = theme.build_stylesheet().lower()
    missing = [value for value in _palette_hex_values() if value not in stylesheet]
    assert missing == []


def test_stylesheet_contains_no_color_outside_palette():
    allowed = set(_palette_hex_values())
    outside = {
        value for value in _stylesheet_hex_values(theme.build_stylesheet()) if value not in allowed
    }
    assert outside == set()


@pytest.mark.parametrize(
    "selector",
    [
        "#AppTitle",
        "#AppSubtitle",
        "#SectionTitle",
        "#FieldLabel",
        "#MetricValue",
        "#MonoValue",
        "#StatusText",
        "#SidebarRoot",
        "QFrame[cardKind='panel']",
        "QFrame[cardKind='card']",
        "QFrame[cardKind='metric']",
        "QFrame[cardKind='nav']",
        "QPushButton[buttonRole='primary']",
        "QPushButton[buttonRole='secondary']",
        "QPushButton[buttonRole='ghost']",
        "QLineEdit",
        "QPlainTextEdit",
        "QTableWidget",
        "QHeaderView::section",
        "QScrollBar",
    ],
)
def test_stylesheet_covers_widget_roles(selector):
    assert selector in theme.build_stylesheet()


def test_stylesheet_has_hover_and_error_states():
    stylesheet = theme.build_stylesheet()
    assert ":hover" in stylesheet
    assert ":focus" in stylesheet
    assert ":disabled" in stylesheet
    assert "[invalid='true']" in stylesheet
    assert "[statusKind='error']" in stylesheet
    assert "[statusKind='ok']" in stylesheet
    assert "[statusKind='warning']" in stylesheet


def test_stylesheet_has_no_placeholders():
    lowered = theme.build_stylesheet().lower()
    for marker in ("todo", "fixme", "xxx", "заглушк", "not implemented"):
        assert marker not in lowered


def test_stylesheet_is_deterministic():
    assert theme.build_stylesheet() == theme.build_stylesheet()


def test_public_tokens_have_no_placeholder_text():
    assert "TODO" not in THEME_SOURCE
    assert "NotImplementedError" not in THEME_SOURCE
