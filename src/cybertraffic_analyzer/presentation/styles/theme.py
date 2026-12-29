"""Дизайн-система приложения (ТЗ §3.5, §5, контракт §7).

Единственное место проекта, где заданы цвета, кегли, отступы и радиусы. Виджеты
значения не дублируют: они ссылаются на имена из этих словарей или получают
готовую таблицу стилей через :func:`build_stylesheet`.

Модуль намеренно не импортирует PySide6: это чистые данные и строки, поэтому
дизайн-система проверяется тестами без создания `QApplication`.

Визуальная концепция — аналитическая SOC-платформа: графитовый фон, сланцевые
поверхности, нефритовый активный акцент, золото для ключевых метрик, циан для
аналитики и сдержанные янтарный/красный только для предупреждений и ошибок.
"""

#: Базовая сетка отступов: все размеры интерфейса кратны :data:`SPACE_UNIT`.
SPACE_UNIT = 4

#: Цвета интерфейса. Значения — единственный источник палитры (контракт §7).
COLORS: dict[str, str] = {
    "bg": "#0E1116",
    "surface": "#141A22",
    "surface_alt": "#1B2430",
    "sidebar": "#0B111A",
    "topbar": "#101923",
    "panel": "#151F2B",
    "border": "#26313F",
    "border_strong": "#33404F",
    "separator": "#223244",
    "hover": "#1D2C3B",
    "selected": "#14364C",
    "text": "#E6EDF3",
    "text_muted": "#8B98A8",
    "disabled": "#5C6878",
    "accent": "#43C49A",
    "accent_dim": "#1D4A42",
    "focus": "#77E5C1",
    "info": "#43C7D9",
    "ok": "#50B87A",
    "warn": "#D7A64A",
    "error": "#D95C5C",
    "critical": "#A83D4B",
    "warning_surface": "#211E18",
    "critical_surface": "#24181D",
    "severity_info": "#6E86A8",
    "severity_low": "#43C7D9",
    "severity_medium": "#D7A64A",
    "severity_high": "#D8844A",
    "severity_critical": "#A83D4B",
    "gold": "#D9B467",
    "chart_1": "#43C49A",
    "chart_2": "#43C7D9",
    "chart_3": "#50B87A",
    "chart_4": "#D7A64A",
    "chart_5": "#D8844A",
    "chart_6": "#A83D4B",
}

#: Типографика: семейства шрифтов, кегли и насыщенность.
FONTS: dict[str, int | str] = {
    "family": "Segoe UI",
    "family_mono": "Consolas",
    "size_xs": 11,
    "size_sm": 12,
    "size_md": 14,
    "size_lg": 17,
    "size_xl": 21,
    "size_hero": 30,
    "weight_regular": 400,
    "weight_medium": 600,
    "weight_bold": 700,
}

#: Отступы и расстояния между элементами, кратные :data:`SPACE_UNIT`.
SPACING: dict[str, int | str] = {
    "xs": 4,
    "sm": 8,
    "md": 12,
    "lg": 16,
    "xl": 24,
    "xxl": 32,
    "gutter": 20,
    "page": 28,
}

#: Скругления углов.
RADIUS: dict[str, int | str] = {
    "sm": 6,
    "md": 10,
    "lg": 14,
    "pill": 999,
}


def color(name: str) -> str:
    """Возвращает цвет палитры по имени.

    Args:
        name: ключ словаря :data:`COLORS`.

    Returns:
        Шестнадцатеричное значение цвета.

    Raises:
        KeyError: если имя цвета в палитре отсутствует.
    """
    return COLORS[name]


def px(name: str, scale: int = 1) -> str:
    """Возвращает значение отступа в пикселях для таблиц стилей.

    Args:
        name: ключ словаря :data:`SPACING`.
        scale: множитель сетки.

    Returns:
        Строка вида ``"16px"``.

    Raises:
        KeyError: если имя отсутвует в :data:`SPACING`.
    """
    return f"{int(SPACING[name]) * scale}px"


def radius(name: str) -> str:
    """Возвращает скругление в пикселях для таблиц стилей.

    Args:
        name: ключ словаря :data:`RADIUS`.

    Returns:
        Строка вида ``"10px"``.
    """
    return f"{int(RADIUS[name])}px"


def font_size(name: str) -> str:
    """Возвращает кегль шрифта в пикселях для таблиц стилей.

    Args:
        name: ключ словаря :data:`FONTS` с размером.

    Returns:
        Строка вида ``"14px"``.
    """
    return f"{int(FONTS[name])}px"


#: Шкала уровней тяжести: машинное значение -> имя цвета из :data:`COLORS`.
#: Порядок соответствует возрастанию опасности: info, low, medium, high, critical.
SEVERITY_COLOR_NAMES: dict[str, str] = {
    "info": "severity_info",
    "low": "severity_low",
    "medium": "severity_medium",
    "high": "severity_high",
    "critical": "severity_critical",
}


def severity_color_name(value: str) -> str | None:
    """Возвращает имя цвета палитры для уровня тяжести.

    Args:
        value: машинное значение уровня тяжести; регистр и пробелы не значимы.

    Returns:
        Ключ :data:`COLORS` либо ``None``, если уровня нет в шкале: цвет не
        подбирается «на глаз» и остаётся стандартным цветом текста.
    """
    return SEVERITY_COLOR_NAMES.get(value.strip().lower())


def severity_color(value: str) -> str | None:
    """Возвращает цвет палитры для уровня тяжести.

    Args:
        value: машинное значение уровня тяжести.

    Returns:
        Шестнадцатеричное значение цвета либо ``None`` для неизвестного уровня.
    """
    name = severity_color_name(value)
    return None if name is None else COLORS[name]


def _rule(selector: str, declarations: dict[str, str]) -> str:
    """Собирает одно правило CSS.

    Args:
        selector: селектор Qt Style Sheet.
        declarations: пары «свойство — значение» в порядке объявления.

    Returns:
        Текст правила с завершающей пустой строкой.
    """
    body = "".join(f"  {name}: {value};\n" for name, value in declarations.items())
    return f"{selector} {{\n{body}}}\n"


def _base_rules() -> list[str]:
    """Возвращает правила фона, текста и прокрутки."""
    family = str(FONTS["family"])
    return [
        _rule(
            "QWidget",
            {
                "background-color": color("bg"),
                "color": color("text"),
                "font-family": family,
                "font-size": font_size("size_md"),
            },
        ),
        _rule(
            "QMainWindow, QDialog",
            {"background-color": color("bg")},
        ),
        _rule(
            "#ShellRoot, #ShellWorkspace, #ShellContent",
            {"background-color": color("bg")},
        ),
        _rule(
            "#ShellSidebar",
            {
                "background-color": color("sidebar"),
                "border-right": f"1px solid {color('separator')}",
            },
        ),
        _rule(
            "#ShellTopbar",
            {
                "background-color": color("topbar"),
                "border-bottom": f"1px solid {color('separator')}",
            },
        ),
        _rule(
            "#ShellContentScroll",
            {"background-color": color("bg"), "border": "none"},
        ),
        _rule(
            "QToolTip",
            {
                "background-color": color("surface_alt"),
                "color": color("text"),
                "border": f"1px solid {color('border')}",
                "padding": px("sm"),
                "border-radius": radius("sm"),
            },
        ),
        _rule(
            "QProgressBar#ProtocolBar",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("pill"),
                "text-align": "center",
                "height": "8px",
            },
        ),
        _rule(
            "QProgressBar#ProtocolBar::chunk",
            {
                "background-color": color("accent"),
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QProgressBar#ImportProgress",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("pill"),
                "text-align": "center",
                "height": "10px",
            },
        ),
        _rule(
            "QProgressBar#ImportProgress::chunk",
            {
                "background-color": color("accent"),
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QScrollBar:vertical",
            {
                "background": color("surface"),
                "width": "10px",
                "margin": "0",
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QScrollBar::handle:vertical",
            {
                "background": color("border_strong"),
                "min-height": "28px",
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical",
            {"height": "0px", "background": "none"},
        ),
        _rule(
            "QScrollBar:horizontal",
            {
                "background": color("surface"),
                "height": "10px",
                "margin": "0",
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QScrollBar::handle:horizontal",
            {
                "background": color("border_strong"),
                "min-width": "28px",
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal",
            {"width": "0px", "background": "none"},
        ),
        _rule(
            "QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover",
            {"background": color("accent_dim")},
        ),
    ]


def _typography_rules() -> list[str]:
    """Возвращает правила текстовых ролей (имена объектов виджетов)."""
    mono = str(FONTS["family_mono"])
    return [
        _rule(
            "#AppTitle",
            {
                "font-size": font_size("size_hero"),
                "font-weight": str(FONTS["weight_bold"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#AppSubtitle",
            {
                "font-size": font_size("size_md"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#SectionTitle",
            {
                "font-size": font_size("size_xl"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#FieldLabel",
            {
                "font-size": font_size("size_sm"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#MutedText",
            {
                "font-size": font_size("size_sm"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#MetricValue",
            {
                "font-family": mono,
                "font-size": font_size("size_xl"),
                "font-weight": str(FONTS["weight_bold"]),
                "color": color("gold"),
                "background": "transparent",
            },
        ),
        _rule(
            "#MonoValue",
            {
                "font-family": mono,
                "font-size": font_size("size_sm"),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#StatusText",
            {
                "font-size": font_size("size_sm"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#StatusText[statusKind='ok']",
            {"color": color("ok")},
        ),
        _rule(
            "#StatusText[statusKind='error']",
            {"color": color("error"), "font-weight": str(FONTS["weight_medium"])},
        ),
        _rule(
            "#StatusText[statusKind='warning']",
            {"color": color("warn"), "font-weight": str(FONTS["weight_medium"])},
        ),
        _rule(
            "#BrandMark",
            {
                "font-family": mono,
                "font-size": font_size("size_lg"),
                "font-weight": str(FONTS["weight_bold"]),
                "color": color("accent"),
                "background": "transparent",
            },
        ),
        _rule(
            "#SidebarRoot",
            {"background-color": color("surface")},
        ),
        _rule(
            "#ShellBrand",
            {
                "font-family": mono,
                "font-size": font_size("size_lg"),
                "font-weight": str(FONTS["weight_bold"]),
                "letter-spacing": "1px",
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#ShellProductLabel, #ShellFooterLabel",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_medium"]),
                "letter-spacing": "1px",
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#NavGroupLabel, #SidebarHealthLabel",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_bold"]),
                "letter-spacing": "1.2px",
                "color": color("text_muted"),
                "background": "transparent",
                "padding-top": px("sm"),
                "padding-bottom": px("xs"),
            },
        ),
        _rule(
            "#TopbarProduct",
            {
                "font-size": font_size("size_md"),
                "font-weight": str(FONTS["weight_bold"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#TopbarProductSubline, #TopbarEyebrow",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_medium"]),
                "letter-spacing": "0.8px",
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#TopbarSection",
            {
                "font-size": font_size("size_lg"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#TopbarSeparator",
            {"color": color("separator"), "background-color": color("separator")},
        ),
        _rule(
            "#SectionHeading",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_bold"]),
                "letter-spacing": "1px",
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#PageTitle",
            {
                "font-size": font_size("size_xl"),
                "font-weight": str(FONTS["weight_bold"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#PageSubtitle",
            {
                "font-size": font_size("size_sm"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#ChartLabel",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "#EmptyStateTitle",
            {
                "font-size": font_size("size_sm"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text"),
                "background": "transparent",
            },
        ),
        _rule(
            "#EmptyStateMessage",
            {
                "font-size": font_size("size_xs"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
    ]


def _surface_rules() -> list[str]:
    """Возвращает правила панелей, карточек и разделителей."""
    return [
        _rule(
            "QFrame[cardKind='panel']",
            {
                "background-color": color("panel"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("lg"),
            },
        ),
        _rule(
            "QFrame[cardKind='card']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='card']:hover",
            {"border": f"1px solid {color('accent')}"},
        ),
        _rule(
            "QFrame[cardKind='accent']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('accent_dim')}",
                "border-left": f"3px solid {color('accent')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='metric']",
            {
                "background-color": color("surface"),
                "border": f"1px solid {color('border')}",
                "border-top": f"2px solid {color('accent')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='metric'][alertLevel='warning']",
            {
                "background-color": color("warning_surface"),
                "border": f"1px solid {color('warn')}",
                "border-top": f"3px solid {color('warn')}",
            },
        ),
        _rule(
            "QFrame[cardKind='metric'][alertLevel='critical']",
            {
                "background-color": color("critical_surface"),
                "border": f"1px solid {color('critical')}",
                "border-top": f"3px solid {color('critical')}",
            },
        ),
        _rule(
            "QFrame[cardKind='incident-summary']",
            {
                "background-color": color("surface"),
                "border": f"1px solid {color('border_strong')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='incident-summary'][statusKind='critical']",
            {
                "background-color": color("critical_surface"),
                "border": f"1px solid {color('critical')}",
                "border-left": f"4px solid {color('critical')}",
            },
        ),
        _rule(
            "QFrame[cardKind='incident-summary'][statusKind='ok']",
            {
                "background-color": color("surface"),
                "border": f"1px solid {color('ok')}",
                "border-left": f"4px solid {color('ok')}",
            },
        ),
        _rule(
            "QFrame[cardKind='incident-summary'] QLabel#IncidentTime",
            {
                "color": color("text_muted"),
                "font-size": font_size("size_sm"),
                "background": "transparent",
            },
        ),
        _rule(
            "QFrame[cardKind='investigation-fact']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QLabel#InvestigationFactLabel",
            {
                "color": color("text_muted"),
                "font-size": font_size("size_xs"),
                "background": "transparent",
            },
        ),
        _rule(
            "QFrame[cardKind='investigation-details']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='analysis-summary']",
            {
                "background-color": color("surface"),
                "border": f"1px solid {color('accent_dim')}",
                "border-left": f"4px solid {color('accent')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='analysis-details']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("sm"),
            },
        ),
        _rule(
            "QLabel#AnalysisSummary",
            {
                "color": color("text"),
                "font-size": font_size("size_md"),
                "font-weight": str(FONTS["weight_medium"]),
                "background": "transparent",
            },
        ),
        _rule(
            "QLabel#IncidentSummary",
            {
                "color": color("text"),
                "font-size": font_size("size_lg"),
                "font-weight": str(FONTS["weight_bold"]),
                "background": "transparent",
            },
        ),
        _rule(
            "QLabel#InvestigationFactValue",
            {
                "color": color("text"),
                "font-family": str(FONTS["family_mono"]),
                "font-size": font_size("size_md"),
                "font-weight": str(FONTS["weight_bold"]),
                "background": "transparent",
            },
        ),
        _rule(
            "QToolButton#CopyFactButton",
            {
                "background-color": color("selected"),
                "border": f"1px solid {color('accent_dim')}",
                "border-radius": radius("sm"),
                "color": color("accent"),
                "font-size": font_size("size_md"),
                "padding": f"{px('xs')} {px('sm')}",
            },
        ),
        _rule(
            "QToolButton#CopyFactButton:hover",
            {"background-color": color("hover"), "border": f"1px solid {color('accent')}"},
        ),
        _rule(
            "QFrame[cardKind='nav']:hover",
            {"background-color": color("hover"), "border-radius": radius("md")},
        ),
        _rule(
            "QFrame[cardKind='nav'][navState='active']",
            {
                "background-color": color("selected"),
                "border-left": f"3px solid {color('accent')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QFrame[cardKind='nav'][navState='active'] QLabel",
            {"color": color("text")},
        ),
        _rule(
            "QFrame[cardKind='nav'] QLabel",
            {"color": color("text_muted"), "background": "transparent"},
        ),
        _rule(
            "QFrame[cardKind='nav']:hover QLabel",
            {"color": color("text")},
        ),
        _rule(
            "QFrame[cardKind='nav'][navState='active'] QLabel",
            {"color": color("text")},
        ),
        _rule(
            "QLabel[navBadge='code']",
            {
                "font-family": str(FONTS["family_mono"]),
                "font-size": font_size("size_xs"),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "QFrame[cardKind='nav'][navState='active'] QLabel[navBadge='code']",
            {"color": color("accent")},
        ),
        _rule(
            "QToolButton#ShellNavButton",
            {
                "background-color": "transparent",
                "border": "1px solid transparent",
                "border-radius": radius("md"),
                "color": color("text_muted"),
                "font-size": font_size("size_sm"),
                "font-weight": str(FONTS["weight_medium"]),
                "padding": f"{px('sm')} {px('md')}",
                "text-align": "left",
            },
        ),
        _rule(
            "QToolButton#ShellNavButton:hover",
            {"background-color": color("hover"), "color": color("text")},
        ),
        _rule(
            "QToolButton#ShellNavButton:focus",
            {"border": f"1px solid {color('focus')}"},
        ),
        _rule(
            "QToolButton#ShellNavButton[navState='active']",
            {
                "background-color": color("selected"),
                "border-left": f"3px solid {color('accent')}",
                "color": color("text"),
            },
        ),
        _rule(
            "QFrame[badgeKind='status']",
            {
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("pill"),
            },
        ),
        _rule(
            "QLabel#StatusBadgeLabel",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_bold"]),
                "letter-spacing": "0.6px",
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "QLabel#StatusBadgeValue",
            {
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_medium"]),
                "color": color("text_muted"),
                "background": "transparent",
            },
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='ok'] QLabel#StatusBadgeValue",
            {"color": color("ok")},
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='warning'] QLabel#StatusBadgeValue",
            {"color": color("warn")},
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='error'] QLabel#StatusBadgeValue",
            {"color": color("error")},
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='critical'] QLabel#StatusBadgeValue",
            {"color": color("critical"), "font-weight": str(FONTS["weight_bold"])},
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='info'] QLabel#StatusBadgeValue",
            {"color": color("info")},
        ),
        _rule(
            "QFrame[badgeKind='status'][statusKind='unknown'] QLabel#StatusBadgeValue",
            {"color": color("text_muted")},
        ),
        _rule(
            "QFrame#EmptyState",
            {
                "background-color": color("surface"),
                "border": f"1px dashed {color('border_strong')}",
                "border-radius": radius("md"),
            },
        ),
        _rule(
            "QLabel#ErrorState, QLabel#ShutdownStatus",
            {
                "color": color("error"),
                "background-color": color("surface_alt"),
                "border": f"1px solid {color('error')}",
                "border-radius": radius("md"),
                "padding": px("sm"),
            },
        ),
        _rule(
            "QLabel#WarningBanner",
            {
                "color": color("warn"),
                "background-color": color("warning_surface"),
                "border": f"1px solid {color('warn')}",
                "border-radius": radius("md"),
                "padding": px("sm"),
            },
        ),
        _rule(
            "QLabel[severity='info']",
            {"color": color("severity_info")},
        ),
        _rule(
            "QLabel[severity='low']",
            {"color": color("severity_low")},
        ),
        _rule(
            "QLabel[severity='medium']",
            {"color": color("severity_medium")},
        ),
        _rule(
            "QLabel[severity='high']",
            {"color": color("severity_high")},
        ),
        _rule(
            "QLabel[severity='critical']",
            {"color": color("severity_critical")},
        ),
    ]


def _field_rules() -> list[str]:
    """Возвращает правила полей ввода."""
    return [
        _rule(
            "QLineEdit, QPlainTextEdit, QTextEdit, QComboBox",
            {
                "background-color": color("surface_alt"),
                "color": color("text"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
                "padding": px("sm"),
                "selection-background-color": color("accent_dim"),
                "selection-color": color("text"),
            },
        ),
        _rule(
            "QComboBox::drop-down",
            {"border": "none", "width": "24px"},
        ),
        _rule(
            "QComboBox QAbstractItemView",
            {
                "background-color": color("surface_alt"),
                "color": color("text"),
                "border": f"1px solid {color('border_strong')}",
                "selection-background-color": color("accent_dim"),
                "selection-color": color("text"),
                "padding": px("xs"),
            },
        ),
        _rule(
            "QComboBox:focus",
            {"border": f"1px solid {color('focus')}"},
        ),
        _rule(
            "QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus",
            {"border": f"1px solid {color('focus')}"},
        ),
        _rule(
            "QLineEdit[invalid='true'], QPlainTextEdit[invalid='true']",
            {"border": f"1px solid {color('error')}"},
        ),
        _rule(
            "QLineEdit:disabled, QPlainTextEdit:disabled, QTextEdit:disabled, QComboBox:disabled",
            {"color": color("disabled"), "background-color": color("surface")},
        ),
        _rule(
            "QPlainTextEdit#MatrixInput, QPlainTextEdit#SequenceInput",
            {
                "font-family": str(FONTS["family_mono"]),
                "font-size": font_size("size_sm"),
            },
        ),
    ]


def _button_rules() -> list[str]:
    """Возвращает правила кнопок всех ролей."""
    common = {
        "border-radius": radius("md"),
        "padding": f"{px('sm')} {px('lg')}",
        "font-size": font_size("size_sm"),
        "font-weight": str(FONTS["weight_medium"]),
        "border": "1px solid transparent",
    }
    primary = {**common, "background-color": color("accent"), "color": color("bg")}
    secondary = {
        **common,
        "background-color": color("surface_alt"),
        "color": color("text"),
        "border": f"1px solid {color('border')}",
    }
    ghost = {**common, "background-color": "transparent", "color": color("text_muted")}
    return [
        _rule("QPushButton", secondary),
        _rule(
            "QPushButton:hover",
            {**common, "background-color": color("border"), "color": color("text")},
        ),
        _rule(
            "QPushButton:focus",
            {**common, "border": f"1px solid {color('focus')}"},
        ),
        _rule("QPushButton[buttonRole='primary']", primary),
        _rule(
            "QPushButton[buttonRole='primary']:hover",
            {**common, "background-color": color("text"), "color": color("bg")},
        ),
        _rule(
            "QPushButton[buttonRole='primary']:pressed",
            {**common, "background-color": color("accent_dim"), "color": color("text")},
        ),
        _rule("QPushButton[buttonRole='secondary']", secondary),
        _rule(
            "QPushButton[buttonRole='secondary']:hover",
            {**common, "background-color": color("border"), "color": color("text")},
        ),
        _rule("QPushButton[buttonRole='ghost']", ghost),
        _rule(
            "QPushButton[buttonRole='ghost']:hover",
            {**common, "background-color": color("surface_alt"), "color": color("text")},
        ),
        _rule(
            "QPushButton:disabled",
            {
                **common,
                "background-color": color("surface"),
                "color": color("disabled"),
                "border": f"1px solid {color('border')}",
            },
        ),
    ]


def _table_rules() -> list[str]:
    """Возвращает правила таблиц матриц и истории."""
    return [
        _rule(
            "QTableWidget, QTableView",
            {
                "background-color": color("surface"),
                "alternate-background-color": color("surface_alt"),
                "color": color("text"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
                "gridline-color": color("border"),
                "font-family": str(FONTS["family_mono"]),
                "font-size": font_size("size_sm"),
                "selection-background-color": color("accent_dim"),
                "selection-color": color("text"),
            },
        ),
        _rule(
            "QTableWidget::item, QTableView::item",
            {"padding": px("xs"), "border": "none"},
        ),
        _rule(
            "QTableView::item:hover, QTableWidget::item:hover",
            {"background-color": color("hover")},
        ),
        _rule(
            "QTableView::item:selected, QTableWidget::item:selected",
            {"background-color": color("accent_dim"), "color": color("text")},
        ),
        _rule(
            "QHeaderView::section",
            {
                "background-color": color("surface_alt"),
                "color": color("text_muted"),
                "font-family": str(FONTS["family"]),
                "font-size": font_size("size_xs"),
                "font-weight": str(FONTS["weight_medium"]),
                "padding": px("sm"),
                "border": "none",
                "border-right": f"1px solid {color('border')}",
                "border-bottom": f"1px solid {color('border')}",
            },
        ),
        _rule(
            "QTableCornerButton::section",
            {"background-color": color("surface_alt"), "border": "none"},
        ),
    ]


def _tab_rules() -> list[str]:
    """Возвращает правила вкладок (лаборатория алгоритмов).

    Без них ``QTabWidget`` остаётся в светлой системной отделке Fusion и
    выбивается из тёмной темы оболочки.
    """
    return [
        _rule(
            "QTabWidget::pane",
            {
                "background-color": color("surface"),
                "border": f"1px solid {color('border')}",
                "border-radius": radius("md"),
                "top": f"-{px('sm')}",
            },
        ),
        _rule(
            "QTabBar::tab",
            {
                "background-color": color("surface_alt"),
                "color": color("text_muted"),
                "font-family": str(FONTS["family"]),
                "font-size": font_size("size_sm"),
                "font-weight": str(FONTS["weight_medium"]),
                "padding": f"{px('sm')} {px('lg')}",
                "border": f"1px solid {color('border')}",
                "border-top-left-radius": radius("sm"),
                "border-top-right-radius": radius("sm"),
            },
        ),
        _rule(
            "QTabBar::tab:hover",
            {"background-color": color("hover"), "color": color("text")},
        ),
        _rule(
            "QTabBar::tab:selected",
            {
                "background-color": color("panel"),
                "color": color("accent"),
                "border-bottom": f"2px solid {color('accent')}",
            },
        ),
        _rule(
            "QTabBar::tab:disabled",
            {"color": color("disabled"), "background-color": color("surface")},
        ),
    ]


def build_stylesheet() -> str:
    """Собирает полную таблицу стилей приложения.

    Returns:
        Строка Qt Style Sheet со всеми правилами дизайн-системы; применяется
            один раз к `QApplication`.
    """
    rules = [
        *_base_rules(),
        *_typography_rules(),
        *_surface_rules(),
        *_field_rules(),
        *_button_rules(),
        *_table_rules(),
        *_tab_rules(),
    ]
    return "\n".join(rules)
