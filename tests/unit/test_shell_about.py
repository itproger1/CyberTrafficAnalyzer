"""Проверки окна «Об авторе»: чистый текст, кнопка в тулбаре и подключение окна."""

from __future__ import annotations

import os

import pytest
from PySide6.QtWidgets import QApplication, QPushButton, QWidget

import cybertraffic_analyzer
from cybertraffic_analyzer.presentation.i18n import about_text, tr
from cybertraffic_analyzer.presentation.shell import shell_window as shell_window_module
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SECTION_IDS,
    SectionDescriptor,
    SectionRegistry,
)
from cybertraffic_analyzer.presentation.shell.shell_topbar import ShellTopbar
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_TITLE = "CyberTraffic Analyzer — Network Intelligence & Security Platform"
_PRODUCT = "CyberTraffic Analyzer"
_VERSION = cybertraffic_analyzer.__version__
_about_calls: list[tuple[object, str, str]] = []


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Один offscreen-экземпляр QApplication для проверок тулбара и окна."""
    return QApplication.instance() or QApplication([])


class _FakeMessageBox:
    """Заменяет QMessageBox, чтобы проверка не открывала модальное окно."""

    @staticmethod
    def about(parent: object, title: str, text: str) -> None:
        """Записывает вызов вместо показа окна."""
        _about_calls.append((parent, title, text))


def _registry() -> SectionRegistry:
    """Строит настоящий порядок разделов на пустых виджетах без контроллеров."""

    def factory(section_id: str):
        def create(parent: QWidget | None = None) -> QWidget:
            return QWidget(parent)

        return create

    return SectionRegistry(
        tuple(
            SectionDescriptor(section_id, section_id, section_id, factory(section_id))
            for section_id in SECTION_IDS
        )
    )


def test_about_text_lists_name_version_and_disclosures() -> None:
    """Текст собирается из имени, версии и обязательных сведений о продукте."""
    text = about_text(_PRODUCT, _VERSION)

    assert text.startswith(f"{_PRODUCT} {_VERSION}\n\n")
    assert text.split("\n\n") == [
        f"{_PRODUCT} {_VERSION}",
        "Офлайн-платформа анализа сетевого трафика и обнаружения кибератак.",
        tr("about_detection"),
        tr("about_offline"),
        "Лицензия MIT.",
    ]


def test_topbar_exposes_about_button(qapp: QApplication) -> None:
    """В верхней панели есть доступная кнопка «Об авторе» с подсказкой."""
    topbar = ShellTopbar(_TITLE)

    button = topbar.findChild(QPushButton, "ShellAboutButton")

    assert button is not None
    assert button.text() == "Об авторе"
    assert button.isEnabled()
    assert button.property("buttonRole") == "ghost"
    assert button.toolTip() == "Сведения о приложении и его версии"
    assert topbar.product_name == _PRODUCT


def test_about_button_emits_one_request_per_click(qapp: QApplication) -> None:
    """Каждое нажатие кнопки запрашивает окно ровно один раз."""
    topbar = ShellTopbar(_TITLE)
    requests: list[str] = []
    topbar.about_requested.connect(lambda: requests.append("about"))

    topbar.about_button.click()
    topbar.about_button.click()

    assert requests == ["about", "about"]


def test_shell_window_opens_about_with_runtime_version(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Окно показывает версию из единственного источника времени выполнения."""
    _about_calls.clear()
    monkeypatch.setattr(shell_window_module, "QMessageBox", _FakeMessageBox)
    window = ShellWindow(_registry(), _TITLE, 1280, 800)
    try:
        window.topbar.about_button.click()

        assert len(_about_calls) == 1
        parent, title, text = _about_calls[0]
        assert parent is window
        assert title == "Об авторе"
        assert _VERSION in text
        assert text == about_text(_PRODUCT, _VERSION)
    finally:
        window.close()
