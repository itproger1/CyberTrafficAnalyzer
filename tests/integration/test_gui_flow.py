"""Интеграционные сценарии пользовательского интерфейса (ТЗ §5, §13; этап M5 п. 10-11).

Проверяются связки, которых нет в модульных тестах: настоящий контейнер, настоящий
главный окно, реальные файлы экспорта и завершение приложения. Событийное кольцо Qt
не запускается — окно создаётся, но не показывается, Qt работает на offscreen-платформе.
"""

import json
import logging
import os

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.bootstrap import container as container_module
from cybertraffic_analyzer.bootstrap.container import build_container
from cybertraffic_analyzer.main import EXIT_STARTUP_ERROR, main
from cybertraffic_analyzer.presentation.app import WindowSpec, apply_theme, run_gui
from cybertraffic_analyzer.presentation.components.sidebar import (
    SECTION_ARRAY_1D,
    SECTION_ARRAY_2D,
    SECTION_DASHBOARD,
    SECTION_HISTORY,
    SECTION_STRING,
)
from cybertraffic_analyzer.presentation.windows.main_window import MainWindow

_MANAGED_FLAG = "_cybertraffic_managed"

CONTRACT_TEXT = "Cyber Security 2026!"


@pytest.fixture(autouse=True)
def root_logger():
    """Сохраняет и восстанавливает обработчики и уровень корневого логгера.

    Yields:
        Корневой логгер процесса.
    """
    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    yield root
    for handler in list(root.handlers):
        if getattr(handler, _MANAGED_FLAG, False):
            root.removeHandler(handler)
            handler.close()
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.fixture(scope="module")
def qapp():
    """Возвращает единственный на модуль QApplication без показа окна.

    Returns:
        Работающий ``QApplication`` на offscreen-платформе.
    """
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    return QApplication.instance() or QApplication([])


@pytest.fixture
def app_window(qapp, tmp_path):
    """Собирает окно из настоящего контейнера с временным каталогом выгрузки.

    Yields:
        Кортеж «окно, контейнер, каталог выгрузки».
    """
    export_dir = tmp_path / "выгрузка"
    container = build_container(
        {"CTA_EXPORT_DIR": str(export_dir), "CTA_EXPORT_FORMAT": "csv", "CTA_LOG_LEVEL": "info"}
    )
    apply_theme(qapp)
    window = MainWindow(container.controller, container.window.title, 1100, 720)
    try:
        yield window, container, export_dir
    finally:
        window.close()
        container.shutdown()


def test_application_starts_on_dashboard_with_empty_session(app_window):
    window, _, _ = app_window

    dashboard = window._views[SECTION_DASHBOARD]
    assert window.current_section == SECTION_DASHBOARD
    assert dashboard.metrics["Выполнено анализов"] == "0"
    assert dashboard.shows_empty_hint


def test_one_dimensional_scenario_updates_dashboard_and_history(app_window):
    window, _, _ = app_window
    view = window._views[SECTION_ARRAY_1D]
    view.size_text = "5"
    view.values_text = "5, 10, 15, 7, 3"

    view.run_analysis()
    window._sidebar.select(SECTION_DASHBOARD)
    window._sidebar.select(SECTION_HISTORY)

    dashboard = window._views[SECTION_DASHBOARD]
    history = window._views[SECTION_HISTORY]
    assert dashboard.metrics["Обработано числовых элементов"] == "5"
    assert dashboard.recent_rows == 1
    assert history.rows[0][0] == "Одномерный массив"
    assert "нечётных 2" in history.rows[0][3]


def test_two_dimensional_scenario_shows_matrices_in_tables(app_window):
    window, _, _ = app_window
    view = window._views[SECTION_ARRAY_2D]
    view.rows_text = "2"
    view.columns_text = "3"
    view.matrix_text = "5 10 7\n15 3 20"

    view.run_analysis()

    assert view.transformed_rows == (("1", "2", "8"), ("3", "4", "4"))
    assert view.metrics["Нечётных элементов"] == "2"


def test_string_scenario_counts_unicode_text(app_window):
    window, _, _ = app_window
    view = window._views[SECTION_STRING]
    view.text_value = "Сомонӣ Ҷаббор — привет"

    view.run_analysis()

    assert view.metrics["Буквы"] == "18"
    assert view.metrics["Всего символов"] == "22"


def test_full_user_session_counters_and_exported_files(app_window):
    window, container, export_dir = app_window
    array_view = window._views[SECTION_ARRAY_1D]
    matrix_view = window._views[SECTION_ARRAY_2D]
    string_view = window._views[SECTION_STRING]

    array_view.size_text = "5"
    array_view.values_text = "5, 10, 15, 7, 3"
    array_view.run_analysis()
    matrix_view.rows_text = "2"
    matrix_view.columns_text = "3"
    matrix_view.matrix_text = "5 10 7\n15 3 20"
    matrix_view.run_analysis()
    string_view.text_value = CONTRACT_TEXT
    string_view.run_analysis()

    window._sidebar.select(SECTION_DASHBOARD)
    dashboard = window._views[SECTION_DASHBOARD]
    assert dashboard.metrics["Выполнено анализов"] == "3"
    assert dashboard.metrics["Обработано числовых элементов"] == "11"
    assert dashboard.metrics["Проанализировано строк"] == "1"

    csv_path = container.controller.export(
        array_view._result, ExportFormat.CSV, export_dir / "array.csv"
    ).path
    json_path = container.controller.export(
        string_view._result, ExportFormat.JSON, export_dir / "string.json"
    ).path

    assert csv_path is not None and csv_path.is_file()
    csv_text = csv_path.read_text(encoding="utf-8-sig")
    assert "odd_count" in csv_text

    assert json_path is not None and json_path.is_file()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["analysis_type"] == "string"
    assert payload["letters"] == 13
    assert payload["total_characters"] == 20
    assert "\\u" not in json_path.read_text(encoding="utf-8")


def test_bad_input_never_breaks_the_window(app_window):
    window, _, _ = app_window
    view = window._views[SECTION_ARRAY_1D]
    view.size_text = "пять"
    view.values_text = ""

    view.run_analysis()

    assert "не является целым числом" in view.status_text
    assert window.current_section == SECTION_DASHBOARD


def test_main_runs_event_loop_and_releases_logging(monkeypatch, root_logger, tmp_path):
    calls = []

    def fake_run_gui(controller, spec):
        calls.append((controller, spec))
        return 0

    monkeypatch.setattr(container_module, "run_gui", fake_run_gui)
    monkeypatch.setenv("CTA_LOG_LEVEL", "info")
    monkeypatch.setenv("CTA_DATA_DIR", str(tmp_path / "data"))

    assert main(use_shell=False) == 0
    assert len(calls) == 1
    assert [h for h in root_logger.handlers if getattr(h, _MANAGED_FLAG, False)] == []


def test_run_gui_opens_window_and_finishes_event_loop(qapp, tmp_path):
    container = build_container({"CTA_EXPORT_DIR": str(tmp_path), "CTA_LOG_LEVEL": "info"})
    QTimer.singleShot(0, qapp.quit)

    try:
        assert run_gui(container.controller, WindowSpec("тестовый запуск", 1000, 700)) == 0
    finally:
        container.shutdown()


def test_main_reports_startup_failure_without_traceback(monkeypatch, capsys):
    def broken_container(*args, **kwargs):
        raise OSError("каталог журнала недоступен")

    monkeypatch.setattr("cybertraffic_analyzer.main.build_container", broken_container)

    assert main() == EXIT_STARTUP_ERROR
    assert "Не удалось запустить приложение" in capsys.readouterr().err
