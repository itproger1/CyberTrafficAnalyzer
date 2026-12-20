"""Тесты состояния интерфейса и обработки ошибок в view (ТЗ §5, §7; этап M5 п. 10).

View проверяются без показа окна: виджеты создаются, но ``show()`` не вызывается, а Qt
работает на offscreen-платформе. Проверяется ровно то, за что отвечает view: как
результат контроллера превращается в показанные значения и как ошибка ввода
превращается в сообщение, а не в исключение.
"""

import ast
import inspect
import os
import pathlib

import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.application.operation_history import OperationHistory
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.infrastructure.exporters.csv_exporter import CsvResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.json_exporter import JsonResultsExporter
from cybertraffic_analyzer.presentation.components.data_table import DataTable
from cybertraffic_analyzer.presentation.components.sidebar import (
    SECTION_ARRAY_1D,
    SECTION_ARRAY_2D,
    SECTION_DASHBOARD,
    SECTION_HISTORY,
    SECTION_STRING,
    Sidebar,
)
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.views import array_view as array_view_module
from cybertraffic_analyzer.presentation.views import matrix_view as matrix_view_module
from cybertraffic_analyzer.presentation.views import string_view as string_view_module
from cybertraffic_analyzer.presentation.views.array_view import ArrayView
from cybertraffic_analyzer.presentation.views.dashboard_view import (
    APP_DESCRIPTION,
    APP_TITLE,
    MODULE_CARDS,
    DashboardView,
)
from cybertraffic_analyzer.presentation.views.history_view import HistoryView
from cybertraffic_analyzer.presentation.views.matrix_view import MatrixView
from cybertraffic_analyzer.presentation.views.string_view import StringView
from cybertraffic_analyzer.presentation.windows.main_window import (
    DASHBOARD_MESSAGE,
    MainWindow,
)

#: Каталог пакета presentation — исходники view для проверки матрицы импортов.
PRESENTATION_ROOT = pathlib.Path(inspect.getfile(StringView)).parent.parent

#: Строка и ожидаемые счётчики из контракта §9.
CONTRACT_TEXT = "Cyber Security 2026!"
TAJIK_TEXT = "Сомонӣ Ҷаббор — привет"


class SilentLogger:
    """Заглушка порта журналирования: тесты интерфейса журнал не читают."""

    def info(self, message, /, **fields):
        """Сообщение игнорируется."""

    def warning(self, message, /, **fields):
        """Сообщение игнорируется."""

    def error(self, message, /, **fields):
        """Сообщение игнорируется."""


@pytest.fixture(scope="module")
def qapp():
    """Возвращает единственный на модуль экземпляр QApplication без показа окна.

    Returns:
        Работающий ``QApplication`` на offscreen-платформе.
    """
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    return QApplication.instance() or QApplication([])


@pytest.fixture
def wired():
    """Собирает контроллер на настоящих сценариях и настоящей истории.

    Returns:
        Пару «контроллер, история».
    """
    logger = SilentLogger()
    history = OperationHistory()
    controller = AnalysisController(
        analyze_1d=AnalyzeOneDimensionalArrayUseCase(logger, history),
        analyze_2d=AnalyzeTwoDimensionalArrayUseCase(logger, history),
        analyze_string=AnalyzeStringUseCase(logger, history),
        export=ExportAnalysisUseCase(
            exporters={
                ExportFormat.CSV: CsvResultsExporter(),
                ExportFormat.JSON: JsonResultsExporter(),
            },
            logger=logger,
        ),
        history=history,
    )
    return controller, history


def _imported_modules(path):
    tree = ast.parse(pathlib.Path(path).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    return imported


def test_views_and_window_do_not_import_infrastructure_or_bootstrap():
    sources = sorted(PRESENTATION_ROOT.glob("views/*.py")) + sorted(
        PRESENTATION_ROOT.glob("windows/*.py")
    )

    assert sources, "нет исходников view для проверки"
    for source in sources:
        imported = _imported_modules(source)
        assert not [name for name in imported if "infrastructure" in name], source.name
        assert not [name for name in imported if "bootstrap" in name], source.name


@pytest.mark.parametrize("name", ["array_view", "matrix_view", "string_view"])
def test_views_do_not_compute_values_themselves(name):
    source = (PRESENTATION_ROOT / "views" / f"{name}.py").read_text(encoding="utf-8")

    assert "transform_value" not in source
    assert "randint" not in source
    assert "classify_character" not in source


def test_array_view_starts_empty_with_exports_disabled(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)

    assert view.metrics == {}
    assert view.status_text
    assert not view._csv_button.isEnabled()
    assert not view._json_button.isEnabled()


def test_array_view_shows_contract_numbers_after_analysis(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "5"
    view.values_text = "5, 10, 15, 7, 3"

    view.run_analysis()

    assert view.metrics["Исходный массив"] == "[5, 10, 15, 7, 3]"
    assert view.metrics["Преобразованный массив"] == "[1, 2, 3, 8, 4]"
    assert view.metrics["Нечётных элементов"] == "2"
    assert view._csv_button.isEnabled()
    assert view._json_button.isEnabled()


def test_array_view_reports_bad_size_as_message_not_exception(qapp, wired):
    controller, history = wired
    view = ArrayView(controller)
    view.size_text = "два"
    view.values_text = "1, 2"

    view.run_analysis()

    assert "не является целым числом" in view.status_text
    assert view.metrics == {}
    assert history.entries() == ()


def test_array_view_marks_fields_invalid_on_error_and_clears_on_success(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "5"
    view.values_text = "1, 2"

    view.run_analysis()

    assert view._values.property("invalid") == "true"

    view.values_text = "1, 2, 3, 4, 5"
    view.run_analysis()

    assert view._values.property("invalid") == "false"


def test_array_view_reports_size_mismatch(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "5"
    view.values_text = "1, 2"

    view.run_analysis()

    assert "Ожидалось 5 элементов, получено 2" in view.status_text


def test_array_view_generator_fills_values_and_stays_valid(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "4"

    view._generate()

    assert len(view.values_text.split(", ")) == 4
    view.run_analysis()
    assert "нечётных" in view.status_text


def test_array_view_generator_reports_bad_size(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = ""

    view._generate()

    assert "Размерность массива" in view.status_text
    assert view.values_text == ""


def test_array_view_refresh_is_idempotent(qapp, wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "5"
    view.values_text = "5, 10, 15, 7, 3"
    view.run_analysis()

    view.refresh()
    view.refresh()

    assert view.metrics["Нечётных элементов"] == "2"


def test_matrix_view_shows_tables_and_summary(qapp, wired):
    controller, _ = wired
    view = MatrixView(controller)
    view.rows_text = "2"
    view.columns_text = "3"
    view.matrix_text = "5 10 7\n15 3 20"

    view.run_analysis()

    assert view.source_rows == (("5", "10", "7"), ("15", "3", "20"))
    assert view.transformed_rows == (("1", "2", "8"), ("3", "4", "4"))
    assert view.metrics["Размер"] == "2 × 3"
    assert view.metrics["Элементов"] == "6"
    assert view.metrics["Нечётных элементов"] == "2"


def test_matrix_view_reports_ragged_row(qapp, wired):
    controller, _ = wired
    view = MatrixView(controller)
    view.rows_text = "2"
    view.columns_text = "3"
    view.matrix_text = "5 10 7\n15 3"

    view.run_analysis()

    assert "ожидалась длина 3" in view.status_text
    assert view.metrics == {}
    assert view.source_rows == ()


def test_matrix_view_generator_produces_requested_shape(qapp, wired):
    controller, _ = wired
    view = MatrixView(controller)
    view.rows_text = "3"
    view.columns_text = "2"

    view._generate()

    lines = view.matrix_text.split("\n")
    assert len(lines) == 3
    assert all(len(line.split(", ")) == 2 for line in lines)


def test_string_view_shows_contract_counters(qapp, wired):
    controller, _ = wired
    view = StringView(controller)
    view.text_value = CONTRACT_TEXT

    view.run_analysis()

    assert view.metrics == {
        "Буквы": "13",
        "Цифры": "4",
        "Пробелы": "2",
        "Специальные символы": "1",
        "Всего символов": "20",
    }


def test_string_view_counts_cyrillic_and_tajik_letters(qapp, wired):
    controller, _ = wired
    view = StringView(controller)
    view.text_value = TAJIK_TEXT

    view.run_analysis()

    assert view.metrics["Буквы"] == "18"
    assert view.metrics["Пробелы"] == "3"
    assert view.metrics["Специальные символы"] == "1"
    assert view.metrics["Всего символов"] == "22"


def test_string_view_accepts_empty_text_as_valid_input(qapp, wired):
    controller, _ = wired
    view = StringView(controller)
    view.text_value = ""

    view.run_analysis()

    assert view.metrics["Всего символов"] == "0"
    assert "всего символов 0" in view.status_text


def test_dashboard_starts_with_zero_counters_and_empty_history_hint(qapp, wired):
    controller, _ = wired
    view = DashboardView(controller)

    assert set(view.metrics) == {
        "Выполнено анализов",
        "Обработано числовых элементов",
        "Проанализировано строк",
    }
    assert set(view.metrics.values()) == {"0"}
    assert view.recent_rows == 0
    assert view.shows_empty_hint


def test_dashboard_counters_come_from_history_after_analyses(qapp, wired):
    controller, _ = wired
    view = DashboardView(controller)
    controller.analyze_array("5", "5, 10, 15, 7, 3")
    controller.analyze_matrix("2", "3", "5 10 7\n15 3 20")
    controller.analyze_text(CONTRACT_TEXT)

    view.refresh()

    assert view.metrics["Выполнено анализов"] == "3"
    assert view.metrics["Обработано числовых элементов"] == "11"
    assert view.metrics["Проанализировано строк"] == "1"
    assert view.recent_rows == 3
    assert not view.shows_empty_hint


def test_dashboard_header_and_module_cards_are_declared(qapp, wired):
    controller, _ = wired
    DashboardView(controller)

    assert APP_TITLE == "CyberTraffic Analyzer"
    assert APP_DESCRIPTION
    assert len(MODULE_CARDS) == 4


def test_dashboard_module_card_requests_section(qapp, wired):
    controller, _ = wired
    view = DashboardView(controller)
    requested = []
    view.section_requested.connect(requested.append)

    view._module_cards[SECTION_STRING].clicked.emit(SECTION_STRING)

    assert requested == [SECTION_STRING]


def test_history_view_is_empty_before_first_operation(qapp, wired):
    controller, _ = wired
    view = HistoryView(controller)

    assert view.is_empty
    assert view.rows == ()


def test_history_view_lists_operations_newest_first(qapp, wired):
    controller, _ = wired
    controller.analyze_array("3", "5, 10, 7")
    controller.analyze_text(CONTRACT_TEXT)
    view = HistoryView(controller)

    view.refresh()

    assert not view.is_empty
    assert [row[0] for row in view.rows] == ["Анализ строки", "Одномерный массив"]
    assert all(len(row) == 4 for row in view.rows)


def test_history_view_reflects_operations_started_after_construction(qapp, wired):
    controller, _ = wired
    view = HistoryView(controller)

    controller.analyze_text(CONTRACT_TEXT)
    view.refresh()

    assert len(view.rows) == 1


def test_main_window_opens_on_dashboard_with_session_totals(qapp, wired):
    controller, _ = wired
    controller.analyze_text(CONTRACT_TEXT)

    window = MainWindow(controller, "CyberTraffic Analyzer — тест", 1100, 720)

    assert window.current_section == SECTION_DASHBOARD
    assert window.windowTitle() == "CyberTraffic Analyzer — тест"
    assert window.status_message == DASHBOARD_MESSAGE
    assert window._views[SECTION_DASHBOARD].metrics["Выполнено анализов"] == "1"


def test_main_window_switches_sections_and_refreshes_them(qapp, wired):
    controller, _ = wired
    window = MainWindow(controller, "тест", 1100, 720)
    controller.analyze_text(CONTRACT_TEXT)

    window._sidebar.select(SECTION_HISTORY)

    assert window.current_section == SECTION_HISTORY
    assert len(window._views[SECTION_HISTORY].rows) == 1


@pytest.mark.parametrize(
    ("section", "expected_type"),
    [
        (SECTION_ARRAY_1D, ArrayView),
        (SECTION_ARRAY_2D, MatrixView),
        (SECTION_STRING, StringView),
        (SECTION_HISTORY, HistoryView),
    ],
)
def test_main_window_has_every_section_page(qapp, wired, section, expected_type):
    controller, _ = wired
    window = MainWindow(controller, "тест", 1100, 720)

    assert isinstance(window._views[section], expected_type)


def test_main_window_dashboard_card_navigation_moves_to_section(qapp, wired):
    controller, _ = wired
    window = MainWindow(controller, "тест", 1100, 720)
    dashboard = window._views[SECTION_DASHBOARD]

    dashboard._module_cards[SECTION_ARRAY_2D].clicked.emit(SECTION_ARRAY_2D)

    assert window.current_section == SECTION_ARRAY_2D


def test_main_window_analysis_updates_dashboard_through_shared_history(qapp, wired):
    controller, _ = wired
    window = MainWindow(controller, "тест", 1100, 720)
    array_view = window._views[SECTION_ARRAY_1D]

    array_view.size_text = "5"
    array_view.values_text = "5, 10, 15, 7, 3"
    array_view.run_analysis()
    window._sidebar.select(SECTION_DASHBOARD)

    dashboard = window._views[SECTION_DASHBOARD]
    assert dashboard.metrics["Выполнено анализов"] == "1"
    assert dashboard.metrics["Обработано числовых элементов"] == "5"
    assert dashboard.recent_rows == 1


def test_main_window_ignores_unknown_section_identifier(qapp, wired):
    controller, _ = wired
    window = MainWindow(controller, "тест", 1100, 720)

    window._show_section("нет-такого-раздела")

    assert window.current_section == SECTION_DASHBOARD


class FakeDialog:
    """Подмена диалога сохранения: возвращает заранее заданный ответ."""

    answer = ("", "")

    @staticmethod
    def getSaveFileName(*args, **kwargs):  # noqa: N802
        """Возвращает заготовленный ответ диалога.

        Returns:
            Пару «путь — фильтр».
        """
        return FakeDialog.answer


def _analyzed_array_view(wired):
    controller, _ = wired
    view = ArrayView(controller)
    view.size_text = "5"
    view.values_text = "5, 10, 15, 7, 3"
    view.run_analysis()
    return view


def test_array_view_export_writes_file_and_reports_path(qapp, wired, monkeypatch, tmp_path):
    view = _analyzed_array_view(wired)
    target = tmp_path / "analysis.csv"
    FakeDialog.answer = (str(target), "Файлы CSV (*.csv)")
    monkeypatch.setattr(array_view_module, "QFileDialog", FakeDialog)

    view._csv_button.click()

    assert target.is_file()
    assert "Сохранено" in view.status_text
    assert str(target) in view.status_text


def test_array_view_export_json_writes_readable_file(qapp, wired, monkeypatch, tmp_path):
    view = _analyzed_array_view(wired)
    target = tmp_path / "analysis.json"
    FakeDialog.answer = (str(target), "Файлы JSON (*.json)")
    monkeypatch.setattr(array_view_module, "QFileDialog", FakeDialog)

    view._json_button.click()

    assert target.is_file()
    assert '"odd_count": 2' in target.read_text(encoding="utf-8")


def test_array_view_cancelled_export_keeps_result(qapp, wired, monkeypatch):
    view = _analyzed_array_view(wired)
    FakeDialog.answer = ("", "")
    monkeypatch.setattr(array_view_module, "QFileDialog", FakeDialog)

    view._csv_button.click()

    assert view.status_text == "Экспорт отменён"
    assert view.metrics["Нечётных элементов"] == "2"


def test_array_view_export_reports_file_system_failure(qapp, wired, monkeypatch, tmp_path):
    view = _analyzed_array_view(wired)
    blocker = tmp_path / "blocker.csv"
    blocker.write_text("занято", encoding="utf-8")
    FakeDialog.answer = (str(blocker / "analysis.csv"), "")
    monkeypatch.setattr(array_view_module, "QFileDialog", FakeDialog)

    view._csv_button.click()

    assert "Сохранено" not in view.status_text
    assert view.status_text


def test_array_view_export_without_result_does_nothing(qapp, wired, monkeypatch, tmp_path):
    controller, _ = wired
    view = ArrayView(controller)
    FakeDialog.answer = (str(tmp_path / "analysis.csv"), "")
    monkeypatch.setattr(array_view_module, "QFileDialog", FakeDialog)

    view._export(ExportFormat.CSV)

    assert not (tmp_path / "analysis.csv").exists()


def test_matrix_view_export_writes_file(qapp, wired, monkeypatch, tmp_path):
    controller, _ = wired
    view = MatrixView(controller)
    view.rows_text = "2"
    view.columns_text = "3"
    view.matrix_text = "5 10 7\n15 3 20"
    view.run_analysis()
    target = tmp_path / "matrix.csv"
    FakeDialog.answer = (str(target), "")
    monkeypatch.setattr(matrix_view_module, "QFileDialog", FakeDialog)

    view._csv_button.click()

    assert target.is_file()
    assert "Сохранено" in view.status_text


def test_string_view_export_writes_file(qapp, wired, monkeypatch, tmp_path):
    controller, _ = wired
    view = StringView(controller)
    view.text_value = CONTRACT_TEXT
    view.run_analysis()
    target = tmp_path / "string.json"
    FakeDialog.answer = (str(target), "")
    monkeypatch.setattr(string_view_module, "QFileDialog", FakeDialog)

    view._json_button.click()

    assert target.is_file()
    assert '"letters": 13' in target.read_text(encoding="utf-8")


def test_export_button_role_follows_preferred_format(qapp, tmp_path):
    logger = SilentLogger()
    history = OperationHistory()
    controller = AnalysisController(
        analyze_1d=AnalyzeOneDimensionalArrayUseCase(logger, history),
        analyze_2d=AnalyzeTwoDimensionalArrayUseCase(logger, history),
        analyze_string=AnalyzeStringUseCase(logger, history),
        export=ExportAnalysisUseCase(exporters={}, logger=logger),
        history=history,
        default_export_format="json",
    )

    view = ArrayView(controller)

    assert view._json_button.property("buttonRole") == "primary"
    assert view._csv_button.property("buttonRole") == "secondary"


def test_sidebar_item_click_selects_section(qapp):
    sidebar = Sidebar()
    picked = []
    sidebar.section_changed.connect(picked.append)
    item = sidebar._items[2]

    QTest.mouseClick(item, Qt.MouseButton.LeftButton)

    assert picked == [item.section]
    assert sidebar.current == item.section


def test_sidebar_item_enter_key_selects_section(qapp):
    sidebar = Sidebar()
    item = sidebar._items[4]

    QTest.keyClick(item, Qt.Key.Key_Enter)

    assert sidebar.current == item.section


def test_sidebar_item_ignores_unrelated_key(qapp):
    sidebar = Sidebar()
    sidebar.select(SECTION_DASHBOARD)

    QTest.keyClick(sidebar._items[1], Qt.Key.Key_A)

    assert sidebar.current == SECTION_DASHBOARD


def test_dashboard_module_card_mouse_click_requests_section(qapp, wired):
    controller, _ = wired
    view = DashboardView(controller)
    requested = []
    view.section_requested.connect(requested.append)

    QTest.mouseClick(view._module_cards[SECTION_STRING], Qt.MouseButton.LeftButton)

    assert requested == [SECTION_STRING]


def test_dashboard_module_card_key_press_requests_section(qapp, wired):
    controller, _ = wired
    view = DashboardView(controller)
    requested = []
    view.section_requested.connect(requested.append)

    QTest.keyClick(view._module_cards[SECTION_ARRAY_1D], Qt.Key.Key_Space)

    assert requested == [SECTION_ARRAY_1D]


def test_data_table_handles_single_column_and_clears(qapp):
    table = DataTable()

    table.fill([["одна"], ["две"]], ["С1"])

    assert table.data_rows == 2
    assert table.columnCount() == 1

    table.fill([])

    assert table.data_rows == 0
