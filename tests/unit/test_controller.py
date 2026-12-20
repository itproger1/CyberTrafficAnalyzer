"""Тесты контроллера presentation слоя (контракт §7.2, ТЗ §7).

Проверяются три обязанности контроллера: вызвать сценарии, превратить любую
ошибку ввода в сообщение (приложение не падает), подготовить данные для виджетов.
Сценарии и история — настоящие, чтобы проверка не сводилась к заглушкам.
"""

import ast
import pathlib
from datetime import UTC, datetime

import pytest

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
from cybertraffic_analyzer.presentation.controllers import analysis_controller
from cybertraffic_analyzer.presentation.controllers.analysis_controller import (
    AnalysisController,
    Array1DOutcome,
    ExportOutcome,
    MatrixOutcome,
    StringOutcome,
    sequence_text,
)

CONTROLLER_SOURCE = pathlib.Path(analysis_controller.__file__).read_text(encoding="utf-8")


class RecordingLogger:
    """Шпион порта AnalysisLogger."""

    def __init__(self):
        self.calls = []

    def info(self, message, /, **fields):
        self.calls.append(("info", message, fields))

    def warning(self, message, /, **fields):
        self.calls.append(("warning", message, fields))

    def error(self, message, /, **fields):
        self.calls.append(("error", message, fields))


def make_controller(export_dir=None, default_export_format=None):
    """Собирает контроллер на настоящих сценариях и настоящей истории."""
    logger = RecordingLogger()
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
        export_dir=export_dir,
        default_export_format=default_export_format,
    )
    return controller, history, logger


@pytest.fixture
def controller():
    built, _, _ = make_controller()
    return built


@pytest.fixture
def wired():
    return make_controller()


def test_controller_does_not_import_infrastructure():
    tree = ast.parse(CONTROLLER_SOURCE)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)

    assert not [name for name in imported if "infrastructure" in name]


def test_analyze_array_success_returns_analysis(controller):
    outcome = controller.analyze_array("5", "5, 10, 15, 7, 3")

    assert isinstance(outcome, Array1DOutcome)
    assert outcome.ok is True
    assert outcome.error_message == ""
    assert outcome.analysis is not None
    assert outcome.analysis.transformed == (1, 2, 3, 8, 4)
    assert outcome.analysis.odd_count == 2


@pytest.mark.parametrize(
    "raw_values",
    ["5, 10, 15, 7, 3", "5;10;15;7;3", "5 10 15 7 3", "5\t10\t15\t7\t3", "5\n10\n15\n7\n3"],
)
def test_analyze_array_accepts_all_separators(controller, raw_values):
    outcome = controller.analyze_array("5", raw_values)

    assert outcome.ok is True
    assert outcome.analysis is not None
    assert outcome.analysis.source == (5, 10, 15, 7, 3)


@pytest.mark.parametrize(
    ("raw_size", "raw_values", "expected"),
    [
        ("", "5, 10", "значение не указано"),
        ("abc", "5, 10", "не является целым числом"),
        ("0", "5, 10", "должно быть положительным"),
        ("-3", "5, 10", "должно быть положительным"),
        ("5", "", "Не введено ни одного элемента"),
        ("5", "1, 2", "Ожидалось 5 элементов, получено 2"),
        ("2", "1, 2, 3", "Ожидалось 2 элементов, получено 3"),
        ("3", "1, два, 3", "Элемент массива «два» не является целым числом"),
    ],
)
def test_analyze_array_reports_input_errors(controller, raw_size, raw_values, expected):
    outcome = controller.analyze_array(raw_size, raw_values)

    assert outcome.ok is False
    assert outcome.analysis is None
    assert expected in outcome.error_message


def test_analyze_array_never_raises_on_garbage_input(controller):
    for raw_size, raw_values in [(" ", " "), ("1", ";"), ("1", ";;"), ("9e9", "1"), ("1", "1;2")]:
        outcome = controller.analyze_array(raw_size, raw_values)
        assert isinstance(outcome, Array1DOutcome)
        assert outcome.ok is False


def test_analyze_matrix_success(controller):
    outcome = controller.analyze_matrix("2", "3", "5, 10, 7\n15, 3, 20")

    assert isinstance(outcome, MatrixOutcome)
    assert outcome.ok is True
    assert outcome.analysis is not None
    assert outcome.analysis.transformed == ((1, 2, 8), (3, 4, 4))
    assert outcome.analysis.odd_count == 2
    assert (outcome.analysis.rows, outcome.analysis.columns) == (2, 3)


def test_analyze_matrix_ignores_blank_lines(controller):
    outcome = controller.analyze_matrix("2", "3", "5, 10, 7\n\n15, 3, 20\n")

    assert outcome.ok is True


@pytest.mark.parametrize(
    ("raw_rows", "raw_columns", "raw_values", "expected"),
    [
        ("", "3", "1", "значение не указано"),
        ("2", "", "1", "значение не указано"),
        ("0", "2", "1", "должно быть положительным"),
        ("2", "2", "", "Не введено ни одного элемента"),
        ("3", "2", "1, 2\n3, 4", "Ожидалось 3 элементов, получено 2"),
        ("2", "3", "1, 2\n3, 4, 5", "Строка с индексом 0 имеет длину 2, ожидалась длина 3"),
        ("2", "2", "1, 2\n3, x", "Элемент матрицы «x» не является целым числом"),
    ],
)
def test_analyze_matrix_reports_input_errors(
    controller, raw_rows, raw_columns, raw_values, expected
):
    outcome = controller.analyze_matrix(raw_rows, raw_columns, raw_values)

    assert outcome.ok is False
    assert outcome.analysis is None
    assert expected in outcome.error_message


def test_analyze_text_counts_contract_numbers(controller):
    outcome = controller.analyze_text("Cyber Security 2026!")
    stats = outcome.statistics

    assert isinstance(outcome, StringOutcome)
    assert outcome.ok is True
    assert stats is not None
    assert (stats.letters, stats.digits, stats.spaces, stats.other, stats.total_characters) == (
        13,
        4,
        2,
        1,
        20,
    )


def test_analyze_text_supports_cyrillic_and_tajik_letters(controller):
    outcome = controller.analyze_text("Сомонӣ Ҷаббор — привет")
    stats = outcome.statistics

    assert stats is not None
    assert stats.letters == 18
    assert stats.spaces == 3
    assert stats.other == 1
    assert stats.total_characters == 22


def test_analyze_text_accepts_empty_string_as_valid(controller):
    outcome = controller.analyze_text("")
    stats = outcome.statistics

    assert outcome.ok is True
    assert stats is not None
    assert stats.total_characters == 0
    assert (stats.letters, stats.digits, stats.spaces, stats.other) == (0, 0, 0, 0)


def test_history_receives_every_successful_operation(wired):
    controller, history, _ = wired

    controller.analyze_array("3", "5, 10, 7")
    controller.analyze_matrix("2", "2", "5, 10\n15, 3")
    controller.analyze_text("abc")

    assert [entry.kind.value for entry in history.entries()] == ["1D", "2D", "STRING"]
    totals = controller.session_totals()
    assert (totals.analyses, totals.numeric_items, totals.strings) == (3, 7, 1)


def test_failed_operations_do_not_touch_history(wired):
    controller, history, _ = wired

    controller.analyze_array("0", "")
    controller.analyze_matrix("2", "2", "нет")
    controller.analyze_text("")

    assert history.totals().analyses == 1


def test_recent_operations_returns_newest_first(wired):
    controller, _, _ = wired
    controller.analyze_array("3", "5, 10, 7")
    controller.analyze_text("abc")

    records = controller.recent_operations(5)

    assert [record.kind.value for record in records] == ["STRING", "1D"]
    assert controller.recent_operations(1)[0].kind.value == "STRING"


def test_export_writes_file_and_reports_path(controller, tmp_path):
    analysis = controller.analyze_array("5", "5, 10, 15, 7, 3").analysis
    target = tmp_path / "out.csv"

    outcome = controller.export(analysis, ExportFormat.CSV, target)

    assert isinstance(outcome, ExportOutcome)
    assert outcome.ok is True
    assert outcome.path == target
    assert target.is_file()


def test_export_reports_file_error_without_raising(controller, tmp_path):
    analysis = controller.analyze_array("3", "5, 10, 7").analysis
    blocked = tmp_path / "blocked"
    blocked.mkdir()

    outcome = controller.export(analysis, ExportFormat.CSV, blocked)

    assert outcome.ok is False
    assert outcome.path is None
    assert "Не удалось экспортировать" in outcome.error_message


def test_export_reports_unsupported_format(tmp_path):
    logger = RecordingLogger()
    history = OperationHistory()
    controller = AnalysisController(
        analyze_1d=AnalyzeOneDimensionalArrayUseCase(logger, history),
        analyze_2d=AnalyzeTwoDimensionalArrayUseCase(logger, history),
        analyze_string=AnalyzeStringUseCase(logger, history),
        export=ExportAnalysisUseCase(
            exporters={ExportFormat.CSV: CsvResultsExporter()}, logger=logger
        ),
        history=history,
    )
    analysis = controller.analyze_array("3", "5, 10, 7").analysis

    outcome = controller.export(analysis, ExportFormat.JSON, tmp_path / "a.json")

    assert outcome.ok is False
    assert "не поддерживается" in outcome.error_message


def test_random_values_match_requested_size_and_range(controller):
    values = controller.random_values(12)

    assert len(values) == 12
    assert all(isinstance(value, int) for value in values)
    assert all(
        analysis_controller.RANDOM_VALUE_MIN <= value <= analysis_controller.RANDOM_VALUE_MAX
        for value in values
    )


def test_random_matrix_has_requested_shape(controller):
    matrix = controller.random_matrix(3, 4)

    assert len(matrix) == 3
    assert all(len(row) == 4 for row in matrix)


def test_generated_values_can_be_analyzed_back(controller):
    values = controller.random_values(6)
    raw = ", ".join(str(value) for value in values)

    outcome = controller.analyze_array("6", raw)

    assert outcome.ok is True
    assert outcome.analysis is not None
    assert outcome.analysis.source == values


def test_array_rows_prepare_card_state(controller):
    analysis = controller.analyze_array("5", "5, 10, 15, 7, 3").analysis

    rows = dict(controller.array_rows(analysis))

    assert rows["Исходный массив"] == "[5, 10, 15, 7, 3]"
    assert rows["Преобразованный массив"] == "[1, 2, 3, 8, 4]"
    assert rows["Нечётных элементов"] == "2"


def test_string_rows_follow_spec_order(controller):
    statistics = controller.analyze_text("Cyber Security 2026!").statistics

    rows = controller.string_rows(statistics)

    assert [label for label, _ in rows] == [
        "Буквы",
        "Цифры",
        "Пробелы",
        "Специальные символы",
        "Всего символов",
    ]
    assert [value for _, value in rows] == ["13", "4", "2", "1", "20"]


def test_matrix_tables_are_prepared_as_text_grid(controller):
    analysis = controller.analyze_matrix("2", "3", "5, 10, 7\n15, 3, 20").analysis

    assert controller.matrix_header(3) == ("С1", "С2", "С3")
    assert controller.matrix_source_rows(analysis) == (("5", "10", "7"), ("15", "3", "20"))
    assert controller.matrix_transformed_rows(analysis) == (("1", "2", "8"), ("3", "4", "4"))
    assert dict(controller.matrix_rows(analysis))["Размер"] == "2 × 3"


def test_history_rows_contain_kind_time_items_and_result(wired):
    controller, _, _ = wired
    controller.analyze_array("3", "5, 10, 7")

    rows = controller.history_rows()

    assert len(rows) == 1
    kind, performed_at, items, headline = rows[0]
    assert kind == "Одномерный массив"
    assert len(performed_at) == 8 and performed_at[2] == ":" and performed_at[5] == ":"
    assert items == "3"
    assert "нечётных 1" in headline


def test_history_rows_are_newest_first_and_limited(wired):
    controller, _, _ = wired
    controller.analyze_array("3", "5, 10, 7")
    controller.analyze_text("abc")

    assert [row[0] for row in controller.history_rows()] == ["Анализ строки", "Одномерный массив"]
    assert len(controller.history_rows(1)) == 1


def test_history_rows_empty_for_new_session(controller):
    assert controller.history_rows() == ()


def test_sequence_text_formats_lists_and_empty():
    assert sequence_text((5, 10, 15)) == "[5, 10, 15]"
    assert sequence_text(()) == "[]"


def test_history_time_is_shown_in_local_time_zone(wired):
    controller, history, _ = wired
    moment = datetime(2026, 12, 1, 12, 30, 15, tzinfo=UTC)
    history.record(
        analysis_controller.OperationRecord(
            kind=analysis_controller.OperationKind.STRING,
            performed_at=moment,
            items=4,
            headline="Строка: символов 4",
        )
    )

    row = controller.history_rows()[0]

    assert row[1] == moment.astimezone().strftime(analysis_controller.TIME_FORMAT)


def test_generate_array_fills_text_matching_requested_size(controller):
    outcome = controller.generate_array("4")

    assert outcome.ok and outcome.error_message == ""
    assert len(outcome.text.split(", ")) == 4


def test_generate_array_values_stay_in_declared_range(controller):
    values = [int(token) for token in controller.generate_array("30").text.split(", ")]

    assert all(
        analysis_controller.RANDOM_VALUE_MIN <= value <= analysis_controller.RANDOM_VALUE_MAX
        for value in values
    )


@pytest.mark.parametrize("raw_size", ["", "abc", "0", "-3"])
def test_generate_array_reports_invalid_size_without_raising(controller, raw_size):
    outcome = controller.generate_array(raw_size)

    assert outcome.ok is False
    assert outcome.error_message
    assert outcome.text == ""


def test_generate_matrix_text_has_requested_rows_and_columns(controller):
    outcome = controller.generate_matrix("3", "2")

    lines = outcome.text.split("\n")
    assert outcome.ok
    assert len(lines) == 3
    assert all(len(line.split(", ")) == 2 for line in lines)


def test_generate_matrix_reports_invalid_columns(controller):
    outcome = controller.generate_matrix("2", "x")

    assert outcome.ok is False
    assert "Количество столбцов" in outcome.error_message


def test_generated_texts_are_accepted_by_analysis(controller):
    generated = controller.generate_array("5").text
    outcome = controller.analyze_array("5", generated)

    assert outcome.ok, outcome.error_message


def test_generated_matrix_text_is_accepted_by_analysis(controller):
    generated = controller.generate_matrix("2", "3").text
    outcome = controller.analyze_matrix("2", "3", generated)

    assert outcome.ok, outcome.error_message


def test_suggest_export_path_uses_configured_directory(tmp_path):
    controller, _, _ = make_controller(export_dir=tmp_path)

    assert controller.suggest_export_path(ExportFormat.CSV) == tmp_path / "analysis.csv"
    assert controller.suggest_export_path(ExportFormat.JSON) == tmp_path / "analysis.json"


def test_suggest_export_path_falls_back_to_current_directory():
    controller, _, _ = make_controller()

    assert controller.suggest_export_path(ExportFormat.JSON).parent == pathlib.Path.cwd()


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        ("json", ExportFormat.JSON),
        ("CSV", ExportFormat.CSV),
        ("", ExportFormat.CSV),
        ("xml", ExportFormat.CSV),
    ],
)
def test_preferred_export_format_falls_back_to_csv(configured, expected):
    controller, _, _ = make_controller(default_export_format=configured)

    assert controller.preferred_export_format() is expected


def test_export_writes_into_configured_directory(tmp_path):
    controller, _, _ = make_controller(export_dir=tmp_path)
    analysis = controller.analyze_array("5", "5, 10, 15, 7, 3").analysis
    target = controller.suggest_export_path(ExportFormat.JSON)

    outcome = controller.export(analysis, ExportFormat.JSON, target)

    assert outcome.ok and outcome.path == target
    assert target.exists() and target.read_text(encoding="utf-8-sig").startswith("{")
