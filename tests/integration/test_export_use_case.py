"""Интеграционные тесты сценария экспорта (ТЗ §6, контракт §6.2).

Экспортируются результаты настоящих сценариев анализа, а не только вручную
собранные сущности: анализ -> экспорт -> чтение файла -> сверка чисел.
"""

import csv
import json

import pytest

from cybertraffic_analyzer.application.dto.analysis_dto import (
    ExportFormat,
    ExportRequest,
    ExportResult,
    OneDimensionalRequest,
    StringRequest,
    TwoDimensionalRequest,
)
from cybertraffic_analyzer.application.operation_history import OperationHistory
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.domain.exceptions import ExportError
from cybertraffic_analyzer.infrastructure.exporters.csv_exporter import CsvResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.json_exporter import JsonResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.serialization import (
    analysis_type_of,
    result_to_mapping,
)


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


@pytest.fixture
def logger():
    return RecordingLogger()


@pytest.fixture
def history():
    return OperationHistory()


@pytest.fixture
def exporters():
    return {ExportFormat.CSV: CsvResultsExporter(), ExportFormat.JSON: JsonResultsExporter()}


@pytest.fixture
def export_use_case(logger, exporters):
    return ExportAnalysisUseCase(exporters=exporters, logger=logger)


def array_analysis(values):
    """Возвращает результат настоящего сценария анализа одномерного массива."""
    use_case = AnalyzeOneDimensionalArrayUseCase(
        logger=RecordingLogger(), history=OperationHistory()
    )
    return use_case.execute(OneDimensionalRequest(values=values)).analysis


def matrix_analysis(rows):
    """Возвращает результат настоящего сценария анализа двумерного массива."""
    use_case = AnalyzeTwoDimensionalArrayUseCase(
        logger=RecordingLogger(), history=OperationHistory()
    )
    return use_case.execute(TwoDimensionalRequest(rows=rows)).analysis


def string_statistics(text):
    """Возвращает результат настоящего сценария анализа строки."""
    use_case = AnalyzeStringUseCase(logger=RecordingLogger(), history=OperationHistory())
    return use_case.execute(StringRequest(text=text)).statistics


def export(export_use_case, subject, path, fmt):
    return export_use_case.execute(ExportRequest(subject=subject, path=path, fmt=fmt))


def read_csv_rows(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.reader(handle))


def test_export_result_reports_field_count_of_mapping(export_use_case, tmp_path):
    subject = array_analysis((5, 10, 15, 7, 3))

    result = export(export_use_case, subject, tmp_path / "a.csv", ExportFormat.CSV)

    assert isinstance(result, ExportResult)
    assert result.fields == len(result_to_mapping(subject)) == 3


def test_exported_csv_matches_real_analysis_numbers(export_use_case, tmp_path):
    subject = array_analysis((5, 10, 15, 7, 3))
    target = tmp_path / "a.csv"

    export(export_use_case, subject, target, ExportFormat.CSV)

    saved = dict(read_csv_rows(target)[1:])
    assert saved["source"] == "[5, 10, 15, 7, 3]"
    assert saved["transformed"] == "[1, 2, 3, 8, 4]"
    assert saved["odd_count"] == "2"


def test_exported_json_matches_real_matrix_analysis(export_use_case, tmp_path):
    subject = matrix_analysis(((5, 10, 7), (15, 3, 20)))
    target = tmp_path / "m.json"

    result = export(export_use_case, subject, target, ExportFormat.JSON)

    payload = json.loads(target.read_text(encoding="utf-8"))
    assert result.fields == 5
    assert payload["analysis_type"] == "matrix_2d"
    assert payload["transformed"] == [[1, 2, 8], [3, 4, 4]]
    assert payload["odd_count"] == 2
    assert payload["rows"] == 2
    assert payload["columns"] == 3


def test_exported_string_statistics_keep_cyrillic_and_tajik(export_use_case, tmp_path):
    subject = string_statistics("Сомонӣ Ҷаббор — привет, мир!")
    target = tmp_path / "s.json"

    result = export(export_use_case, subject, target, ExportFormat.JSON)

    payload = json.loads(target.read_text(encoding="utf-8"))
    assert result.fields == 6
    assert payload["analysis_type"] == analysis_type_of(subject)
    assert payload["source"] == "Сомонӣ Ҷаббор — привет, мир!"
    assert payload["letters"] == 21


@pytest.mark.parametrize(
    ("fmt", "suffix"), [(ExportFormat.CSV, ".csv"), (ExportFormat.JSON, ".json")]
)
def test_both_formats_report_same_field_count(export_use_case, tmp_path, fmt, suffix):
    subject = array_analysis((5, 10, 7))

    result = export(export_use_case, subject, tmp_path / f"out{suffix}", fmt)

    assert result.fields == 3
    assert result.fmt is fmt
    assert result.path.suffix == suffix


def test_export_writes_info_log_with_path_format_and_fields(logger, exporters, tmp_path):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=OperationHistory())
    subject = use_case.execute(OneDimensionalRequest(values=(5, 10, 7))).analysis
    export_use_case = ExportAnalysisUseCase(exporters=exporters, logger=logger)
    target = tmp_path / "a.csv"

    export(export_use_case, subject, target, ExportFormat.CSV)

    export_calls = [call for call in logger.calls if call[1] == "Результат экспортирован"]
    assert len(export_calls) == 1
    assert export_calls[0][2] == {"path": str(target), "format": "csv", "fields": 3}


def test_export_rejects_format_without_exporter(logger, tmp_path):
    subject = array_analysis((5, 10, 7))
    use_case = ExportAnalysisUseCase(
        exporters={ExportFormat.CSV: CsvResultsExporter()}, logger=logger
    )

    with pytest.raises(ExportError) as exc_info:
        export(use_case, subject, tmp_path / "a.json", ExportFormat.JSON)

    assert "не поддерживается" in str(exc_info.value)
    assert logger.calls == []


def test_export_propagates_file_error_from_exporter(export_use_case, tmp_path):
    subject = array_analysis((5, 10, 7))
    blocked = tmp_path / "blocked"
    blocked.mkdir()

    with pytest.raises(ExportError):
        export(export_use_case, subject, blocked, ExportFormat.CSV)


def test_history_is_not_touched_by_export(logger, history, exporters, tmp_path):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)
    subject = use_case.execute(OneDimensionalRequest(values=(5, 10, 7))).analysis
    export_use_case = ExportAnalysisUseCase(exporters=exporters, logger=logger)

    export(export_use_case, subject, tmp_path / "a.csv", ExportFormat.CSV)

    assert [entry.kind.value for entry in history.entries()] == ["1D"]
