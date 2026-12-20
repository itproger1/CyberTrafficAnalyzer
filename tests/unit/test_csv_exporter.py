"""Тесты CSV-экспортёра (инфраструктура, ТЗ §6).

Проверяется реальная запись на диск: кодировка utf-8-sig (BOM для Excel),
сохранение кириллицы и таджикских букв, создание каталога, отказ файловой
операции -> ExportError.
"""

import csv
from pathlib import Path

import pytest

from cybertraffic_analyzer.application.ports import ResultsExporter
from cybertraffic_analyzer.domain.entities.analysis_result import (
    ArrayAnalysis,
    MatrixAnalysis,
    StringStatistics,
)
from cybertraffic_analyzer.domain.exceptions import ExportError
from cybertraffic_analyzer.infrastructure.exporters.csv_exporter import CsvResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.serialization import flatten_rows

ARRAY = ArrayAnalysis(source=(5, 10, 15, 7, 3), transformed=(1, 2, 3, 8, 4), odd_count=2)
MATRIX = MatrixAnalysis(
    source=((5, 10, 7), (15, 3, 20)),
    transformed=((1, 2, 8), (3, 4, 4)),
    odd_count=2,
    rows=2,
    columns=3,
)
CYRILLIC = StringStatistics(
    source="Сомонӣ Ҷаббор — привет, мир!",
    total_characters=28,
    letters=21,
    digits=0,
    spaces=4,
    other=3,
)


def read_rows(path, encoding="utf-8-sig"):
    with path.open(encoding=encoding, newline="") as handle:
        return list(csv.reader(handle))


def test_exporter_implements_results_exporter_port():
    assert isinstance(CsvResultsExporter(), ResultsExporter)


def test_export_creates_file_and_returns_path(tmp_path):
    target = tmp_path / "array.csv"

    result = CsvResultsExporter().export(ARRAY, target)

    assert result == target
    assert target.is_file()


def test_export_creates_missing_parent_directories(tmp_path):
    target = tmp_path / "a" / "b" / "array.csv"

    CsvResultsExporter().export(ARRAY, target)

    assert target.is_file()


def test_export_writes_header_and_one_row_per_field(tmp_path):
    target = tmp_path / "array.csv"

    CsvResultsExporter().export(ARRAY, target)

    rows = read_rows(target)
    assert rows[0] == ["field", "value"]
    assert rows[1:] == [[field, value] for field, value in flatten_rows(ARRAY)]


def test_export_of_matrix_keeps_five_fields(tmp_path):
    target = tmp_path / "matrix.csv"

    CsvResultsExporter().export(MATRIX, target)

    rows = read_rows(target)
    assert [row[0] for row in rows[1:]] == ["source", "transformed", "odd_count", "rows", "columns"]
    assert rows[2][1] == "[[1, 2, 8], [3, 4, 4]]"


def test_export_starts_with_utf8_bom_for_excel(tmp_path):
    target = tmp_path / "array.csv"

    CsvResultsExporter().export(ARRAY, target)

    assert target.read_bytes().startswith(b"\xef\xbb\xbf")


def test_export_preserves_cyrillic_and_tajik_letters(tmp_path):
    target = tmp_path / "string.csv"

    CsvResultsExporter().export(CYRILLIC, target)

    saved = dict(read_rows(target)[1:])
    assert saved["source"] == "Сомонӣ Ҷаббор — привет, мир!"


def test_export_quotes_values_containing_commas(tmp_path):
    target = tmp_path / "string.csv"

    CsvResultsExporter().export(CYRILLIC, target)

    assert '"Сомонӣ Ҷаббор — привет, мир!"' in target.read_text(encoding="utf-8-sig")


def test_export_respects_custom_encoding(tmp_path):
    target = tmp_path / "array.csv"

    CsvResultsExporter(encoding="utf-8").export(ARRAY, target)

    assert not target.read_bytes().startswith(b"\xef\xbb\xbf")
    assert read_rows(target, encoding="utf-8")[1][0] == "source"


def test_export_overwrites_existing_file(tmp_path):
    target = tmp_path / "array.csv"
    target.write_text("старое содержимое", encoding="utf-8")

    CsvResultsExporter().export(ARRAY, target)

    content = target.read_text(encoding="utf-8-sig")
    assert "старое содержимое" not in content
    assert content.startswith("field,value")


def test_export_wraps_os_error_in_export_error(tmp_path):
    directory = tmp_path / "blocked"
    directory.mkdir()

    with pytest.raises(ExportError) as exc_info:
        CsvResultsExporter().export(ARRAY, directory)

    assert exc_info.value.path == str(directory)
    assert exc_info.value.reason


def test_export_error_keeps_russian_prefix(tmp_path):
    directory = tmp_path / "blocked"
    directory.mkdir()

    with pytest.raises(ExportError) as exc_info:
        CsvResultsExporter().export(ARRAY, directory)

    assert "Не удалось экспортировать данные" in str(exc_info.value)


def test_export_of_string_with_empty_source(tmp_path):
    target = tmp_path / "empty.csv"
    empty = StringStatistics(
        source="",
        total_characters=0,
        letters=0,
        digits=0,
        spaces=0,
        other=0,
    )

    CsvResultsExporter().export(empty, target)

    assert dict(read_rows(target)[1:])["source"] == ""
    assert Path(target).is_file()
