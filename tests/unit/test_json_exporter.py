"""Тесты JSON-экспортёра (инфраструктура, ТЗ §6).

Плоский объект `{"analysis_type": ..., ...поля результата}`, ensure_ascii=False:
кириллица и таджикские буквы сохраняются в файле как текст, а не \\uXXXX.
"""

import json
from pathlib import Path

import pytest

from cybertraffic_analyzer.application.ports import ResultsExporter
from cybertraffic_analyzer.domain.entities.analysis_result import (
    ArrayAnalysis,
    MatrixAnalysis,
    StringStatistics,
)
from cybertraffic_analyzer.domain.exceptions import ExportError
from cybertraffic_analyzer.infrastructure.exporters.json_exporter import JsonResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.serialization import result_to_mapping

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


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_exporter_implements_results_exporter_port():
    assert isinstance(JsonResultsExporter(), ResultsExporter)


def test_export_creates_file_and_returns_path(tmp_path):
    target = tmp_path / "array.json"

    result = JsonResultsExporter().export(ARRAY, target)

    assert result == target
    assert target.is_file()


def test_export_creates_missing_parent_directories(tmp_path):
    target = tmp_path / "x" / "y" / "array.json"

    JsonResultsExporter().export(ARRAY, target)

    assert target.is_file()


def test_export_contains_analysis_type_and_fields(tmp_path):
    target = tmp_path / "array.json"

    JsonResultsExporter().export(ARRAY, target)

    payload = load(target)
    assert payload["analysis_type"] == "array_1d"
    assert payload["source"] == [5, 10, 15, 7, 3]
    assert payload["transformed"] == [1, 2, 3, 8, 4]
    assert payload["odd_count"] == 2


def test_export_payload_matches_result_to_mapping(tmp_path):
    target = tmp_path / "matrix.json"

    JsonResultsExporter().export(MATRIX, target)

    payload = load(target)
    assert payload["analysis_type"] == "matrix_2d"
    for key, value in result_to_mapping(MATRIX).items():
        assert payload[key] == value


def test_export_string_statistics(tmp_path):
    target = tmp_path / "string.json"

    JsonResultsExporter().export(CYRILLIC, target)

    payload = load(target)
    assert payload["analysis_type"] == "string"
    assert payload["letters"] == 21
    assert payload["total_characters"] == 28


def test_export_keeps_unicode_readable_not_escaped(tmp_path):
    target = tmp_path / "string.json"

    JsonResultsExporter().export(CYRILLIC, target)

    raw = target.read_bytes()
    assert "Сомонӣ".encode() in raw
    assert b"\\u" not in raw


def test_export_is_pretty_printed(tmp_path):
    target = tmp_path / "array.json"

    JsonResultsExporter().export(ARRAY, target)

    text = target.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert '\n  "analysis_type"' in text


def test_export_has_no_bom_by_default(tmp_path):
    target = tmp_path / "array.json"

    JsonResultsExporter().export(ARRAY, target)

    assert not target.read_bytes().startswith(b"\xef\xbb\xbf")


def test_export_respects_custom_encoding(tmp_path):
    target = tmp_path / "string.json"

    JsonResultsExporter(encoding="utf-16").export(CYRILLIC, target)

    payload = json.loads(target.read_text(encoding="utf-16"))
    assert payload["source"] == "Сомонӣ Ҷаббор — привет, мир!"


def test_export_overwrites_existing_file(tmp_path):
    target = tmp_path / "array.json"
    target.write_text('{"мусор": true}', encoding="utf-8")

    JsonResultsExporter().export(ARRAY, target)

    assert load(target) == {
        "analysis_type": "array_1d",
        "source": [5, 10, 15, 7, 3],
        "transformed": [1, 2, 3, 8, 4],
        "odd_count": 2,
    }


def test_export_wraps_os_error_in_export_error(tmp_path):
    directory = tmp_path / "blocked"
    directory.mkdir()

    with pytest.raises(ExportError) as exc_info:
        JsonResultsExporter().export(ARRAY, directory)

    assert exc_info.value.path == str(directory)
    assert "Не удалось экспортировать данные" in str(exc_info.value)


def test_export_of_empty_string(tmp_path):
    target = tmp_path / "empty.json"
    empty = StringStatistics(
        source="",
        total_characters=0,
        letters=0,
        digits=0,
        spaces=0,
        other=0,
    )

    JsonResultsExporter().export(empty, target)

    assert load(target)["source"] == ""
    assert Path(target).is_file()
