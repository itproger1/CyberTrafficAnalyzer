"""Интеграционные тесты use case анализа строки (ТЗ §8.4 через application слой).

Числа взяты из контракта §9: для "Cyber Security 2026!" — letters 13, digits 4,
spaces 2, other 1, total 20.
"""

import pytest

from cybertraffic_analyzer.application.dto.analysis_dto import StringRequest, StringResult
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    SessionTotals,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase


class RecordingLogger:
    """Шпион порта AnalysisLogger: собирает вызовы вместо записи в лог."""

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
def use_case(logger):
    return AnalyzeStringUseCase(logger=logger, history=OperationHistory())


def test_recording_logger_satisfies_analysis_logger_port(logger):
    assert isinstance(logger, AnalysisLogger)


def test_string_use_case_matches_specification(use_case):
    result = use_case.execute(StringRequest(text="Cyber Security 2026!"))

    assert isinstance(result, StringResult)
    statistics = result.statistics
    assert statistics.source == "Cyber Security 2026!"
    assert statistics.letters == 13
    assert statistics.digits == 4
    assert statistics.spaces == 2
    assert statistics.other == 1
    assert statistics.total_characters == 20


def test_string_use_case_supports_cyrillic(use_case):
    result = use_case.execute(StringRequest(text="Привет мир"))

    assert result.statistics.letters == 9
    assert result.statistics.total_characters == 10


def test_string_use_case_supports_tajik_letters(use_case):
    result = use_case.execute(StringRequest(text="Сомонӣ Ҷаббор"))

    assert result.statistics.letters == 12
    assert result.statistics.spaces == 1
    assert result.statistics.total_characters == 13


def test_string_use_case_accepts_empty_text_as_valid_input(use_case):
    result = use_case.execute(StringRequest(text=""))

    assert result.statistics.total_characters == 0
    assert result.statistics.letters == 0


def test_string_use_case_records_history_entry(logger):
    history = OperationHistory()
    use_case = AnalyzeStringUseCase(logger=logger, history=history)

    use_case.execute(StringRequest(text="Cyber Security 2026!"))

    entries = history.entries()
    assert len(entries) == 1
    assert entries[0].kind is OperationKind.STRING
    assert entries[0].items == 20
    assert entries[0].headline


def test_string_use_case_records_empty_text_in_history(logger):
    history = OperationHistory()
    use_case = AnalyzeStringUseCase(logger=logger, history=history)

    use_case.execute(StringRequest(text=""))

    assert history.entries()[0].items == 0


def test_string_use_case_writes_info_log(use_case, logger):
    use_case.execute(StringRequest(text="abc"))

    assert [level for level, _, _ in logger.calls] == ["info"]


def test_string_history_counts_only_string_operations(logger):
    history = OperationHistory()
    use_case = AnalyzeStringUseCase(logger=logger, history=history)

    use_case.execute(StringRequest(text="abc"))
    use_case.execute(StringRequest(text="12345"))

    assert history.totals() == SessionTotals(analyses=2, numeric_items=0, strings=2)


def test_string_use_case_accumulates_history_in_execution_order(logger):
    history = OperationHistory()
    use_case = AnalyzeStringUseCase(logger=logger, history=history)

    use_case.execute(StringRequest(text="a"))
    use_case.execute(StringRequest(text="bb"))
    use_case.execute(StringRequest(text="ccc"))

    assert [entry.items for entry in history.entries()] == [1, 2, 3]
    assert [entry.items for entry in history.recent(2)] == [3, 2]
