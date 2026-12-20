"""Интеграционные тесты use cases анализа массивов (ТЗ §8.2, §8.3 через application слой).

Проверяется весь сценарий: доменная операция + структурированный результат +
запись в историю сессии + запись в лог. Qt в этих тестах не участвует.
"""

from datetime import UTC, datetime

import pytest

from cybertraffic_analyzer.application.dto.analysis_dto import (
    OneDimensionalRequest,
    OneDimensionalResult,
    TwoDimensionalRequest,
    TwoDimensionalResult,
)
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    SessionTotals,
)
from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.domain.exceptions import (
    EmptyInputError,
    InvalidMatrixShapeError,
    UnsupportedValueTypeError,
)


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
def history():
    return OperationHistory()


def test_recording_logger_satisfies_analysis_logger_port(logger):
    assert isinstance(logger, AnalysisLogger)


def test_one_dimensional_use_case_matches_specification(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    result = use_case.execute(OneDimensionalRequest(values=(5, 10, 15, 7, 3)))

    assert isinstance(result, OneDimensionalResult)
    assert result.analysis.source == (5, 10, 15, 7, 3)
    assert result.analysis.transformed == (1, 2, 3, 8, 4)
    assert result.analysis.odd_count == 2


def test_one_dimensional_use_case_records_history_entry(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    use_case.execute(OneDimensionalRequest(values=(5, 10, 15, 7, 3)))

    entries = history.entries()
    assert len(entries) == 1
    assert entries[0].kind is OperationKind.ARRAY_1D
    assert entries[0].items == 5
    assert entries[0].headline
    assert entries[0].performed_at.tzinfo is not None


def test_one_dimensional_use_case_writes_info_log(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    use_case.execute(OneDimensionalRequest(values=(5, 10, 7)))

    assert [level for level, _, _ in logger.calls] == ["info"]


def test_two_dimensional_use_case_matches_specification(logger, history):
    use_case = AnalyzeTwoDimensionalArrayUseCase(logger=logger, history=history)

    result = use_case.execute(TwoDimensionalRequest(rows=((5, 10, 7), (15, 3, 20))))

    assert isinstance(result, TwoDimensionalResult)
    assert result.analysis.source == ((5, 10, 7), (15, 3, 20))
    assert result.analysis.transformed == ((1, 2, 8), (3, 4, 4))
    assert result.analysis.odd_count == 2
    assert result.analysis.rows == 2
    assert result.analysis.columns == 3


def test_two_dimensional_use_case_counts_items_as_cells(logger, history):
    use_case = AnalyzeTwoDimensionalArrayUseCase(logger=logger, history=history)

    use_case.execute(TwoDimensionalRequest(rows=((5, 10, 7), (15, 3, 20))))

    entries = history.entries()
    assert len(entries) == 1
    assert entries[0].kind is OperationKind.ARRAY_2D
    assert entries[0].items == 6


def test_one_dimensional_use_case_rejects_empty_input_without_side_effects(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    with pytest.raises(EmptyInputError):
        use_case.execute(OneDimensionalRequest(values=()))

    assert history.entries() == ()
    assert logger.calls == []


def test_two_dimensional_use_case_rejects_empty_input_without_side_effects(logger, history):
    use_case = AnalyzeTwoDimensionalArrayUseCase(logger=logger, history=history)

    with pytest.raises(EmptyInputError):
        use_case.execute(TwoDimensionalRequest(rows=()))

    assert history.entries() == ()
    assert logger.calls == []


def test_two_dimensional_use_case_propagates_ragged_matrix_error(logger, history):
    use_case = AnalyzeTwoDimensionalArrayUseCase(logger=logger, history=history)

    with pytest.raises(InvalidMatrixShapeError):
        use_case.execute(TwoDimensionalRequest(rows=((5, 10), (15,))))

    assert history.entries() == ()
    assert logger.calls == []


def test_one_dimensional_use_case_propagates_unsupported_value(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    with pytest.raises(UnsupportedValueTypeError):
        use_case.execute(OneDimensionalRequest(values=(5, False)))

    assert history.entries() == ()
    assert logger.calls == []


def test_two_use_cases_share_one_history_and_totals(logger):
    history = OperationHistory()
    one_d = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)
    two_d = AnalyzeTwoDimensionalArrayUseCase(logger=logger, history=history)

    one_d.execute(OneDimensionalRequest(values=(5, 10, 7)))
    two_d.execute(TwoDimensionalRequest(rows=((5, 10), (15, 3))))
    one_d.execute(OneDimensionalRequest(values=(3,)))

    assert [entry.kind for entry in history.entries()] == [
        OperationKind.ARRAY_1D,
        OperationKind.ARRAY_2D,
        OperationKind.ARRAY_1D,
    ]
    assert history.totals() == SessionTotals(analyses=3, numeric_items=8, strings=0)


def test_use_case_does_not_mutate_request_values(logger, history):
    values = [5, 10, 7]
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    use_case.execute(OneDimensionalRequest(values=tuple(values)))

    assert values == [5, 10, 7]


def test_history_time_comes_from_execution_clock(logger, history):
    use_case = AnalyzeOneDimensionalArrayUseCase(logger=logger, history=history)

    use_case.execute(OneDimensionalRequest(values=(5,)))

    recorded = history.entries()[0].performed_at
    assert recorded <= datetime.now(UTC)
    assert recorded.year >= 2026
