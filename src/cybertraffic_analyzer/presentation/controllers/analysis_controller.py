"""Контроллер presentation слоя (контракт §7.2).

Единственная точка касания GUI и application слоя. Контроллер:

* разбирает текст полей ввода средствами ``application.parsing``;
* вызывает сценарии использования;
* переводит исключения в понятные русские сообщения и возвращает ``Outcome``;
* подготавливает значения для виджетов (тексты карточек и таблиц).

Доменной математики здесь нет: формулу ``f(x)`` считает domain, сценарий пишет в
историю и журнал, контроллер только оформляет готовый результат. Исключения
наружу не выпускаются (ТЗ §7 — приложение не завершается аварийно из-за ввода).
"""

import random
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cybertraffic_analyzer.application.dto.analysis_dto import (
    ExportFormat,
    ExportRequest,
    ExportSubject,
    OneDimensionalRequest,
    StringRequest,
    TwoDimensionalRequest,
)
from cybertraffic_analyzer.application.operation_history import (
    OperationHistory,
    OperationKind,
    OperationRecord,
    SessionTotals,
)
from cybertraffic_analyzer.application.parsing import (
    parse_dimension,
    parse_integer_matrix,
    parse_integer_sequence,
)
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.domain.entities.analysis_result import (
    ArrayAnalysis,
    MatrixAnalysis,
    StringStatistics,
)
from cybertraffic_analyzer.domain.exceptions import DomainError

#: Диапазон значений генератора случайных данных (ТЗ §5.2, §5.3).
RANDOM_VALUE_MIN = -25
RANDOM_VALUE_MAX = 100

#: Формат времени в таблице истории.
TIME_FORMAT = "%H:%M:%S"

_FIELD_SIZE_1D = "Размерность массива"
_FIELD_ROWS = "Количество строк"
_FIELD_COLUMNS = "Количество столбцов"

#: Подписи карточек одномерного анализа.
_LABEL_SOURCE_1D = "Исходный массив"
_LABEL_TRANSFORMED_1D = "Преобразованный массив"
_LABEL_ODD = "Нечётных элементов"

#: Подписи карточек анализа строки (ТЗ §5.4).
_LABEL_LETTERS = "Буквы"
_LABEL_DIGITS = "Цифры"
_LABEL_SPACES = "Пробелы"
_LABEL_OTHER = "Специальные символы"
_LABEL_TOTAL = "Всего символов"

#: Подписи колонок таблицы истории (ТЗ §5.5).
HISTORY_HEADER: tuple[str, ...] = ("Операция", "Время", "Элементов", "Результат")

#: Человекочитаемые названия видов операций.
KIND_TITLES: dict[OperationKind, str] = {
    OperationKind.ARRAY_1D: "Одномерный массив",
    OperationKind.ARRAY_2D: "Двумерный массив",
    OperationKind.STRING: "Анализ строки",
}

#: Заголовок пустой истории.
HISTORY_EMPTY_HINT = "Операций пока не выполнялось"

#: Основа имени файла экспорта, если пользователь её не изменил.
EXPORT_FILE_STEM = "analysis"


@dataclass(frozen=True, slots=True)
class Array1DOutcome:
    """Исход анализа одномерного массива для интерфейса.

    Attributes:
        ok: ``True``, если анализ выполнен.
        error_message: русское сообщение об ошибке; пусто при успехе.
        analysis: результат анализа; ``None`` при ошибке.
    """

    ok: bool
    error_message: str
    analysis: ArrayAnalysis | None = None


@dataclass(frozen=True, slots=True)
class MatrixOutcome:
    """Исход анализа двумерного массива для интерфейса.

    Attributes:
        ok: ``True``, если анализ выполнен.
        error_message: русское сообщение об ошибке; пусто при успехе.
        analysis: результат анализа; ``None`` при ошибке.
    """

    ok: bool
    error_message: str
    analysis: MatrixAnalysis | None = None


@dataclass(frozen=True, slots=True)
class StringOutcome:
    """Исход анализа строки для интерфейса.

    Attributes:
        ok: ``True``, если анализ выполнен.
        error_message: русское сообщение об ошибке; пусто при успехе.
        statistics: статистика символов; ``None`` при ошибке.
    """

    ok: bool
    error_message: str
    statistics: StringStatistics | None = None


@dataclass(frozen=True, slots=True)
class ExportOutcome:
    """Исход экспорта для интерфейса.

    Attributes:
        ok: ``True``, если файл записан.
        error_message: русское сообщение об ошибке; пусто при успехе.
        path: записанный файл; ``None`` при ошибке.
    """

    ok: bool
    error_message: str
    path: Path | None = None


@dataclass(frozen=True, slots=True)
class GeneratorOutcome:
    """Исход генерации случайных данных для полей ввода.

    Attributes:
        ok: ``True``, если размерность корректна и значения построены.
        error_message: русское сообщение о некорректной размерности; пусто при успехе.
        text: готовый текст для поля ввода; пусто при ошибке.
    """

    ok: bool
    error_message: str
    text: str = ""


def _message(exc: Exception) -> str:
    """Возвращает текст ошибки для показа пользователю.

    Args:
        exc: перехваченное исключение.

    Returns:
        Строка исключения; все исключения проекта содержат русское сообщение.
    """
    return str(exc)


def _header(columns: int) -> tuple[str, ...]:
    """Строит заголовки столбцов таблицы матрицы.

    Args:
        columns: количество столбцов.

    Returns:
        Заголовки вида ``("С1", "С2", ...)``.
    """
    return tuple(f"С{index}" for index in range(1, columns + 1))


def _grid(rows: Sequence[Sequence[int]]) -> tuple[tuple[str, ...], ...]:
    """Переводит числовую матрицу в строки текстовой таблицы.

    Args:
        rows: строки матрицы.

    Returns:
        Строки таблиц; каждая ячейка — число текстом.
    """
    return tuple(tuple(str(value) for value in row) for row in rows)


class AnalysisController:
    """Адаптер между виджетами и сценариями использования."""

    def __init__(
        self,
        analyze_1d: AnalyzeOneDimensionalArrayUseCase,
        analyze_2d: AnalyzeTwoDimensionalArrayUseCase,
        analyze_string: AnalyzeStringUseCase,
        export: ExportAnalysisUseCase,
        history: OperationHistory,
        export_dir: Path | None = None,
        default_export_format: str | None = None,
    ) -> None:
        """Сохраняет сценарии использования и историю сессии.

        Args:
            analyze_1d: сценарий одномерного анализа.
            analyze_2d: сценарий двумерного анализа.
            analyze_string: сценарий анализа строки.
            export: сценарий экспорта результата.
            history: история операций текущего запуска.
            export_dir: каталог, который диалог сохранения предлагает по
                умолчанию. Значение приходит из настроек через bootstrap:
                presentation не читает `Settings` сам (контракт §3.2).
            default_export_format: формат выгрузки по умолчанию из настроек;
                определяет главную кнопку экспорта в разделах анализа.
        """
        self._analyze_1d = analyze_1d
        self._analyze_2d = analyze_2d
        self._analyze_string = analyze_string
        self._export = export
        self._history = history
        self._export_dir = export_dir
        self._default_export_format = default_export_format

    def analyze_array(self, raw_size: str, raw_values: str) -> Array1DOutcome:
        """Разбирает ввод и выполняет анализ одномерного массива.

        Args:
            raw_size: текст поля размерности.
            raw_values: текст поля последовательности значений.

        Returns:
            Результат анализа либо сообщение о причине отказа.
        """
        try:
            size = parse_dimension(raw_size, _FIELD_SIZE_1D)
            values = parse_integer_sequence(raw_values, size)
            result = self._analyze_1d.execute(OneDimensionalRequest(values=values))
        except (DomainError, ValueError, OSError) as exc:
            return Array1DOutcome(ok=False, error_message=_message(exc))

        return Array1DOutcome(ok=True, error_message="", analysis=result.analysis)

    def analyze_matrix(self, raw_rows: str, raw_columns: str, raw_values: str) -> MatrixOutcome:
        """Разбирает ввод и выполняет анализ двумерного массива.

        Args:
            raw_rows: текст поля количества строк.
            raw_columns: текст поля количества столбцов.
            raw_values: текст поля матрицы; строки разделены переводом строки.

        Returns:
            Результат анализа либо сообщение о причине отказа.
        """
        try:
            rows = parse_dimension(raw_rows, _FIELD_ROWS)
            columns = parse_dimension(raw_columns, _FIELD_COLUMNS)
            matrix = parse_integer_matrix(raw_values, rows, columns)
            result = self._analyze_2d.execute(TwoDimensionalRequest(rows=matrix))
        except (DomainError, ValueError, OSError) as exc:
            return MatrixOutcome(ok=False, error_message=_message(exc))

        return MatrixOutcome(ok=True, error_message="", analysis=result.analysis)

    def analyze_text(self, text: str) -> StringOutcome:
        """Выполняет анализ строки.

        Args:
            text: введённый текст; пустая строка допустима.

        Returns:
            Статистику символов либо сообщение о причине отказа.
        """
        try:
            result = self._analyze_string.execute(StringRequest(text=text))
        except (DomainError, ValueError, OSError) as exc:
            return StringOutcome(ok=False, error_message=_message(exc))

        return StringOutcome(ok=True, error_message="", statistics=result.statistics)

    def export(self, subject: ExportSubject, fmt: ExportFormat, path: Path) -> ExportOutcome:
        """Выполняет экспорт результата анализа в файл.

        Args:
            subject: результат анализа любого типа.
            fmt: формат файла.
            path: целевой путь.

        Returns:
            Записанный путь либо сообщение о причине отказа.
        """
        try:
            result = self._export.execute(ExportRequest(subject=subject, path=path, fmt=fmt))
        except (DomainError, ValueError, OSError) as exc:
            return ExportOutcome(ok=False, error_message=_message(exc))

        return ExportOutcome(ok=True, error_message="", path=result.path)

    def suggest_export_path(self, fmt: ExportFormat) -> Path:
        """Предлагает путь сохранения для диалога экспорта.

        Args:
            fmt: выбранный пользователем формат.

        Returns:
            Путь ``<каталог из настроек>/analysis.<расширение>``; если каталог не
            передан, берётся текущий каталог процесса.
        """
        base = self._export_dir if self._export_dir is not None else Path.cwd()
        return Path(base) / f"{EXPORT_FILE_STEM}.{fmt.value}"

    def preferred_export_format(self) -> ExportFormat:
        """Возвращает формат выгрузки, заданный в настройках запуска.

        Returns:
            Формат из настроек; при неизвестном значении — :attr:`ExportFormat.CSV`.
        """
        try:
            return ExportFormat((self._default_export_format or ExportFormat.CSV.value).lower())
        except ValueError:
            return ExportFormat.CSV

    def generate_array(self, raw_size: str) -> GeneratorOutcome:
        """Готовит текст случайной последовательности для поля ввода (ТЗ §5.2).

        Args:
            raw_size: текст поля размерности.

        Returns:
            Текст вида ``[5, -3, 12]`` либо сообщение о некорректной размерности.
        """
        try:
            size = parse_dimension(raw_size, _FIELD_SIZE_1D)
        except (DomainError, ValueError) as exc:
            return GeneratorOutcome(ok=False, error_message=_message(exc))

        values = input_text(self.random_values(size))
        return GeneratorOutcome(ok=True, error_message="", text=values)

    def generate_matrix(self, raw_rows: str, raw_columns: str) -> GeneratorOutcome:
        """Готовит текст случайной матрицы для поля ввода (ТЗ §5.3).

        Args:
            raw_rows: текст поля количества строк.
            raw_columns: текст поля количества столбцов.

        Returns:
            Текст строк матрицы через перевод строки либо сообщение об ошибке.
        """
        try:
            rows = parse_dimension(raw_rows, _FIELD_ROWS)
            columns = parse_dimension(raw_columns, _FIELD_COLUMNS)
        except (DomainError, ValueError) as exc:
            return GeneratorOutcome(ok=False, error_message=_message(exc))

        text = "\n".join(input_text(row) for row in self.random_matrix(rows, columns))
        return GeneratorOutcome(ok=True, error_message="", text=text)

    def random_values(self, size: int) -> tuple[int, ...]:
        """Генерирует случайные значения для поля ввода (ТЗ §5.2).

        Args:
            size: количество значений.

        Returns:
            Значения из диапазона :data:`RANDOM_VALUE_MIN` — :data:`RANDOM_VALUE_MAX`.
        """
        return tuple(random.randint(RANDOM_VALUE_MIN, RANDOM_VALUE_MAX) for _ in range(size))

    def random_matrix(self, rows: int, columns: int) -> tuple[tuple[int, ...], ...]:
        """Генерирует случайную матрицу для поля ввода (ТЗ §5.3).

        Args:
            rows: количество строк.
            columns: количество столбцов.

        Returns:
            Матрица случайных значений.
        """
        return tuple(self.random_values(columns) for _ in range(rows))

    def session_totals(self) -> SessionTotals:
        """Возвращает итоги текущей сессии для главной панели.

        Returns:
            Количество анализов, числовых элементов и строк.
        """
        return self._history.totals()

    def recent_operations(self, limit: int = 5) -> tuple[OperationRecord, ...]:
        """Возвращает последние операции для главной панели.

        Args:
            limit: максимальное количество записей.

        Returns:
            Записи от новой к старой.
        """
        return self._history.recent(limit)

    def array_rows(self, analysis: ArrayAnalysis) -> tuple[tuple[str, str], ...]:
        """Готовит пары «подпись — значение» для карточек одномерного анализа.

        Args:
            analysis: результат анализа массива.

        Returns:
            Три строки: исходный массив, преобразованный, количество нечётных.
        """
        return (
            (_LABEL_SOURCE_1D, sequence_text(analysis.source)),
            (_LABEL_TRANSFORMED_1D, sequence_text(analysis.transformed)),
            (_LABEL_ODD, str(analysis.odd_count)),
        )

    def matrix_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, str], ...]:
        """Готовит подписанные значения сводки по матрице.

        Args:
            analysis: результат анализа матрицы.

        Returns:
            Три строки: размер, исходная матрица, количество нечётных.
        """
        return (
            ("Размер", f"{analysis.rows} × {analysis.columns}"),
            ("Элементов", str(analysis.rows * analysis.columns)),
            (_LABEL_ODD, str(analysis.odd_count)),
        )

    def string_rows(self, statistics: StringStatistics) -> tuple[tuple[str, str], ...]:
        """Готовит пары «подпись — значение» для карточек анализа строки.

        Args:
            statistics: статистика символов.

        Returns:
            Пять строк статистики в порядке ТЗ §5.4.
        """
        return (
            (_LABEL_LETTERS, str(statistics.letters)),
            (_LABEL_DIGITS, str(statistics.digits)),
            (_LABEL_SPACES, str(statistics.spaces)),
            (_LABEL_OTHER, str(statistics.other)),
            (_LABEL_TOTAL, str(statistics.total_characters)),
        )

    def matrix_header(self, columns: int) -> tuple[str, ...]:
        """Возвращает заголовки столбцов таблицы матрицы.

        Args:
            columns: количество столбцов.

        Returns:
            Заголовки вида ``("С1", "С2", ...)``.
        """
        return _header(columns)

    def matrix_source_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, ...], ...]:
        """Готовит исходную матрицу для таблицы.

        Args:
            analysis: результат анализа матрицы.

        Returns:
            Строки таблицы с числами в виде текста.
        """
        return _grid(analysis.source)

    def matrix_transformed_rows(self, analysis: MatrixAnalysis) -> tuple[tuple[str, ...], ...]:
        """Готовит преобразованную матрицу для таблицы.

        Args:
            analysis: результат анализа матрицы.

        Returns:
            Строки таблицы с числами в виде текста.
        """
        return _grid(analysis.transformed)

    def history_rows(self, limit: int = 0) -> tuple[tuple[str, str, str, str], ...]:
        """Готовит записи истории для таблицы (ТЗ §5.5).

        Args:
            limit: ограничение количества строк; ``0`` означает «все записи».

        Returns:
            Строки «операция — время — элементов — результат», новые — первыми.
        """
        entries = self._history.entries()
        selected = tuple(reversed(entries)) if limit <= 0 else self._history.recent(limit)
        return tuple(
            (
                KIND_TITLES[record.kind],
                record.performed_at.astimezone().strftime(TIME_FORMAT),
                str(record.items),
                record.headline,
            )
            for record in selected
        )


def input_text(values: Sequence[int]) -> str:
    """Форматирует значения для поля ввода.

    Args:
        values: значения последовательности.

    Returns:
        Значения через запятую — ровно то, что принимает ``parse_integer_sequence``.
    """
    return ", ".join(str(value) for value in values)


def sequence_text(values: Sequence[int]) -> str:
    """Форматирует числовую последовательность как ``[5, 10, 15]``.

    Args:
        values: значения последовательности.

    Returns:
        Текст списка; для пустой последовательности — ``[]``.
    """
    return "[" + ", ".join(str(value) for value in values) + "]"
