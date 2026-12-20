"""Экспорт результата анализа в CSV (ТЗ §6).

Слой infrastructure отвечает за механизм: кодировку, каталог, BOM и превращение
`OSError` в `ExportError`. Выбор формата и сообщение пользователю — не здесь.
"""

import csv
from pathlib import Path

from cybertraffic_analyzer.application.dto.analysis_dto import ExportSubject
from cybertraffic_analyzer.domain.exceptions import ExportError
from cybertraffic_analyzer.infrastructure.exporters.serialization import flatten_rows

_HEADER = ("field", "value")


def _ensure_parent(path: Path) -> None:
    """Создаёт недостающие каталоги по пути к файлу.

    Args:
        path: целевой путь файла.

    Raises:
        OSError: если каталог создать нельзя.
    """
    path.parent.mkdir(parents=True, exist_ok=True)


class CsvResultsExporter:
    """Записывает результат анализа в CSV-файл формата `field,value`."""

    def __init__(self, encoding: str = "utf-8-sig") -> None:
        """Сохраняет кодировку записи.

        Args:
            encoding: кодировка файла; по умолчанию `utf-8-sig` — с BOM, чтобы
                кириллица корректно открывалась в Excel.
        """
        self._encoding = encoding

    def export(self, subject: ExportSubject, path: Path) -> Path:
        """Записывает результат анализа в файл.

        Args:
            subject: результат анализа любого типа.
            path: целевой путь.

        Returns:
            Переданный путь записанного файла.

        Raises:
            ExportError: если файловая операция не удалась.
        """
        try:
            _ensure_parent(path)
            with path.open("w", encoding=self._encoding, newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(_HEADER)
                writer.writerows(flatten_rows(subject))
        except OSError as exc:
            raise ExportError(str(path), str(exc)) from exc

        return path
