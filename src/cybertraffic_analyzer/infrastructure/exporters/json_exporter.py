"""Экспорт результата анализа в JSON (ТЗ §6).

Файл читается человеком: `indent=2` и `ensure_ascii=False`, поэтому кириллица и
таджикские буквы остаются текстом, а не экранированными последовательностями.
"""

import json
from pathlib import Path

from cybertraffic_analyzer.application.dto.analysis_dto import ExportSubject
from cybertraffic_analyzer.domain.exceptions import ExportError
from cybertraffic_analyzer.infrastructure.exporters.serialization import (
    analysis_type_of,
    result_to_mapping,
)

_INDENT = 2


def _ensure_parent(path: Path) -> None:
    """Создаёт недостающие каталоги по пути к файлу.

    Args:
        path: целевой путь файла.

    Raises:
        OSError: если каталог создать нельзя.
    """
    path.parent.mkdir(parents=True, exist_ok=True)


class JsonResultsExporter:
    """Записывает результат анализа в JSON-файл с типом анализа и полями."""

    def __init__(self, encoding: str = "utf-8") -> None:
        """Сохраняет кодировку записи.

        Args:
            encoding: кодировка файла; по умолчанию `utf-8` без BOM.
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
        payload = {"analysis_type": analysis_type_of(subject), **result_to_mapping(subject)}

        try:
            _ensure_parent(path)
            with path.open("w", encoding=self._encoding) as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=_INDENT)
                handle.write("\n")
        except OSError as exc:
            raise ExportError(str(path), str(exc)) from exc

        return path
