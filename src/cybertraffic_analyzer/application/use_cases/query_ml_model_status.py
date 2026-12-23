"""Use case чтения статуса ML-модели для панели «Лаборатории алгоритмов»."""

from __future__ import annotations

from cybertraffic_analyzer.application.dto.ml_dto import MlModelStatus
from cybertraffic_analyzer.application.ports import MlModelStatusPort


class QueryMlModelStatusUseCase:
    """Возвращает статус загруженной ML-модели и её метаданные обучения."""

    def __init__(self, status_source: MlModelStatusPort) -> None:
        """Принимает порт статуса модели.

        Args:
            status_source: порт, читающий статус и журнал метаданных.
        """
        self._status_source = status_source

    def execute(self) -> MlModelStatus:
        """Запрашивает текущий статус модели.

        Returns:
            Носитель статуса; отсутствие журнала отражено флагом
            ``metadata_found`` и пустыми метриками, а не исключениями.
        """
        return self._status_source.status()
