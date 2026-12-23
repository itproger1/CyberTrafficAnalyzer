"""Адаптер статуса ML-модели: чтение sidecar-журнала метаданных обучения.

Панель «Лаборатории алгоритмов» показывает настоящие метрики обучения, а
они живут в JSON-журнале рядом с файлом модели. Адаптер толерантен к
действительности: отсутствующий, битый или не-словарный журнал даёт
статус-носитель с ``metadata_found=False`` и пустыми метриками — никаких
выдуманных чисел и никаких исключений наружу GUI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cybertraffic_analyzer.application.dto.ml_dto import MlModelStatus
from cybertraffic_analyzer.infrastructure.detection.ml_detector import metadata_path_for


def _opt_float(container: dict[str, Any], key: str) -> float | None:
    """Достаёт число как float; ``bool`` и нечисло дают ``None``."""
    value = container.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _opt_int(container: dict[str, Any], key: str) -> int | None:
    """Достаёт целое; ``bool`` и нецелое дают ``None``."""
    value = container.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _matrix(container: dict[str, Any], key: str) -> tuple[tuple[int, ...], ...]:
    """Достаёт матрицу ошибок; мусорные строки отбрасываются поштучно."""
    raw = container.get(key)
    if not isinstance(raw, list):
        return ()
    rows: list[tuple[int, ...]] = []
    for row in raw:
        if not isinstance(row, list):
            continue
        if all(isinstance(cell, int) and not isinstance(cell, bool) for cell in row):
            rows.append(tuple(row))
    return tuple(rows)


def _sub(container: dict[str, Any], key: str) -> dict[str, Any]:
    """Достаёт вложенный словарь; не-словарь даёт пустой словарь."""
    value = container.get(key)
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items()}


def _pairs(container: dict[str, Any], key: str, *, as_float: bool) -> tuple[tuple[str, Any], ...]:
    """Достаёт словарь пар «ключ — число» в исходном порядке журнала."""
    raw = container.get(key)
    if not isinstance(raw, dict):
        return ()
    pairs: list[tuple[str, Any]] = []
    for name, value in raw.items():
        if not isinstance(name, str):
            continue
        if isinstance(value, bool):
            continue
        if as_float and isinstance(value, (int, float)):
            pairs.append((name, float(value)))
        elif not as_float and isinstance(value, int):
            pairs.append((name, value))
    return tuple(pairs)


class MlModelStatusReader:
    """Реализация ``MlModelStatusPort``: статус из журнала рядом с моделью."""

    def __init__(
        self,
        model_path: Path,
        *,
        detection_mode: str,
        threshold_percent: int,
        model_loaded: bool,
    ) -> None:
        """Запоминает путь модели и фактическое состояние детектора.

        Args:
            model_path: путь файла модели; журнал ищется по
                :func:`metadata_path_for`.
            detection_mode: выбранный режим детектирования.
            threshold_percent: порог вероятности ML-детекта в процентах.
            model_loaded: загружен ли детектор в процесс на сборке контейнера.
        """
        self._metadata_path = metadata_path_for(model_path)
        self._detection_mode = detection_mode
        self._threshold_percent = threshold_percent
        self._model_loaded = model_loaded

    def status(self) -> MlModelStatus:
        """Читает журнал метаданных и возвращает носитель статуса.

        Returns:
            Статус с метриками обучения, если журнал читается; иначе
            ``metadata_found=False`` и пустые метрики. Файловый ввод-вывод не
            всплывает наружу: любая ошибка чтения трактуется как «журнала
            нет».
        """
        base = MlModelStatus(
            loaded=self._model_loaded,
            metadata_found=False,
            detection_mode=self._detection_mode,
            threshold_percent=self._threshold_percent,
        )
        try:
            raw = json.loads(self._metadata_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return base
        if not isinstance(raw, dict):
            return base

        dataset = _sub(raw, "dataset")
        provenance = _sub(raw, "label_provenance")
        metrics = _sub(raw, "metrics")
        note = provenance.get("note")
        feature_names = raw.get("feature_names")
        names = (
            tuple(item for item in feature_names if isinstance(item, str))
            if isinstance(feature_names, list)
            else ()
        )
        return MlModelStatus(
            loaded=self._model_loaded,
            metadata_found=True,
            detection_mode=self._detection_mode,
            threshold_percent=self._threshold_percent,
            algorithm=str(raw.get("algorithm") or ""),
            model_version=str(raw.get("model_version") or ""),
            n_features=_opt_int(raw, "n_features") or 0,
            feature_names=names,
            real_sessions=_opt_int(dataset, "real_sessions"),
            synthetic_sessions=_opt_int(dataset, "synthetic_sessions"),
            n_samples=_opt_int(dataset, "n_samples"),
            label_provenance_note=note if isinstance(note, str) else "",
            label_counts=_pairs(provenance, "counts", as_float=False),
            precision=_opt_float(metrics, "precision_weighted"),
            recall=_opt_float(metrics, "recall_weighted"),
            f1_macro=_opt_float(metrics, "f1_macro"),
            f1_weighted=_opt_float(metrics, "f1_weighted"),
            confusion_matrix=_matrix(metrics, "confusion_matrix"),
            feature_importances=_pairs(raw, "feature_importances", as_float=True),
            training_seconds=_opt_float(metrics, "training_seconds"),
            inference_ms_per_sample=_opt_float(metrics, "inference_ms_per_sample"),
            experimental=bool(raw.get("experimental", False)),
        )
