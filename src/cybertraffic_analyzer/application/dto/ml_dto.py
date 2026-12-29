"""DTO статуса ML-модели для панели «Лаборатории алгоритмов».

Неизменяемый носитель того, что интерфейс показывает о Random Forest
детекторе: факт загрузки, режим, порог, метаданные обучения и настоящие
метрики из sidecar-журнала. Чисел «про запас» здесь нет: отсутствующая
метрика остаётся ``None`` и интерфейс честно рисует «Не оценено».

Импорты — только stdlib (CONTRACT §11); файл читает инфраструктурный
адаптер, presentation получает DTO через use case.

Неизменяемость: ``frozen=True, slots=True``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class MlModelStatus:
    """Состояние ML-модели и её метаданные обучения для отображения.

    Attributes:
        loaded: модель загружена в процесс (детектор активен).
        metadata_found: sidecar-журнал метаданных найден и разобран.
        detection_mode: рабочий режим детектирования (``rule_based`` /
            ``ml_only`` / ``hybrid``).
        threshold_percent: порог вероятности ML-детекта в процентах.
        algorithm: название алгоритма обучения; ``""`` — журнал отсутствует.
        model_version: версия модели; ``""`` — журнал отсутствует.
        n_features: количество признаков вектора; ``0`` — журнал отсутствует.
        feature_names: имена признаков в порядке вектора.
        real_sessions: число реальных PCAP-сессий в датасете; ``None`` — нет
            данных.
        synthetic_sessions: число синтетических сессий; ``None`` — нет данных.
        n_samples: число обучающих образцов; ``None`` — нет данных.
        label_provenance_note: честная заметка о происхождении меток.
        label_counts: пары «метка — количество» в порядке журнала.
        precision: Precision (взвешенная) на тестовом сплите; ``None`` — не
            оценена.
        recall: Recall (взвешенная); ``None`` — не оценена.
        f1_macro: F1 macro; ``None`` — не оценена.
        f1_weighted: F1 weighted; ``None`` — не оценена.
        confusion_matrix: строки матрицы ошибок; пусто — не оценена.
        feature_importances: пары «признак — важность» в порядке журнала.
        training_seconds: время обучения; ``None`` — не записано.
        inference_ms_per_sample: усреднённая задержка одного предсказания;
            ``None`` — не записано.
        experimental: модель помечена экспериментальной (нет боевой разметки).
    """

    loaded: bool
    metadata_found: bool
    detection_mode: str
    threshold_percent: int
    algorithm: str = ""
    model_version: str = ""
    n_features: int = 0
    feature_names: tuple[str, ...] = ()
    real_sessions: int | None = None
    synthetic_sessions: int | None = None
    n_samples: int | None = None
    label_provenance_note: str = ""
    label_counts: tuple[tuple[str, int], ...] = ()
    precision: float | None = None
    recall: float | None = None
    f1_macro: float | None = None
    f1_weighted: float | None = None
    confusion_matrix: tuple[tuple[int, ...], ...] = ()
    feature_importances: tuple[tuple[str, float], ...] = ()
    training_seconds: float | None = None
    inference_ms_per_sample: float | None = None
    experimental: bool = False
