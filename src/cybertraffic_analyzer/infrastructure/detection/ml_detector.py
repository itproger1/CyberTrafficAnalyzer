"""Адаптер обученной ML-модели обнаружения атак поверх joblib.

Загружает сериализованный классификатор и его metadata-файл, проверяет
совместимость вектора признаков (размер и канонические имена) и возвращает
вероятность класса «атака». Обучение здесь не выполняется: загрузка модели при
каждом старте приложения запрещена, обучение живёт в ``scripts/``.

Библиотека sklearn видна только этому слою: прикладной код зависит исключительно
от :class:`~cybertraffic_analyzer.application.ports.AttackModelPort`.
Отказ загрузки (нет файла, битый артефакт, несовместимые признаки) не роняет
приложение — адаптер возвращает ``None``, и детектирование продолжается
правилами.
"""

from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any, Final, Protocol

import joblib

from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.domain.security.rules.ml_features import FEATURE_NAMES

_METADATA_SUFFIX: Final[str] = ".json"
_UNKNOWN_VERSION: Final[str] = "unknown"
_MICROSECONDS_IN_SECOND: Final[int] = 1_000_000


class _ProbabilisticModel(Protocol):
    """Минимальный профиль sklearn-классификатора, нужного инференсу."""

    n_features_in_: int
    """Число признаков, на которых обучена модель."""

    @property
    def classes_(self) -> tuple[int, ...]:
        """Метки классов в порядке колонок ``predict_proba``."""
        ...

    def predict_proba(self, samples: list[list[float]]) -> Any:
        """Вероятности классов для каждого вектора из ``samples``.

        Args:
            samples: векторы признаков, по строке на образец.

        Returns:
            Матрица вероятностей формы ``(n_samples, n_classes)``.
        """
        ...


def metadata_path_for(model_path: Path) -> Path:
    """Возвращает путь metadata-файла рядом с артефактом модели.

    Args:
        model_path: путь к ``.joblib``-артефакту.

    Returns:
        Путь ``<тот же stem>.json`` в той же папке.
    """
    return model_path.with_suffix(_METADATA_SUFFIX)


def save_attack_model(model: object, metadata: dict[str, object], model_path: Path) -> None:
    """Сохраняет модель и metadata парным комплектом (используется обучением).

    Args:
        model: обученный классификатор.
        metadata: описание обучения (версия, признаки, происхождение меток,
            метрики, источник данных).
        model_path: целевой путь ``.joblib``-артефакта; родительские папки
            создаются.
    """
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    metadata_path_for(model_path).write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


class MLAttackDetector:
    """Загруженная модель атак: инференс по вектору признаков окна правила.

    Экземпляр создаётся только успешной загрузкой (:meth:`try_load`), поэтому
    ``is_available`` у живого адаптера всегда ``True``; недоступность модели
    выражается отсутствием самого адаптера, а не его «пустым» состоянием.
    """

    def __init__(
        self,
        model: _ProbabilisticModel,
        metadata: dict[str, Any],
        logger: AnalysisLogger | None = None,
    ) -> None:
        """Инициализирует адаптер уже загруженной моделью и metadata.

        Args:
            model: загруженный классификатор с ``predict_proba``.
            metadata: содержимое парного JSON-описания обучения.
            logger: журнал инструментирования инференса; ``None`` — без журнала.
        """
        self._model = model
        self._metadata = dict(metadata)
        self._logger = logger
        self._n_features = int(model.n_features_in_)
        classes = tuple(int(value) for value in model.classes_)
        self._classes = classes
        self._attack_index = classes.index(1) if 1 in classes else len(classes) - 1
        self._last_inference_us = 0
        self._inference_count = 0

    @classmethod
    def try_load(
        cls, model_path: Path, logger: AnalysisLogger | None = None
    ) -> MLAttackDetector | None:
        """Пытается загрузить модель и metadata; при отказе возвращает ``None``.

        Проверяется совместимость признаков: размер вектора из metadata обязан
        совпадать с ``n_features_in_`` модели, а имена признаков — каноническому
        порядку :data:`FEATURE_NAMES`. Любой отказ (нет файла, нечитаемый
        артефакт, несовместимые признаки) фиксируется в журнале и означает
        работу только правилами.

        Args:
            model_path: путь к ``.joblib``-артефакту модели.
            logger: журнал для записи причины отказа; ``None`` — без журнала.

        Returns:
            Готовый адаптер либо ``None``, если модель недоступна.
        """
        try:
            raw = joblib.load(model_path)
            metadata = json.loads(metadata_path_for(model_path).read_text(encoding="utf-8"))
            if not isinstance(metadata, dict):
                msg = "metadata модели обязан быть JSON-объектом"
                raise TypeError(msg)
            if not feature_names_compatible(metadata):
                msg = "Имена признаков модели не совпадают с каноническим порядком"
                raise ValueError(msg)
            declared = metadata.get("n_features")
            if declared is not None and int(declared) != int(raw.n_features_in_):
                msg = f"Metadata заявляет {declared} признаков, модель ожидает {raw.n_features_in_}"
                raise ValueError(msg)
            detector = cls(raw, metadata, logger)
        except Exception as error:
            if logger is not None:
                logger.warning(
                    "ML-модель не загружена, детектирование продолжается правилами",
                    path=str(model_path),
                    reason=f"{type(error).__name__}: {error}",
                )
            return None
        if logger is not None:
            logger.info(
                "ML-модель загружена",
                path=str(model_path),
                version=detector.model_version,
                features=detector.n_features,
            )
        return detector

    @property
    def is_available(self) -> bool:
        """Модель загружена и готова к инференсу."""
        return True

    @property
    def model_version(self) -> str:
        """Версия модели из metadata обучения (``unknown`` если не указана)."""
        version = self._metadata.get("model_version")
        return str(version) if version else _UNKNOWN_VERSION

    @property
    def n_features(self) -> int:
        """Число признаков, ожидаемых моделью."""
        return self._n_features

    @property
    def metadata(self) -> dict[str, Any]:
        """Копия metadata обучения (метрики, provenance меток, источник)."""
        return dict(self._metadata)

    @property
    def last_inference_us(self) -> int:
        """Длительность последнего предсказания, мкс (0 до первого вызова)."""
        return self._last_inference_us

    @property
    def inference_count(self) -> int:
        """Число выполненных предсказаний (0 до первого вызова).

        Инструментация: счётчик доказывает, что инференс реально запускается
        внутри конвейера детектирования, а не только загрузка модели.
        """
        return self._inference_count

    def _record_inference(self, samples: int) -> None:
        """Учитывает выполненный инференс и один раз пишет это в журнал.

        Args:
            samples: число векторов в выполненном предсказании.
        """
        self._inference_count += samples
        if self._inference_count == samples and self._logger is not None:
            self._logger.info(
                "ML-инференс выполнен впервые",
                version=self.model_version,
                samples=samples,
            )

    def probability(self, features: tuple[float, ...]) -> float:
        """Вероятность класса «атака» для одного вектора признаков.

        Args:
            features: вектор из ``n_features`` конечных чисел в каноническом
                порядке.

        Returns:
            Вероятность в диапазоне от 0.0 до 1.0.

        Raises:
            ValueError: длина вектора не совпала с ожидаемой или значение не
                конечно (NaN, Infinity).
        """
        self._validate(features)
        started = time.perf_counter_ns()
        probabilities = self._model.predict_proba([list(features)])[0]
        self._last_inference_us = (time.perf_counter_ns() - started) // _MICROSECONDS_IN_SECOND
        self._record_inference(1)
        return float(probabilities[self._attack_index])

    def predict(self, features: tuple[float, ...]) -> int:
        """Класс-предсказание для одного вектора (1 — атака, 0 — норма).

        Args:
            features: вектор признаков в каноническом порядке.

        Returns:
            Целый класс модели.

        Raises:
            ValueError: вектор несовместим с моделью.
        """
        return int(self.predict_batch((features,))[0])

    def predict_batch(self, vectors: tuple[tuple[float, ...], ...]) -> tuple[int, ...]:
        """Классы-предсказания пакетом; пустой вход даёт пустой выход.

        Args:
            vectors: векторы признаков, каждый совместимый с моделью.

        Returns:
            Класс модели для каждого вектора в том же порядке.

        Raises:
            ValueError: любой вектор несовместим с моделью.
        """
        for features in vectors:
            self._validate(features)
        if not vectors:
            return ()
        started = time.perf_counter_ns()
        probabilities = self._model.predict_proba([list(vector) for vector in vectors])
        self._last_inference_us = (time.perf_counter_ns() - started) // _MICROSECONDS_IN_SECOND
        self._record_inference(len(vectors))
        return tuple(
            self._classes[max(range(len(row)), key=lambda index: row[index])]
            for row in probabilities
        )

    def _validate(self, features: tuple[float, ...]) -> None:
        """Проверяет размер и конечность вектора признаков.

        Args:
            features: проверяемый вектор.

        Raises:
            ValueError: длина не равна ``n_features`` либо значение не конечно.
        """
        if len(features) != self._n_features:
            msg = (
                f"Вектор признаков содержит {len(features)} значений, "
                f"модель ожидает {self._n_features}"
            )
            raise ValueError(msg)
        for index, value in enumerate(features):
            if not math.isfinite(value):
                name = FEATURE_NAMES[index] if index < len(FEATURE_NAMES) else str(index)
                msg = f"Признак {name} не является конечным числом"
                raise ValueError(msg)


def feature_names_compatible(metadata: dict[str, Any]) -> bool:
    """Проверяет, что metadata описывает канонический порядок признаков.

    Args:
        metadata: содержимое JSON-описания модели.

    Returns:
        ``True``, если поле ``feature_names`` отсутствует или совпадает с
        :data:`FEATURE_NAMES`; несовпадение — модель несовместима.
    """
    names = metadata.get("feature_names")
    if names is None:
        return True
    return list(names) == list(FEATURE_NAMES)
