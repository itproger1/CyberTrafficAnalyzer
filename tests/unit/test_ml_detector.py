"""Тесты адаптера ML-детектора: загрузка, совместимость признаков, инференс."""

from pathlib import Path

import pytest

from cybertraffic_analyzer.domain.security.rules.ml_features import FEATURE_NAMES
from cybertraffic_analyzer.infrastructure.detection.ml_detector import (
    MLAttackDetector,
    feature_names_compatible,
    metadata_path_for,
    save_attack_model,
)

VECTOR = (1.0, 2.0, 3.0, 4.0, 5.0, 120.0, 0.3)


class FakeModel:
    """Picklable stand-in for a sklearn classifier with fixed probabilities."""

    def __init__(self, rows: list[list[float]], classes: tuple[int, ...] = (0, 1)) -> None:
        self.n_features_in_ = 7
        self._rows = rows
        self._classes = classes

    @property
    def classes_(self) -> tuple[int, ...]:
        return self._classes

    def predict_proba(self, samples: list[list[float]]):
        return [list(row) for row in self._rows[: len(samples)]]


class RecordingLogger:
    """Captures structured journal calls made by the detector."""

    def __init__(self) -> None:
        self.infos: list[tuple[str, dict[str, object]]] = []
        self.warnings: list[tuple[str, dict[str, object]]] = []

    def info(self, message: str, **fields: object) -> None:
        self.infos.append((message, fields))

    def warning(self, message: str, **fields: object) -> None:
        self.warnings.append((message, fields))


def base_metadata(**overrides: object) -> dict[str, object]:
    metadata = {
        "model_version": "1.1.0-test",
        "n_features": 7,
        "feature_names": list(FEATURE_NAMES),
    }
    metadata.update(overrides)
    return metadata


def write_model(
    tmp_path: Path,
    rows: list[list[float]],
    metadata: dict[str, object],
    *,
    classes: tuple[int, ...] = (0, 1),
) -> Path:
    model = FakeModel(rows, classes=classes)
    path = tmp_path / "model.joblib"
    save_attack_model(model, metadata, path)
    return path


def load_detector(
    tmp_path: Path,
    rows: list[list[float]],
    metadata: dict[str, object],
    *,
    classes: tuple[int, ...] = (0, 1),
) -> MLAttackDetector:
    path = write_model(tmp_path, rows, metadata, classes=classes)
    detector = MLAttackDetector.try_load(path)
    assert detector is not None
    return detector


def test_metadata_path_is_json_sidecar_next_to_model(tmp_path: Path) -> None:
    assert metadata_path_for(tmp_path / "models" / "rf.joblib") == (tmp_path / "models" / "rf.json")


def test_try_load_missing_model_returns_none_without_logger(tmp_path: Path) -> None:
    assert MLAttackDetector.try_load(tmp_path / "missing.joblib") is None


def test_try_load_missing_model_logs_warning_with_reason(tmp_path: Path) -> None:
    logger = RecordingLogger()
    path = tmp_path / "missing.joblib"

    assert MLAttackDetector.try_load(path, logger) is None
    assert len(logger.warnings) == 1
    message, fields = logger.warnings[0]
    assert "детектирование продолжается правилами" in message
    assert fields["path"] == str(path)
    assert "reason" in fields


def test_try_load_rejects_non_object_metadata(tmp_path: Path) -> None:
    path = tmp_path / "model.joblib"
    save_attack_model(FakeModel([[0.5, 0.5]]), base_metadata(), path)
    metadata_path_for(path).write_text("[1, 2]", encoding="utf-8")
    logger = RecordingLogger()

    assert MLAttackDetector.try_load(path, logger) is None
    assert "TypeError" in logger.warnings[0][1]["reason"]


def test_try_load_rejects_foreign_feature_names(tmp_path: Path) -> None:
    path = write_model(
        tmp_path,
        [[0.5, 0.5]],
        base_metadata(feature_names=["a", "b", "c", "d", "e", "f", "g"]),
    )

    assert MLAttackDetector.try_load(path) is None


def test_try_load_rejects_declared_feature_count_mismatch(tmp_path: Path) -> None:
    path = write_model(tmp_path, [[0.5, 0.5]], base_metadata(n_features=5))

    assert MLAttackDetector.try_load(path) is None


def test_try_load_success_logs_info_and_exposes_metadata(tmp_path: Path) -> None:
    logger = RecordingLogger()
    path = write_model(tmp_path, [[0.2, 0.8]], base_metadata())

    detector = MLAttackDetector.try_load(path, logger)

    assert detector is not None
    assert detector.is_available
    assert detector.model_version == "1.1.0-test"
    assert detector.n_features == 7
    assert detector.metadata["n_features"] == 7
    assert len(logger.infos) == 1
    assert logger.infos[0][1]["version"] == "1.1.0-test"
    assert logger.infos[0][1]["features"] == 7


def test_model_version_defaults_to_unknown_when_missing(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], {"n_features": 7})

    assert detector.model_version == "unknown"


def test_metadata_property_returns_defensive_copy(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())

    snapshot = detector.metadata
    snapshot["model_version"] = "tampered"

    assert detector.model_version == "1.1.0-test"


def test_probability_uses_attack_class_column_for_reordered_classes(tmp_path: Path) -> None:
    detector = load_detector(
        tmp_path,
        [[0.3, 0.7]],
        base_metadata(),
        classes=(1, 0),
    )

    assert detector.probability(VECTOR) == pytest.approx(0.3)


def test_probability_rejects_wrong_vector_length(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())

    with pytest.raises(ValueError, match="Вектор признаков содержит 3 значений, модель ожидает 7"):
        detector.probability((1.0, 2.0, 3.0))


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_probability_rejects_non_finite_values_by_feature_name(tmp_path: Path, bad: float) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())
    features = (1.0, bad, 3.0, 4.0, 5.0, 120.0, 0.3)

    with pytest.raises(ValueError, match="Признак n_syn_only не является конечным числом"):
        detector.probability(features)


def test_predict_batch_returns_argmax_class_labels_in_order(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.9, 0.1], [0.2, 0.8]], base_metadata())

    assert detector.predict_batch((VECTOR, VECTOR)) == (0, 1)


def test_predict_returns_class_of_single_vector(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())

    assert detector.predict(VECTOR) == 1


def test_predict_batch_empty_input_returns_empty_tuple(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())

    assert detector.predict_batch(()) == ()


def test_predict_batch_validates_every_vector_before_inference(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())

    with pytest.raises(ValueError, match="модель ожидает 7"):
        detector.predict_batch((VECTOR, (1.0, 2.0)))


def test_last_inference_us_is_zero_before_and_recorded_after(tmp_path: Path) -> None:
    detector = load_detector(tmp_path, [[0.2, 0.8]], base_metadata())
    assert detector.last_inference_us == 0

    detector.probability(VECTOR)

    assert detector.last_inference_us >= 0


def test_feature_names_compatible_accepts_missing_field() -> None:
    assert feature_names_compatible({})
    assert feature_names_compatible({"feature_names": None})
    assert feature_names_compatible({"feature_names": list(FEATURE_NAMES)})
    assert not feature_names_compatible({"feature_names": ["x"]})
