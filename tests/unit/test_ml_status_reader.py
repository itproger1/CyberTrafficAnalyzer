"""Тесты адаптера статуса ML-модели: чтение sidecar-журнала и деградация.

Журнал метаданных — единственный источник настоящих метрик для панели.
Адаптер обязан не выдумывать числа: отсутствующий, битый или не-словарный
журнал даёт ``metadata_found=False`` и пустые метрики, а мусорные значения
внутри журнала отбрасываются поштучно.
"""

import json
from pathlib import Path

from cybertraffic_analyzer.application.use_cases.query_ml_model_status import (
    QueryMlModelStatusUseCase,
)
from cybertraffic_analyzer.infrastructure.detection.ml_status_reader import (
    MlModelStatusReader,
)


def make_reader(model_path: Path, *, model_loaded: bool = True) -> MlModelStatusReader:
    return MlModelStatusReader(
        model_path,
        detection_mode="hybrid",
        threshold_percent=70,
        model_loaded=model_loaded,
    )


def full_journal(**overrides: object) -> dict[str, object]:
    journal = {
        "algorithm": "RandomForestClassifier",
        "model_version": "1.1.0-experimental",
        "n_features": 7,
        "feature_names": [
            "n_unique_dst",
            "n_syn_only",
            "n_dns_req",
            "n_dns_uniq",
            "n_new_flows",
            "rate_bytes_per_s",
            "r_baseline",
        ],
        "dataset": {"real_sessions": 12, "synthetic_sessions": 14, "n_samples": 75},
        "label_provenance": {
            "note": "Псевдо-разметка PCAP + контролируемая синтетика",
            "counts": {"normal_real": 13, "synthetic:port_scan": 18},
        },
        "metrics": {
            "precision_weighted": 1.0,
            "recall_weighted": 1.0,
            "f1_macro": 1.0,
            "f1_weighted": 1.0,
            "confusion_matrix": [[5, 0], [0, 11]],
            "training_seconds": 0.258,
            "inference_ms_per_sample": 1.7418,
        },
        "feature_importances": {"n_syn_only": 0.3907, "n_new_flows": 0.3252},
        "experimental": True,
    }
    journal.update(overrides)
    return journal


def write_journal(tmp_path: Path, payload: object) -> Path:
    model_path = tmp_path / "rf_attack_model.joblib"
    metadata_path = model_path.with_suffix(".json")
    metadata_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return model_path


def test_missing_journal_keeps_base_fields_and_no_metrics(tmp_path: Path) -> None:
    status = make_reader(tmp_path / "missing.joblib", model_loaded=False).status()

    assert status.loaded is False
    assert status.metadata_found is False
    assert status.detection_mode == "hybrid"
    assert status.threshold_percent == 70
    assert status.algorithm == ""
    assert status.n_features == 0
    assert status.precision is None
    assert status.confusion_matrix == ()
    assert status.feature_importances == ()
    assert status.experimental is False


def test_broken_json_journal_degrades_to_metadata_missing(tmp_path: Path) -> None:
    model_path = tmp_path / "model.joblib"
    model_path.with_suffix(".json").write_text("{", encoding="utf-8")

    status = make_reader(model_path).status()

    assert status.metadata_found is False
    assert status.loaded is True


def test_non_object_journal_degrades_to_metadata_missing(tmp_path: Path) -> None:
    model_path = write_journal(tmp_path, [1, 2])

    status = make_reader(model_path).status()

    assert status.metadata_found is False


def test_full_journal_is_parsed_field_by_field(tmp_path: Path) -> None:
    model_path = write_journal(tmp_path, full_journal())

    status = make_reader(model_path).status()

    assert status.loaded is True
    assert status.metadata_found is True
    assert status.algorithm == "RandomForestClassifier"
    assert status.model_version == "1.1.0-experimental"
    assert status.n_features == 7
    assert status.feature_names[0] == "n_unique_dst"
    assert len(status.feature_names) == 7
    assert status.real_sessions == 12
    assert status.synthetic_sessions == 14
    assert status.n_samples == 75
    assert status.label_provenance_note == "Псевдо-разметка PCAP + контролируемая синтетика"
    assert status.label_counts == (("normal_real", 13), ("synthetic:port_scan", 18))
    assert status.precision == 1.0
    assert status.recall == 1.0
    assert status.f1_macro == 1.0
    assert status.f1_weighted == 1.0
    assert status.confusion_matrix == ((5, 0), (0, 11))
    assert status.feature_importances == (("n_syn_only", 0.3907), ("n_new_flows", 0.3252))
    assert status.training_seconds == 0.258
    assert status.inference_ms_per_sample == 1.7418
    assert status.experimental is True


def test_missing_nested_sections_yield_empty_containers_not_errors(tmp_path: Path) -> None:
    model_path = write_journal(
        tmp_path,
        full_journal(dataset="нет", label_provenance=7, metrics=None, feature_importances=3.5),
    )

    status = make_reader(model_path).status()

    assert status.metadata_found is True
    assert status.real_sessions is None
    assert status.label_counts == ()
    assert status.precision is None
    assert status.confusion_matrix == ()
    assert status.feature_importances == ()


def test_boolean_and_non_numeric_cells_are_dropped(tmp_path: Path) -> None:
    model_path = write_journal(
        tmp_path,
        full_journal(
            n_features=True,
            label_provenance={"note": "н", "counts": {"ok": 3, "bad": True, "floaty": 1.5}},
            metrics={"precision_weighted": True, "confusion_matrix": [[1, 0], "мусор", [2, True]]},
            feature_importances={"a": 1, "b": True, "c": "нет"},
        ),
    )

    status = make_reader(model_path).status()

    assert status.n_features == 0
    assert status.label_counts == (("ok", 3),)
    assert status.precision is None
    assert status.confusion_matrix == ((1, 0),)
    assert status.feature_importances == (("a", 1.0),)


def test_non_string_feature_names_are_skipped(tmp_path: Path) -> None:
    model_path = write_journal(tmp_path, full_journal(feature_names=["a", 5, "b"]))

    status = make_reader(model_path).status()

    assert status.feature_names == ("a", "b")


def test_experimental_defaults_to_false_when_absent(tmp_path: Path) -> None:
    journal = full_journal()
    del journal["experimental"]
    model_path = write_journal(tmp_path, journal)

    assert make_reader(model_path).status().experimental is False


def test_use_case_delegates_to_reader(tmp_path: Path) -> None:
    model_path = write_journal(tmp_path, full_journal())
    reader = make_reader(model_path)

    status = QueryMlModelStatusUseCase(reader).execute()

    assert status == reader.status()
    assert status.model_version == "1.1.0-experimental"
