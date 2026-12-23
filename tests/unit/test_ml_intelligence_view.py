"""Тесты панели «ML-интеллект»: рендер статуса без выдуманных чисел.

Панель обязана честно показывать отсутствие данных — «Не оценено», —
не падать на недоступном сценарии и не запускать событийный цикл
(offscreen-платформа, окно не показывается).
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QLabel

from cybertraffic_analyzer.application.dto.ml_dto import MlModelStatus
from cybertraffic_analyzer.domain.security.rules.ml_features import FEATURE_NAMES
from cybertraffic_analyzer.presentation.views.ml_intelligence_view import MlIntelligenceView


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    return QApplication.instance() or QApplication([])


class StubQuery:
    def __init__(self, status: MlModelStatus | None = None, error: Exception | None = None) -> None:
        self._status = status
        self._error = error

    def execute(self) -> MlModelStatus:
        if self._error is not None:
            raise self._error
        assert self._status is not None
        return self._status


def full_status() -> MlModelStatus:
    return MlModelStatus(
        loaded=True,
        metadata_found=True,
        detection_mode="hybrid",
        threshold_percent=70,
        algorithm="RandomForestClassifier",
        model_version="1.1.0-experimental",
        n_features=7,
        feature_names=FEATURE_NAMES,
        real_sessions=12,
        synthetic_sessions=14,
        n_samples=75,
        label_provenance_note="Псевдо-разметка PCAP + контролируемая синтетика",
        label_counts=(("normal_real", 13), ("synthetic:port_scan", 18)),
        precision=1.0,
        recall=1.0,
        f1_macro=1.0,
        f1_weighted=1.0,
        confusion_matrix=((5, 0), (0, 11)),
        feature_importances=(("n_new_flows", 0.3252), ("n_syn_only", 0.3907)),
        training_seconds=0.258,
        inference_ms_per_sample=1.7418,
        experimental=True,
    )


def texts(view: MlIntelligenceView) -> list[str]:
    return [label.text() for label in view.findChildren(QLabel)]


def render(status: MlModelStatus | None, qapp: QApplication) -> list[str]:
    view = MlIntelligenceView(StubQuery(status=status))
    view.refresh()
    return texts(view)


def test_without_query_shows_source_message_and_unassessed_values(qapp: QApplication) -> None:
    view = MlIntelligenceView(None)
    view.refresh()
    values = texts(view)

    assert "Статус модели недоступен: сценарий не подключён" in values
    assert values.count("Не оценено") == 15


def test_query_failure_shows_reason_and_unassessed_values(qapp: QApplication) -> None:
    view = MlIntelligenceView(StubQuery(error=RuntimeError("boom")))
    view.refresh()
    values = texts(view)

    assert any(t.startswith("Статус модели недоступен:") and "boom" in t for t in values)
    assert values.count("Не оценено") == 15


def test_full_status_renders_real_metrics(qapp: QApplication) -> None:
    values = render(full_status(), qapp)
    joined = "\n".join(values)

    assert "Загружена" in values
    assert "hybrid, порог 70%" in joined
    assert "RandomForestClassifier" in joined
    assert "1.1.0-experimental" in joined
    assert "12 реальных сессий + 14 синтетических, 75 образцов" in joined
    assert "1.0000" in joined
    assert "[5, 0] / [0, 11]" in joined
    assert "n_syn_only 0.391" in joined
    assert "n_new_flows 0.325" in joined
    assert "0.258 с" in joined
    assert "1.742 мс/образец" in joined
    assert "Экспериментальная" in joined


def test_feature_line_lists_names_after_count(qapp: QApplication) -> None:
    joined = "\n".join(render(full_status(), qapp))

    assert "7: " in joined
    assert "n_unique_dst, n_syn_only" in joined


def test_provenance_line_appends_label_distribution(qapp: QApplication) -> None:
    joined = "\n".join(render(full_status(), qapp))

    assert "Псевдо-разметка PCAP + контролируемая синтетика" in joined
    assert "normal_real: 13" in joined
    assert "synthetic:port_scan: 18" in joined


def test_missing_journal_marks_qualification_unknown(qapp: QApplication) -> None:
    status = MlModelStatus(
        loaded=True,
        metadata_found=False,
        detection_mode="rule_based",
        threshold_percent=70,
    )
    values = render(status, qapp)

    assert "Неизвестно: журнал метаданных отсутствует" in values
    assert "Не оценено" in values


def test_unloaded_model_shows_rules_fallback_message(qapp: QApplication) -> None:
    status = MlModelStatus(
        loaded=False,
        metadata_found=True,
        detection_mode="hybrid",
        threshold_percent=70,
    )
    values = render(status, qapp)

    assert "Не загружена — детектирование идёт правилами" in values


def test_non_experimental_model_is_labelled_plainly(qapp: QApplication) -> None:
    status = MlModelStatus(
        loaded=True,
        metadata_found=True,
        detection_mode="ml_only",
        threshold_percent=85,
        experimental=False,
    )
    values = render(status, qapp)

    assert "Не экспериментальная" in values
    assert "ml_only, порог 85%" in "\n".join(values)
