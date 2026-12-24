"""Интеграционные тесты ML-сборки: composition root, режимы и отказ модели.

Проверяются сценарии спецификации на настоящем контейнере: гибрид с настоящей
Random Forest-моделью (шестое правило ML_RF и настоящие метрики статуса),
отключённый ML, деградация ``ml_only`` без файла на правила и шестая вкладка
«Лаборатории алгоритмов». Живой захват и GUI-цикл не запускаются.
"""

import logging
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
from cybertraffic_analyzer.domain.security.entities.detection import RuleConfig
from cybertraffic_analyzer.infrastructure.detection.ml_rule import ML_RF_RULE_ID
from cybertraffic_analyzer.presentation.shell.algorithm_laboratory_section import (
    AlgorithmLaboratorySection,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_MODEL = REPO_ROOT / "data" / "models" / "rf_attack_model.joblib"


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Один offscreen QApplication на тесты composition root."""
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def restore_logging() -> None:
    """Не давать обработчикам журнала из контейнера перетекать между тестами."""
    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    yield
    for handler in list(root.handlers):
        if handler not in handlers:
            root.removeHandler(handler)
            handler.close()
    root.handlers[:] = handlers
    root.setLevel(level)


def _build(tmp_path: Path, **ml_env: str) -> AppContainer:
    """Собирает контейнер с изолированными путями и ML-переменными сверх базы."""
    env = {
        "CTA_DATA_DIR": str(tmp_path / "data"),
        "CTA_EXPORT_DIR": str(tmp_path / "exports"),
        "CTA_LOG_FILE": str(tmp_path / "app.log"),
        "CTA_READ_TIMEOUT_MS": "10",
        "CTA_ML_ENABLED": "0",
    }
    env.update(ml_env)
    return build_container(env)


def test_hybrid_with_real_model_adds_ml_rule_and_reports_status(tmp_path: Path) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
    )
    try:
        rules = container.query_detection_rules.execute()
        assert len(rules) == 6
        assert ML_RF_RULE_ID in {rule.rule_id for rule in rules}

        status = container.query_ml_model_status.execute()
        assert status.loaded is True
        assert status.metadata_found is True
        assert status.model_version == "1.1.0-experimental"
        assert status.detection_mode == "hybrid"
        assert status.n_features == 7
        assert status.experimental is True
    finally:
        assert container.shutdown().successful


def test_hybrid_threshold_setting_reaches_rule_and_status(tmp_path: Path) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
        CTA_ML_THRESHOLD_PERCENT="85",
    )
    try:
        rules = {rule.rule_id: rule for rule in container.query_detection_rules.execute()}
        assert rules[ML_RF_RULE_ID].config.params["threshold_percent"] == 85

        status = container.query_ml_model_status.execute()
        assert status.threshold_percent == 85
    finally:
        assert container.shutdown().successful


def test_ml_disabled_keeps_five_rules_and_unloaded_status(tmp_path: Path) -> None:
    container = _build(tmp_path)
    try:
        rules = container.query_detection_rules.execute()
        assert len(rules) == 5
        assert ML_RF_RULE_ID not in {rule.rule_id for rule in rules}

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "hybrid"
    finally:
        assert container.shutdown().successful


def test_ml_only_without_model_downgrades_to_rule_based(tmp_path: Path) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="ml_only",
        CTA_ML_MODEL_PATH=str(tmp_path / "missing.joblib"),
    )
    try:
        assert len(container.query_detection_rules.execute()) == 5

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "rule_based"
    finally:
        assert container.shutdown().successful


def test_hybrid_without_model_keeps_hybrid_and_five_rules(tmp_path: Path) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(tmp_path / "missing.joblib"),
    )
    try:
        assert len(container.query_detection_rules.execute()) == 5

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "hybrid"
    finally:
        assert container.shutdown().successful


def test_ml_only_with_real_model_reports_ml_only_mode(tmp_path: Path) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="ml_only",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
    )
    try:
        rules = container.query_detection_rules.execute()
        assert len(rules) == 6
        assert ML_RF_RULE_ID in {rule.rule_id for rule in rules}

        status = container.query_ml_model_status.execute()
        assert status.loaded is True
        assert status.detection_mode == "ml_only"
    finally:
        assert container.shutdown().successful


def test_laboratory_page_exposes_ml_tab_after_ml_composition(
    tmp_path: Path, qapp: QApplication
) -> None:
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
    )
    try:
        page = container.shell_registry.create_page("08")
        assert isinstance(page, AlgorithmLaboratorySection)
        assert len(page.views) == 6
    finally:
        assert container.shutdown().successful


def _stored_rule_ids(container: AppContainer) -> set[str]:
    """Читает идентификаторы правил напрямую из DETECTION_RULE."""
    connection = container.database.open_read_only()
    try:
        rows = connection.execute('SELECT "rule_id" FROM "DETECTION_RULE"').fetchall()
    finally:
        connection.close()
    return {str(row[0]) for row in rows}


def test_build_container_seeds_detection_rule_rows(tmp_path: Path) -> None:
    """Сборка контейнера заполняет DETECTION_RULE — иначе внешние ключи событий падают."""
    container = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
    )
    try:
        stored = _stored_rule_ids(container)
        assert len(stored) == 6
        assert ML_RF_RULE_ID in stored
    finally:
        assert container.shutdown().successful


def test_repeat_build_keeps_user_rule_edits(tmp_path: Path) -> None:
    """Повторная сборка не перезаписывает изменённую конфигурацию правила."""
    container = _build(tmp_path)
    try:
        custom = RuleConfig(
            rule_id="port_scan",
            enabled=False,
            window_ms=123,
            threshold=456,
            cooldown_ms=789,
            params={"custom": "preserved"},
        )
        with container.persistence_factory.writer_repositories() as scope:
            scope.rules.save(custom)
            scope.commit()
    finally:
        assert container.shutdown().successful

    rebuilt = _build(tmp_path)
    try:
        port_scan = {rule.rule_id: rule for rule in rebuilt.query_detection_rules.execute()}[
            "port_scan"
        ]
        assert port_scan.config == custom
    finally:
        assert rebuilt.shutdown().successful


def test_mode_switch_with_stale_ml_rule_row_keeps_rules_page_working(
    tmp_path: Path,
) -> None:
    """После hybrid→отключение ML страница правил не падает на неизвестной строке ML_RF."""
    hybrid = _build(
        tmp_path,
        CTA_ML_ENABLED="1",
        CTA_DETECTION_MODE="hybrid",
        CTA_ML_MODEL_PATH=str(REAL_MODEL),
    )
    try:
        assert ML_RF_RULE_ID in _stored_rule_ids(hybrid)
    finally:
        assert hybrid.shutdown().successful

    later = _build(tmp_path, CTA_ML_ENABLED="0")
    try:
        rules = later.query_detection_rules.execute()
        assert len(rules) == 5
        assert ML_RF_RULE_ID not in {rule.rule_id for rule in rules}
        # Строка остаётся в базе (история событий), но реестру её не показывают.
        assert ML_RF_RULE_ID in _stored_rule_ids(later)
    finally:
        assert later.shutdown().successful
