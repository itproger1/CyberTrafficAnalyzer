"""Тесты ML-настроек: режим детектирования, модель, порог, включение ML.

Правило то же, что и для остальных настроек: некорректное или пустое значение
переменной не роняет запуск — берётся значение по умолчанию (ТЗ §7). Порог
вероятности вне диапазона 1..99 тоже даёт default, а не ограничение.
"""

from cybertraffic_analyzer.infrastructure.config.settings import (
    DEFAULT_DETECTION_MODE,
    DEFAULT_ML_MODEL_PATH,
    DEFAULT_ML_THRESHOLD_PERCENT,
    DETECTION_MODE_HYBRID,
    DETECTION_MODE_ML_ONLY,
    DETECTION_MODE_RULE_BASED,
    Settings,
)


def test_ml_defaults_without_environment():
    settings = Settings.from_env({})

    assert settings.detection_mode == DEFAULT_DETECTION_MODE == DETECTION_MODE_HYBRID
    assert settings.ml_enabled
    assert settings.ml_model_path == DEFAULT_ML_MODEL_PATH
    assert settings.ml_threshold_percent == DEFAULT_ML_THRESHOLD_PERCENT == 70


def test_detection_mode_is_case_insensitive():
    assert Settings.from_env({"CTA_DETECTION_MODE": "ML_ONLY"}).detection_mode == (
        DETECTION_MODE_ML_ONLY
    )
    assert Settings.from_env({"CTA_DETECTION_MODE": "Rule_Based"}).detection_mode == (
        DETECTION_MODE_RULE_BASED
    )
    assert Settings.from_env({"CTA_DETECTION_MODE": "Hybrid"}).detection_mode == (
        DETECTION_MODE_HYBRID
    )


def test_unknown_detection_mode_falls_back_to_hybrid():
    assert Settings.from_env({"CTA_DETECTION_MODE": "bogus"}).detection_mode == (
        DETECTION_MODE_HYBRID
    )


def test_blank_detection_mode_falls_back_to_hybrid():
    assert Settings.from_env({"CTA_DETECTION_MODE": "   "}).detection_mode == (
        DETECTION_MODE_HYBRID
    )


def test_ml_enabled_parses_accepted_words():
    assert Settings.from_env({"CTA_ML_ENABLED": "0"}).ml_enabled is False
    assert Settings.from_env({"CTA_ML_ENABLED": "false"}).ml_enabled is False
    assert Settings.from_env({"CTA_ML_ENABLED": "off"}).ml_enabled is False
    assert Settings.from_env({"CTA_ML_ENABLED": "TRUE"}).ml_enabled is True
    assert Settings.from_env({"CTA_ML_ENABLED": "yes"}).ml_enabled is True
    assert Settings.from_env({"CTA_ML_ENABLED": "on"}).ml_enabled is True


def test_ml_enabled_unknown_value_keeps_default_true():
    assert Settings.from_env({"CTA_ML_ENABLED": "abc"}).ml_enabled is True


def test_model_path_passed_through_and_blank_uses_default():
    assert Settings.from_env({"CTA_ML_MODEL_PATH": "x/y.joblib"}).ml_model_path == ("x/y.joblib")
    assert Settings.from_env({"CTA_ML_MODEL_PATH": "   "}).ml_model_path == (DEFAULT_ML_MODEL_PATH)


def test_threshold_percent_accepts_boundaries_and_inner_values():
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "1"}).ml_threshold_percent == 1
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "85"}).ml_threshold_percent == 85
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "99"}).ml_threshold_percent == 99


def test_threshold_percent_out_of_range_falls_back_to_default():
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "0"}).ml_threshold_percent == 70
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "150"}).ml_threshold_percent == 70
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "-5"}).ml_threshold_percent == 70


def test_threshold_percent_non_numeric_falls_back_to_default():
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": "abc"}).ml_threshold_percent == 70
    assert Settings.from_env({"CTA_ML_THRESHOLD_PERCENT": ""}).ml_threshold_percent == 70
