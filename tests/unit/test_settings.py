"""Тесты настроек приложения (инфраструктура, ТЗ §3.4, план M10 §5.2).

Пустое или некорректное значение переменной не должно ронять запуск (ТЗ §7):
берётся значение по умолчанию. Границы параметров конвейера задаёт
``PipelineConfig`` (план §13.3) — значения вне границ тоже дают default.
"""

import dataclasses
from pathlib import Path

import pytest

import cybertraffic_analyzer.infrastructure.config.settings as settings_module
from cybertraffic_analyzer.application.dto.network_dto import PipelineConfig
from cybertraffic_analyzer.infrastructure.config.settings import Settings

DEFAULTS = {
    "app_name": "CyberTraffic Analyzer",
    "window_title": "CyberTraffic Analyzer — Network Intelligence & Security Platform",
    "window_width": 1440,
    "window_height": 900,
    "log_level": "INFO",
    "log_file": None,
    "export_dir": Path("exports"),
    "default_export_format": "csv",
    "queue_maxsize": 50_000,
    "event_queue_maxsize": 10_000,
    "read_batch_frames": 256,
    "read_timeout_ms": 100,
    "sweep_interval_ms": 1_000,
    "commit_interval_ms": 250,
    "commit_batch_rows": 500,
    "retention_days": 90,
    "retention_sessions": 200,
    "db_max_mb": 500,
    "busy_timeout_ms": 5_000,
    "shutdown_timeout_ms": 5_000,
    "data_dir": "data",
}

#: Параметры конвейера с обеими границами: переменная, поле, мин, макс (план §13.3).
BOUNDED_FIELDS = [
    ("CTA_QUEUE_MAXSIZE", "queue_maxsize", 1000, 200_000),
    ("CTA_EVENT_QUEUE_MAXSIZE", "event_queue_maxsize", 100, 100_000),
    ("CTA_READ_BATCH_FRAMES", "read_batch_frames", 16, 4096),
    ("CTA_READ_TIMEOUT_MS", "read_timeout_ms", 10, 250),
    ("CTA_COMMIT_INTERVAL_MS", "commit_interval_ms", 50, 5000),
    ("CTA_COMMIT_BATCH_ROWS", "commit_batch_rows", 50, 5000),
]

#: Параметры с нижней границей (строгие): переменная, поле, минимальное допустимое.
LOWER_BOUND_FIELDS = [
    ("CTA_SWEEP_INTERVAL_MS", "sweep_interval_ms", 1),
    ("CTA_DB_MAX_MB", "db_max_mb", 1),
    ("CTA_SHUTDOWN_TIMEOUT_MS", "shutdown_timeout_ms", 1),
]

#: Неотрицательные параметры (0 допустим и отключает механизм): переменная, поле.
NON_NEGATIVE_FIELDS = [
    ("CTA_RETENTION_DAYS", "retention_days"),
    ("CTA_RETENTION_SESSIONS", "retention_sessions"),
    ("CTA_BUSY_TIMEOUT_MS", "busy_timeout_ms"),
]

#: Все числовые параметры конвейера: переменная → поле.
PIPELINE_INT_VARS = {
    name: field for name, field, *_ in (*BOUNDED_FIELDS, *LOWER_BOUND_FIELDS, *NON_NEGATIVE_FIELDS)
}


def settings_from(**overrides):
    return Settings.from_env(overrides)


def test_from_env_without_environment_uses_defaults():
    settings = Settings.from_env({})

    for field, expected in DEFAULTS.items():
        assert getattr(settings, field) == expected, field


def test_from_env_reads_every_variable():
    settings = Settings.from_env(
        {
            "CTA_APP_NAME": "Анализатор",
            "CTA_WINDOW_TITLE": "Главное окно",
            "CTA_WINDOW_WIDTH": "1024",
            "CTA_WINDOW_HEIGHT": "768",
            "CTA_LOG_LEVEL": "debug",
            "CTA_LOG_FILE": "logs/app.log",
            "CTA_EXPORT_DIR": "out/reports",
            "CTA_EXPORT_FORMAT": "json",
        }
    )

    assert settings.app_name == "Анализатор"
    assert settings.window_title == "Главное окно"
    assert settings.window_width == 1024
    assert settings.window_height == 768
    assert settings.log_level == "DEBUG"
    assert settings.log_file == Path("logs/app.log")
    assert settings.export_dir == Path("out/reports")
    assert settings.default_export_format == "json"


@pytest.mark.parametrize("raw", ["abc", "0", "-5", "10.5", "1 0"])
def test_from_env_falls_back_to_default_for_invalid_width(raw):
    assert Settings.from_env({"CTA_WINDOW_WIDTH": raw}).window_width == DEFAULTS["window_width"]


@pytest.mark.parametrize("raw", ["abc", "0", "-5", "10.5", "1 0"])
def test_from_env_falls_back_to_default_for_invalid_height(raw):
    assert Settings.from_env({"CTA_WINDOW_HEIGHT": raw}).window_height == DEFAULTS["window_height"]


@pytest.mark.parametrize("raw", ["", "   "])
def test_from_env_treats_blank_values_as_unset(raw):
    settings = Settings.from_env({"CTA_APP_NAME": raw, "CTA_EXPORT_DIR": raw})

    assert settings.app_name == DEFAULTS["app_name"]
    assert settings.export_dir == DEFAULTS["export_dir"]


def test_from_env_without_log_file_keeps_none():
    assert Settings.from_env({}).log_file is None


def test_from_env_blank_log_file_means_no_file_logging():
    assert Settings.from_env({"CTA_LOG_FILE": "  "}).log_file is None


@pytest.mark.parametrize(
    ("raw", "expected"), [("info", "INFO"), ("Warning", "WARNING"), ("ERROR", "ERROR")]
)
def test_from_env_normalizes_log_level(raw, expected):
    assert Settings.from_env({"CTA_LOG_LEVEL": raw}).log_level == expected


def test_from_env_replaces_unknown_log_level_with_default():
    assert Settings.from_env({"CTA_LOG_LEVEL": "verbose"}).log_level == "INFO"


@pytest.mark.parametrize("raw", ["xml", "CSV", ""])
def test_from_env_replaces_unknown_export_format_with_default(raw):
    assert Settings.from_env({"CTA_EXPORT_FORMAT": raw}).default_export_format == "csv"


def test_from_env_accepts_json_export_format_case_insensitively():
    assert Settings.from_env({"CTA_EXPORT_FORMAT": "JSON"}).default_export_format == "json"


def test_from_env_uses_process_environment_when_env_is_omitted(monkeypatch):
    monkeypatch.setenv("CTA_APP_NAME", "Из окружения процесса")
    monkeypatch.setenv("CTA_WINDOW_WIDTH", "900")

    settings = Settings.from_env()

    assert settings.app_name == "Из окружения процесса"
    assert settings.window_width == 900


def test_settings_are_frozen_with_slots():
    settings = Settings.from_env({})

    with pytest.raises(dataclasses.FrozenInstanceError):
        settings.log_level = "DEBUG"

    assert not hasattr(settings, "__dict__")


def test_export_dir_is_absolute_when_environment_gives_absolute_path():
    absolute = Path("D:/tmp/exports")

    settings = Settings.from_env({"CTA_EXPORT_DIR": str(absolute)})

    assert settings.export_dir == absolute
    assert settings.export_dir.is_absolute()


def test_frozen_windows_defaults_use_local_appdata(monkeypatch, tmp_path):
    local_appdata = tmp_path / "LocalAppData"
    monkeypatch.setenv("LOCALAPPDATA", str(local_appdata))
    monkeypatch.setattr(settings_module.sys, "frozen", True, raising=False)

    settings = Settings.from_env({})

    root = local_appdata / "CyberTraffic Analyzer"
    assert settings.data_dir == str(root / "data")
    assert settings.export_dir == root / "exports"
    assert settings.log_file == root / "logs" / "cybertraffic-analyzer.log"


# --- Параметры конвейера (план M10 §5.2, §13.3) -------------------------------


def test_from_env_reads_every_pipeline_variable():
    settings = Settings.from_env(
        {
            "CTA_QUEUE_MAXSIZE": "80000",
            "CTA_EVENT_QUEUE_MAXSIZE": "20000",
            "CTA_READ_BATCH_FRAMES": "512",
            "CTA_READ_TIMEOUT_MS": "50",
            "CTA_SWEEP_INTERVAL_MS": "2000",
            "CTA_COMMIT_INTERVAL_MS": "300",
            "CTA_COMMIT_BATCH_ROWS": "1000",
            "CTA_RETENTION_DAYS": "30",
            "CTA_RETENTION_SESSIONS": "50",
            "CTA_DB_MAX_MB": "1024",
            "CTA_BUSY_TIMEOUT_MS": "3000",
            "CTA_SHUTDOWN_TIMEOUT_MS": "7000",
            "CTA_DATA_DIR": "storage",
        }
    )

    assert settings.queue_maxsize == 80_000
    assert settings.event_queue_maxsize == 20_000
    assert settings.read_batch_frames == 512
    assert settings.read_timeout_ms == 50
    assert settings.sweep_interval_ms == 2_000
    assert settings.commit_interval_ms == 300
    assert settings.commit_batch_rows == 1_000
    assert settings.retention_days == 30
    assert settings.retention_sessions == 50
    assert settings.db_max_mb == 1_024
    assert settings.busy_timeout_ms == 3_000
    assert settings.shutdown_timeout_ms == 7_000
    assert settings.data_dir == "storage"


@pytest.mark.parametrize(("env_name", "field", "low", "high"), BOUNDED_FIELDS)
def test_pipeline_field_accepts_both_bounds(env_name, field, low, high):
    assert getattr(Settings.from_env({env_name: str(low)}), field) == low
    assert getattr(Settings.from_env({env_name: str(high)}), field) == high


@pytest.mark.parametrize(("env_name", "field", "low", "high"), BOUNDED_FIELDS)
def test_pipeline_field_out_of_bounds_falls_back_to_default(env_name, field, low, high):
    below = Settings.from_env({env_name: str(low - 1)})
    above = Settings.from_env({env_name: str(high + 1)})

    assert getattr(below, field) == DEFAULTS[field]
    assert getattr(above, field) == DEFAULTS[field]


@pytest.mark.parametrize(("env_name", "field", "low"), LOWER_BOUND_FIELDS)
def test_pipeline_field_accepts_lower_bound(env_name, field, low):
    assert getattr(Settings.from_env({env_name: str(low)}), field) == low


@pytest.mark.parametrize(("env_name", "field", "low"), LOWER_BOUND_FIELDS)
def test_pipeline_strictly_positive_rejects_zero(env_name, field, low):
    assert getattr(Settings.from_env({env_name: str(low - 1)}), field) == DEFAULTS[field]


@pytest.mark.parametrize(("env_name", "field"), NON_NEGATIVE_FIELDS)
def test_pipeline_non_negative_field_accepts_zero(env_name, field):
    assert getattr(Settings.from_env({env_name: "0"}), field) == 0


@pytest.mark.parametrize(("env_name", "field"), NON_NEGATIVE_FIELDS)
def test_pipeline_non_negative_field_rejects_negative(env_name, field):
    assert getattr(Settings.from_env({env_name: "-1"}), field) == DEFAULTS[field]


@pytest.mark.parametrize("env_name", sorted(PIPELINE_INT_VARS))
@pytest.mark.parametrize("raw", ["abc", "10.5", "1 0", "0x10", ""])
def test_pipeline_field_invalid_text_falls_back_to_default(env_name, raw):
    field = PIPELINE_INT_VARS[env_name]

    assert getattr(Settings.from_env({env_name: raw}), field) == DEFAULTS[field]


@pytest.mark.parametrize("env_name", sorted(PIPELINE_INT_VARS))
def test_pipeline_field_blank_means_unset(env_name):
    field = PIPELINE_INT_VARS[env_name]

    assert getattr(Settings.from_env({env_name: "   "}), field) == DEFAULTS[field]


def test_blank_data_dir_falls_back_to_default():
    assert Settings.from_env({"CTA_DATA_DIR": "   "}).data_dir == "data"


def test_pipeline_values_are_trimmed():
    assert Settings.from_env({"CTA_QUEUE_MAXSIZE": " 12000 "}).queue_maxsize == 12_000


# --- Преобразование в PipelineConfig и отсутствие дублирования ----------------


def test_pipeline_config_maps_every_field():
    settings = Settings.from_env(
        {
            "CTA_QUEUE_MAXSIZE": "80000",
            "CTA_EVENT_QUEUE_MAXSIZE": "20000",
            "CTA_READ_BATCH_FRAMES": "512",
            "CTA_READ_TIMEOUT_MS": "50",
            "CTA_SWEEP_INTERVAL_MS": "2000",
            "CTA_COMMIT_INTERVAL_MS": "300",
            "CTA_COMMIT_BATCH_ROWS": "1000",
            "CTA_RETENTION_DAYS": "0",
            "CTA_RETENTION_SESSIONS": "50",
            "CTA_DB_MAX_MB": "1024",
            "CTA_BUSY_TIMEOUT_MS": "0",
            "CTA_SHUTDOWN_TIMEOUT_MS": "7000",
            "CTA_DATA_DIR": "storage",
        }
    )

    config = settings.pipeline_config()

    assert isinstance(config, PipelineConfig)
    assert dataclasses.asdict(config) == {
        "queue_maxsize": 80_000,
        "event_queue_maxsize": 20_000,
        "read_batch_frames": 512,
        "read_timeout_ms": 50,
        "sweep_interval_ms": 2_000,
        "commit_interval_ms": 300,
        "commit_batch_rows": 1_000,
        "retention_days": 0,
        "retention_sessions": 50,
        "db_max_mb": 1_024,
        "busy_timeout_ms": 0,
        "shutdown_timeout_ms": 7_000,
        "data_dir": "storage",
    }


def test_pipeline_config_defaults_match_settings_defaults():
    config = Settings.from_env({}).pipeline_config()

    for field, value in dataclasses.asdict(config).items():
        assert value == DEFAULTS[field], field


def test_settings_defaults_do_not_conflict_with_pipeline_config_defaults():
    config_defaults = {f.name: f.default for f in dataclasses.fields(PipelineConfig)}
    settings_defaults = {f.name: f.default for f in dataclasses.fields(Settings)}

    for field, default in config_defaults.items():
        assert settings_defaults[field] == default, field


def test_pipeline_config_from_invalid_fallback_is_valid():
    settings = Settings.from_env(
        {
            "CTA_QUEUE_MAXSIZE": "999999999",
            "CTA_READ_TIMEOUT_MS": "-1",
            "CTA_RETENTION_DAYS": "abc",
        }
    )

    config = settings.pipeline_config()

    assert config.queue_maxsize == DEFAULTS["queue_maxsize"]
    assert config.read_timeout_ms == DEFAULTS["read_timeout_ms"]
    assert config.retention_days == DEFAULTS["retention_days"]


# --- Обратная совместимость ----------------------------------------------------


def test_settings_constructor_without_pipeline_arguments_keeps_defaults():
    settings = Settings(
        app_name="Тест",
        window_title="Окно",
        window_width=800,
        window_height=600,
        log_level="INFO",
        log_file=None,
        export_dir=Path("exports"),
        default_export_format="csv",
    )

    for field, expected in DEFAULTS.items():
        if field in {"app_name", "window_title", "window_width", "window_height"}:
            continue
        assert getattr(settings, field) == expected, field


def test_existing_variables_unaffected_by_pipeline_section():
    settings = Settings.from_env(
        {"CTA_APP_NAME": "Анализатор", "CTA_QUEUE_MAXSIZE": "999", "CTA_DATA_DIR": " "}
    )

    assert settings.app_name == "Анализатор"
    assert settings.queue_maxsize == DEFAULTS["queue_maxsize"]
    assert settings.data_dir == "data"
