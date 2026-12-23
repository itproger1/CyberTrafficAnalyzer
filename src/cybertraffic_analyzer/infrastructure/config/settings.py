"""Настройки приложения из переменных окружения (ТЗ §3.4, план §5.2).

Парсер .env не подключён намеренно: приложение работает офлайн, значения читаются
из окружения процесса, а `.env.example` служит только документацией (контракт §2.3 п. 10).

Некорректное или пустое значение не прерывает запуск — берётся значение по умолчанию
(ТЗ §7: не допускать аварийного завершения приложения). Границы числовых параметров
конвейера не дублируются: единственная их реализация — валидация
:class:`~cybertraffic_analyzer.application.dto.network_dto.PipelineConfig`, и
значения вне границ откатываются к дефолту через сам DTO (план §13.3).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cybertraffic_analyzer.application.dto.analysis_dto import ExportFormat
from cybertraffic_analyzer.application.dto.network_dto import PipelineConfig

DEFAULT_APP_NAME = "CyberTraffic Analyzer"
DEFAULT_WINDOW_TITLE = "CyberTraffic Analyzer — Network Intelligence & Security Platform"
DEFAULT_WINDOW_WIDTH = 1440
DEFAULT_WINDOW_HEIGHT = 900
DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_EXPORT_DIR = "exports"
DEFAULT_EXPORT_FORMAT = "csv"

#: Дефолты параметров конвейера (план §5.2); совпадают с дефолтами ``PipelineConfig``.
DEFAULT_QUEUE_MAXSIZE = 50_000
DEFAULT_EVENT_QUEUE_MAXSIZE = 10_000
DEFAULT_READ_BATCH_FRAMES = 256
DEFAULT_READ_TIMEOUT_MS = 100
DEFAULT_SWEEP_INTERVAL_MS = 1_000
DEFAULT_COMMIT_INTERVAL_MS = 250
DEFAULT_COMMIT_BATCH_ROWS = 500
DEFAULT_RETENTION_DAYS = 90
DEFAULT_RETENTION_SESSIONS = 200
DEFAULT_DB_MAX_MB = 500
DEFAULT_BUSY_TIMEOUT_MS = 5_000
DEFAULT_SHUTDOWN_TIMEOUT_MS = 5_000
DEFAULT_DATA_DIR = "data"
DEFAULT_USER_DATA_SUBDIR = "CyberTraffic Analyzer"

#: Режимы детектирования (план ML §6): правила, только ML, гибрид.
DETECTION_MODE_RULE_BASED = "rule_based"
DETECTION_MODE_ML_ONLY = "ml_only"
DETECTION_MODE_HYBRID = "hybrid"
DEFAULT_DETECTION_MODE = DETECTION_MODE_HYBRID
_KNOWN_DETECTION_MODES = frozenset(
    {DETECTION_MODE_RULE_BASED, DETECTION_MODE_ML_ONLY, DETECTION_MODE_HYBRID}
)

DEFAULT_ML_MODEL_PATH = "data/models/rf_attack_model.joblib"
DEFAULT_ML_THRESHOLD_PERCENT = 70
"""Порог вероятности атаки ML-модели в процентах (1–99)."""

#: Уровни журнала, которые принимает :func:`logging.Logger.setLevel`.
_KNOWN_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})

#: Значения по умолчанию для переменных окружения (контракт §6.1, план §5.2).
_ENV_APP_NAME = "CTA_APP_NAME"
_ENV_WINDOW_TITLE = "CTA_WINDOW_TITLE"
_ENV_WINDOW_WIDTH = "CTA_WINDOW_WIDTH"
_ENV_WINDOW_HEIGHT = "CTA_WINDOW_HEIGHT"
_ENV_LOG_LEVEL = "CTA_LOG_LEVEL"
_ENV_LOG_FILE = "CTA_LOG_FILE"
_ENV_EXPORT_DIR = "CTA_EXPORT_DIR"
_ENV_EXPORT_FORMAT = "CTA_EXPORT_FORMAT"
_ENV_QUEUE_MAXSIZE = "CTA_QUEUE_MAXSIZE"
_ENV_EVENT_QUEUE_MAXSIZE = "CTA_EVENT_QUEUE_MAXSIZE"
_ENV_READ_BATCH_FRAMES = "CTA_READ_BATCH_FRAMES"
_ENV_READ_TIMEOUT_MS = "CTA_READ_TIMEOUT_MS"
_ENV_SWEEP_INTERVAL_MS = "CTA_SWEEP_INTERVAL_MS"
_ENV_COMMIT_INTERVAL_MS = "CTA_COMMIT_INTERVAL_MS"
_ENV_COMMIT_BATCH_ROWS = "CTA_COMMIT_BATCH_ROWS"
_ENV_RETENTION_DAYS = "CTA_RETENTION_DAYS"
_ENV_RETENTION_SESSIONS = "CTA_RETENTION_SESSIONS"
_ENV_DB_MAX_MB = "CTA_DB_MAX_MB"
_ENV_BUSY_TIMEOUT_MS = "CTA_BUSY_TIMEOUT_MS"
_ENV_SHUTDOWN_TIMEOUT_MS = "CTA_SHUTDOWN_TIMEOUT_MS"
_ENV_DATA_DIR = "CTA_DATA_DIR"
_ENV_DETECTION_MODE = "CTA_DETECTION_MODE"
_ENV_ML_MODEL_PATH = "CTA_ML_MODEL_PATH"
_ENV_ML_THRESHOLD_PERCENT = "CTA_ML_THRESHOLD_PERCENT"
_ENV_ML_ENABLED = "CTA_ML_ENABLED"

#: Пробники границ: каждый вызывает валидацию ``PipelineConfig`` по одному полю,
#: оставляя остальные дефолтными (валидными). Границы живут только в DTO (план §13.3).
_PIPELINE_INT_PROBES: Final[dict[str, Callable[[int], PipelineConfig]]] = {
    "queue_maxsize": lambda value: PipelineConfig(queue_maxsize=value),
    "event_queue_maxsize": lambda value: PipelineConfig(event_queue_maxsize=value),
    "read_batch_frames": lambda value: PipelineConfig(read_batch_frames=value),
    "read_timeout_ms": lambda value: PipelineConfig(read_timeout_ms=value),
    "sweep_interval_ms": lambda value: PipelineConfig(sweep_interval_ms=value),
    "commit_interval_ms": lambda value: PipelineConfig(commit_interval_ms=value),
    "commit_batch_rows": lambda value: PipelineConfig(commit_batch_rows=value),
    "retention_days": lambda value: PipelineConfig(retention_days=value),
    "retention_sessions": lambda value: PipelineConfig(retention_sessions=value),
    "db_max_mb": lambda value: PipelineConfig(db_max_mb=value),
    "busy_timeout_ms": lambda value: PipelineConfig(busy_timeout_ms=value),
    "shutdown_timeout_ms": lambda value: PipelineConfig(shutdown_timeout_ms=value),
}


def _text(env: Mapping[str, str], name: str, default: str) -> str:
    """Возвращает непустое значение переменной или значение по умолчанию.

    Args:
        env: источник переменных окружения.
        name: имя переменной.
        default: значение по умолчанию.

    Returns:
        Значение без обрамляющих пробелов; при пустом значении — default.
    """
    return env.get(name, "").strip() or default


def _positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    """Возвращает положительное число из переменной или значение по умолчанию.

    Args:
        env: источник переменных окружения.
        name: имя переменной.
        default: значение по умолчанию.

    Returns:
        Целое положительное значение; при пустом, нечисловом или неположительном — default.
    """
    raw = env.get(name, "").strip()
    if not raw:
        return default

    try:
        value = int(raw)
    except ValueError:
        return default

    return value if value > 0 else default


def _pipeline_int(env: Mapping[str, str], name: str, field: str, default: int) -> int:
    """Возвращает допустимый параметр конвейера или значение по умолчанию.

    Толерантный разбор (план §13.3): пустое или нечисловое значение и значение вне
    границ дают default без исключения. Границы не дублируются — проверяются
    валидацией ``PipelineConfig`` по одному полю через ``_PIPELINE_INT_PROBES``.

    Args:
        env: источник переменных окружения.
        name: имя переменной.
        field: имя поля ``PipelineConfig`` для проверки границ.
        default: значение по умолчанию.

    Returns:
        Целое значение внутри границ DTO; иначе — default.

    Raises:
        KeyError: ``field`` отсутствует в ``_PIPELINE_INT_PROBES`` — внутренняя
            ошибка сборки настроек, а не данные пользователя.
    """
    raw = env.get(name, "").strip()
    if not raw:
        return default

    try:
        value = int(raw)
    except ValueError:
        return default

    try:
        _PIPELINE_INT_PROBES[field](value)
    except ValueError:
        return default

    return value


def _log_level(env: Mapping[str, str]) -> str:
    """Возвращает допустимый уровень журнала в верхнем регистре.

    Args:
        env: источник переменных окружения.

    Returns:
        Имя уровня журнала; неизвестное значение заменяется значением по умолчанию.
    """
    candidate = _text(env, _ENV_LOG_LEVEL, DEFAULT_LOG_LEVEL).upper()
    return candidate if candidate in _KNOWN_LOG_LEVELS else DEFAULT_LOG_LEVEL


def _export_format(env: Mapping[str, str]) -> str:
    """Возвращает допустимый формат экспорта в нижнем регистре.

    Args:
        env: источник переменных окружения.

    Returns:
        Значение `ExportFormat`; значение вне списка заменяется значением по умолчанию.
    """
    candidate = _text(env, _ENV_EXPORT_FORMAT, DEFAULT_EXPORT_FORMAT).lower()
    supported = {fmt.value for fmt in ExportFormat}
    return candidate if candidate in supported else DEFAULT_EXPORT_FORMAT


def _detection_mode(env: Mapping[str, str]) -> str:
    """Возвращает допустимый режим детектирования в нижнем регистре.

    Args:
        env: источник переменных окружения.

    Returns:
        ``rule_based``/``ml_only``/``hybrid``; неизвестное значение заменяется
        значением по умолчанию.
    """
    candidate = _text(env, _ENV_DETECTION_MODE, DEFAULT_DETECTION_MODE).lower()
    return candidate if candidate in _KNOWN_DETECTION_MODES else DEFAULT_DETECTION_MODE


def _percent(env: Mapping[str, str], name: str, default: int) -> int:
    """Возвращает процентный порог 1–99 или значение по умолчанию.

    Args:
        env: источник переменных окружения.
        name: имя переменной.
        default: значение по умолчанию.

    Returns:
        Целое 1–99; при пустом, нечисловом или вне диапазона — default.
    """
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if 1 <= value <= 99 else default


_TRUE_TEXTS = frozenset({"1", "true", "yes", "on"})
_FALSE_TEXTS = frozenset({"0", "false", "no", "off"})


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    """Возвращает логическое значение переменной или значение по умолчанию.

    Args:
        env: источник переменных окружения.
        name: имя переменной.
        default: значение по умолчанию.

    Returns:
        ``True``/``False`` для признанных текстов; иначе — default.
    """
    raw = env.get(name, "").strip().lower()
    if raw in _TRUE_TEXTS:
        return True
    if raw in _FALSE_TEXTS:
        return False
    return default


def _frozen_user_root() -> Path | None:
    """Return the writable per-user root used by a frozen Windows build.

    Development runs intentionally keep the repository-relative defaults so the
    existing test and local-development contracts remain unchanged.  Installed
    builds must not attempt to write beside the executable under ``Program
    Files``; Windows provides ``LOCALAPPDATA`` for this purpose.
    """
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return None
    raw_root = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(raw_root) if raw_root else Path.home() / "AppData" / "Local"
    return root / DEFAULT_USER_DATA_SUBDIR


@dataclass(frozen=True, slots=True)
class Settings:
    """Неизменяемый набор настроек текущего запуска.

    Attributes:
        app_name: название приложения.
        window_title: заголовок главного окна.
        window_width: ширина главного окна в пикселях.
        window_height: высота главного окна в пикселях.
        log_level: уровень журнала в верхнем регистре.
        log_file: файл журнала либо ``None`` — тогда пишется только в консоль.
        export_dir: каталог выгрузки по умолчанию.
        default_export_format: формат файла выгрузки по умолчанию.
        queue_maxsize: глубина Q1 кадров; 1000–200000.
        event_queue_maxsize: глубина Q2 команд; 100–100000.
        read_batch_frames: кадров в партии чтения; 16–4096.
        read_timeout_ms: ожидание партии, мс; 10–250.
        sweep_interval_ms: период sweep осиротевших сессий, мс; > 0.
        commit_interval_ms: период коммита писателя, мс; 50–5000.
        commit_batch_rows: порог строк коммита; 50–5000.
        retention_days: срок хранения сессий, дней; ≥ 0 (0 — отключить).
        retention_sessions: число хранимых сессий; ≥ 0 (0 — отключить).
        db_max_mb: порог размера БД, МиБ; > 0.
        busy_timeout_ms: ``busy_timeout`` писателя, мс; ≥ 0.
        shutdown_timeout_ms: таймаут drain при остановке, мс; > 0.
        data_dir: каталог БД и ``app.lock``; непустой.
        detection_mode: режим детектирования — ``rule_based``/``ml_only``/``hybrid``.
        ml_enabled: разрешено ли загружать ML-модель при сборке контейнера.
        ml_model_path: путь к файлу ML-модели (joblib).
        ml_threshold_percent: порог вероятности атаки ML-модели, 1–99.
    """

    app_name: str
    window_title: str
    window_width: int
    window_height: int
    log_level: str
    log_file: Path | None
    export_dir: Path
    default_export_format: str
    queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE
    event_queue_maxsize: int = DEFAULT_EVENT_QUEUE_MAXSIZE
    read_batch_frames: int = DEFAULT_READ_BATCH_FRAMES
    read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS
    sweep_interval_ms: int = DEFAULT_SWEEP_INTERVAL_MS
    commit_interval_ms: int = DEFAULT_COMMIT_INTERVAL_MS
    commit_batch_rows: int = DEFAULT_COMMIT_BATCH_ROWS
    retention_days: int = DEFAULT_RETENTION_DAYS
    retention_sessions: int = DEFAULT_RETENTION_SESSIONS
    db_max_mb: int = DEFAULT_DB_MAX_MB
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS
    shutdown_timeout_ms: int = DEFAULT_SHUTDOWN_TIMEOUT_MS
    data_dir: str = DEFAULT_DATA_DIR
    detection_mode: str = DEFAULT_DETECTION_MODE
    ml_enabled: bool = True
    ml_model_path: str = DEFAULT_ML_MODEL_PATH
    ml_threshold_percent: int = DEFAULT_ML_THRESHOLD_PERCENT

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Собирает настройки из окружения, подставляя значения по умолчанию.

        Args:
            env: источник переменных; по умолчанию — окружение процесса.

        Returns:
            Настройки текущего запуска. Пустые и некорректные значения (в том числе
                вне границ ``PipelineConfig``) заменяются значениями по умолчанию,
                исключение не поднимается.
        """
        source: Mapping[str, str] = os.environ if env is None else env
        raw_log_file = source.get(_ENV_LOG_FILE, "").strip()
        frozen_root = _frozen_user_root()
        default_data_dir = (
            str(frozen_root / "data") if frozen_root is not None else DEFAULT_DATA_DIR
        )
        default_export_dir = (
            frozen_root / "exports" if frozen_root is not None else Path(DEFAULT_EXPORT_DIR)
        )
        default_log_file = (
            frozen_root / "logs" / "cybertraffic-analyzer.log" if frozen_root else None
        )

        return cls(
            app_name=_text(source, _ENV_APP_NAME, DEFAULT_APP_NAME),
            window_title=_text(source, _ENV_WINDOW_TITLE, DEFAULT_WINDOW_TITLE),
            window_width=_positive_int(source, _ENV_WINDOW_WIDTH, DEFAULT_WINDOW_WIDTH),
            window_height=_positive_int(source, _ENV_WINDOW_HEIGHT, DEFAULT_WINDOW_HEIGHT),
            log_level=_log_level(source),
            log_file=Path(raw_log_file) if raw_log_file else default_log_file,
            export_dir=Path(_text(source, _ENV_EXPORT_DIR, str(default_export_dir))),
            default_export_format=_export_format(source),
            queue_maxsize=_pipeline_int(
                source, _ENV_QUEUE_MAXSIZE, "queue_maxsize", DEFAULT_QUEUE_MAXSIZE
            ),
            event_queue_maxsize=_pipeline_int(
                source,
                _ENV_EVENT_QUEUE_MAXSIZE,
                "event_queue_maxsize",
                DEFAULT_EVENT_QUEUE_MAXSIZE,
            ),
            read_batch_frames=_pipeline_int(
                source, _ENV_READ_BATCH_FRAMES, "read_batch_frames", DEFAULT_READ_BATCH_FRAMES
            ),
            read_timeout_ms=_pipeline_int(
                source, _ENV_READ_TIMEOUT_MS, "read_timeout_ms", DEFAULT_READ_TIMEOUT_MS
            ),
            sweep_interval_ms=_pipeline_int(
                source, _ENV_SWEEP_INTERVAL_MS, "sweep_interval_ms", DEFAULT_SWEEP_INTERVAL_MS
            ),
            commit_interval_ms=_pipeline_int(
                source, _ENV_COMMIT_INTERVAL_MS, "commit_interval_ms", DEFAULT_COMMIT_INTERVAL_MS
            ),
            commit_batch_rows=_pipeline_int(
                source, _ENV_COMMIT_BATCH_ROWS, "commit_batch_rows", DEFAULT_COMMIT_BATCH_ROWS
            ),
            retention_days=_pipeline_int(
                source, _ENV_RETENTION_DAYS, "retention_days", DEFAULT_RETENTION_DAYS
            ),
            retention_sessions=_pipeline_int(
                source,
                _ENV_RETENTION_SESSIONS,
                "retention_sessions",
                DEFAULT_RETENTION_SESSIONS,
            ),
            db_max_mb=_pipeline_int(source, _ENV_DB_MAX_MB, "db_max_mb", DEFAULT_DB_MAX_MB),
            busy_timeout_ms=_pipeline_int(
                source, _ENV_BUSY_TIMEOUT_MS, "busy_timeout_ms", DEFAULT_BUSY_TIMEOUT_MS
            ),
            shutdown_timeout_ms=_pipeline_int(
                source,
                _ENV_SHUTDOWN_TIMEOUT_MS,
                "shutdown_timeout_ms",
                DEFAULT_SHUTDOWN_TIMEOUT_MS,
            ),
            data_dir=_text(source, _ENV_DATA_DIR, default_data_dir),
            detection_mode=_detection_mode(source),
            ml_enabled=_bool(source, _ENV_ML_ENABLED, True),
            ml_model_path=_text(source, _ENV_ML_MODEL_PATH, DEFAULT_ML_MODEL_PATH),
            ml_threshold_percent=_percent(
                source, _ENV_ML_THRESHOLD_PERCENT, DEFAULT_ML_THRESHOLD_PERCENT
            ),
        )

    def pipeline_config(self) -> PipelineConfig:
        """Собирает конфигурацию конвейера для передачи в use cases и bootstrap.

        Значения полей уже прошли границы ``PipelineConfig`` при разборе, поэтому
        валидация DTO здесь проходит гарантированно.

        Returns:
            Готовая frozen-конфигурация конвейера (план §4.3, §5.2).
        """
        return PipelineConfig(
            queue_maxsize=self.queue_maxsize,
            event_queue_maxsize=self.event_queue_maxsize,
            read_batch_frames=self.read_batch_frames,
            read_timeout_ms=self.read_timeout_ms,
            sweep_interval_ms=self.sweep_interval_ms,
            commit_interval_ms=self.commit_interval_ms,
            commit_batch_rows=self.commit_batch_rows,
            retention_days=self.retention_days,
            retention_sessions=self.retention_sessions,
            db_max_mb=self.db_max_mb,
            busy_timeout_ms=self.busy_timeout_ms,
            shutdown_timeout_ms=self.shutdown_timeout_ms,
            data_dir=self.data_dir,
        )
