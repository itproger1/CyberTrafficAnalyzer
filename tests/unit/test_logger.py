"""Тесты конфигурации логирования и StandardLogger (инфраструктура, ТЗ §3.4).

Модуль меняет глобальный корневой логгер процесса, поэтому каждый тест получает
фикстуру `root_logger`, которая после теста возвращает корневому логгеру исходные
обработчики и исходный уровень. Тестовые логгеры создаются с уникальными именами и
`propagate = False`, чтобы события не уходили в корневой логгер чужих тестов.
"""

import logging
from pathlib import Path

import pytest

from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.infrastructure.config.settings import Settings
from cybertraffic_analyzer.infrastructure.logging.logger import (
    StandardLogger,
    configure_logging,
    get_logger,
)

_MANAGED_FLAG = "_cybertraffic_managed"


class CollectingHandler(logging.Handler):
    """Накапливает отформатированные сообщения в памяти."""

    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@pytest.fixture
def root_logger():
    """Возвращает корневой логгер и полностью восстанавливает его состояние."""
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    saved_propagate = root.propagate
    yield root
    for handler in list(root.handlers):
        if handler not in saved_handlers:
            root.removeHandler(handler)
            handler.close()
    root.handlers[:] = saved_handlers
    root.setLevel(saved_level)
    root.propagate = saved_propagate


def make_settings(log_level="INFO", log_file=None):
    return Settings(
        app_name="CyberTraffic Analyzer",
        window_title="CyberTraffic Analyzer — Network Intelligence & Security Platform",
        window_width=1440,
        window_height=900,
        log_level=log_level,
        log_file=log_file,
        export_dir=Path("exports"),
        default_export_format="csv",
    )


def isolated_logger(name, level=logging.DEBUG):
    """Возвращает логгер со сборщиком сообщений, изолированный от корневого."""
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(level)
    collector = CollectingHandler()
    logger.addHandler(collector)
    return logger, collector


def managed_handlers(root):
    return [handler for handler in root.handlers if getattr(handler, _MANAGED_FLAG, False)]


def test_get_logger_returns_logger_with_requested_name():
    logger = get_logger("cta.test.names")

    assert isinstance(logger, logging.Logger)
    assert logger.name == "cta.test.names"


def test_get_logger_returns_same_object_for_same_name():
    assert get_logger("cta.test.cache") is get_logger("cta.test.cache")


def test_standard_logger_implements_analysis_logger_port():
    assert isinstance(StandardLogger(get_logger("cta.test.port")), AnalysisLogger)


def test_info_renders_message_with_fields():
    logger, collector = isolated_logger("cta.test.info")

    StandardLogger(logger).info("Массив проанализирован", items=9, odd_count=3)

    assert collector.messages == ["Массив проанализирован | items=9 | odd_count=3"]


def test_warning_and_error_render_message_with_fields():
    logger, collector = isolated_logger("cta.test.warn_error")
    adapter = StandardLogger(logger)

    adapter.warning("Файл перезаписан", path="a.csv")
    adapter.error("Экспорт не выполнен", reason="нет доступа")

    assert collector.messages == [
        "Файл перезаписан | path='a.csv'",
        "Экспорт не выполнен | reason='нет доступа'",
    ]


def test_message_without_fields_has_no_separator():
    logger, collector = isolated_logger("cta.test.plain")

    StandardLogger(logger).info("Просто событие")

    assert collector.messages == ["Просто событие"]


def test_levels_match_the_called_method():
    logger, collector = isolated_logger("cta.test.levels")
    records = []
    spy = CollectingHandler()
    spy.emit = lambda record: records.append((record.levelname, record.getMessage()))
    logger.addHandler(spy)

    adapter = StandardLogger(logger)
    adapter.info("инфо")
    adapter.warning("внимание")
    adapter.error("ошибка")

    assert records == [("INFO", "инфо"), ("WARNING", "внимание"), ("ERROR", "ошибка")]
    assert len(collector.messages) == 3


def test_events_below_logger_level_are_not_written():
    logger, collector = isolated_logger("cta.test.filter", level=logging.WARNING)

    adapter = StandardLogger(logger)
    adapter.info("не должно попасть")
    adapter.warning("должно попасть")

    assert collector.messages == ["должно попасть"]


def test_configure_sets_root_level_from_settings(root_logger):
    root_logger.setLevel(logging.CRITICAL)

    configure_logging(make_settings(log_level="DEBUG"))

    assert root_logger.level == logging.DEBUG


def test_configure_normalizes_level_case_and_spaces(root_logger):
    configure_logging(make_settings(log_level="  debug  "))

    assert root_logger.level == logging.DEBUG


def test_configure_falls_back_to_info_for_unknown_level(root_logger):
    configure_logging(make_settings(log_level="TRACE"))

    assert root_logger.level == logging.INFO


def test_configure_adds_single_console_handler_without_log_file(root_logger):
    configure_logging(make_settings())

    handlers = managed_handlers(root_logger)
    assert len(handlers) == 1
    assert isinstance(handlers[0], logging.StreamHandler)
    assert not isinstance(handlers[0], logging.FileHandler)


def test_configure_adds_console_and_file_handlers_when_log_file_set(root_logger, tmp_path):
    log_file = tmp_path / "run.log"

    configure_logging(make_settings(log_file=log_file))

    handlers = managed_handlers(root_logger)
    assert len(handlers) == 2
    assert any(isinstance(handler, logging.FileHandler) for handler in handlers)


def test_configure_creates_missing_parent_directories_for_log_file(root_logger, tmp_path):
    log_file = tmp_path / "deep" / "nested" / "run.log"

    configure_logging(make_settings(log_file=log_file))

    assert log_file.parent.is_dir()


def test_log_file_receives_unicode_text_readable(root_logger, tmp_path):
    log_file = tmp_path / "run.log"
    configure_logging(make_settings(log_level="INFO", log_file=log_file))
    logger, _ = isolated_logger("cta.test.file")
    logger.propagate = True
    logger.setLevel(logging.INFO)

    StandardLogger(logger).info("Строка проанализирована", source="Сомонӣ Ҷаббор ӯ Ҳ")

    for handler in managed_handlers(root_logger):
        handler.flush()
    text = log_file.read_text(encoding="utf-8")
    assert "Строка проанализирована" in text
    assert "source='Сомонӣ Ҷаббор ӯ Ҳ'" in text


def test_configure_is_idempotent_for_repeated_calls(root_logger, tmp_path):
    log_file = tmp_path / "run.log"
    settings = make_settings(log_file=log_file)

    configure_logging(settings)
    first = managed_handlers(root_logger)
    configure_logging(settings)
    second = managed_handlers(root_logger)

    assert len(second) == len(first) == 2
    assert set(second).isdisjoint(first)


def test_configure_closes_handlers_replaced_by_next_call(root_logger, tmp_path):
    log_file = tmp_path / "run.log"
    configure_logging(make_settings(log_file=log_file))
    replaced = next(h for h in managed_handlers(root_logger) if isinstance(h, logging.FileHandler))
    stream = replaced.stream

    configure_logging(make_settings(log_file=log_file))

    assert stream.closed


def test_configure_keeps_handlers_of_other_code(root_logger):
    foreign = CollectingHandler()
    root_logger.addHandler(foreign)

    configure_logging(make_settings())
    handlers = root_logger.handlers

    assert foreign in handlers
    assert len(managed_handlers(root_logger)) == 1


def test_configure_replaces_previous_console_handler_only(root_logger):
    foreign = CollectingHandler()
    root_logger.addHandler(foreign)

    configure_logging(make_settings())
    configure_logging(make_settings())

    assert len(managed_handlers(root_logger)) == 1
    assert root_logger.handlers.count(foreign) == 1


def test_configure_raises_os_error_when_log_file_is_a_directory(root_logger, tmp_path):
    blocked = tmp_path / "dir.log"
    blocked.mkdir()

    with pytest.raises(OSError):
        configure_logging(make_settings(log_file=blocked))


def test_configure_output_contains_level_name_and_message(root_logger, tmp_path):
    log_file = tmp_path / "run.log"
    configure_logging(make_settings(log_level="WARNING", log_file=log_file))
    logger, _ = isolated_logger("cta.test.format")
    logger.propagate = True
    logger.setLevel(logging.WARNING)

    StandardLogger(logger).warning("Проверка формата")

    for handler in managed_handlers(root_logger):
        handler.flush()
    line = log_file.read_text(encoding="utf-8").strip()
    assert "WARNING" in line
    assert "Проверка формата" in line
    assert " :: " in line
