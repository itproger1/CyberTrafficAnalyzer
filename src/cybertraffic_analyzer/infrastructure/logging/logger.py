"""Конфигурация логирования и стандартный логгер (ТЗ §3.4).

`StandardLogger` реализует порт `AnalysisLogger` из application слоя: сценарии
знают только протокол, а не модуль `logging`.
"""

import logging

from cybertraffic_analyzer.infrastructure.config.settings import Settings

_LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s :: %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
_FIELD_SEPARATOR = " | "

#: Отметка обработчика, созданного :func:`configure_logging`, для повторного вызова.
_MANAGED_FLAG = "_cybertraffic_managed"

_LEVELS: dict[str, int] = {
    "CRITICAL": logging.CRITICAL,
    "ERROR": logging.ERROR,
    "WARNING": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
}


def _resolve_level(name: str) -> int:
    """Преобразует имя уровня журнала в числовое значение.

    Args:
        name: имя уровня в любом регистре.

    Returns:
        Числовой уровень; неизвестное имя даёт ``logging.INFO``.
    """
    return _LEVELS.get(name.strip().upper(), logging.INFO)


def _drop_managed_handlers(root: logging.Logger) -> None:
    """Удаляет обработчики, добавленные предыдущим вызовом настройки.

    Args:
        root: корневой логгер процесса.
    """
    for handler in list(root.handlers):
        if getattr(handler, _MANAGED_FLAG, False):
            root.removeHandler(handler)
            handler.close()


def _mark_managed(handler: logging.Handler) -> logging.Handler:
    """Отмечает обработчик как созданный этим модулем.

    Args:
        handler: созданный обработчик.

    Returns:
        Тот же обработчик с отметкой.
    """
    setattr(handler, _MANAGED_FLAG, True)
    return handler


def configure_logging(settings: Settings) -> None:
    """Настраивает корневой логгер под переданные настройки.

    Функция идемпотентна: повторный вызов заменяет собственные обработчики,
    а чужие не трогает.

    Args:
        settings: настройки запуска; файловый обработчик создаётся, только если
            задан `settings.log_file`.

    Raises:
        OSError: если каталог или файл журнала недоступны для записи.
    """
    level = _resolve_level(settings.log_level)
    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)
    root = logging.getLogger()
    root.setLevel(level)
    _drop_managed_handlers(root)

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root.addHandler(_mark_managed(console))

    if settings.log_file is not None:
        settings.log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(settings.log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        root.addHandler(_mark_managed(file_handler))


def shutdown_logging() -> None:
    """Снимает обработчики журнала, созданные :func:`configure_logging`.

    Используется composition root для управляемого завершения работы. Идемпотентна:
    повторный вызов и вызов без предварительной настройки безопасны, чужие
    обработчики не затрагиваются.
    """
    _drop_managed_handlers(logging.getLogger())


def get_logger(name: str) -> logging.Logger:
    """Возвращает логгер с указанным именем.

    Args:
        name: имя логгера, обычно имя модуля.

    Returns:
        Логгер стандартной библиотеки.
    """
    return logging.getLogger(name)


def _render(message: str, fields: dict[str, object]) -> str:
    """Собирает строку события со структурированными атрибутами.

    Args:
        message: текст события.
        fields: атрибуты события.

    Returns:
        Строка вида `текст | ключ='значение'`; при пустых атрибутах — только текст.
    """
    if not fields:
        return message

    rendered = _FIELD_SEPARATOR.join(f"{key}={value!r}" for key, value in fields.items())
    return f"{message}{_FIELD_SEPARATOR}{rendered}"


class StandardLogger:
    """Реализация порта `AnalysisLogger` поверх стандартного `logging`."""

    def __init__(self, logger: logging.Logger) -> None:
        """Сохраняет логгер стандартной библиотеки.

        Args:
            logger: логгер, полученный через :func:`get_logger`.
        """
        self._logger = logger

    def info(self, message: str, /, **fields: object) -> None:
        """Пишет информационное событие.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        self._logger.info(_render(message, fields))

    def warning(self, message: str, /, **fields: object) -> None:
        """Пишет предупреждающее событие.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        self._logger.warning(_render(message, fields))

    def error(self, message: str, /, **fields: object) -> None:
        """Пишет событие об ошибке.

        Args:
            message: текст события.
            **fields: структурированные атрибуты события.
        """
        self._logger.error(_render(message, fields))
