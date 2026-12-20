"""Точка входа графического интерфейса (контракт §8).

Создаёт ``QApplication``, применяет дизайн-систему и показывает главное окно.
Ничего не вычисляет и не знает про bootstrap: зависимости приходят аргументами.
"""

from dataclasses import dataclass

from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.shell.section_registry import (
    SectionRegistry,
    build_default_section_registry,
)
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow, ShutdownPort
from cybertraffic_analyzer.presentation.styles.theme import build_stylesheet
from cybertraffic_analyzer.presentation.windows.main_window import MainWindow


@dataclass(frozen=True, slots=True)
class WindowSpec:
    """Параметры главного окна, собранные bootstrap из настроек.

    Attributes:
        title: заголовок окна.
        width: ширина в пикселях.
        height: высота в пикселях.
    """

    title: str
    width: int
    height: int


def apply_theme(app: QApplication) -> None:
    """Применяет дизайн-систему приложения.

    Args:
        app: созданный ``QApplication``.
    """
    app.setStyle("Fusion")
    app.setStyleSheet(build_stylesheet())


def run_gui(
    controller: AnalysisController,
    spec: WindowSpec,
    *,
    shutdown_coordinator: ShutdownPort | None = None,
) -> int:
    """Запускает графический интерфейс и возвращает код завершения.

    Args:
        controller: контроллер раздела presentation.
        spec: параметры главного окна.
        shutdown_coordinator: optional owner-thread shutdown boundary.

    Returns:
        Код, с которым завершилось событийное кольцо Qt.
    """
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication()
    apply_theme(app)

    window = MainWindow(
        controller,
        spec.title,
        spec.width,
        spec.height,
        shutdown_coordinator=shutdown_coordinator,
    )
    window.show()
    return app.exec()


def build_shell_registry(controller: AnalysisController) -> SectionRegistry:
    """Compose the M12 Shell registry without importing Bootstrap or Infrastructure."""
    return build_default_section_registry(controller)


def run_shell(
    controller: AnalysisController,
    spec: WindowSpec,
    registry: SectionRegistry | None = None,
    shutdown_coordinator: ShutdownPort | None = None,
) -> int:
    """Run the M12 Shell while keeping the legacy ``run_gui`` entry point intact."""
    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication()
    apply_theme(app)

    resolved_registry = registry if registry is not None else build_shell_registry(controller)
    window = ShellWindow(
        resolved_registry,
        spec.title,
        spec.width,
        spec.height,
        shutdown_coordinator=shutdown_coordinator,
    )
    window.show()
    return app.exec()
