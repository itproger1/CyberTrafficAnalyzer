"""Process exit handling for bounded AppContainer shutdown."""

from __future__ import annotations

import pytest

from cybertraffic_analyzer import main as main_module
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.bootstrap.container import ContainerShutdownResult


class ContainerStub:
    def __init__(
        self,
        *,
        run_result: int = 0,
        run_error: BaseException | None = None,
        shutdown_result: ContainerShutdownResult | None = None,
        shutdown_error: BaseException | None = None,
    ) -> None:
        self.run_result = run_result
        self.run_error = run_error
        self.shutdown_result = shutdown_result or ContainerShutdownResult()
        self.shutdown_error = shutdown_error
        self.shutdown_calls = 0
        self.run_calls: list[str] = []

    def run(self) -> int:
        self.run_calls.append("run")
        if self.run_error is not None:
            raise self.run_error
        return self.run_result

    def run_shell(self) -> int:
        self.run_calls.append("run_shell")
        if self.run_error is not None:
            raise self.run_error
        return self.run_result

    def shutdown(self) -> ContainerShutdownResult:
        self.shutdown_calls += 1
        if self.shutdown_error is not None:
            raise self.shutdown_error
        return self.shutdown_result


def test_main_returns_gui_code_after_successful_shutdown(monkeypatch) -> None:
    container = ContainerStub(run_result=7)
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    assert main_module.main() == 7
    assert container.run_calls == ["run_shell"]
    assert container.shutdown_calls == 1


def test_main_uses_legacy_gui_only_when_explicitly_requested(monkeypatch) -> None:
    container = ContainerStub(run_result=7)
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    assert main_module.main(use_shell=False) == 7
    assert container.run_calls == ["run"]
    assert container.shutdown_calls == 1


def test_main_returns_nonzero_for_incomplete_pipeline_shutdown(monkeypatch, capsys) -> None:
    report = ShutdownReport(
        ShutdownStatus.INCOMPLETE_TIMEOUT,
        detail="writer still running",
    )
    container = ContainerStub(
        shutdown_result=ContainerShutdownResult(
            pipeline_report=report,
            resources_closed=False,
        )
    )
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    assert main_module.main() == main_module.EXIT_SHUTDOWN_ERROR
    assert container.shutdown_calls == 1
    assert "writer still running" in capsys.readouterr().err


def test_main_preserves_nonzero_gui_code_when_shutdown_is_incomplete(monkeypatch) -> None:
    container = ContainerStub(
        run_result=9,
        shutdown_result=ContainerShutdownResult(resources_closed=False),
    )
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    assert main_module.main() == 9


def test_main_preserves_startup_error_and_does_not_run_gui(monkeypatch, capsys) -> None:
    def fail_build() -> None:
        raise OSError("startup failed")

    monkeypatch.setattr(main_module, "build_container", fail_build)

    assert main_module.main() == main_module.EXIT_STARTUP_ERROR
    assert "startup failed" in capsys.readouterr().err


def test_cleanup_error_does_not_mask_gui_exception(monkeypatch) -> None:
    original = RuntimeError("GUI failed")
    container = ContainerStub(run_error=original, shutdown_error=OSError("cleanup failed"))
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    with pytest.raises(RuntimeError, match="GUI failed") as raised:
        main_module.main()

    assert raised.value is original
    assert any("cleanup failed" in note for note in raised.value.__notes__)
    assert container.shutdown_calls == 1
    assert container.run_calls == ["run_shell"]


def test_incomplete_shutdown_note_does_not_mask_gui_exception(monkeypatch) -> None:
    original = RuntimeError("GUI failed")
    report = ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT, detail="writer timeout")
    container = ContainerStub(
        run_error=original,
        shutdown_result=ContainerShutdownResult(
            pipeline_report=report,
            resources_closed=False,
        ),
    )
    monkeypatch.setattr(main_module, "build_container", lambda: container)

    with pytest.raises(RuntimeError, match="GUI failed") as raised:
        main_module.main()

    assert any("writer timeout" in note for note in raised.value.__notes__)
