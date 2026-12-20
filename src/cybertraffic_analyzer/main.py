"""Точка входа приложения (контракт §8).

Знает только bootstrap: собирает граф зависимостей, запускает интерфейс и гарантирует
завершение инфраструктуры — в том числе когда событийное кольцо завершилось с ошибкой.
"""

import sys

from cybertraffic_analyzer.bootstrap.container import build_container

#: Код завершения при ошибке инициализации, отличимый от кода, возвращённого Qt.
EXIT_STARTUP_ERROR = 1
EXIT_SHUTDOWN_ERROR = 2


def main(*, use_shell: bool = True) -> int:
    """Собирает приложение, запускает GUI и освобождает ресурсы.

    По умолчанию запускается M13 Shell. Старый ``MainWindow`` сохраняется для
    явного compatibility-вызова ``main(use_shell=False)``.

    Returns:
        Код завершения: 0 при штатном закрытии окна, код Qt при ином,
        :data:`EXIT_STARTUP_ERROR` при невозможности собрать приложение;
        :data:`EXIT_SHUTDOWN_ERROR` при неполном завершении ресурсов.
    """
    try:
        container = build_container()
    except OSError as exc:
        print(f"Не удалось запустить приложение: {exc}", file=sys.stderr)
        return EXIT_STARTUP_ERROR

    try:
        run_exit_code = container.run_shell() if use_shell else container.run()
    except BaseException as run_error:
        try:
            shutdown_result = container.shutdown()
        except BaseException as cleanup_error:
            run_error.add_note(f"Ошибка cleanup приложения: {cleanup_error}")
        else:
            if not shutdown_result.successful:
                detail = shutdown_result.error or (
                    shutdown_result.pipeline_report.detail
                    if shutdown_result.pipeline_report is not None
                    else "Ресурсы приложения закрыты не полностью"
                )
                run_error.add_note(f"Завершение приложения неполное: {detail}")
        raise

    try:
        shutdown_result = container.shutdown()
    except Exception as cleanup_error:
        print(f"Не удалось завершить приложение: {cleanup_error}", file=sys.stderr)
        return run_exit_code or EXIT_SHUTDOWN_ERROR

    if not shutdown_result.successful:
        detail = shutdown_result.error or (
            shutdown_result.pipeline_report.detail
            if shutdown_result.pipeline_report is not None
            else "Ресурсы приложения закрыты не полностью"
        )
        print(f"Не удалось завершить приложение: {detail}", file=sys.stderr)
        return run_exit_code or EXIT_SHUTDOWN_ERROR
    return run_exit_code


if __name__ == "__main__":
    raise SystemExit(main())
