"""Интеграционные тесты сборки приложения (composition root, ТЗ §11).

Проверяется то, ради чего существует bootstrap: связи между слоями. Событийное
кольцо Qt не запускается (контракт §8), но контроллер, параметры окна и метод
``run()`` проверяются как часть графа. Модуль логгера меняет корневой логгер
процесса, поэтому состояние корневого логгера сохраняется и восстанавливается в
фикстуре.
"""

import logging
import threading
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import cast

import pytest

from cybertraffic_analyzer.application.dto.analysis_dto import (
    ExportFormat,
    ExportRequest,
    OneDimensionalRequest,
    StringRequest,
    TwoDimensionalRequest,
)
from cybertraffic_analyzer.application.operation_history import OperationHistory, OperationKind
from cybertraffic_analyzer.application.pipeline.pipeline_errors import (
    ShutdownReport,
    ShutdownStatus,
)
from cybertraffic_analyzer.application.pipeline.session_pipeline import CapturePipeline
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    ResultsExporter,
)
from cybertraffic_analyzer.application.use_cases.analyze_one_dimensional_array import (
    AnalyzeOneDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.analyze_string import AnalyzeStringUseCase
from cybertraffic_analyzer.application.use_cases.analyze_two_dimensional_array import (
    AnalyzeTwoDimensionalArrayUseCase,
)
from cybertraffic_analyzer.application.use_cases.export_analysis import ExportAnalysisUseCase
from cybertraffic_analyzer.bootstrap import container as container_module
from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureKind,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.network.services.capture_service import open_session
from cybertraffic_analyzer.infrastructure.config.settings import Settings
from cybertraffic_analyzer.infrastructure.exporters.csv_exporter import CsvResultsExporter
from cybertraffic_analyzer.infrastructure.exporters.json_exporter import JsonResultsExporter
from cybertraffic_analyzer.infrastructure.persistence.database import (
    Database,
    DatabaseStartupError,
)
from cybertraffic_analyzer.infrastructure.persistence.persistence_factory import (
    SqlitePersistenceFactory,
)
from cybertraffic_analyzer.presentation.app import WindowSpec
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController

_MANAGED_FLAG = "_cybertraffic_managed"


class RecordingLogger:
    """Шпион порта AnalysisLogger."""

    def __init__(self):
        self.calls = []

    def info(self, message, /, **fields):
        self.calls.append(("info", message, fields))

    def warning(self, message, /, **fields):
        self.calls.append(("warning", message, fields))

    def error(self, message, /, **fields):
        self.calls.append(("error", message, fields))


class RecordingExporter:
    """Шпион порта ResultsExporter, ничего не пишущий на диск."""

    def __init__(self):
        self.calls = []

    def export(self, subject, path):
        self.calls.append((subject, path))
        return path


@pytest.fixture
def isolated_databases(monkeypatch, tmp_path):
    """Use a private data directory and close every database created by a test."""
    real_database = container_module.Database
    real_close = real_database.close
    created_databases = []

    class IsolatedDatabase(real_database):
        def __init__(self, *args, **kwargs):
            requested_dir = kwargs.get("data_dir", "data")
            if str(requested_dir) == "data":
                kwargs["data_dir"] = tmp_path / f"database-{len(created_databases)}"
            super().__init__(*args, **kwargs)
            created_databases.append(self)

    monkeypatch.setattr(container_module, "Database", IsolatedDatabase)
    yield created_databases
    for database in created_databases:
        real_close(database)


@pytest.fixture(autouse=True)
def root_logger(isolated_databases):
    """Возвращает корневой логгер и восстанавливает его после каждого теста.

    Автоматическая фикстура: каждый тест файла собирает контейнер, а сборка
    настраивает корневой логгер процесса.
    """
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    yield root
    for handler in list(root.handlers):
        if handler not in saved_handlers:
            root.removeHandler(handler)
            handler.close()
    root.handlers[:] = saved_handlers
    root.setLevel(saved_level)


def managed_handlers(root):
    return [handler for handler in root.handlers if getattr(handler, _MANAGED_FLAG, False)]


def test_build_container_returns_container_with_settings_and_history():
    container = build_container({})

    assert isinstance(container, AppContainer)
    assert isinstance(container.settings, Settings)
    assert isinstance(container.history, OperationHistory)
    assert container.history.entries() == ()
    assert isinstance(container.database, Database)
    assert container.database.is_open
    assert isinstance(container.persistence_factory, SqlitePersistenceFactory)
    assert container.persistence_factory._database is container.database


def test_database_uses_settings_and_opens_before_persistence_factory(monkeypatch, tmp_path):
    calls = []

    class RecordingFactory:
        def __init__(self, database):
            calls.append(("factory", database, database.is_open))

        @contextmanager
        def query_repositories(self):
            # Сборка контейнера читает конфигурации правил на старте (ML-этап),
            # поэтому заглушка обязана поддерживать порт фабрики запросов.
            yield SimpleNamespace(rules=SimpleNamespace(load_all=lambda: ()))

        @contextmanager
        def writer_repositories(self):
            # Сборка контейнера дозаполняет DETECTION_RULE (внешний ключ
            # SECURITY_EVENT.rule_id), поэтому заглушка поддерживает и scope
            # писателя: чтение, сохранение и коммит без реального хранилища.
            yield SimpleNamespace(
                rules=SimpleNamespace(load_all=lambda: (), save=lambda config: None),
                commit=lambda: None,
            )

    monkeypatch.setattr(container_module, "SqlitePersistenceFactory", RecordingFactory)
    data_dir = tmp_path / "configured-data"
    container = build_container(
        {"CTA_DATA_DIR": str(data_dir), "CTA_DB_MAX_MB": "64", "CTA_BUSY_TIMEOUT_MS": "1234"}
    )

    assert container.database.data_dir == data_dir
    assert container.database.limit_bytes == 64 * 1024 * 1024
    assert calls == [("factory", container.database, True)]
    assert container.database.is_open


def test_build_container_does_not_create_capture_pipeline():
    container = build_container({})

    assert not hasattr(container, "capture_pipeline")
    assert not hasattr(container.persistence_factory, "create_capture_pipeline")


def test_container_creates_and_registers_pipeline_without_starting_threads(root_logger):
    container = build_container({})
    source = EmptyCaptureSource()
    decoder = EmptyDecoder()

    def clock():
        return 1_700_000_000_000_000

    pipeline = container.create_capture_pipeline(source, decoder, clock=clock)

    assert isinstance(pipeline, CapturePipeline)
    assert container._lifecycle.pipeline is pipeline
    assert pipeline._source is source
    assert pipeline._decoder is decoder
    assert pipeline._persistence is container.persistence_factory
    assert pipeline._config == container.settings.pipeline_config()
    assert pipeline._clock is clock
    assert not pipeline.is_running()
    assert pipeline._writer is None
    assert not source.closed


def test_container_rejects_a_second_pipeline(root_logger):
    container = build_container({})
    container.create_capture_pipeline(EmptyCaptureSource(), EmptyDecoder(), clock=lambda: 1)

    with pytest.raises(RuntimeError, match="уже зарегистрирован"):
        container.create_capture_pipeline(EmptyCaptureSource(), EmptyDecoder(), clock=lambda: 2)


def test_pipeline_creation_failure_does_not_register_or_close_dependencies(monkeypatch):
    container = build_container({})
    source = EmptyCaptureSource()

    def fail_constructor(**kwargs):
        assert kwargs["persistence"] is container.persistence_factory
        raise RuntimeError("pipeline composition failed")

    monkeypatch.setattr(container_module, "CapturePipeline", fail_constructor)

    with pytest.raises(RuntimeError, match="pipeline composition failed"):
        container.create_capture_pipeline(source, EmptyDecoder(), clock=lambda: 1)

    assert container._lifecycle.pipeline is None
    assert container.database.is_open
    assert not source.closed


def test_container_rejects_pipeline_creation_after_shutdown(root_logger):
    container = build_container({})
    assert container.shutdown().successful

    with pytest.raises(RuntimeError, match="после начала shutdown"):
        container.create_capture_pipeline(EmptyCaptureSource(), EmptyDecoder(), clock=lambda: 1)


def test_database_open_failure_is_not_closed_twice(monkeypatch, root_logger):
    database_type = container_module.Database
    original_close = database_type.close
    close_calls = []

    def fail_migration(self, version):
        raise DatabaseStartupError("migration failed")

    def record_close(self):
        close_calls.append(self)
        original_close(self)

    monkeypatch.setattr(database_type, "_migrate", fail_migration)
    monkeypatch.setattr(database_type, "close", record_close)

    with pytest.raises(DatabaseStartupError, match="migration failed"):
        build_container({})

    assert len(close_calls) == 1
    assert managed_handlers(root_logger) == []


def test_factory_creation_failure_closes_database_and_releases_app_lock(
    monkeypatch, isolated_databases
):
    def fail_factory(database):
        assert database.is_open
        raise RuntimeError("factory construction failed")

    monkeypatch.setattr(container_module, "SqlitePersistenceFactory", fail_factory)

    with pytest.raises(RuntimeError, match="factory construction failed"):
        build_container({})

    failed_database = isolated_databases[-1]
    assert not failed_database.is_open
    assert failed_database._lock_fd is None
    probe = Database(failed_database.data_dir)
    probe.open()
    probe.close()


def test_container_construction_failure_closes_open_database(monkeypatch):
    created = []

    def fail_container(**kwargs):
        created.append(kwargs["database"])
        raise RuntimeError("container construction failed")

    monkeypatch.setattr(container_module, "AppContainer", fail_container)

    with pytest.raises(RuntimeError, match="container construction failed"):
        build_container({})

    assert len(created) == 1
    assert not created[0].is_open
    assert created[0]._lock_fd is None


def test_build_container_reads_settings_from_env():
    container = build_container(
        {
            "CTA_WINDOW_WIDTH": "800",
            "CTA_WINDOW_HEIGHT": "600",
            "CTA_APP_NAME": "Тест",
            "CTA_EXPORT_FORMAT": "json",
        }
    )

    assert container.settings.window_width == 800
    assert container.settings.window_height == 600
    assert container.settings.app_name == "Тест"
    assert container.settings.default_export_format == "json"


def test_build_container_without_env_uses_defaults():
    container = build_container()

    assert container.settings.window_width == 1440
    assert container.settings.log_file is None


def test_build_container_configures_logging_from_settings(root_logger):
    root_logger.setLevel(logging.CRITICAL)

    build_container({"CTA_LOG_LEVEL": "debug"})

    assert root_logger.level == logging.DEBUG


def test_build_container_does_not_reinitialize_infrastructure_twice(root_logger):
    build_container({"CTA_LOG_LEVEL": "info"})
    first = len(managed_handlers(root_logger))

    build_container({"CTA_LOG_LEVEL": "info"})

    assert len(managed_handlers(root_logger)) == first == 1


def test_build_container_wires_logger_port(root_logger):
    container = build_container({})

    assert isinstance(container.logger, AnalysisLogger)


def test_build_container_wires_both_exporters_to_the_port(root_logger):
    container = build_container({})

    assert set(container.exporters) == {ExportFormat.CSV, ExportFormat.JSON}
    assert isinstance(container.exporters[ExportFormat.CSV], ResultsExporter)
    assert isinstance(container.exporters[ExportFormat.JSON], ResultsExporter)
    assert isinstance(container.exporters[ExportFormat.CSV], CsvResultsExporter)
    assert isinstance(container.exporters[ExportFormat.JSON], JsonResultsExporter)


def test_build_container_creates_all_use_cases(root_logger):
    container = build_container({})

    assert isinstance(container.analyze_1d, AnalyzeOneDimensionalArrayUseCase)
    assert isinstance(container.analyze_2d, AnalyzeTwoDimensionalArrayUseCase)
    assert isinstance(container.analyze_string, AnalyzeStringUseCase)
    assert isinstance(container.export, ExportAnalysisUseCase)


def test_use_cases_share_single_history_instance(root_logger):
    container = build_container({})

    container.analyze_1d.execute(OneDimensionalRequest(values=(5, 10, 7)))
    container.analyze_2d.execute(TwoDimensionalRequest(rows=((5, 10, 7), (15, 3, 20))))
    container.analyze_string.execute(StringRequest(text="Сомонӣ"))

    assert [entry.kind.value for entry in container.history.entries()] == ["1D", "2D", "STRING"]
    assert container.history.totals().analyses == 3


def test_use_cases_write_through_the_injected_logger():
    logger = RecordingLogger()

    # ML отключён: сборка не читает data/models, и список вызовов детерминирован
    # независимо от наличия обученной модели на диске.
    container = build_container({"CTA_ML_ENABLED": "0"}, logger=logger)
    container.analyze_1d.execute(OneDimensionalRequest(values=(5, 10, 15, 7, 3)))

    assert logger.calls == [
        ("info", "Одномерный массив проанализирован", {"items": 5, "odd_count": 2})
    ]


def test_export_use_case_receives_the_exporter_mapping(tmp_path):
    csv_exporter = RecordingExporter()
    json_exporter = RecordingExporter()
    container = build_container(
        {},
        logger=RecordingLogger(),
        exporters={ExportFormat.CSV: csv_exporter, ExportFormat.JSON: json_exporter},
    )
    analysis = container.analyze_1d.execute(OneDimensionalRequest(values=(5, 10, 7))).analysis

    result = container.export.execute(
        ExportRequest(subject=analysis, path=tmp_path / "a.csv", fmt=ExportFormat.CSV)
    )

    assert csv_exporter.calls == [(analysis, tmp_path / "a.csv")]
    assert json_exporter.calls == []
    assert result.fields == 3


def test_build_container_allows_replacing_history():
    history = OperationHistory()
    container = build_container({}, history=history)

    container.analyze_string.execute(StringRequest(text="abc"))

    assert container.history is history
    assert len(history.entries()) == 1


def test_container_export_writes_real_files_of_both_formats(tmp_path):
    container = build_container({})
    analysis = container.analyze_1d.execute(
        OneDimensionalRequest(values=(5, 10, 15, 7, 3))
    ).analysis

    container.export.execute(
        ExportRequest(subject=analysis, path=tmp_path / "a.csv", fmt=ExportFormat.CSV)
    )
    container.export.execute(
        ExportRequest(subject=analysis, path=tmp_path / "a.json", fmt=ExportFormat.JSON)
    )

    assert (tmp_path / "a.csv").is_file()
    assert (tmp_path / "a.json").is_file()


def test_container_is_frozen_and_cannot_be_reassigned(root_logger):
    container = build_container({})

    with pytest.raises(FrozenInstanceError):
        container.history = OperationHistory()


def test_shutdown_releases_logging_handlers(root_logger):
    container = build_container({"CTA_LOG_LEVEL": "info"})
    assert len(managed_handlers(root_logger)) == 1
    assert container.database.is_open

    result = container.shutdown()

    assert result.successful
    assert not container.database.is_open
    assert managed_handlers(root_logger) == []


def test_shutdown_is_idempotent(root_logger):
    container = build_container({})
    first_result = container.shutdown()

    second_result = container.shutdown()

    assert first_result is second_result
    assert second_result.successful
    assert not container.database.is_open
    assert managed_handlers(root_logger) == []


class PipelineStub:
    """Контролируемый pipeline для проверки порядка container cleanup."""

    def __init__(self, report=None, *, running=False, error=None, calls=None):
        self.report = report
        self.running = running
        self.error = error
        self.calls = calls if calls is not None else []

    def shutdown(self):
        self.calls.append("pipeline_shutdown")
        if self.error is not None:
            raise self.error
        return self.report

    def is_running(self):
        self.calls.append(("is_running", self.running))
        return self.running


class EmptyCaptureSource:
    """Local file-like source used without capture devices or external libraries."""

    def __init__(self):
        self.closed = False

    def capabilities(self):
        return SourceCapabilities.for_file()

    def open(self):
        return SourceMetadata(
            kind=SourceKind.FILE,
            source_ref="fake-capture.pcap",
            link_layer=LinkLayer.ETHERNET,
            description="test source",
            file_name="fake-capture.pcap",
            file_bytes=1,
            file_sha256="a" * 64,
        )

    def read_batch(self, max_frames, timeout_s):
        del max_frames, timeout_s
        return BatchRead(frames=(), eof=True)

    def statistics(self):
        return CaptureStatistics()

    def close(self):
        self.closed = True


def test_pipeline_composition_validates_source_and_decoder_protocols(root_logger):
    container = build_container({})

    with pytest.raises(TypeError, match="PacketSourcePort"):
        container.create_capture_pipeline(object(), EmptyDecoder(), clock=lambda: 1)
    with pytest.raises(TypeError, match="PacketDecoderPort"):
        container.create_capture_pipeline(EmptyCaptureSource(), object(), clock=lambda: 1)

    assert container._lifecycle.pipeline is None
    assert container.database.is_open


class EmptyDecoder:
    def decode(self, frame: RawFrame):
        del frame


def test_shutdown_with_pipeline_created_but_not_started_closes_owned_resources(root_logger):
    container = build_container({})
    source = EmptyCaptureSource()
    pipeline = container.create_capture_pipeline(source, EmptyDecoder(), clock=lambda: 1)

    result = container.shutdown()

    assert result.pipeline_report is not None
    assert result.pipeline_report.status is ShutdownStatus.FAILED
    assert not result.successful
    assert not pipeline.is_running()
    assert pipeline._writer is None
    assert not source.closed
    assert not container.database.is_open
    assert managed_handlers(root_logger) == []


def test_shutdown_with_started_registered_pipeline_drains_all_threads(root_logger):
    container = build_container({"CTA_READ_TIMEOUT_MS": "10"})
    source = EmptyCaptureSource()
    metadata = source.open()
    pipeline = container.create_capture_pipeline(
        source,
        EmptyDecoder(),
        clock=lambda: 1_700_000_000_000_000,
    )
    session = open_session(
        "container-pipeline",
        CaptureKind.FILE,
        metadata.source_ref,
        1_700_000_000_000_000,
    )

    start_result = pipeline.start(session)
    result = container.shutdown()

    assert start_result.ok
    assert result.pipeline_report is not None
    assert result.pipeline_report.status is ShutdownStatus.COMPLETED
    assert not pipeline.is_running()
    assert source.closed
    assert result.successful
    assert not container.database.is_open
    assert managed_handlers(root_logger) == []


def test_registered_pipeline_timeout_preserves_report_and_late_writer_ownership(root_logger):
    container = build_container({"CTA_READ_TIMEOUT_MS": "10", "CTA_SHUTDOWN_TIMEOUT_MS": "80"})
    source = EmptyCaptureSource()
    metadata = source.open()
    pipeline = container.create_capture_pipeline(
        source,
        EmptyDecoder(),
        clock=lambda: 1_700_000_000_000_000,
    )
    session = open_session(
        "container-timeout",
        CaptureKind.FILE,
        metadata.source_ref,
        1_700_000_000_000_000,
    )
    writer_entered = threading.Event()
    release_writer = threading.Event()
    context_exit_thread_ids = []
    original_writer_context = container.persistence_factory.writer_repositories

    @contextmanager
    def gated_writer_context():
        try:
            with original_writer_context() as repositories:
                writer_entered.set()
                if not release_writer.wait(3):
                    raise TimeoutError("test did not release the Writer context")
                yield repositories
        finally:
            context_exit_thread_ids.append(threading.get_ident())

    container.persistence_factory.writer_repositories = gated_writer_context
    assert pipeline.start(session).ok
    assert writer_entered.wait(2)

    first_result = container.shutdown()
    second_result = container.shutdown()

    assert first_result.pipeline_report is not None
    assert first_result.pipeline_report.status is ShutdownStatus.INCOMPLETE_TIMEOUT
    assert second_result is first_result
    assert container.database.is_open
    assert managed_handlers(root_logger)
    with pytest.raises(RuntimeError, match="после начала shutdown"):
        container.create_capture_pipeline(EmptyCaptureSource(), EmptyDecoder(), clock=lambda: 1)

    release_writer.set()
    assert pipeline._writer is not None
    assert pipeline._writer.wait_done(3)
    assert not pipeline.is_running()
    assert context_exit_thread_ids == [pipeline._writer._thread.ident]
    assert container.shutdown() is first_result
    assert container.database.is_open
    assert managed_handlers(root_logger)


def test_successful_pipeline_shutdown_precedes_database_then_logging(monkeypatch, root_logger):
    container = build_container({})
    calls = []
    pipeline = PipelineStub(ShutdownReport(ShutdownStatus.COMPLETED), calls=calls)
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)
    database_close = container.database.close

    def close_database():
        calls.append("database_close")
        assert not pipeline.running
        database_close()

    def close_logging():
        calls.append("logging_close")

    monkeypatch.setattr(container.database, "close", close_database)
    monkeypatch.setattr(container_module, "shutdown_logging", close_logging)

    result = container.shutdown()

    assert result.successful
    assert calls == ["pipeline_shutdown", ("is_running", False), "database_close", "logging_close"]


def test_incomplete_timeout_keeps_database_and_logging_open_and_is_cached(monkeypatch, root_logger):
    container = build_container({})
    report = ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT, detail="writer still running")
    pipeline = PipelineStub(report, running=True)
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)
    close_calls = []
    monkeypatch.setattr(container.database, "close", lambda: close_calls.append("database"))

    first_result = container.shutdown()
    second_result = container.shutdown()

    assert not first_result.successful
    assert first_result.pipeline_report is report
    assert second_result is first_result
    assert pipeline.calls == ["pipeline_shutdown", ("is_running", True)]
    assert close_calls == []
    assert container.database.is_open
    assert managed_handlers(root_logger)


def test_timeout_does_not_close_writer_connection_from_container_thread(root_logger):
    container = build_container({})
    report = ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT, detail="writer still running")
    pipeline = PipelineStub(report, running=True)
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)
    writer_ready = threading.Event()
    release_writer = threading.Event()
    writer_closed_ids = []

    def writer_scope():
        connection = container.database.open_writer()
        writer_ready.set()
        if release_writer.wait(2):
            connection.close()
            writer_closed_ids.append(threading.get_ident())

    writer_thread = threading.Thread(target=writer_scope)
    writer_thread.start()
    assert writer_ready.wait(2)

    result = container.shutdown()
    release_writer.set()
    writer_thread.join(2)

    assert not writer_thread.is_alive()
    assert not result.successful
    assert container.database.is_open
    assert writer_closed_ids and writer_closed_ids[0] != container._lifecycle.owner_thread_id


def test_incomplete_report_keeps_resources_open_even_if_threads_finish_before_inspection(
    root_logger,
):
    container = build_container({})
    report = ShutdownReport(ShutdownStatus.INCOMPLETE_TIMEOUT, detail="deadline elapsed")
    pipeline = PipelineStub(report, running=False)
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)

    result = container.shutdown()

    assert not result.successful
    assert result.pipeline_report is report
    assert container.database.is_open
    assert managed_handlers(root_logger)


def test_pipeline_shutdown_exception_does_not_close_resources_when_threads_live(root_logger):
    container = build_container({})
    pipeline = PipelineStub(running=True, error=RuntimeError("pipeline shutdown failed"))
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)

    result = container.shutdown()

    assert not result.successful
    assert isinstance(result.error, RuntimeError)
    assert result.pipeline_report is None
    assert container.database.is_open
    assert managed_handlers(root_logger)


def test_pipeline_failure_with_all_threads_stopped_still_reports_failure(root_logger):
    container = build_container({})
    pipeline = PipelineStub(ShutdownReport(ShutdownStatus.FAILED), running=False)
    container._lifecycle.pipeline = cast(CapturePipeline, pipeline)

    result = container.shutdown()

    assert not result.successful
    assert result.pipeline_report is not None
    assert result.pipeline_report.status is ShutdownStatus.FAILED
    assert not container.database.is_open
    assert managed_handlers(root_logger) == []


def test_database_close_error_keeps_logging_open_and_is_cached(monkeypatch, root_logger):
    container = build_container({})
    close_calls = []

    def fail_close():
        close_calls.append("database")
        raise OSError("database close failed")

    monkeypatch.setattr(container.database, "close", fail_close)

    first_result = container.shutdown()
    second_result = container.shutdown()

    assert not first_result.successful
    assert isinstance(first_result.error, OSError)
    assert second_result is first_result
    assert close_calls == ["database"]
    assert managed_handlers(root_logger)


def test_shutdown_from_non_owner_thread_does_not_close_database(root_logger):
    container = build_container({})
    result_holder = []
    completed = threading.Event()

    def call_shutdown():
        result_holder.append(container.shutdown())
        completed.set()

    thread = threading.Thread(target=call_shutdown)
    thread.start()
    assert completed.wait(2)
    thread.join(2)

    assert len(result_holder) == 1
    assert not result_holder[0].successful
    assert isinstance(result_holder[0].error, RuntimeError)
    assert container.database.is_open
    assert container.shutdown().successful


def test_pipeline_creation_racing_shutdown_is_serialized(monkeypatch, root_logger):
    container = build_container({})
    constructor_entered = threading.Event()
    release_constructor = threading.Event()
    shutdown_waiting_for_lock = threading.Event()
    creation_results = []

    class BlockingPipeline(PipelineStub):
        def __init__(self, **kwargs):
            self.dependencies = kwargs
            constructor_entered.set()
            if not release_constructor.wait(3):
                raise TimeoutError("test did not release the pipeline constructor")
            super().__init__(ShutdownReport(ShutdownStatus.COMPLETED), running=False)

    monkeypatch.setattr(container_module, "CapturePipeline", BlockingPipeline)

    def create_pipeline():
        creation_results.append(
            container.create_capture_pipeline(EmptyCaptureSource(), EmptyDecoder(), clock=lambda: 1)
        )

    creator = threading.Thread(target=create_pipeline)
    creator.start()
    assert constructor_entered.wait(2)

    class SignallingLock:
        def __init__(self, inner):
            self.inner = inner
            self.signal_next_acquire = False

        def __enter__(self):
            if self.signal_next_acquire:
                shutdown_waiting_for_lock.set()
            self.inner.acquire()
            return self

        def __exit__(self, exc_type, exc, traceback):
            self.inner.release()

    signalling_lock = SignallingLock(container._lifecycle.lock)
    container._lifecycle.lock = signalling_lock

    def release_when_shutdown_waits():
        if shutdown_waiting_for_lock.wait(2):
            release_constructor.set()

    releaser = threading.Thread(target=release_when_shutdown_waits)
    releaser.start()
    signalling_lock.signal_next_acquire = True
    result = container.shutdown()
    creator.join(2)
    releaser.join(2)

    assert not creator.is_alive()
    assert not releaser.is_alive()
    assert len(creation_results) == 1
    assert container._lifecycle.pipeline is creation_results[0]
    assert result.pipeline_report is not None
    assert result.pipeline_report.status is ShutdownStatus.COMPLETED
    assert result.successful
    assert not container.database.is_open


def test_container_exposes_controller_on_the_same_use_cases(root_logger):
    container = build_container({})

    assert isinstance(container.controller, AnalysisController)
    assert container.controller._analyze_1d is container.analyze_1d
    assert container.controller._analyze_2d is container.analyze_2d
    assert container.controller._analyze_string is container.analyze_string
    assert container.controller._export is container.export


def test_controller_and_container_share_one_history(root_logger):
    container = build_container({})

    container.controller.analyze_text("Cyber Security 2026!")

    assert [record.kind for record in container.history.entries()] == [OperationKind.STRING]
    assert container.history.totals().strings == 1


def test_window_spec_comes_from_settings(root_logger):
    container = build_container(
        {
            "CTA_WINDOW_TITLE": "Свой заголовок",
            "CTA_WINDOW_WIDTH": "1280",
            "CTA_WINDOW_HEIGHT": "800",
        }
    )

    assert isinstance(container.window, WindowSpec)
    assert container.window == WindowSpec(title="Свой заголовок", width=1280, height=800)


def test_window_spec_defaults_match_settings_defaults(root_logger):
    container = build_container({})

    assert container.window.width == Settings.from_env({}).window_width
    assert container.window.height == Settings.from_env({}).window_height
    assert container.window.title == Settings.from_env({}).window_title


def test_controller_export_directory_and_format_come_from_settings(root_logger, tmp_path):
    container = build_container(
        {"CTA_EXPORT_DIR": str(tmp_path / "выгрузка"), "CTA_EXPORT_FORMAT": "json"}
    )

    assert container.controller.suggest_export_path(ExportFormat.CSV) == (
        tmp_path / "выгрузка" / "analysis.csv"
    )
    assert container.controller.preferred_export_format() is ExportFormat.JSON


def test_run_delegates_to_presentation_with_controller_and_spec(root_logger, monkeypatch):
    container = build_container({})
    calls = []

    def fake_run_gui(controller, spec):
        calls.append((controller, spec))
        return 7

    monkeypatch.setattr(container_module, "run_gui", fake_run_gui)

    assert container.run() == 7
    assert calls == [(container.controller, container.window)]
