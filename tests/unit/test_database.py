"""Автономные тесты SQLite-базы (план M10 §5.6, §7 шаг 2; AD-5, AD-7, AD-8, ADR-4).

Файл не использует общих фикстур (``conftest.py`` запрещён). Поведение проверено на
Windows — постановка Шага 2 требует именно этого: ``app.lock`` здесь реализован
через ``msvcrt.locking``, а локальность файловой системы — через ``GetDriveTypeW``.
"""

import contextlib
import errno
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from cybertraffic_analyzer.domain.exceptions import CaptureError
from cybertraffic_analyzer.infrastructure.persistence import database as dbmod
from cybertraffic_analyzer.infrastructure.persistence.database import (
    Database,
    DatabaseError,
    DatabaseLockError,
    DatabaseStartupError,
    Migration,
    validate_migrations,
)

TIMEOUT_SECONDS = 60

# Каталог src/ вычисляется из расположения самого модуля, чтобы дочерний процесс
# импортировал пакет по тому же каноническому пути, что и тесты.
SRC_DIR = Path(dbmod.__file__).resolve().parents[3]

# Вспомогательный скрипт тестов блокировки запускается реальным отдельным процессом
# Python: блокировка ``msvcrt`` проверяется между процессами, а не только в процессе
# теста. Вывод — только ASCII-маркеры, чтобы не зависеть от кодовой консоли.
_LOCK_SCRIPT = """
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[2])

from cybertraffic_analyzer.infrastructure.persistence.database import (
    Database,
    DatabaseLockError,
)

data_dir = Path(sys.argv[1])
database = Database(data_dir=data_dir)
try:
    database.open()
except DatabaseLockError:
    print("CONFLICT", flush=True)
    raise SystemExit(3)

(data_dir / "holder.ready").write_text("ready", encoding="utf-8")
print("LOCKED", flush=True)
if len(sys.argv) > 3 and sys.argv[3] == "hold":
    time.sleep(30)
"""


class RecordingLogger:
    """Заглушка порта ``AnalysisLogger``: собирает записи в список кортежей."""

    def __init__(self):
        self.records = []

    def info(self, message, /, **fields):
        self.records.append(("info", message, fields))

    def warning(self, message, /, **fields):
        self.records.append(("warning", message, fields))

    def error(self, message, /, **fields):
        self.records.append(("error", message, fields))


class FakePath:
    """Путь-двойник с POSIX-представлением: проверка ``/proc/mounts`` на Windows."""

    def __init__(self, text):
        self._text = text

    def absolute(self):
        return self

    def __str__(self):
        return self._text


def make_database(tmp_path, logger=None, **kwargs):
    return Database(data_dir=tmp_path / "data", logger=logger, **kwargs)


def open_database(tmp_path, logger=None, **kwargs):
    database = make_database(tmp_path, logger=logger, **kwargs)
    database.open()
    return database


def wal_path_of(database):
    return database.database_path.with_name(f"{database.database_path.name}-wal")


def shm_path_of(database):
    return database.database_path.with_name(f"{database.database_path.name}-shm")


def page_bytes(database):
    """Размер файловых страниц базы, измеренный вне проверяемого модуля."""
    connection = sqlite3.connect(database.database_path)
    try:
        count = int(connection.execute("PRAGMA page_count").fetchone()[0])
        size = int(connection.execute("PRAGMA page_size").fetchone()[0])
    finally:
        connection.close()
    return count * size


def table_names(connection):
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    return {row[0] for row in rows}


def index_names(connection):
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%' ORDER BY name"
    ).fetchall()
    return {row[0] for row in rows}


def insert_session(connection, session_id, *, state="open", finished_at_us=None):
    connection.execute(
        'INSERT INTO "CAPTURE_SESSION" (id, source_kind, source_ref, pcap_path, '
        "pcap_sha256, started_at_us, finished_at_us, state) "
        "VALUES (?, 'pcap', 'ref', 'path', 'sha', 100, ?, ?)",
        (session_id, finished_at_us, state),
    )


def raw_version(path):
    """``user_version`` файла базы через обычное соединение, минуя модуль."""
    connection = sqlite3.connect(path)
    try:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])
    finally:
        connection.close()


def raw_tables(path):
    """Имена таблиц файла базы через обычное соединение, минуя модуль."""
    connection = sqlite3.connect(path)
    try:
        return table_names(connection)
    finally:
        connection.close()


def write_lock_script(tmp_path):
    script = tmp_path / "tools" / "lock_helper.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(_LOCK_SCRIPT, encoding="utf-8")
    return script


def lock_argv(script, data_dir, *extra):
    return [sys.executable, str(script), str(data_dir), str(SRC_DIR), *extra]


def run_lock_script(script, data_dir, *extra):
    return subprocess.run(
        lock_argv(script, data_dir, *extra),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
    )


def start_holder(script, data_dir):
    """Запускает процесс-владельец ``app.lock`` и ждёт файл готовности.

    Готовность берётся из файла, а не из ``stdout``: чтение ``Popen.stdout``
    блокирует тест до завершения дочернего процесса.
    """
    process = subprocess.Popen(
        lock_argv(script, data_dir, "hold"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    ready = data_dir / "holder.ready"
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while not ready.exists():
        if process.poll() is not None:
            pytest.fail(f"владелец блокировки завершился раньше времени: rc={process.returncode}")
        if time.monotonic() > deadline:
            pytest.fail("владелец блокировки не создал файл готовности")
        time.sleep(0.05)
    return process


def stop_holder(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=TIMEOUT_SECONDS)


def test_open_creates_directory_database_and_lock(tmp_path):
    database = open_database(tmp_path)
    try:
        assert database.is_open
        assert database.data_dir.is_dir()
        assert database.database_path.exists()
        assert database.lock_path.exists()
    finally:
        database.close()


def test_open_is_idempotent_and_close_before_open_is_harmless(tmp_path):
    database = make_database(tmp_path)
    database.close()
    database.open()
    database.open()
    assert database.is_open
    database.close()
    assert not database.is_open


def test_close_releases_lock_keeps_file_and_records_pid(tmp_path):
    database = open_database(tmp_path)
    lock_path = database.lock_path
    database.close()
    database.close()

    assert not database.is_open
    assert lock_path.exists(), "файл app.lock не удаляется (AD-5)"
    # Содержимое читается только после close(): пока процесс держит
    # msvcrt.locking(), Windows не даёт повторно открыть файл на чтение.
    assert str(os.getpid()) in lock_path.read_text(encoding="utf-8")
    again = make_database(tmp_path)
    again.open()
    again.close()


def test_reopen_after_close_is_allowed(tmp_path):
    first = open_database(tmp_path)
    first.close()
    second = open_database(tmp_path)
    try:
        assert second.current_version == dbmod.MIGRATIONS[-1].version
    finally:
        second.close()


def test_current_version_is_zero_before_file_exists(tmp_path):
    assert make_database(tmp_path).current_version == 0


def test_writer_connection_pragmas(tmp_path):
    database = open_database(tmp_path, busy_timeout_ms=4321)
    try:
        connection = database.open_writer()
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 4321
        # synchronous = 1 — это NORMAL (ADR-8), не FULL и не OFF.
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 1
    finally:
        database.close()


def test_read_only_connection_pragmas_and_write_blocked(tmp_path):
    database = open_database(tmp_path, busy_timeout_ms=2222)
    try:
        connection = database.open_read_only()
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 2222
        with pytest.raises(sqlite3.Error):
            connection.execute("INSERT INTO \"SETTING\" VALUES ('k', '1')")
    finally:
        connection.close()
        database.close()


def test_database_created_outside_wal_opens_without_false_corruption(tmp_path):
    """База из бэкапа (journal_mode=delete) не должна считаться повреждённой.

    Проверка целостности открывается в mode=ro: попытка задать WAL на таком
    соединении дала бы «attempt to write a readonly database».
    """
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    seed = sqlite3.connect(data_dir / dbmod.DB_FILE_NAME)
    seed.execute("CREATE TABLE marker (x INTEGER)")
    seed.commit()
    seed.close()
    assert (
        sqlite3.connect(data_dir / dbmod.DB_FILE_NAME).execute("PRAGMA journal_mode").fetchone()[0]
        == "delete"
    )

    database = make_database(tmp_path)
    database.open()
    try:
        connection = database.open_read_only()
        assert "marker" in table_names(connection)
        connection.close()
        writer = database.open_writer()
        assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    finally:
        database.close()


def test_foreign_keys_are_enforced_on_every_connection(tmp_path):
    database = open_database(tmp_path)
    try:
        writer = database.open_writer()
        reader = database.open_read_only()
        assert writer.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert reader.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError):
            writer.execute(
                'INSERT INTO "FLOW" (session_id, src_addr, dst_addr, protocol, '
                "first_seen_us, last_seen_us) VALUES (4242, 'a', 'b', 'tcp', 1, 2)"
            )
        reader.close()
    finally:
        database.close()


def test_empty_database_migrates_to_latest(tmp_path):
    database = open_database(tmp_path)
    try:
        assert database.current_version == dbmod.MIGRATIONS[-1].version
        connection = database.open_read_only()
        assert table_names(connection) == {
            "CAPTURE_SESSION",
            "FLOW",
            "SECURITY_EVENT",
            "SECURITY_INCIDENT",
            "DETECTION_RULE",
            "SETTING",
        }
        assert index_names(connection) == {
            "idx_flow_session",
            "idx_flow_tuple",
            "idx_flow_state",
            "idx_event_time",
            "idx_event_severity",
            "idx_event_rule",
            "idx_event_suppression",
            "idx_session_state",
        }
        connection.close()
    finally:
        database.close()


def test_sequential_migration_from_intermediate_version(tmp_path, monkeypatch):
    database = make_database(tmp_path)
    database.data_dir.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database.database_path)
    connection.execute(dbmod._SCHEMA_V1[0])
    insert_session(connection, 7, state="closed", finished_at_us=50)
    connection.execute("PRAGMA user_version = 1")
    connection.commit()
    connection.close()

    monkeypatch.setattr(
        dbmod,
        "MIGRATIONS",
        (
            Migration(version=1, statements=()),
            Migration(version=2, statements=dbmod._SCHEMA_V1[1:]),
        ),
    )
    database.open()
    try:
        assert database.current_version == 2
        reader = database.open_read_only()
        row = reader.execute('SELECT state FROM "CAPTURE_SESSION" WHERE id = 7').fetchone()
        assert row == ("closed",)
        assert "FLOW" in table_names(reader)
        reader.close()
    finally:
        database.close()


def test_reopen_does_not_reapply_migrations(tmp_path):
    database = open_database(tmp_path)
    writer = database.open_writer()
    writer.execute("INSERT INTO \"SETTING\" VALUES ('marker', '7')")
    writer.commit()
    database.close()

    database.open()
    try:
        reader = database.open_read_only()
        value = reader.execute("SELECT value_json FROM \"SETTING\" WHERE key = 'marker'").fetchone()
        assert value == ("7",)
        assert database.current_version == dbmod.MIGRATIONS[-1].version
        reader.close()
    finally:
        database.close()


def test_broken_migration_rolls_back_and_refuses_start(tmp_path, monkeypatch):
    monkeypatch.setattr(
        dbmod,
        "MIGRATIONS",
        (
            Migration(version=1, statements=dbmod._SCHEMA_V1),
            Migration(
                version=2,
                statements=(
                    'CREATE TABLE "good_table" ("id" INTEGER PRIMARY KEY)',
                    "CREATE TABLE broken (this syntax is not SQL)",
                ),
            ),
        ),
    )
    database = make_database(tmp_path)
    with pytest.raises(DatabaseStartupError) as excinfo:
        database.open()

    assert "не применилась" in str(excinfo.value)
    assert "версии 2" in str(excinfo.value)
    assert not database.is_open
    assert database.database_path.exists()
    assert raw_version(database.database_path) == 1
    assert "good_table" not in raw_tables(database.database_path)


def test_broken_first_migration_leaves_empty_file_and_refuses_start(tmp_path, monkeypatch):
    monkeypatch.setattr(
        dbmod,
        "MIGRATIONS",
        (Migration(version=1, statements=("CREATE TABLE broken (this syntax is not SQL)",)),),
    )
    database = make_database(tmp_path)
    with pytest.raises(DatabaseStartupError):
        database.open()

    assert not database.is_open
    assert raw_version(database.database_path) == 0
    assert raw_tables(database.database_path) == set()


def test_newer_user_version_opens_read_only(tmp_path):
    logger = RecordingLogger()
    database = open_database(tmp_path, logger=logger)
    connection = database.open_writer()
    connection.execute("PRAGMA user_version = 99")
    connection.commit()
    database.close()

    database.open()
    try:
        assert database.is_read_only
        assert database.read_only_reason == "база новее программы"
        with pytest.raises(DatabaseError):
            database.open_writer()
        with pytest.raises(DatabaseError):
            database.sweep_orphans(1)
        assert database.wal_checkpoint() is False
        reader = database.open_read_only()
        assert database.current_version == 99
        reader.close()
    finally:
        database.close()

    assert not database.is_read_only
    assert database.read_only_reason == ""
    assert [record[1] for record in logger.records if record[0] == "info"] == [
        "База открыта в режиме только чтения"
    ]


def test_corrupted_file_refuses_start_and_is_not_deleted(tmp_path):
    database = make_database(tmp_path)
    database.data_dir.mkdir(parents=True, exist_ok=True)
    database.database_path.write_bytes(b"not a sqlite database file" * 64)

    with pytest.raises(DatabaseStartupError) as excinfo:
        database.open()

    assert "поврежд" in str(excinfo.value)
    assert not isinstance(excinfo.value, sqlite3.Error)
    assert database.database_path.exists()
    assert not database.is_open


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeConnection:
    """Соединение, чей ``integrity_check`` возвращает список повреждений."""

    def __init__(self, rows):
        self._rows = rows
        self.closed = False

    def execute(self, statement):
        return _FakeCursor(self._rows)

    def close(self):
        self.closed = True


def test_integrity_check_with_damage_refuses_start(tmp_path, monkeypatch):
    database = make_database(tmp_path)
    database.data_dir.mkdir(parents=True, exist_ok=True)
    database.database_path.write_bytes(b"")

    connection = _FakeConnection([("*** first problem",), ("*** second problem",)])
    monkeypatch.setattr(Database, "_connect", lambda self, **kwargs: connection)

    with pytest.raises(DatabaseStartupError) as excinfo:
        database.open()

    assert "поврежд" in str(excinfo.value)
    assert "first problem" in str(excinfo.value)
    assert connection.closed
    assert not database.is_open


def test_size_bytes_counts_pages_and_wal_but_not_shm(tmp_path):
    database = open_database(tmp_path)
    try:
        writer = database.open_writer()
        writer.execute("INSERT INTO \"SETTING\" VALUES ('big', ?)", ("x" * 400_000,))
        writer.commit()
        assert shm_path_of(database).exists(), "ожидался файл -shm при активном WAL"

        expected = page_bytes(database) + wal_path_of(database).stat().st_size
        assert database.size_bytes() == expected
    finally:
        database.close()


def test_size_limit_refuses_with_russian_message_and_keeps_data(tmp_path):
    database = open_database(tmp_path, db_max_mb=1)
    try:
        writer = database.open_writer()
        writer.execute("INSERT INTO \"SETTING\" VALUES ('big', ?)", ("x" * 3_000_000,))
        writer.commit()

        with pytest.raises(DatabaseError) as excinfo:
            database.ensure_within_size_limit()
        assert "лимит" in str(excinfo.value)
        assert "retention" in str(excinfo.value)

        reader = database.open_read_only()
        kept = reader.execute("SELECT value_json FROM \"SETTING\" WHERE key = 'big'").fetchone()
        assert kept is not None, "данные при лимите не удаляются"
        reader.close()
    finally:
        database.close()


def test_size_limit_passes_below_limit(tmp_path):
    database = open_database(tmp_path, db_max_mb=5)
    try:
        database.ensure_within_size_limit()
    finally:
        database.close()


def test_sqlite_errors_never_escape_from_public_api(tmp_path):
    database = make_database(tmp_path)
    with pytest.raises(DatabaseError):
        database.sweep_orphans(1)
    with pytest.raises(DatabaseError):
        database.open_writer()
    with pytest.raises(DatabaseError):
        database.size_bytes()
    with pytest.raises(DatabaseError):
        database.open_read_only()
    assert database.wal_checkpoint() is False

    database.open()
    try:
        database.database_path.unlink()
        with pytest.raises(DatabaseError):
            database.size_bytes()
        with pytest.raises(DatabaseError):
            database.sweep_orphans(1)
        with contextlib.suppress(DatabaseError):
            database.wal_checkpoint()
    finally:
        database.close()


def test_internal_operations_do_not_leak_connections(tmp_path):
    database = open_database(tmp_path)
    try:
        for _ in range(5):
            database.sweep_orphans(1)
            database.size_bytes()
            database.wal_checkpoint()
            reader = database.open_read_only()
            reader.close()
        assert database._tracked == []

        writer = database.open_writer()
        assert database._tracked == [writer]
    finally:
        database.close()

    assert database._tracked == []


def test_lock_conflict_in_process_and_after_release(tmp_path):
    first = open_database(tmp_path)
    second = make_database(tmp_path)
    with pytest.raises(DatabaseLockError) as excinfo:
        second.open()
    assert "Другой экземпляр уже запущен" in str(excinfo.value)
    assert not second.is_open

    first.close()
    second.open()
    try:
        assert second.is_open
    finally:
        second.close()


def test_lock_conflict_between_real_processes(tmp_path):
    script = write_lock_script(tmp_path)
    data_dir = tmp_path / "data"
    holder = start_holder(script, data_dir)
    try:
        challenger = run_lock_script(script, data_dir)
        assert challenger.returncode == 3
        assert "CONFLICT" in challenger.stdout
    finally:
        stop_holder(holder)


@pytest.mark.skipif(os.name != "nt", reason="тест убивает процесс через taskkill /F")
def test_lock_survives_owner_kill_and_next_launch_wins(tmp_path):
    script = write_lock_script(tmp_path)
    data_dir = tmp_path / "data"
    holder = start_holder(script, data_dir)
    try:
        assert (data_dir / "app.lock").exists()
        subprocess.run(
            ["taskkill", "/F", "/PID", str(holder.pid)],
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
        )
        holder.wait(timeout=TIMEOUT_SECONDS)

        assert (data_dir / "app.lock").exists(), "файл блокировки не удаляется даже после kill"
        challenger = run_lock_script(script, data_dir)
        assert challenger.returncode == 0
        assert "LOCKED" in challenger.stdout
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=TIMEOUT_SECONDS)


@pytest.mark.skipif(sys.platform != "win32", reason="msvcrt существует только на Windows")
def test_filesystem_without_locking_support_refuses_start(tmp_path, monkeypatch):
    import msvcrt

    def deny_blocking(fd, mode, size):
        raise OSError(errno.EPERM, "блокировка не поддерживается")

    monkeypatch.setattr(msvcrt, "locking", deny_blocking)
    database = make_database(tmp_path)

    with pytest.raises(DatabaseStartupError) as excinfo:
        database.open()
    assert "не поддерживает" in str(excinfo.value)
    assert not database.is_open


@pytest.mark.skipif(sys.platform != "win32", reason="разбор errno специфичен для msvcrt")
@pytest.mark.parametrize(
    ("error_number", "expected"),
    [(errno.EACCES, True), (errno.EDEADLK, True), (errno.EPERM, False), (errno.ENOENT, False)],
)
def test_lock_conflict_detection_by_errno(error_number, expected):
    assert dbmod._looks_like_lock_conflict(OSError(error_number, "проблема")) is expected


@pytest.mark.skipif(sys.platform != "win32", reason="проверка GetDriveTypeW специфична для Windows")
def test_windows_probe_treats_temp_directory_as_local(tmp_path):
    assert dbmod._has_network_filesystem(tmp_path) is False


def test_network_filesystem_is_refused_before_lock_is_taken(tmp_path, monkeypatch):
    monkeypatch.setattr(dbmod, "_has_network_filesystem", lambda path: True)
    database = make_database(tmp_path)

    with pytest.raises(CaptureError) as excinfo:
        database.open()

    assert "сетевом диске" in str(excinfo.value)
    assert "CTA_DATA_DIR" in str(excinfo.value)
    assert not database.is_open
    assert not database.lock_path.exists()


def test_network_probe_delegates_to_proc_mounts_on_linux(monkeypatch):
    monkeypatch.setattr(dbmod.sys, "platform", "linux")
    seen = []

    def fake_probe(path):
        seen.append(path)
        return True

    monkeypatch.setattr(dbmod, "_linux_mount_is_network", fake_probe)
    assert dbmod._has_network_filesystem(FakePath("/data/x")) is True
    assert len(seen) == 1
    assert str(seen[0]) == "/data/x"


#: Таблица монтирований для проверок Linux-ветки: сетевой тип ближе по префиксу,
#: чем корневое монтирование, и локальный тип ещё ближе.
_MOUNTS_TEXT = (
    "dev / ext4 rw 0 0\n"
    "srv /data cifs rw 0 0\n"
    "srv2 /data/other nfs4 rw 0 0\n"
    "srv3 /data/other/cache tmpfs rw 0 0\n"
    "broken line\n"
)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/data", True),
        ("/data/x", True),
        ("/data/other/x", True),
        ("/data/other/cache/x", False),
        ("/home/x", False),
    ],
)
def test_linux_mount_probe_classifies_by_longest_prefix(monkeypatch, target, expected):
    monkeypatch.setattr(dbmod, "_proc_mounts_text", lambda: _MOUNTS_TEXT)
    assert dbmod._linux_mount_is_network(FakePath(target)) is expected


def test_linux_mount_probe_ignores_malformed_lines(monkeypatch):
    monkeypatch.setattr(dbmod, "_proc_mounts_text", lambda: "dev /data cifs extra\n")
    assert dbmod._linux_mount_is_network(FakePath("/data/x")) is True


def test_linux_mount_probe_tolerates_missing_procfs(monkeypatch):
    def boom():
        raise OSError("нет procfs")

    monkeypatch.setattr(dbmod, "_proc_mounts_text", boom)
    assert dbmod._linux_mount_is_network(FakePath("/data/x")) is False


def test_sweep_orphans_marks_only_orphans_and_is_idempotent(tmp_path):
    database = open_database(tmp_path)
    try:
        writer = database.open_writer()
        insert_session(writer, "1")
        insert_session(writer, "2", state="closed", finished_at_us=50)
        insert_session(writer, "3", state="failed", finished_at_us=60)
        insert_session(writer, "4", state="closing")
        writer.commit()

        # Сирота — любая сессия без зафиксированного завершения, включая
        # «closing»: доменный инвариант (NETWORK_DOMAIN §36) требует, чтобы
        # finished_at_us был заполнён ровно в терминальном состоянии.
        assert database.sweep_orphans(123456) == 2
        assert database.sweep_orphans(123457) == 0

        row = writer.execute(
            'SELECT state, finished_at_us, last_error FROM "CAPTURE_SESSION" WHERE id = 1'
        ).fetchone()
        assert row == ("failed", 123456, "завершение не зафиксировано (аварийный останов)")
        crashed_closing = writer.execute(
            'SELECT state, finished_at_us, last_error FROM "CAPTURE_SESSION" WHERE id = 4'
        ).fetchone()
        assert crashed_closing == (
            "failed",
            123456,
            "завершение не зафиксировано (аварийный останов)",
        )
        untouched = writer.execute(
            'SELECT id, state, finished_at_us FROM "CAPTURE_SESSION" WHERE id IN (2, 3) ORDER BY id'
        ).fetchall()
        assert untouched == [("2", "closed", 50), ("3", "failed", 60)]
    finally:
        database.close()


def test_sweep_runs_automatically_on_reopen(tmp_path):
    database = open_database(tmp_path)
    writer = database.open_writer()
    insert_session(writer, 1)
    writer.commit()
    database.close()

    database.open()
    try:
        reader = database.open_read_only()
        row = reader.execute(
            'SELECT state, last_error FROM "CAPTURE_SESSION" WHERE id = 1'
        ).fetchone()
        assert row == ("failed", "завершение не зафиксировано (аварийный останов)")
        reader.close()
    finally:
        database.close()


def test_wal_checkpoint_truncates_wal(tmp_path):
    database = open_database(tmp_path)
    try:
        writer = database.open_writer()
        writer.execute("INSERT INTO \"SETTING\" VALUES ('big', ?)", ("x" * 400_000,))
        writer.commit()
        assert database.wal_checkpoint() is True
        wal = wal_path_of(database)
        assert not wal.exists() or wal.stat().st_size == 0
    finally:
        database.close()


def test_wal_checkpoint_is_false_when_closed(tmp_path):
    assert make_database(tmp_path).wal_checkpoint() is False


def test_context_manager_opens_and_closes(tmp_path):
    database = make_database(tmp_path)
    with database as entered:
        assert entered is database
        assert database.is_open
    assert not database.is_open


def test_context_manager_closes_after_body_error(tmp_path):
    database = make_database(tmp_path)
    with pytest.raises(RuntimeError), database:
        raise RuntimeError("сбой обработки")
    assert not database.is_open
    assert database._tracked == []


def test_paths_and_defaults(tmp_path):
    database = Database(data_dir=tmp_path / "data")
    assert database.database_path.name == "cybertraffic.db"
    assert database.lock_path.name == "app.lock"
    assert database.limit_bytes == 500 * 1024 * 1024
    assert dbmod.DEFAULT_DB_MAX_MB == 500
    assert dbmod.DEFAULT_BUSY_TIMEOUT_MS == 5_000
    assert database.current_version == 0


def test_constructor_validation(tmp_path):
    with pytest.raises(ValueError, match="db_max_mb"):
        Database(data_dir=tmp_path / "data", db_max_mb=0)
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        Database(data_dir=tmp_path / "data", busy_timeout_ms=-1)


def test_validate_migrations_rejects_gap_duplicate_and_wrong_first():
    with pytest.raises(ValueError, match="подряд"):
        one = Migration(version=1, statements=())
        three = Migration(version=3, statements=())
        validate_migrations((one, three))
    with pytest.raises(ValueError, match="подряд"):
        validate_migrations(
            (Migration(version=1, statements=()), Migration(version=1, statements=()))
        )
    with pytest.raises(ValueError, match="подряд"):
        validate_migrations((Migration(version=2, statements=()),))

    validate_migrations(())
    validate_migrations((Migration(version=1, statements=()), Migration(version=2, statements=())))


def test_shipped_migrations_are_forward_only_and_complete():
    versions = [migration.version for migration in dbmod.MIGRATIONS]
    assert versions == list(range(1, len(dbmod.MIGRATIONS) + 1))
    assert dbmod.MIGRATIONS[0].statements == dbmod._SCHEMA_V1
    assert all(migration.statements for migration in dbmod.MIGRATIONS)
