"""База данных SQLite: открытие, PRAGMA, миграции, app.lock и обслуживание (план M10 §5.6).

Реализует §5.6 плана M10, ADR-4/ADR-8 (план §11.2, §13.7), AD-5 (план §13.5),
AD-7/AD-8 (план §13.6, §13.8) и схему v1 (PLATFORM_ARCHITECTURE §6, M7.1 §4):

* открытие каталога и файла, проверка локальности файловой системы (сетевой путь —
  отказ с русским сообщением, а не тихая порча WAL — M7.1 §4);
* ``app.lock`` — единственность экземпляра: неблокирующая блокировка байта файла
  (Windows ``msvcrt.locking``/``LK_NBLCK``, Linux ``fcntl.flock``); дескриптор
  держится всё время жизни процесса, файл не удаляется никогда, по PID ничего
  не проверяется (AD-5);
* PRAGMA на каждом соединении: ``journal_mode=WAL``, ``synchronous=NORMAL``,
  ``foreign_keys=ON``, ``busy_timeout=CTA_BUSY_TIMEOUT_MS``;
* ``PRAGMA integrity_check`` при открытии: повреждение — отказ старта с русским
  сообщением, файл не удаляется и не «чинится» автоматически;
* миграции ``MIGRATIONS`` — только вперёд, без пропусков версий; каждая атомарна:
  ``BEGIN IMMEDIATE`` → DDL/DML → ``PRAGMA user_version=n`` → ``COMMIT``; ошибка —
  автоматический откат и отказ старта; ``user_version`` выше известной — открытие в
  режиме «только чтение» с флагом «база новее программы»;
* обслуживание при открытии по порядку ADR-4: миграции → ``sweep_orphans`` — каждое
  действие на коротком соединении, закрытом до следующего шага (писательское
  соединение создаётся внутри писательного потока на шаге 3);
* учёт размера: ``page_count * page_size`` плюс размер ``-wal`` (``-shm`` не
  учитывается); при достижении лимита — отказ с русским сообщением, данных не
  удаляем, автоусечения нет.

Исключения ``sqlite3.Error`` наружу из модуля не выпускаются: они оборачиваются в
:class:`DatabaseError` (``raise ... from e``). Классы исключений прикладного слоя
``application.pipeline.pipeline_errors`` подключит Шаг 3 (правка application
запрещена постановкой Шага 2).
"""

from __future__ import annotations

import contextlib
import errno
import os
import sqlite3
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from cybertraffic_analyzer.application.ports import AnalysisLogger
from cybertraffic_analyzer.domain.exceptions import CaptureError

#: Имя файла базы; план M10 имя не зафиксировал — выбрано здесь (см. отчёт Шага 2).
DB_FILE_NAME: Final = "cybertraffic.db"

#: Имя файла единственности экземпляра (AD-5, план §13.5).
LOCK_FILE_NAME: Final = "app.lock"

#: Значение по умолчанию ``CTA_DB_MAX_MB`` (план §5.2).
DEFAULT_DB_MAX_MB: Final = 500

#: Значение по умолчанию ``CTA_BUSY_TIMEOUT_MS`` (план §5.2).
DEFAULT_BUSY_TIMEOUT_MS: Final = 5_000

#: Типы монтирований Linux/POSIX, считающиеся сетевыми (AD-7, план §13.6).
_NETWORK_FILESYSTEMS: Final = frozenset(
    {"nfs", "nfs4", "cifs", "smb", "smb3", "ncpfs", "fuse.sshfs", "webdav", "9p", "afs"}
)

#: Код возврата ``GetDriveTypeW`` для сетевого диска (DRIVE_REMOTE).
_DRIVE_TYPE_REMOTE: Final = 2

#: Причина в ``last_error`` при уборке сирот (план §13.1, формулировка фиксирована).
_ORPHAN_ERROR: Final = "завершение не зафиксировано (аварийный останов)"

#: Отказ старта при повреждении файла: не удаляем и не «чиним» (план §5.6).
_CORRUPT_DATABASE_MESSAGE: Final = (
    "Файл базы данных повреждён или не является базой SQLite. Исправление и удаление "
    "не выполняются: восстановите файл из резервной копии"
)

#: Сообщение флага режима «только чтение» (план §5.6).
_READ_ONLY_REASON: Final = "база новее программы"

#: Отказ старта, когда ``app.lock`` уже занят (AD-5, план §13.5).
_LOCK_CONFLICT_MESSAGE: Final = (
    "Другой экземпляр уже запущен: файл блокировки занят, повторный запуск запрещён"
)

#: SQL схемы версии 1: шесть таблиц (PLATFORM_ARCHITECTURE §6) и восемь индексов
#: (пять из §6 плюс три из M7.1 §4). Колонки ``suppression_key`` и ``last_error``
#: отсутствуют в mermaid-схеме §6, но требуются индексом ``idx_event_suppression``
#: и orphan-sweep (план §13.1) — расхождение зафиксировано в отчёте Шага 2.
#: Первичные ключи ``id`` — TEXT, как в нормативной mermaid-схеме §6
#: (``text id PK``): доменные идентификаторы нечисловые
#: (``"{session_id}-flow-{номер}"``, flow_service), INTEGER PRIMARY KEY делал
#: запись невозможной — расхождение Шага 2 исправлено на Шаге 3 до выпуска
#: первых реальных баз, отдельная миграция не требуется.
_SCHEMA_V1: Final = (
    """
    CREATE TABLE "CAPTURE_SESSION" (
        "id" TEXT PRIMARY KEY,
        "source_kind" TEXT NOT NULL,
        "source_ref" TEXT NOT NULL,
        "pcap_path" TEXT NOT NULL,
        "pcap_sha256" TEXT NOT NULL,
        "started_at_us" INTEGER NOT NULL,
        "finished_at_us" INTEGER NULL,
        "state" TEXT NOT NULL CHECK ("state" IN ('open', 'closing', 'closed', 'failed')),
        "frames_received" INTEGER NOT NULL DEFAULT 0,
        "frames_dropped" INTEGER NOT NULL DEFAULT 0,
        "decode_errors" INTEGER NOT NULL DEFAULT 0,
        "last_error" TEXT NULL
    )
    """,
    """
    CREATE TABLE "FLOW" (
        "id" TEXT PRIMARY KEY,
        "session_id" TEXT NOT NULL REFERENCES "CAPTURE_SESSION" ("id"),
        "src_addr" TEXT NOT NULL,
        "dst_addr" TEXT NOT NULL,
        "src_port" INTEGER NULL,
        "dst_port" INTEGER NULL,
        "protocol" TEXT NOT NULL,
        "first_seen_us" INTEGER NOT NULL,
        "last_seen_us" INTEGER NOT NULL,
        "packets_up" INTEGER NOT NULL DEFAULT 0,
        "packets_down" INTEGER NOT NULL DEFAULT 0,
        "bytes_up" INTEGER NOT NULL DEFAULT 0,
        "bytes_down" INTEGER NOT NULL DEFAULT 0,
        "state" TEXT NOT NULL CHECK ("state" IN ('open', 'closed'))
    )
    """,
    """
    CREATE TABLE "SECURITY_EVENT" (
        "id" TEXT PRIMARY KEY,
        "session_id" TEXT NOT NULL REFERENCES "CAPTURE_SESSION" ("id"),
        "rule_id" TEXT NOT NULL REFERENCES "DETECTION_RULE" ("rule_id"),
        "incident_id" TEXT NULL REFERENCES "SECURITY_INCIDENT" ("id"),
        "severity" TEXT NOT NULL,
        "title" TEXT NOT NULL,
        "evidence_json" TEXT NOT NULL,
        "detected_at_us" INTEGER NOT NULL,
        "repeat_count" INTEGER NOT NULL DEFAULT 1,
        "suppressed_until_us" INTEGER NULL,
        "suppression_key" TEXT NOT NULL,
        "status" TEXT NOT NULL CHECK ("status" IN ('new', 'acknowledged', 'closed')),
        "ack_comment" TEXT NULL
    )
    """,
    """
    CREATE TABLE "SECURITY_INCIDENT" (
        "id" TEXT PRIMARY KEY,
        "session_id" TEXT NOT NULL REFERENCES "CAPTURE_SESSION" ("id"),
        "summary" TEXT NOT NULL,
        "opened_at_us" INTEGER NOT NULL,
        "updated_at_us" INTEGER NOT NULL,
        "event_count" INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE "DETECTION_RULE" (
        "rule_id" TEXT PRIMARY KEY,
        "enabled" INTEGER NOT NULL DEFAULT 1,
        "window_ms" INTEGER NOT NULL,
        "threshold" INTEGER NOT NULL,
        "cooldown_ms" INTEGER NOT NULL,
        "params_json" TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE "SETTING" (
        "key" TEXT PRIMARY KEY,
        "value_json" TEXT NOT NULL
    )
    """,
    'CREATE INDEX "idx_flow_session" ON "FLOW" ("session_id", "last_seen_us" DESC)',
    'CREATE INDEX "idx_flow_tuple" ON "FLOW" ("src_addr", "dst_addr", "dst_port")',
    'CREATE INDEX "idx_flow_state" ON "FLOW" ("session_id", "state")',
    'CREATE INDEX "idx_event_time" ON "SECURITY_EVENT" ("detected_at_us" DESC)',
    'CREATE INDEX "idx_event_severity" ON "SECURITY_EVENT" ("severity", "status")',
    'CREATE INDEX "idx_event_rule" ON "SECURITY_EVENT" ("rule_id", "detected_at_us" DESC)',
    'CREATE INDEX "idx_event_suppression" ON "SECURITY_EVENT" '
    '("suppression_key", "detected_at_us" DESC)',
    'CREATE INDEX "idx_session_state" ON "CAPTURE_SESSION" ("state")',
)


class DatabaseError(Exception):
    """Ошибка слоя постоянства SQLite; ``sqlite3.Error`` наружу не выпускается.

    Шаг 3 отобразит классы модуля на исключения конвейера
    ``application.pipeline.pipeline_errors`` (ADR-8); на Шаге 2 правка
    ``application/pipeline/**`` запрещена, поэтому классы живут здесь.
    """


class DatabaseStartupError(DatabaseError):
    """Отказ старта: повреждение базы, провалившаяся миграция, сетевой каталог."""


class DatabaseLockError(DatabaseStartupError):
    """Другой экземпляр приложения уже держит ``app.lock`` (AD-5, план §13.5)."""


@dataclass(frozen=True, slots=True)
class Migration:
    """Одна миграция схемы: номер версии и операторы, исполняемые атомарно.

    Attributes:
        version: значение ``user_version`` после успешного применения.
        statements: SQL-операторы одной транзакции.
    """

    version: int
    statements: tuple[str, ...]


#: M11.4 добавляет отсутствовавший в v1 атрибут доменного incident snapshot.
#: Старую v1 не изменяем: существующие базы докатываются forward migration.
_SCHEMA_V2: Final = (
    'ALTER TABLE "SECURITY_INCIDENT" ADD COLUMN "max_severity" TEXT NOT NULL DEFAULT \'low\'',
)

#: Миграции схемы. Только вперёд, версии последовательны с 1, пропуски запрещены
#: (план §5.6). Проверка последовательности — в :func:`validate_migrations`.
MIGRATIONS: Final = (
    Migration(version=1, statements=_SCHEMA_V1),
    Migration(version=2, statements=_SCHEMA_V2),
)


def validate_migrations(migrations: tuple[Migration, ...]) -> None:
    """Проверяет, что версии миграций идут подряд от 1 без пропусков и дублей.

    Args:
        migrations: кортеж миграций в порядке применения.

    Raises:
        ValueError: первая версия не 1 либо версии идут с пропуском или дублем.
    """
    expected = 1
    for migration in migrations:
        if migration.version != expected:
            msg = (
                f"Миграции должны идти подряд начиная с 1: ожидалась версия {expected}, "
                f"получена версия {migration.version}"
            )
            raise ValueError(msg)
        expected += 1


def _has_network_filesystem(path: Path) -> bool:
    """Принадлежит ли путь сетевой файловой системе (AD-7, план §13.6).

    Windows: ``GetDriveTypeW`` (``DRIVE_REMOTE`` — сетевой диск).
    Linux: longest-prefix по ``/proc/mounts`` против списка сетевых типов.
    Неразличимый случай считается локальным — отказываем только доказанному сетевому.

    Ветвление записано негативной проверкой (сначала POSIX-ветка, затем Windows),
    как в ``capture/live_source_linux.py``: mypy с ``warn_unreachable`` на Windows
    считает ``sys.platform == "win32"`` тождественно истинным и помечает остаток
    функции недостижимым.

    Args:
        path: путь каталога данных.

    Returns:
        ``True`` для доказанно сетевой файловой системы.
    """
    if sys.platform != "win32":
        return _linux_mount_is_network(path)

    import ctypes

    drive = "\\\\" + path.absolute().drive[:2]
    drive_type: int = ctypes.windll.kernel32.GetDriveTypeW(drive)
    return drive_type == _DRIVE_TYPE_REMOTE


def _proc_mounts_text() -> str:
    """Читает ``/proc/mounts`` (Linux/POSIX).

    Вынесено отдельно, чтобы тесты могли подменить системный источник данных без
    правки ``pathlib.Path`` во всём процессе.

    Returns:
        Текст таблицы монтирований.

    Raises:
        OSError: файл недоступен (не-Linux, контейнер без ``procfs``).
    """
    return Path("/proc/mounts").read_text(encoding="utf-8")


def _linux_mount_is_network(path: Path) -> bool:
    """Проверяет тип монтирования пути по ``/proc/mounts`` (Linux/POSIX).

    Args:
        path: путь каталога данных.

    Returns:
        ``True``, если ближайший префикс монтирования — сетевой тип.
    """
    try:
        raw = _proc_mounts_text()
    except OSError:
        return False

    target = str(path.absolute())
    best_mount = ""
    best_type = ""
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        mount, fstype = fields[1], fields[2]
        covered = target == mount or target.startswith(mount.rstrip("/") + "/")
        if covered and len(mount) > len(best_mount):
            best_mount, best_type = mount, fstype

    return best_type in _NETWORK_FILESYSTEMS


def _looks_like_lock_conflict(exc: OSError) -> bool:
    """Похожа ли ошибка OSError на занятую блокировку, а не на сбой ФС (AD-5).

    Args:
        exc: ошибка неблокирующей попытки блокировки.

    Returns:
        ``True`` для «запрета доступа» и «взаимоблокировки» — это конфликт
            экземпляров; прочие ошибки означают отсутствие поддержки блокировок.
    """
    return exc.errno in {errno.EACCES, errno.EDEADLK}


class Database:
    """Файловая база SQLite приложения: открытие, миграции, обслуживание, ``app.lock``.

    Владение соединениями по ADR-4/AD-8 (вариант A, план §13.7): обслуживание при
    :meth:`open` идёт на коротких соединениях, каждое закрывается до следующего
    шага; писательское соединение создаётся внутри писательного потока вызовом
    :meth:`open_writer` (Шаг 3); ``check_same_thread`` не отключается, соединение
    между потоками не передаётся (PLATFORM_ARCHITECTURE §6).

    Атрибуты :class:`Database` изменяемы (состояние открытия), поэтому датакласс
    ``frozen`` не используется; публичных сеттеров нет.
    """

    def __init__(
        self,
        data_dir: Path | str = Path("data"),
        db_max_mb: int = DEFAULT_DB_MAX_MB,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        logger: AnalysisLogger | None = None,
    ) -> None:
        """Создаёт конфигурацию базы; файловых операций в конструкторе нет.

        Args:
            data_dir: каталог данных (``CTA_DATA_DIR``); создаётся при :meth:`open`.
            db_max_mb: лимит размера базы в мегабайтах (``CTA_DB_MAX_MB``).
            busy_timeout_ms: ожидание блокировки SQLite в миллисекундах
                (``CTA_BUSY_TIMEOUT_MS``).
            logger: порт журнала приложения; необязателен.

        Raises:
            ValueError: некорректные значения параметров (русские сообщения).
        """
        if db_max_mb <= 0:
            msg = "Параметр db_max_mb должен быть положительным"
            raise ValueError(msg)
        if busy_timeout_ms <= 0:
            msg = "Параметр busy_timeout_ms должен быть положительным"
            raise ValueError(msg)

        self._data_dir = Path(data_dir)
        self._db_max_mb = db_max_mb
        self._busy_timeout_ms = busy_timeout_ms
        self._logger = logger
        self._migrations: tuple[Migration, ...] = MIGRATIONS
        self._open = False
        self._read_only = False
        self._read_only_reason = ""
        self._lock_fd: int | None = None
        self._tracked: list[sqlite3.Connection] = []

    @property
    def data_dir(self) -> Path:
        """Каталог данных базы."""
        return self._data_dir

    @property
    def database_path(self) -> Path:
        """Полный путь файла базы данных."""
        return self._data_dir / DB_FILE_NAME

    @property
    def lock_path(self) -> Path:
        """Полный путь файла ``app.lock``."""
        return self._data_dir / LOCK_FILE_NAME

    @property
    def is_open(self) -> bool:
        """Открыта ли база текущим экземпляром."""
        return self._open

    @property
    def is_read_only(self) -> bool:
        """True, если база открыта в режиме «только чтение» (``user_version`` новее)."""
        return self._read_only

    @property
    def read_only_reason(self) -> str:
        """Русское пояснение режима «только чтение»; пустая строка, если он выключен."""
        return self._read_only_reason

    @property
    def limit_bytes(self) -> int:
        """Лимит размера базы в байтах (``CTA_DB_MAX_MB``)."""
        return self._db_max_mb * 1024 * 1024

    @property
    def current_version(self) -> int:
        """Значение ``PRAGMA user_version`` файла базы (0 — схема не создана).

        Raises:
            DatabaseError: файл базы не читается как SQLite.
        """
        if not self.database_path.exists():
            return 0

        connection = self._connect(read_only=True)
        try:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error as exc:
            msg = "Не удалось прочитать версию схемы базы данных"
            raise DatabaseError(msg) from exc
        finally:
            connection.close()

    def __enter__(self) -> Database:
        """Открывает базу для использования в операторе ``with``."""
        self.open()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        """Закрывает базу независимо от результата блока ``with``."""
        self.close()

    def open(self) -> None:
        """Открывает базу: каталог, локальность ФС, ``app.lock``, целостность, миграции.

        Порядок обслуживания по ADR-4 (план §13.7): миграции → ``sweep_orphans`` —
        каждое на коротком соединении, закрытом до следующего шага и до запуска
        любых потоков.

        Raises:
            DatabaseStartupError: сетевой каталог, повреждение файла, провалившаяся
                миграция (русские сообщения; файл базы не удаляется).
            DatabaseLockError: другой экземпляр уже держит ``app.lock``.
            DatabaseError: прочая ошибка SQLite.
        """
        if self._open:
            return

        self._migrations = MIGRATIONS
        validate_migrations(self._migrations)
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._ensure_local_filesystem()
        self._acquire_app_lock()
        try:
            self._integrity_check()
            version = self.current_version
            if version > self._migrations[-1].version:
                self._read_only = True
                self._read_only_reason = _READ_ONLY_REASON
                if self._logger is not None:
                    self._logger.info(
                        "База открыта в режиме только чтения",
                        reason=_READ_ONLY_REASON,
                        user_version=version,
                    )
            else:
                self._migrate(version)
                self._sweep_orphans()
            self._open = True
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Закрывает все отслеженные соединения и освобождает ``app.lock``.

        Файл ``app.lock`` не удаляется: блокировку снимает операционная система при
        закрытии дескриптора (AD-5, план §13.5). Метод идемпотентен.
        """
        for connection in tuple(self._tracked):
            with contextlib.suppress(sqlite3.Error):
                connection.close()
        self._tracked.clear()
        if self._lock_fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._lock_fd)
            self._lock_fd = None
        self._open = False
        self._read_only = False
        self._read_only_reason = ""

    def open_writer(self) -> sqlite3.Connection:
        """Создаёт новое писательское соединение (вызывается внутри писательного потока).

        Соединение отслеживается экземпляром и закрывается в :meth:`close`;
        ``check_same_thread`` остаётся включённым (ADR-4).

        Returns:
            Открытое соединение с полным набором PRAGMA.

        Raises:
            DatabaseError: база не открыта, открыта только для чтения либо ошибка
                SQLite (русские сообщения).
        """
        self._ensure_writable()
        return self._connect(read_only=False, track=True)

    def open_read_only(self) -> sqlite3.Connection:
        """Создаёт новое соединение «только чтение» (``mode=ro``).

        Returns:
            Открытое соединение; запись через него невозможна на уровне SQLite.

        Raises:
            DatabaseError: база не открыта, файл отсутствует либо ошибка SQLite.
        """
        self._ensure_open()
        return self._connect(read_only=True)

    def size_bytes(self) -> int:
        """Текущий размер базы: страницы плюс файл ``-wal``; ``-shm`` не учитывается.

        Returns:
            Размер в байтах (ADR-8, план §13.8).

        Raises:
            DatabaseError: база не открыта либо файл базы не читается.
        """
        self._ensure_open()
        connection = self._connect(read_only=True)
        try:
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
        except sqlite3.Error as exc:
            msg = "Не удалось измерить размер базы данных"
            raise DatabaseError(msg) from exc
        finally:
            connection.close()

        total = page_count * page_size
        wal_path = self.database_path.with_name(f"{self.database_path.name}-wal")
        if wal_path.exists():
            total += wal_path.stat().st_size
        return total

    def ensure_within_size_limit(self) -> None:
        """Проверяет, что размер базы не превысил ``CTA_DB_MAX_MB``.

        Автоусечения и удаления данных нет: при лимите — отказ с указанием включить
        retention (ADR-8, план §13.8).

        Raises:
            DatabaseError: лимит достигнут (русское сообщение) либо база не открыта.
        """
        used = self.size_bytes()
        if used > self.limit_bytes:
            used_mb = used // (1024 * 1024)
            msg = (
                f"Размер базы данных {used_mb} МБ превысил лимит {self._db_max_mb} МБ. "
                "Данные не удаляем: освободите место политикой хранения "
                "(retention) или увеличьте CTA_DB_MAX_MB"
            )
            raise DatabaseError(msg)

    def prune_retention(
        self,
        connection: sqlite3.Connection,
        *,
        retention_days: int,
        retention_sessions: int,
        now_us: int,
    ) -> int:
        """Delete only expired/over-limit terminal sessions and their owned rows."""
        self._ensure_writable()
        if retention_days < 0 or retention_sessions < 0 or now_us <= 0:
            raise ValueError("Параметры retention должны быть неотрицательными")
        expired: set[str] = set()
        terminal = "'closed', 'failed'"
        if retention_days > 0:
            cutoff = now_us - retention_days * 86_400_000_000
            rows = connection.execute(
                f'SELECT "id" FROM "CAPTURE_SESSION" WHERE "state" IN ({terminal}) '
                'AND "finished_at_us" < ?',
                (cutoff,),
            ).fetchall()
            expired.update(str(row[0]) for row in rows)
        if retention_sessions > 0:
            rows = connection.execute(
                f'SELECT "id" FROM "CAPTURE_SESSION" WHERE "state" IN ({terminal}) '
                'ORDER BY "started_at_us" DESC LIMIT -1 OFFSET ?',
                (retention_sessions,),
            ).fetchall()
            expired.update(str(row[0]) for row in rows)
        for session_id in expired:
            connection.execute('DELETE FROM "SECURITY_EVENT" WHERE "session_id" = ?', (session_id,))
            connection.execute(
                'DELETE FROM "SECURITY_INCIDENT" WHERE "session_id" = ?', (session_id,)
            )
            connection.execute('DELETE FROM "FLOW" WHERE "session_id" = ?', (session_id,))
            connection.execute('DELETE FROM "CAPTURE_SESSION" WHERE "id" = ?', (session_id,))
        return len(expired)

    def wal_checkpoint(self) -> bool:
        """Усекает журнал предзаписи чекпойнтом ``TRUNCATE`` на коротком соединении.

        Returns:
            ``True`` — WAL усечён; ``False`` — база не открыта, открыта только для
            чтения или чекпойнт не выполнился (база занята другим соединением).
        """
        if not self._open or self._read_only:
            return False

        connection = self._connect(read_only=False)
        try:
            row = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error:
            return False
        finally:
            connection.close()
        return bool(row is None or row[0] == 0)

    def wal_checkpoint_on(self, connection: sqlite3.Connection) -> bool:
        """Checkpoint using an existing writer-owned connection.

        This avoids opening a second writer connection during pipeline shutdown;
        callers must invoke it in the owning thread.
        """
        self._ensure_writable()
        try:
            row = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error:
            return False
        return bool(row is None or row[0] == 0)

    def sweep_orphans(self, finished_at_us: int) -> int:
        """Помечает сессии без зафиксированного завершения аварийно завершёнными.

        Идемпотентна: повторный вызов возвращает 0 (план §13.1). Выполняется на
        коротком соединении, закрываемом до следующего шага обслуживания (ADR-4).

        Args:
            finished_at_us: микросекунды момента обнаружения сирот.

        Returns:
            Число помеченных сессий.

        Raises:
            DatabaseError: база не открыта, открыта только для чтения либо ошибка
                SQLite (русские сообщения).
        """
        self._ensure_writable()
        return self._sweep_orphans(finished_at_us)

    def _ensure_open(self) -> None:
        """Проверяет, что база открыта.

        Raises:
            DatabaseError: база не открыта.
        """
        if not self._open:
            msg = "База данных не открыта"
            raise DatabaseError(msg)

    def _ensure_writable(self) -> None:
        """Проверяет, что база открыта и доступна для записи.

        Raises:
            DatabaseError: база не открыта либо открыта только для чтения.
        """
        self._ensure_open()
        if self._read_only:
            msg = f"Запись запрещена: {self._read_only_reason}"
            raise DatabaseError(msg)

    def _connect(self, *, read_only: bool, track: bool = False) -> sqlite3.Connection:
        """Открывает соединение и применяет PRAGMA (план §5.6).

        ``foreign_keys`` и ``busy_timeout`` ставятся на каждом соединении без
        исключений; ``journal_mode = WAL`` и ``synchronous = NORMAL`` — только на
        писательских, потому что первый является свойством файла, а второй не имеет
        смысла для чтения.

        Args:
            read_only: ``True`` — ``mode=ro`` (только чтение), ``False`` — обычное
                писательское соединение; ``check_same_thread`` всегда включён.
            track: ``True`` — соединение переживает вызов и закрывается в
                :meth:`close`; служебные короткие соединения (миграции, уборка
                сирот, чекпойнт, размер) не отслеживаются, так как закрываются
                самим модулем до следующего шага обслуживания (ADR-4).

        Returns:
            Соединение.

        Raises:
            DatabaseStartupError: файл базы отсутствует для чтения с ``mode=ro``.
            DatabaseError: ошибка SQLite при открытии или применении PRAGMA.
        """
        try:
            if read_only:
                if not self.database_path.exists():
                    msg = "Файл базы данных отсутствует"
                    raise DatabaseStartupError(msg)
                uri = f"{self.database_path.absolute().as_uri()}?mode=ro"
                connection = sqlite3.connect(uri, uri=True, timeout=self._busy_timeout_ms / 1000)
            else:
                connection = sqlite3.connect(
                    self.database_path,
                    timeout=self._busy_timeout_ms / 1000,
                )
            if not read_only:
                # journal_mode — свойство файла, а не соединения: писатель установил
                # его один раз, остальные читают WAL из заголовка БД. Попытка задать
                # режим на mode=ro у файла, созданного вне WAL (бэкап, внешний
                # инструмент), — это запись, и SQLite отвечает
                # «attempt to write a readonly database», что выглядело бы как
                # повреждение базы.
                connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
            if not read_only:
                connection.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error as exc:
            msg = "Не удалось открыть соединение с базой данных"
            raise DatabaseError(msg) from exc

        if track:
            self._tracked.append(connection)
        return connection

    def _ensure_local_filesystem(self) -> None:
        """Отказывает сетевому каталогу данных: WAL по сети не работает (AD-7).

        Raises:
            CaptureError: каталог данных лежит на сетевой файловой системе
                (русское сообщение; доменное исключение — по плану §5.6).
        """
        if _has_network_filesystem(self._data_dir):
            msg = (
                f"Каталог данных «{self._data_dir}» находится на сетевом диске. "
                "Режим WAL не работает по сети: укажите локальный CTA_DATA_DIR"
            )
            raise CaptureError(msg)

    def _acquire_app_lock(self) -> None:
        """Захватывает ``app.lock`` неблокирующей блокировкой байта файла (AD-5).

        Дескриптор держится до :meth:`close` (или до выхода процесса); содержимое
        файла — только диагностика (PID и время старта), решения по нему не
        принимаются; файл не удаляется никогда.

        Raises:
            DatabaseLockError: блокировка занята другим экземпляром (русское
                сообщение).
            DatabaseStartupError: файловая система не поддерживает блокировку
                (русское сообщение).
        """
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o666)
        try:
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if _looks_like_lock_conflict(exc):
                raise DatabaseLockError(_LOCK_CONFLICT_MESSAGE) from exc
            msg = (
                f"Файловая система каталога «{self._data_dir}» не поддерживает "
                "блокировку файлов, запуск невозможен"
            )
            raise DatabaseStartupError(msg) from exc

        diagnostics = f"{os.getpid()} {datetime.now(UTC).isoformat()}\n".encode()
        try:
            os.truncate(fd, 0)
            os.write(fd, diagnostics)
        except OSError:
            pass
        self._lock_fd = fd

    def _integrity_check(self) -> None:
        """Проверяет файл базы ``PRAGMA integrity_check`` до любых изменений.

        Повреждение — отказ старта: файл не удаляется и не «чинится» (план §5.6,
        §8.2). Ошибка сама по себе приходит из SQLite разными классами (файл не
        является базой, заголовок не читается, проверка вернула не ``ok``) — все
        они становятся :class:`DatabaseStartupError`, чтобы из ``open()`` наружу не
        уходил «сырой» ``sqlite3.Error`` и не уходил базовый :class:`DatabaseError`.

        Raises:
            DatabaseStartupError: файл повреждён или не является базой SQLite
                (русское сообщение).
        """
        if not self.database_path.exists():
            return

        try:
            connection = self._connect(read_only=True)
        except DatabaseError as exc:
            raise DatabaseStartupError(_CORRUPT_DATABASE_MESSAGE) from exc

        try:
            try:
                rows = connection.execute("PRAGMA integrity_check").fetchall()
            except sqlite3.Error as exc:
                raise DatabaseStartupError(_CORRUPT_DATABASE_MESSAGE) from exc
        finally:
            connection.close()

        first = str(rows[0][0]) if rows else ""
        if len(rows) != 1 or first.lower() != "ok":
            detail = first or "пустой ответ"
            msg = f"{_CORRUPT_DATABASE_MESSAGE} Подробно: {detail}."
            raise DatabaseStartupError(msg)

    def _migrate(self, current_version: int) -> None:
        """Применяет миграции, следующие за ``current_version`` (план §5.6).

        Каждая миграция атомарна отдельно: ``BEGIN IMMEDIATE`` → операторы →
        ``PRAGMA user_version=n`` → ``COMMIT``; при ошибке — откат только этой
        миграции и отказ старта. Уже закоммиченные версии остаются применёнными, а
        ``user_version`` повышается внутри той же транзакции, что и её DDL, поэтому
        повторное открытие не применяет миграции вторично и не «перепрыгивает»
        через провалившуюся.

        Args:
            current_version: текущее ``user_version`` файла базы.

        Raises:
            DatabaseStartupError: миграция не применилась (русское сообщение).
        """
        pending = [
            migration for migration in self._migrations if migration.version > current_version
        ]
        if not pending:
            return

        connection = self._connect(read_only=False)
        try:
            for migration in pending:
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    for statement in migration.statements:
                        connection.execute(statement)
                    connection.execute(f"PRAGMA user_version = {migration.version}")
                except sqlite3.Error as exc:
                    connection.rollback()
                    msg = (
                        f"Миграция схемы до версии {migration.version} не применилась; "
                        "изменения откачены, запуск невозможен"
                    )
                    raise DatabaseStartupError(msg) from exc
                else:
                    connection.commit()
        finally:
            connection.close()

    def _sweep_orphans(self, finished_at_us: int = 0) -> int:
        """Идемпотентная уборка сирот на коротком соединении (план §13.1).

        Args:
            finished_at_us: микросекунды момента обнаружения сирот.

        Returns:
            Число помеченных сессий.

        Raises:
            DatabaseError: ошибка SQLite при обновлении (русское сообщение).
        """
        connection = self._connect(read_only=False)
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                'UPDATE "CAPTURE_SESSION" '
                "SET state = 'failed', finished_at_us = ?, last_error = ? "
                "WHERE finished_at_us IS NULL AND state NOT IN ('closed', 'failed')",
                (finished_at_us, _ORPHAN_ERROR),
            )
            updated = cursor.rowcount
            connection.commit()
        except sqlite3.Error as exc:
            connection.rollback()
            msg = "Не удалось пометить незавершённые сессии"
            raise DatabaseError(msg) from exc
        finally:
            connection.close()
        return updated
