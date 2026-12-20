"""Адаптер SQLite-хранения сессий захвата (CONTRACT §14, план M10 §5.6, §13.4).

Реализует :class:`~cybertraffic_analyzer.application.ports.SessionRepositoryPort`
по ADR-4/AD-8: методы записи работают на писательском соединении, переданном
конструктором (коммит принадлежит владельцу соединения — потоку-писателю),
идемпотентность — ``ON CONFLICT``/``WHERE``-охранки (план §13.4), финализации
терминальны: повторная команда поверх ``closed``/``failed`` — no-op (AD-1).
``sqlite3.Error`` и :class:`DatabaseError` из модуля ``database`` на границе
порта отображаются на :class:`PersistenceError` с сохранением причины.
"""

from __future__ import annotations

import sqlite3

from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureSession,
    CaptureStatistics,
)
from cybertraffic_analyzer.infrastructure.persistence.database import (
    Database,
    DatabaseError,
)

#: Терминальные состояния сессии; WHERE-охранка не позволяет перезаписать их
#: позднейшими командами прогресса или финализации (план §13.4, AD-1).
_TERMINAL_STATES: tuple[str, ...] = ("closed", "failed")


def _dropped(stats: CaptureStatistics) -> int:
    """Суммирует два счётчика потерь в один столбец схемы v1.

    Args:
        stats: счётчики сессии.

    Returns:
        Сумма потерь драйвером и очередью приложения.
    """
    return stats.frames_dropped_driver + stats.frames_dropped_queue


class SqliteSessionRepository:
    """Хранение сессий захвата в SQLite.

    Единое владение записью: конструктор принимает писательское соединение
    :class:`sqlite3.Connection`, открытое :meth:`Database.open_writer` внутри
    писательного потока; транзакции и коммит — ответственность владельца
    соединения, репозиторий их не начинает и не завершает.
    """

    def __init__(self, writer: sqlite3.Connection, database: Database) -> None:
        """Сохраняет писательское соединение и конфигурацию базы.

        Args:
            writer: писательское соединение, открытое в потоке-писателе.
            database: открытая база — источник обслуживания (уборки сирот).
        """
        self._writer = writer
        self._database = database

    def create(self, session: CaptureSession) -> None:
        """Создаёт строку сессии; повтор с тем же ``id`` — no-op (план §13.4).

        Args:
            session: сессия в состоянии запуска.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        pcap_path = (
            session.source_ref if session.kind.value == "file" else ""
        )  # для живого захвата файла pcap нет
        try:
            self._writer.execute(
                'INSERT INTO "CAPTURE_SESSION" ("id", "source_kind", "source_ref", '
                '"pcap_path", "pcap_sha256", "started_at_us", "finished_at_us", "state", '
                '"frames_received", "frames_dropped", "decode_errors") '
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                'ON CONFLICT("id") DO NOTHING',
                (
                    session.id,
                    session.kind.value,
                    session.source_ref,
                    pcap_path,
                    "",
                    session.started_at_us,
                    session.finished_at_us,
                    session.state.value,
                    session.statistics.frames_received,
                    _dropped(session.statistics),
                    session.statistics.decode_errors,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось создать сессию {session.id}"
            raise PersistenceError(msg) from exc

    def update_progress(self, session_id: str, stats: CaptureStatistics) -> None:
        """Обновляет абсолютные счётчики незавершённой сессии (план §13.4).

        Значения абсолютные; WHERE-охранка по терминальным состояниям — это
        «MAX по времени» плана в терминах жизненного цикла: более поздняя
        терминальная команда уже не перетирается, а более ранняя пачка прогресса
        поверх терминальной строки не возвращается (AD-1).

        Args:
            session_id: идентификатор сессии.
            stats: абсолютные счётчики на момент команды.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        try:
            self._writer.execute(
                'UPDATE "CAPTURE_SESSION" SET "frames_received" = ?, "frames_dropped" = ?, '
                '"decode_errors" = ? WHERE "id" = ? AND "state" NOT IN (?, ?)',
                (
                    stats.frames_received,
                    _dropped(stats),
                    stats.decode_errors,
                    session_id,
                    *_TERMINAL_STATES,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось обновить прогресс сессии {session_id}"
            raise PersistenceError(msg) from exc

    def finish(self, session: CaptureSession, finished_at_us: int) -> None:
        """Штатно завершает сессию; поверх терминальной строки — no-op.

        Args:
            session: сессия финализации.
            finished_at_us: момент закрытия, мкс UNIX (UTC).

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        try:
            self._writer.execute(
                'UPDATE "CAPTURE_SESSION" SET "state" = ?, "finished_at_us" = ?, '
                '"frames_received" = ?, "frames_dropped" = ?, "decode_errors" = ? '
                'WHERE "id" = ? AND "state" NOT IN (?, ?)',
                (
                    "closed",
                    finished_at_us,
                    session.statistics.frames_received,
                    _dropped(session.statistics),
                    session.statistics.decode_errors,
                    session.id,
                    *_TERMINAL_STATES,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось завершить сессию {session.id}"
            raise PersistenceError(msg) from exc

    def fail(self, session: CaptureSession, finished_at_us: int, error_message: str) -> None:
        """Аварийно завершает сессию; поверх терминальной строки — no-op.

        Args:
            session: сессия финализации.
            finished_at_us: момент отказа, мкс UNIX (UTC).
            error_message: причина отказа; непустой текст.

        Raises:
            ValueError: причина отказа пуста.
            PersistenceError: операция с хранилищем не удалась.
        """
        if not error_message:
            msg = "Причина отказа сессии не может быть пустой"
            raise ValueError(msg)
        try:
            self._writer.execute(
                'UPDATE "CAPTURE_SESSION" SET "state" = ?, "finished_at_us" = ?, '
                '"last_error" = ?, "frames_received" = ?, "frames_dropped" = ?, '
                '"decode_errors" = ? WHERE "id" = ? AND "state" NOT IN (?, ?)',
                (
                    "failed",
                    finished_at_us,
                    error_message,
                    session.statistics.frames_received,
                    _dropped(session.statistics),
                    session.statistics.decode_errors,
                    session.id,
                    *_TERMINAL_STATES,
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось отметить сессию {session.id} проваленной"
            raise PersistenceError(msg) from exc

    def sweep_orphans(self, finished_at_us: int) -> int:
        """Отмечает осиротевшие сессии проваленными (делегирование :class:`Database`).

        Идемпотентность обеспечивает база: повторный вызов возвращает 0
        (план §13.1). Вызов до создания конвейера (AD-8, вариант A).

        Args:
            finished_at_us: момент отметки, мкс UNIX (UTC).

        Returns:
            Число отмеченных сессий.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        try:
            return self._database.sweep_orphans(finished_at_us)
        except DatabaseError as exc:
            msg = "Не удалось пометить незавершённые сессии предыдущих запусков"
            raise PersistenceError(msg) from exc
