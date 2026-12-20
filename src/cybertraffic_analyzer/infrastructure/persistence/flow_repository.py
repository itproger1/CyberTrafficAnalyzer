"""Адаптер SQLite-хранения потоков (CONTRACT §14, план M10 §13.4).

Реализует :class:`~cybertraffic_analyzer.application.ports.FlowRepositoryPort`:
запись — на писательском соединении (коммит принадлежит владельцу соединения),
идемпотентность — ``ON CONFLICT(id) DO UPDATE`` абсолютными значениями (план
§13.4); запросы — на отдельных соединениях ``mode=ro``, закрываемых до возврата
(M7.1 §4, ADR-4). ``sqlite3.Error``/``DatabaseError`` наружу не выпускаются —
отображаются на :class:`PersistenceError` с сохранением причины (ADR-8).

Схема v1 хранит счётчики и состояние потока; поля ``syn_count``/``dns_queries``/
инициатор/FIN/RST в модели §6 не входят и не персистятся (расхождение
зафиксировано в отчёте Шага 3).
"""

from __future__ import annotations

import sqlite3

from cybertraffic_analyzer.application.dto.network_dto import FlowQuery, FlowRecord
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.traffic.entities.flow import (
    FlowState,
    NetworkFlow,
    ProtocolTotal,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.infrastructure.persistence.database import Database, DatabaseError


class SqliteFlowRepository:
    """Хранение потоков в SQLite: пачечный upsert и защищённые выборки."""

    def __init__(self, writer: sqlite3.Connection, database: Database) -> None:
        """Сохраняет писательское соединение и конфигурацию базы.

        Args:
            writer: писательское соединение, открытое в потоке-писателе.
            database: открытая база — источник соединений только для чтения.
        """
        self._writer = writer
        self._database = database

    def upsert_flows(self, flows: tuple[NetworkFlow, ...]) -> None:
        """Вставляет пачку потоков или обновляет существующие по идентификатору.

        Абсолютные значения (план §13.4): повтор пачки после сбоя перезаписывает
        строки теми же числами, а не удваивает их; при дублях идентификаторов
        внутри пачки побеждает последняя строка.

        Args:
            flows: потоки пачки; идентификаторы стабильны между повторами.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        if not flows:
            return
        parameters = [
            (
                flow.id,
                flow.session_id,
                flow.key.src_addr,
                flow.key.dst_addr,
                flow.key.src_port,
                flow.key.dst_port,
                flow.key.protocol.value,
                flow.first_seen_us,
                flow.last_seen_us,
                flow.packets_up,
                flow.packets_down,
                flow.bytes_up,
                flow.bytes_down,
                flow.state.value,
            )
            for flow in flows
        ]
        try:
            self._writer.executemany(
                'INSERT INTO "FLOW" ("id", "session_id", "src_addr", "dst_addr", "src_port", '
                '"dst_port", "protocol", "first_seen_us", "last_seen_us", "packets_up", '
                '"packets_down", "bytes_up", "bytes_down", "state") '
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                'ON CONFLICT("id") DO UPDATE SET '
                '"session_id" = excluded."session_id", "src_addr" = excluded."src_addr", '
                '"dst_addr" = excluded."dst_addr", "src_port" = excluded."src_port", '
                '"dst_port" = excluded."dst_port", "protocol" = excluded."protocol", '
                '"first_seen_us" = excluded."first_seen_us", '
                '"last_seen_us" = excluded."last_seen_us", '
                '"packets_up" = excluded."packets_up", '
                '"packets_down" = excluded."packets_down", '
                '"bytes_up" = excluded."bytes_up", "bytes_down" = excluded."bytes_down", '
                '"state" = excluded."state"',
                parameters,
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось сохранить пачку потоков из {len(flows)} записей"
            raise PersistenceError(msg) from exc

    def flows(self, query: FlowQuery) -> tuple[FlowRecord, ...]:
        """Возвращает строки потоков в порядке убывания момента последнего пакета.

        Args:
            query: фильтр по сессии, состояниям и ограничению.

        Returns:
            Строки потоков, удовлетворяющих запросу.

        Raises:
            PersistenceError: хранилище недоступно для чтения.
        """
        conditions = ['"session_id" = ?']
        parameters: list[object] = [query.session_id]
        if query.states:
            placeholders = ", ".join("?" for _ in query.states)
            conditions.append(f'"state" IN ({placeholders})')
            parameters.extend(state.value for state in query.states)

        statement = (
            'SELECT "id", "session_id", "src_addr", "dst_addr", "src_port", "dst_port", '
            '"protocol", "first_seen_us", "last_seen_us", "packets_up", "packets_down", '
            '"bytes_up", "bytes_down", "state" FROM "FLOW" WHERE '
            f'{" AND ".join(conditions)} ORDER BY "last_seen_us" DESC, "id" ASC'
        )
        if query.limit is not None:
            statement += " LIMIT ?"
            parameters.append(query.limit)

        rows = self._read(statement, tuple(parameters))
        return tuple(self._to_record(row) for row in rows)

    def protocol_totals(self, session_id: str) -> tuple[ProtocolTotal, ...]:
        """Возвращает сводку пакетов и байт по протоколам сессии.

        Args:
            session_id: идентификатор сессии.

        Returns:
            Итоги по протоколам в алфавитном порядке имён протоколов.

        Raises:
            PersistenceError: хранилище недоступно для чтения либо в строках
                повреждённое значение протокола.
        """
        rows = self._read(
            'SELECT "protocol", SUM("packets_up" + "packets_down"), '
            'SUM("bytes_up" + "bytes_down") FROM "FLOW" '
            'WHERE "session_id" = ? GROUP BY "protocol" ORDER BY "protocol" ASC',
            (session_id,),
        )
        totals: list[ProtocolTotal] = []
        for row in rows:
            try:
                protocol = TransportProtocol(str(row[0]))
            except ValueError as exc:
                msg = f"В базе повреждённое значение протокола {row[0]!r}"
                raise PersistenceError(msg) from exc
            totals.append(
                ProtocolTotal(protocol=protocol, packets=int(str(row[1])), bytes=int(str(row[2])))
            )
        return tuple(totals)

    @staticmethod
    def _port(value: object) -> int:
        """Нормализует порт строки схемы в значение DTO.

        Схема допускает ``NULL`` (исторически), DTO требует ``int`` и трактует
        отсутствие порта как ``0`` — так же, как доменный ``FlowKey`` для
        icmp/other.

        Args:
            value: значение колонки порта.

        Returns:
            Число порта; ``0`` для ``NULL``.
        """
        return 0 if value is None else int(str(value))

    @staticmethod
    def _to_record(row: tuple[object, ...]) -> FlowRecord:
        """Собирает DTO-строку потока из кортежа результата.

        Args:
            row: одна строка выборки в колонках запроса :meth:`flows`.

        Returns:
            Строка потока для передающего слоя.
        """
        return FlowRecord(
            id=str(row[0]),
            session_id=str(row[1]),
            src_addr=str(row[2]),
            dst_addr=str(row[3]),
            src_port=SqliteFlowRepository._port(row[4]),
            dst_port=SqliteFlowRepository._port(row[5]),
            protocol=TransportProtocol(str(row[6])),
            first_seen_us=int(str(row[7])),
            last_seen_us=int(str(row[8])),
            packets_up=int(str(row[9])),
            packets_down=int(str(row[10])),
            bytes_up=int(str(row[11])),
            bytes_down=int(str(row[12])),
            state=FlowState(str(row[13])),
        )

    def _read(self, statement: str, parameters: tuple[object, ...]) -> list[tuple[object, ...]]:
        """Выполняет запрос на коротком соединении только для чтения.

        Args:
            statement: SQL-запрос.
            parameters: параметры подстановки.

        Returns:
            Строки результата.

        Raises:
            PersistenceError: соединение не открылось, запрос не выполнился или
                база вернула повреждённые данные.
        """
        try:
            connection = self._database.open_read_only()
        except DatabaseError as exc:
            msg = "Хранилище недоступно для чтения"
            raise PersistenceError(msg) from exc
        try:
            return list(connection.execute(statement, parameters))
        except sqlite3.Error as exc:
            msg = "Не удалось прочитать данные хранилища"
            raise PersistenceError(msg) from exc
        finally:
            connection.close()
