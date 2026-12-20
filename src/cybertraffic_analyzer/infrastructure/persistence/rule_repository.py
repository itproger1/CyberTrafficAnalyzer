"""Адаптер SQLite-хранения конфигурации правил обнаружения (CONTRACT §14).

Реализует :class:`~cybertraffic_analyzer.application.ports.DetectionRuleRepositoryPort`:
правила — конфигурация инсталляции, методы вызываются вне конвейера (план
§4.4). Чтение — на соединении ``mode=ro``, закрываемом до возврата; сохранение —
upsert по идентификатору на писательском соединении (коммит принадлежит
владельцу соединения). ``sqlite3.Error``/``DatabaseError`` наружу не выпускаются
— отображаются на :class:`PersistenceError` (ADR-8).

Seed-данные правил добавляются отдельной идемпотентной операцией M11 через
``seed_defaults``; ``load_all`` сам по себе не создаёт строки.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Final

from cybertraffic_analyzer.application.detection.registry import DEFAULT_RULE_CONFIGS
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.security.entities.detection import RuleConfig
from cybertraffic_analyzer.infrastructure.persistence.database import Database, DatabaseError
from cybertraffic_analyzer.infrastructure.persistence.rule_seed import seed_default_rules

#: Колонки выборки правил в порядке разбора :meth:`SqliteDetectionRuleRepository._to_config`.
_RULE_COLUMNS: Final[str] = (
    '"rule_id", "enabled", "window_ms", "threshold", "cooldown_ms", "params_json"'
)


class SqliteDetectionRuleRepository:
    """Хранение конфигурации правил обнаружения в SQLite."""

    def __init__(self, writer: sqlite3.Connection, database: Database) -> None:
        """Сохраняет писательское соединение и конфигурацию базы.

        Args:
            writer: писательское соединение, открытое в потоке-писателе.
            database: открытая база — источник соединений только для чтения.
        """
        self._writer = writer
        self._database = database

    def load_all(self) -> tuple[RuleConfig, ...]:
        """Возвращает сохранённую конфигурацию всех правил.

        Returns:
            Конфигурации правил в алфавитном порядке идентификаторов; пустой
            кортеж, если хранилище пусто (seed запрещён постановкой Шага 3).

        Raises:
            PersistenceError: хранилище недоступно для чтения либо строки
                содержат повреждённые данные.
        """
        rows = self._read(
            f'SELECT {_RULE_COLUMNS} FROM "DETECTION_RULE" ORDER BY "rule_id" ASC', ()
        )
        return tuple(self._to_config(row) for row in rows)

    def save(self, config: RuleConfig) -> None:
        """Сохраняет конфигурацию одного правила (upsert по идентификатору).

        Абсолютные значения (план §13.4): повтор сохранения перезаписывает
        строку теми же числами, а не удваивает их.

        Args:
            config: конфигурация правила.

        Raises:
            PersistenceError: операция с хранилищем не удалась.
        """
        try:
            self._writer.execute(
                'INSERT INTO "DETECTION_RULE" ("rule_id", "enabled", "window_ms", "threshold", '
                '"cooldown_ms", "params_json") VALUES (?, ?, ?, ?, ?, ?) '
                'ON CONFLICT("rule_id") DO UPDATE SET '
                '"enabled" = excluded."enabled", "window_ms" = excluded."window_ms", '
                '"threshold" = excluded."threshold", "cooldown_ms" = excluded."cooldown_ms", '
                '"params_json" = excluded."params_json"',
                (
                    config.rule_id,
                    int(config.enabled),
                    config.window_ms,
                    config.threshold,
                    config.cooldown_ms,
                    json.dumps(dict(config.params), ensure_ascii=False),
                ),
            )
        except sqlite3.Error as exc:
            msg = f"Не удалось сохранить конфигурацию правила {config.rule_id}"
            raise PersistenceError(msg) from exc

    def seed_defaults(self) -> None:
        """Insert M11 defaults without overwriting existing user settings."""
        seed_default_rules(self._writer, DEFAULT_RULE_CONFIGS)

    @staticmethod
    def _parse_params(rule_id: str, raw: object) -> dict[str, int | str]:
        """Разбирает ``params_json`` строки схемы в отображение параметров.

        Args:
            rule_id: идентификатор правила — для сообщения об ошибке.
            raw: значение колонки ``params_json``.

        Returns:
            Отображение параметров правила.

        Raises:
            PersistenceError: JSON повреждён, это не объект, ключ не строка или
                значение не целое число и не строка.
        """
        try:
            parsed: object = json.loads(str(raw))
        except json.JSONDecodeError as exc:
            msg = f"В базе повреждённые параметры правила {rule_id}"
            raise PersistenceError(msg) from exc
        if not isinstance(parsed, dict):
            msg = f"В базе параметры правила {rule_id} не являются объектом"
            raise PersistenceError(msg)
        params: dict[str, int | str] = {}
        for key, value in parsed.items():
            if not isinstance(key, str):
                msg = f"В базе ключ параметра правила {rule_id} не строка"
                raise PersistenceError(msg)
            # bool — подкласс int в Python, но RuleConfig его не допускает.
            if isinstance(value, bool) or not isinstance(value, (int, str)):
                msg = f"В базе значение параметра {key!r} правила {rule_id} неподдерживаемое"
                raise PersistenceError(msg)
            params[key] = value
        return params

    def _to_config(self, row: tuple[object, ...]) -> RuleConfig:
        """Собирает доменную конфигурацию правила из кортежа результата.

        Args:
            row: одна строка выборки в колонках :data:`_RULE_COLUMNS`.

        Returns:
            Конфигурация правила.

        Raises:
            PersistenceError: строка содержит повреждённые числовые значения.
        """
        rule_id = str(row[0])
        params = self._parse_params(rule_id, row[5])
        try:
            return RuleConfig(
                rule_id=rule_id,
                enabled=bool(int(str(row[1]))),
                window_ms=int(str(row[2])),
                threshold=int(str(row[3])),
                cooldown_ms=int(str(row[4])),
                params=params,
            )
        except ValueError as exc:
            msg = f"В базе повреждённая конфигурация правила {rule_id}"
            raise PersistenceError(msg) from exc

    def _read(self, statement: str, parameters: tuple[object, ...]) -> list[tuple[object, ...]]:
        """Выполняет запрос на коротком соединении только для чтения.

        Args:
            statement: SQL-запрос.
            parameters: параметры подстановки.

        Returns:
            Строки результата.

        Raises:
            PersistenceError: соединение не открылось либо запрос не выполнился.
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
