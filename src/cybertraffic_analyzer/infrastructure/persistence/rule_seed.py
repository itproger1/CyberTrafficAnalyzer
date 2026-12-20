"""Idempotent seed for the five M11 detection rule configurations."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence

from cybertraffic_analyzer.application.detection.registry import DEFAULT_RULE_CONFIGS
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.domain.security.entities.detection import RuleConfig


def seed_default_rules(
    connection: sqlite3.Connection,
    configs: Sequence[RuleConfig] = DEFAULT_RULE_CONFIGS,
) -> None:
    """Insert the five defaults without overwriting existing configurations."""
    expected = {config.rule_id for config in DEFAULT_RULE_CONFIGS}
    seen: set[str] = set()
    rows: list[tuple[str, int, int, int, int, str]] = []
    for config in configs:
        if config.rule_id not in expected:
            raise ValueError(f"Неизвестный идентификатор seed-правила {config.rule_id}")
        if config.rule_id in seen:
            raise ValueError(f"Дублирующийся идентификатор seed-правила {config.rule_id}")
        seen.add(config.rule_id)
        rows.append(
            (
                config.rule_id,
                int(config.enabled),
                config.window_ms,
                config.threshold,
                config.cooldown_ms,
                _encode_params(config),
            )
        )
    if seen != expected:
        missing = sorted(expected - seen)
        raise ValueError(f"Seed не содержит правила: {', '.join(missing)}")
    try:
        connection.executemany(
            'INSERT INTO "DETECTION_RULE" '
            '("rule_id", "enabled", "window_ms", "threshold", "cooldown_ms", "params_json") '
            "VALUES (?, ?, ?, ?, ?, ?) "
            'ON CONFLICT("rule_id") DO NOTHING',
            rows,
        )
    except sqlite3.Error as exc:
        raise PersistenceError("Не удалось выполнить seed конфигураций правил") from exc


def _encode_params(config: RuleConfig) -> str:
    """Serialize validated rule parameters for the SQLite JSON column."""
    return json.dumps(dict(config.params), ensure_ascii=False)
