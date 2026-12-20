"""Интеграционные тесты идемпотентного seed DETECTION_RULE."""

from cybertraffic_analyzer.domain.security.entities.detection import RuleConfig
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.rule_repository import (
    SqliteDetectionRuleRepository,
)


def test_rule_seed_inserts_five_defaults_and_preserves_user_settings(tmp_path):
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    repository = SqliteDetectionRuleRepository(writer, database)
    try:
        repository.seed_defaults()
        writer.commit()
        assert len(repository.load_all()) == 5

        custom = RuleConfig(
            rule_id="port_scan",
            enabled=False,
            window_ms=123,
            threshold=456,
            cooldown_ms=789,
            params={"custom": "preserved"},
        )
        repository.save(custom)
        writer.commit()

        repository.seed_defaults()
        writer.commit()
        loaded = {config.rule_id: config for config in repository.load_all()}

        assert len(loaded) == 5
        assert loaded["port_scan"] == custom
    finally:
        database.close()
