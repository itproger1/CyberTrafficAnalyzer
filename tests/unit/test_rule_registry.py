"""Юнит-тесты registry пяти дефолтных правил M11.4 Step 1."""

from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.detection.registry import (
    DEFAULT_RULE_DESCRIPTORS,
    DetectionRuleRegistry,
    RuleRegistryError,
)
from cybertraffic_analyzer.domain.security.entities.detection import RuleConfig, Severity


class FakeRuleRepository:
    """Минимальный repository double с сохранённым набором конфигураций."""

    def __init__(self, configs=()):
        self.configs = tuple(configs)

    def load_all(self):
        return self.configs

    def save(self, config):
        self.configs = (config,)


def test_default_registry_has_five_unique_immutable_descriptors():
    assert len(DEFAULT_RULE_DESCRIPTORS) == 5
    assert len({descriptor.rule_id for descriptor in DEFAULT_RULE_DESCRIPTORS}) == 5
    assert all(callable(descriptor.evaluator_factory) for descriptor in DEFAULT_RULE_DESCRIPTORS)
    with pytest.raises(FrozenInstanceError):
        DEFAULT_RULE_DESCRIPTORS[0].title = "изменено"


def test_registry_builds_defaults_for_missing_configurations():
    rules = DetectionRuleRegistry(FakeRuleRepository()).load()

    assert len(rules) == 5
    assert [rule.rule_id for rule in rules] == [
        descriptor.rule_id for descriptor in DEFAULT_RULE_DESCRIPTORS
    ]
    assert all(rule.config.enabled for rule in rules)


def test_registry_loads_all_five_pure_evaluators():
    evaluators = DetectionRuleRegistry(FakeRuleRepository()).load_evaluators()

    assert tuple(evaluators) == tuple(descriptor.rule_id for descriptor in DEFAULT_RULE_DESCRIPTORS)
    assert all(callable(evaluator) for evaluator in evaluators.values())


def test_registry_preserves_user_configuration():
    custom = RuleConfig(
        rule_id="port_scan",
        enabled=False,
        window_ms=777,
        threshold=4,
        cooldown_ms=8,
        params={"custom": "value"},
    )

    rules = DetectionRuleRegistry(FakeRuleRepository((custom,))).load()
    port_scan = next(rule for rule in rules if rule.rule_id == "port_scan")

    assert port_scan.title == "Сканирование портов"
    assert port_scan.severity is Severity.MEDIUM
    assert port_scan.config == custom


def test_registry_rejects_unknown_rule_id():
    unknown = RuleConfig(
        rule_id="unknown_rule",
        enabled=True,
        window_ms=1,
        threshold=1,
        cooldown_ms=0,
        params={},
    )

    with pytest.raises(RuleRegistryError, match="Неизвестный"):
        DetectionRuleRegistry(FakeRuleRepository((unknown,))).load()


def test_registry_rejects_duplicate_persisted_rule_id():
    config = DEFAULT_RULE_DESCRIPTORS[0].default_config

    with pytest.raises(RuleRegistryError, match="Дублирующаяся"):
        DetectionRuleRegistry(FakeRuleRepository((config, config))).load()


def test_registry_rejects_duplicate_descriptor_rule_id():
    descriptor = DEFAULT_RULE_DESCRIPTORS[0]

    with pytest.raises(RuleRegistryError, match="Дублирующийся"):
        DetectionRuleRegistry(FakeRuleRepository(), (descriptor, descriptor))
