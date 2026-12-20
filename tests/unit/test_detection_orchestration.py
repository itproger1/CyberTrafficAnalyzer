"""Целевые тесты M11.4 Step 4 orchestration без persistence и Worker."""

from dataclasses import replace

from tests.unit.security.rules.test_evaluators import (
    NOW_US,
    SESSION,
    make_flow,
    make_packet,
)

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.detection.registry import (
    DEFAULT_RULE_DESCRIPTORS,
    DetectionRuleRegistry,
)
from cybertraffic_analyzer.application.dto.detection_dto import DetectionBatch
from cybertraffic_analyzer.domain.security.entities.detection import DetectionResult, RuleConfig
from cybertraffic_analyzer.domain.security.rules.models import (
    CompletedTrafficWindow,
    RuleWindow,
)


class FakeRuleRepository:
    """Minimal immutable-config repository double for registry composition."""

    def __init__(self, configs: tuple[RuleConfig, ...]) -> None:
        self._configs = configs

    def load_all(self) -> tuple[RuleConfig, ...]:
        return self._configs

    def save(self, config: RuleConfig) -> None:
        raise AssertionError(f"Unexpected save for {config.rule_id}")


def empty_batch() -> DetectionBatch:
    """Create a valid empty DetectionBatch for domain-window orchestration."""
    return DetectionBatch(packets=(), new_flows=(), flow_updates=())


def configured_registry() -> DetectionRuleRegistry:
    """Build all five rules with small deterministic thresholds for tests."""
    configs = (
        replace(DEFAULT_RULE_DESCRIPTORS[0].default_config, threshold=1),
        replace(DEFAULT_RULE_DESCRIPTORS[1].default_config, threshold=1),
        replace(
            DEFAULT_RULE_DESCRIPTORS[2].default_config,
            threshold=1,
            params={"unique_names": 1},
        ),
        replace(DEFAULT_RULE_DESCRIPTORS[3].default_config, threshold=1),
        replace(
            DEFAULT_RULE_DESCRIPTORS[4].default_config,
            threshold=1,
            window_ms=5,
            params={"factor": 1, "min_rate": 1},
        ),
    )
    return DetectionRuleRegistry(FakeRuleRepository(configs))


def one_window_set() -> dict[str, tuple[RuleWindow, ...]]:
    """Create one triggering domain window for every registered evaluator."""
    previous = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 5_000 + 1,
            ended_at_us=(index + 1) * 5_000 + 1,
            bytes_total=1_000,
        )
        for index in range(3)
    )
    return {
        "port_scan": (
            RuleWindow(
                SESSION,
                "10.0.0.1",
                NOW_US,
                flows=(make_flow(1, target="10.0.1.1"),),
            ),
        ),
        "syn_flood": (
            RuleWindow(
                SESSION,
                "10.0.0.2",
                NOW_US,
                flows=(make_flow(2, target="10.0.0.2"),),
            ),
        ),
        "dns_burst": (
            RuleWindow(
                SESSION,
                "10.0.0.3",
                NOW_US,
                packets=(make_packet(3, source="10.0.0.3", dns_name="d.example"),),
            ),
        ),
        "connection_burst": (
            RuleWindow(
                SESSION,
                "10.0.0.4",
                NOW_US,
                flows=(make_flow(4, initiator="10.0.0.4", target="10.0.1.4"),),
            ),
        ),
        "traffic_spike": (
            RuleWindow(
                SESSION,
                SESSION,
                NOW_US,
                packets=(make_packet(5, wire_bytes=10_000),),
                previous_traffic_windows=previous,
            ),
        ),
    }


def test_registry_composes_all_five_evaluators_through_engine() -> None:
    """Registry factories feed five rules and produce five incidents."""
    engine = DetectionEngine.from_registry("s-1", configured_registry())

    result = engine.process_detection_batch(empty_batch(), one_window_set())

    assert [evaluation.rule_id for evaluation in result.evaluations] == [
        "port_scan",
        "syn_flood",
        "dns_burst",
        "connection_burst",
        "traffic_spike",
    ]
    assert len(result.emissions) == 5
    assert all(not emission.is_repeat for emission in result.emissions)
    assert len(engine.incidents) == 5


def test_cooldown_updates_one_event_absolutely_and_keeps_incident_id() -> None:
    """A repeat inside cooldown does not create an event row."""
    engine = DetectionEngine.from_registry("s-1", configured_registry())
    first_windows = {"port_scan": one_window_set()["port_scan"]}
    second_window = RuleWindow(
        SESSION,
        "10.0.0.1",
        NOW_US + 10_000_000,
        flows=(make_flow(10, target="10.0.1.10", captured_at_us=NOW_US + 10_000_000),),
    )

    first = engine.process_detection_batch(empty_batch(), first_windows)
    second = engine.process_detection_batch(
        empty_batch(),
        {"port_scan": (second_window,)},
    )

    assert first.emissions[0].event.repeat_count == 1
    assert second.emissions[0].is_repeat
    assert second.emissions[0].event.repeat_count == 2
    assert second.emissions[0].event.id == first.emissions[0].event.id
    assert second.emissions[0].incident.id == first.emissions[0].incident.id
    assert second.emissions[0].incident.event_count == 2
    assert second.new_events == ()


def test_severity_escalates_on_repeat_and_incident_never_downgrades() -> None:
    """Repeat severity uses the maximum and later lower events do not downgrade."""
    custom = replace(
        DEFAULT_RULE_DESCRIPTORS[0].default_config,
        threshold=1,
        params={"risky_subnet": "10.0.1.0/24"},
    )
    registry = DetectionRuleRegistry(FakeRuleRepository((custom,)))
    engine = DetectionEngine.from_registry("s-1", registry)
    first = engine.process_detection_batch(
        empty_batch(),
        {
            "port_scan": (
                RuleWindow(
                    SESSION,
                    "10.0.0.1",
                    NOW_US,
                    flows=(make_flow(20, target="10.0.2.1"),),
                ),
            )
        },
    )
    repeat = engine.process_detection_batch(
        empty_batch(),
        {
            "port_scan": (
                RuleWindow(
                    SESSION,
                    "10.0.0.1",
                    NOW_US + 1_000_000,
                    flows=(
                        make_flow(
                            21,
                            target="10.0.1.1",
                            captured_at_us=NOW_US + 1_000_000,
                        ),
                    ),
                ),
            )
        },
    )
    after_cooldown = engine.process_detection_batch(
        empty_batch(),
        {
            "port_scan": (
                RuleWindow(
                    SESSION,
                    "10.0.0.1",
                    NOW_US + 40_000_000,
                    flows=(
                        make_flow(
                            22,
                            target="10.0.2.2",
                            captured_at_us=NOW_US + 40_000_000,
                        ),
                    ),
                ),
            )
        },
    )

    assert first.emissions[0].event.severity.value == "medium"
    assert repeat.emissions[0].is_repeat
    assert repeat.emissions[0].event.severity.value == "high"
    assert after_cooldown.emissions[0].event.severity.value == "medium"
    assert after_cooldown.emissions[0].incident.max_severity.value == "high"


def test_rule_error_isolated_from_other_domain_evaluator() -> None:
    """One evaluator exception produces an error evaluation only for its rule."""
    registry = configured_registry()
    rules = registry.load()
    evaluators = registry.load_evaluators()

    def failing(_rule, _window) -> DetectionResult:
        raise RuntimeError("broken rule")

    evaluators["syn_flood"] = failing
    engine = DetectionEngine("s-1", rules, domain_evaluators=evaluators)
    result = engine.process_detection_batch(empty_batch(), one_window_set())

    syn_result = next(item for item in result.evaluations if item.rule_id == "syn_flood")
    port_result = next(item for item in result.evaluations if item.rule_id == "port_scan")
    assert syn_result.error_message == "broken rule"
    assert port_result.result is not None
    assert len(result.emissions) == 4


def test_event_and_incident_ids_are_deterministic_across_engines() -> None:
    """Equal packet-time input produces equal immutable orchestration output."""
    first_engine = DetectionEngine.from_registry("s-1", configured_registry())
    second_engine = DetectionEngine.from_registry("s-1", configured_registry())
    windows = one_window_set()

    first = first_engine.process_detection_batch(empty_batch(), windows)
    second = second_engine.process_detection_batch(empty_batch(), windows)

    assert first == second
    assert first.emissions[0].event.id == second.emissions[0].event.id
    assert first.emissions[0].incident.id == second.emissions[0].incident.id
