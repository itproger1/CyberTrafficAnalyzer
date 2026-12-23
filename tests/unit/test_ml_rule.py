"""Тесты правила ML_RF: дескриптор реестра и evaluator поверх порта модели."""

from cybertraffic_analyzer.application.ports import AttackModelPort
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionRule,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.ml_features import (
    FEATURE_NAMES,
    ml_feature_vector,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    NetworkPacket,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.detection.ml_rule import (
    DEFAULT_THRESHOLD_PERCENT,
    ML_RF_RULE_ID,
    ML_RF_TITLE,
    build_ml_rf_evaluator,
    ml_rf_descriptor,
)

SESSION = "s-1"
NOW_US = 10_000_000
WINDOW_MS = 5_000


class FakeDetector:
    """Stand-in AttackModelPort with a fixed probability and version."""

    def __init__(self, probability: float, version: str = "v-test") -> None:
        self._probability = probability
        self._version = version

    @property
    def is_available(self) -> bool:
        return True

    @property
    def model_version(self) -> str:
        return self._version

    def probability(self, features: tuple[float, ...]) -> float:
        return self._probability


def make_rule(
    rule_id: str = ML_RF_RULE_ID,
    *,
    threshold: int = 1,
    window_ms: int = WINDOW_MS,
    enabled: bool = True,
    params: dict[str, int | str] | None = None,
) -> DetectionRule:
    """Build a configured immutable rule for ML-rule tests."""
    return DetectionRule(
        rule_id=rule_id,
        title=f"Title {rule_id}",
        severity=Severity.MEDIUM,
        config=RuleConfig(
            rule_id=rule_id,
            enabled=enabled,
            window_ms=window_ms,
            threshold=threshold,
            cooldown_ms=60_000,
            params={} if params is None else params,
        ),
    )


def make_flow(index: int, *, target_port: int = 80) -> NetworkFlow:
    """Build a valid immutable flow with canonical key ordering."""
    source_port = 40_000 + index
    key = FlowKey(
        src_addr="10.0.0.1",
        dst_addr="10.0.0.2",
        protocol=TransportProtocol.TCP,
        src_port=source_port,
        dst_port=target_port,
    )
    return NetworkFlow(
        id=f"flow-{index}",
        session_id=SESSION,
        key=key,
        state=FlowState.OPEN,
        first_seen_us=NOW_US,
        last_seen_us=NOW_US,
        packets_up=1,
        packets_down=0,
        bytes_up=64,
        bytes_down=0,
        syn_count=1,
        synack_seen=False,
        dns_queries=0,
        initiator_addr="10.0.0.1",
        initiator_by_syn=True,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def make_packet(sequence: int, *, wire_bytes: int = 100) -> NetworkPacket:
    """Build a valid immutable packet fact for ML-rule tests."""
    return NetworkPacket(
        seq=sequence,
        session_id=SESSION,
        captured_at_us=NOW_US,
        src_addr="10.0.0.1",
        dst_addr="8.8.8.8",
        protocol=TransportProtocol.TCP,
        src_port=40_000 + sequence,
        dst_port=443,
        flags=(),
        payload_bytes=0,
        wire_bytes=wire_bytes,
        dns_query_name=None,
    )


def make_window(
    *,
    subject: str = SESSION,
    flows: tuple[NetworkFlow, ...] = (),
    packets: tuple[NetworkPacket, ...] = (),
) -> RuleWindow:
    """Build an immutable rule snapshot for ML-rule tests."""
    return RuleWindow(
        session_id=SESSION,
        subject_key=subject,
        now_us=NOW_US,
        flows=flows,
        packets=packets,
        previous_traffic_windows=(),
        baseline_rate_bytes_per_s=None,
    )


def busy_window() -> RuleWindow:
    """Window with non-trivial features: 3 packets, 1 SYN-only flow."""
    return make_window(
        flows=(make_flow(1),),
        packets=tuple(make_packet(index) for index in range(1, 4)),
    )


def test_descriptor_pins_identity_severity_and_window_policy() -> None:
    descriptor = ml_rf_descriptor()

    assert descriptor.rule_id == ML_RF_RULE_ID
    assert descriptor.title == ML_RF_TITLE
    assert descriptor.severity is Severity.MEDIUM
    config = descriptor.default_config
    assert config.rule_id == ML_RF_RULE_ID
    assert config.enabled
    assert config.window_ms == 5_000
    assert config.threshold == 1
    assert config.cooldown_ms == 60_000
    assert config.params == {"threshold_percent": DEFAULT_THRESHOLD_PERCENT}


def test_descriptor_stores_custom_threshold_in_params() -> None:
    descriptor = ml_rf_descriptor(threshold_percent=85)

    assert descriptor.default_config.params == {"threshold_percent": 85}


def test_descriptor_default_factory_never_triggers() -> None:
    evaluator = ml_rf_descriptor().evaluator_factory()

    result = evaluator(make_rule(), busy_window())

    assert result.rule_id == ML_RF_RULE_ID
    assert not result.triggered
    assert result.events == ()


def test_evaluator_without_detector_is_quiet() -> None:
    evaluator = build_ml_rf_evaluator(None)

    result = evaluator(make_rule(), busy_window())

    assert not result.triggered
    assert result.events == ()


def test_fake_detector_satisfies_attack_model_port() -> None:
    assert isinstance(FakeDetector(0.75), AttackModelPort)


def test_probability_above_threshold_creates_ml_event() -> None:
    rule = make_rule()
    window = busy_window()
    evaluator = build_ml_rf_evaluator(FakeDetector(0.75))

    result = evaluator(rule, window)

    assert result.triggered
    assert len(result.events) == 1
    event = result.events[0]
    assert event.rule_id == ML_RF_RULE_ID
    assert event.severity is Severity.MEDIUM
    assert event.suppression_key == "ML_RF:s-1"


def test_probability_exactly_at_threshold_triggers() -> None:
    evaluator = build_ml_rf_evaluator(FakeDetector(0.70))

    result = evaluator(make_rule(), busy_window())

    assert result.triggered


def test_probability_below_threshold_stays_quiet() -> None:
    evaluator = build_ml_rf_evaluator(FakeDetector(0.69))

    result = evaluator(make_rule(), busy_window())

    assert not result.triggered
    assert result.events == ()


def test_event_evidence_carries_source_model_probability_and_features() -> None:
    rule = make_rule()
    window = busy_window()
    expected_features = ml_feature_vector(rule, window)
    evaluator = build_ml_rf_evaluator(FakeDetector(0.75))

    event = evaluator(rule, window).events[0]

    labels = [item.label for item in event.evidence]
    values = [item.value for item in event.evidence]
    assert labels == ["source", "model", "probability", *FEATURE_NAMES]
    assert values[0] == "MACHINE_LEARNING"
    assert values[1] == "v-test"
    assert values[2] == "75.0%"
    assert values[3:] == [f"{value:.2f}" for value in expected_features]


def test_rule_param_overrides_default_threshold() -> None:
    rule = make_rule(params={"threshold_percent": 50})
    evaluator = build_ml_rf_evaluator(FakeDetector(0.55), threshold_percent=70)

    result = evaluator(rule, busy_window())

    assert result.triggered


def test_rule_param_can_raise_threshold_above_default() -> None:
    rule = make_rule(params={"threshold_percent": 90})
    evaluator = build_ml_rf_evaluator(FakeDetector(0.75), threshold_percent=70)

    result = evaluator(rule, busy_window())

    assert not result.triggered


def test_quiet_evaluator_via_descriptor_factory_with_injected_evaluator() -> None:
    evaluator = build_ml_rf_evaluator(FakeDetector(0.95))
    descriptor = ml_rf_descriptor(threshold_percent=70, evaluator=evaluator)

    result = descriptor.evaluator_factory()(make_rule(), busy_window())

    assert result.triggered
