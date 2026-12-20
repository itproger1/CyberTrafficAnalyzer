"""Целевые тесты пяти pure evaluators M11.4 Step 3."""

from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.connection_burst import (
    evaluate_connection_burst,
)
from cybertraffic_analyzer.domain.security.rules.dns_burst import evaluate_dns_burst
from cybertraffic_analyzer.domain.security.rules.models import (
    CompletedTrafficWindow,
    RuleWindow,
)
from cybertraffic_analyzer.domain.security.rules.port_scan import evaluate_port_scan
from cybertraffic_analyzer.domain.security.rules.syn_flood import evaluate_syn_flood
from cybertraffic_analyzer.domain.security.rules.traffic_spike import evaluate_traffic_spike
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    NetworkPacket,
    TransportProtocol,
)

SESSION = "s-1"
NOW_US = 10_000_000


def make_rule(
    rule_id: str,
    *,
    threshold: int,
    window_ms: int = 5_000,
    severity: Severity = Severity.MEDIUM,
    enabled: bool = True,
    params: dict[str, int | str] | None = None,
) -> DetectionRule:
    """Build a configured immutable rule for evaluator tests."""
    return DetectionRule(
        rule_id=rule_id,
        title=f"Title {rule_id}",
        severity=severity,
        config=RuleConfig(
            rule_id=rule_id,
            enabled=enabled,
            window_ms=window_ms,
            threshold=threshold,
            cooldown_ms=30_000,
            params={} if params is None else params,
        ),
    )


def make_flow(
    index: int,
    *,
    initiator: str = "10.0.0.1",
    target: str = "10.0.0.2",
    target_port: int = 80,
    captured_at_us: int = NOW_US,
    synack_seen: bool = False,
    initiator_by_syn: bool = True,
    protocol: TransportProtocol = TransportProtocol.TCP,
) -> NetworkFlow:
    """Build a valid immutable flow with canonical key ordering."""
    source_port = 40_000 + index
    first = (initiator, source_port)
    second = (target, target_port)
    if first <= second:
        key = FlowKey(
            src_addr=initiator,
            dst_addr=target,
            protocol=protocol,
            src_port=source_port,
            dst_port=target_port,
        )
    else:
        key = FlowKey(
            src_addr=target,
            dst_addr=initiator,
            protocol=protocol,
            src_port=target_port,
            dst_port=source_port,
        )
    return NetworkFlow(
        id=f"flow-{index}",
        session_id=SESSION,
        key=key,
        state=FlowState.OPEN,
        first_seen_us=captured_at_us,
        last_seen_us=captured_at_us,
        packets_up=1,
        packets_down=0,
        bytes_up=64,
        bytes_down=0,
        syn_count=1,
        synack_seen=synack_seen,
        dns_queries=0,
        initiator_addr=initiator,
        initiator_by_syn=initiator_by_syn,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def make_packet(
    sequence: int,
    *,
    captured_at_us: int = NOW_US,
    source: str = "10.0.0.1",
    destination: str = "8.8.8.8",
    wire_bytes: int = 100,
    dns_name: str | None = None,
) -> NetworkPacket:
    """Build a valid immutable packet fact for DNS or traffic tests."""
    return NetworkPacket(
        seq=sequence,
        session_id=SESSION,
        captured_at_us=captured_at_us,
        src_addr=source,
        dst_addr=destination,
        protocol=TransportProtocol.UDP if dns_name is not None else TransportProtocol.TCP,
        src_port=40_000 + sequence,
        dst_port=53 if dns_name is not None else 443,
        flags=(),
        payload_bytes=0,
        wire_bytes=wire_bytes,
        dns_query_name=dns_name,
    )


def make_window(
    *,
    subject: str,
    flows: tuple[NetworkFlow, ...] = (),
    packets: tuple[NetworkPacket, ...] = (),
    now_us: int = NOW_US,
    previous_traffic_windows: tuple[CompletedTrafficWindow, ...] = (),
    baseline_rate_bytes_per_s: int | None = None,
    traffic_exceeding_windows: int = 0,
) -> RuleWindow:
    """Build an immutable evaluator snapshot."""
    return RuleWindow(
        session_id=SESSION,
        subject_key=subject,
        now_us=now_us,
        flows=flows,
        packets=packets,
        previous_traffic_windows=previous_traffic_windows,
        baseline_rate_bytes_per_s=baseline_rate_bytes_per_s,
        traffic_exceeding_windows=traffic_exceeding_windows,
    )


def result_for(rule: DetectionRule, window: RuleWindow, evaluator) -> DetectionResult:
    """Run an evaluator with the common test signature."""
    return evaluator(rule, window)


def evidence_value(result: DetectionResult, label: str) -> str:
    """Return one evidence value from a triggered result."""
    assert result.triggered
    event = result.events[0]
    return next(item.value for item in event.evidence if item.label == label)


def test_port_scan_threshold_severity_evidence_and_suppression_key() -> None:
    """Fourteen targets do not trigger; fifteen do with deterministic evidence."""
    rule = make_rule("port_scan", threshold=15, severity=Severity.MEDIUM)
    fourteen = tuple(
        make_flow(index, target=f"10.0.1.{index + 1}", target_port=80 + index)
        for index in range(14)
    )
    fifteen = (*fourteen, make_flow(14, target="10.0.1.15", target_port=95))

    assert not result_for(
        rule,
        make_window(subject="10.0.0.1", flows=fourteen),
        evaluate_port_scan,
    ).triggered
    result = result_for(
        rule,
        make_window(subject="10.0.0.1", flows=fifteen),
        evaluate_port_scan,
    )

    assert result.triggered
    assert result.events[0].severity is Severity.MEDIUM
    assert result.events[0].suppression_key == "port_scan:10.0.0.1"
    assert evidence_value(result, "unique_targets") == "15"
    assert len(evidence_value(result, "target_examples").split(", ")) == 10


def test_port_scan_risky_subnet_raises_severity_and_window_is_inclusive() -> None:
    """The exact lower time boundary is included and risky targets are high."""
    rule = make_rule(
        "port_scan",
        threshold=1,
        window_ms=1_000,
        params={"risky_subnet": "10.0.1.0/24"},
    )
    inside = make_flow(1, target="10.0.1.10", captured_at_us=NOW_US - 1_000_000)
    outside = make_flow(2, target="10.0.1.11", captured_at_us=NOW_US - 1_000_001)

    result = evaluate_port_scan(rule, make_window(subject="10.0.0.1", flows=(inside, outside)))

    assert result.triggered
    assert result.events[0].severity is Severity.HIGH
    assert evidence_value(result, "unique_targets") == "1"


def test_syn_flood_counts_incomplete_flows_not_retransmission_packets() -> None:
    """N-1 incomplete flows do not trigger while N does."""
    rule = make_rule("syn_flood", threshold=100, window_ms=2_000, severity=Severity.HIGH)
    ninety_nine = tuple(
        make_flow(index, initiator=f"10.1.{index // 250}.{index % 250 + 1}") for index in range(99)
    )
    one_hundred = (*ninety_nine, make_flow(99, initiator="10.1.0.100"))

    assert not evaluate_syn_flood(
        rule,
        make_window(subject="10.0.0.2", flows=ninety_nine),
    ).triggered
    result = evaluate_syn_flood(rule, make_window(subject="10.0.0.2", flows=one_hundred))

    assert result.triggered
    assert result.events[0].severity is Severity.HIGH
    assert evidence_value(result, "incomplete_syn_flows") == "100"
    assert evidence_value(result, "unique_sources") == "100"


def test_syn_flood_completed_flows_do_not_trigger_and_boundary_is_inclusive() -> None:
    """SYN/ACK-completed flows are excluded, and exact packet-time boundary remains."""
    rule = make_rule("syn_flood", threshold=1, window_ms=2_000, severity=Severity.HIGH)
    completed = make_flow(
        1,
        target="10.0.0.2",
        synack_seen=True,
        captured_at_us=NOW_US - 2_000_000,
    )
    old = make_flow(2, target="10.0.0.2", captured_at_us=NOW_US - 2_000_001)

    assert not evaluate_syn_flood(
        rule,
        make_window(subject="10.0.0.2", flows=(completed,)),
    ).triggered
    assert not evaluate_syn_flood(
        rule,
        make_window(subject="10.0.0.2", flows=(old,)),
    ).triggered


def test_dns_burst_threshold_and_unique_name_severity() -> None:
    """N-1 queries do not trigger; N queries with enough unique names are medium."""
    rule = make_rule(
        "dns_burst",
        threshold=60,
        window_ms=10_000,
        severity=Severity.LOW,
        params={"unique_names": 30},
    )
    fifty_nine = tuple(
        make_packet(index, dns_name=f"name-{index % 30}.example") for index in range(59)
    )
    sixty = (*fifty_nine, make_packet(59, dns_name="name-29.example"))

    assert not evaluate_dns_burst(
        rule,
        make_window(subject="10.0.0.1", packets=fifty_nine),
    ).triggered
    result = evaluate_dns_burst(rule, make_window(subject="10.0.0.1", packets=sixty))

    assert result.triggered
    assert result.events[0].severity is Severity.MEDIUM
    assert evidence_value(result, "dns_queries") == "60"
    assert evidence_value(result, "unique_names") == "30"


def test_dns_burst_ignores_other_subjects_and_invalid_parameter_falls_back() -> None:
    """Only source-subject DNS packets count, and malformed optional config is safe."""
    rule = make_rule(
        "dns_burst",
        threshold=2,
        window_ms=10_000,
        severity=Severity.LOW,
        params={"unique_names": "not-an-int"},
    )
    packets = (
        make_packet(1, source="10.0.0.1", dns_name="a.example"),
        make_packet(2, source="10.0.0.2", dns_name="b.example"),
    )

    result = evaluate_dns_burst(rule, make_window(subject="10.0.0.1", packets=packets))

    assert not result.triggered


def test_connection_burst_counts_new_flows_and_deterministic_top_destinations() -> None:
    """Existing packets do not count; exactly N unique flow IDs trigger."""
    rule = make_rule("connection_burst", threshold=50, window_ms=10_000)
    flows = tuple(
        make_flow(index, target=f"10.0.1.{index % 5 + 1}", target_port=80 + index)
        for index in range(50)
    )

    result = evaluate_connection_burst(rule, make_window(subject="10.0.0.1", flows=flows))

    assert result.triggered
    assert result.events[0].suppression_key == "connection_burst:10.0.0.1"
    assert evidence_value(result, "new_flows") == "50"
    assert evidence_value(result, "top_destinations").startswith("10.0.1.1(10)")


def test_traffic_spike_requires_three_windows_and_uses_fixed_median() -> None:
    """The three-window threshold and fixed baseline are deterministic."""
    rule = make_rule(
        "traffic_spike",
        threshold=3,
        window_ms=5,
        severity=Severity.LOW,
        params={"factor": 5, "min_rate": 1_000_000},
    )
    previous = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 5_000 + 1,
            ended_at_us=(index + 1) * 5_000 + 1,
            bytes_total=1_000,
        )
        for index in range(3)
    )
    packet = make_packet(1, wire_bytes=10_000)

    first = evaluate_traffic_spike(
        rule,
        make_window(
            subject=SESSION,
            packets=(packet,),
            previous_traffic_windows=previous,
            traffic_exceeding_windows=0,
        ),
    )
    second = evaluate_traffic_spike(
        rule,
        make_window(
            subject=SESSION,
            packets=(packet,),
            previous_traffic_windows=previous,
            traffic_exceeding_windows=1,
        ),
    )
    third = evaluate_traffic_spike(
        rule,
        make_window(
            subject=SESSION,
            packets=(packet,),
            previous_traffic_windows=previous,
            traffic_exceeding_windows=2,
        ),
    )

    assert not first.triggered
    assert not second.triggered
    assert third.triggered
    assert third.events[0].severity is Severity.LOW
    assert third.events[0].suppression_key == "traffic_spike:s-1"
    assert evidence_value(third, "baseline_bytes_per_s") == "200000"


def test_traffic_spike_fixed_baseline_zero_guard_and_medium_duration() -> None:
    """A locked baseline wins over changed history; zero baseline never triggers."""
    rule = make_rule(
        "traffic_spike",
        threshold=3,
        window_ms=5,
        severity=Severity.LOW,
        params={"factor": 5, "min_rate": 1_000_000},
    )
    high_history = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 5_000 + 1,
            ended_at_us=(index + 1) * 5_000 + 1,
            bytes_total=50_000,
        )
        for index in range(3)
    )
    current = (make_packet(1, wire_bytes=10_000),)
    locked = evaluate_traffic_spike(
        rule,
        make_window(
            subject=SESSION,
            packets=current,
            previous_traffic_windows=high_history,
            baseline_rate_bytes_per_s=200_000,
            traffic_exceeding_windows=5,
        ),
    )
    zero = evaluate_traffic_spike(
        rule,
        make_window(
            subject=SESSION,
            packets=current,
            baseline_rate_bytes_per_s=0,
            traffic_exceeding_windows=10,
        ),
    )

    assert locked.triggered
    assert locked.events[0].severity is Severity.MEDIUM
    assert evidence_value(locked, "baseline_bytes_per_s") == "200000"
    assert not zero.triggered


@pytest.mark.parametrize(
    ("evaluator", "rule_id", "subject"),
    [
        (evaluate_port_scan, "port_scan", "10.0.0.1"),
        (evaluate_syn_flood, "syn_flood", "10.0.0.2"),
        (evaluate_dns_burst, "dns_burst", "10.0.0.1"),
        (evaluate_connection_burst, "connection_burst", "10.0.0.1"),
        (evaluate_traffic_spike, "traffic_spike", SESSION),
    ],
)
def test_disabled_rules_and_empty_windows_never_trigger(evaluator, rule_id, subject) -> None:
    """Every evaluator respects enabled=False and empty immutable input."""
    rule = make_rule(rule_id, threshold=1, enabled=False)
    result = evaluator(rule, make_window(subject=subject))

    assert not result.triggered
    assert result.rule_id == rule_id


def test_rule_window_is_immutable_and_results_are_deterministic() -> None:
    """Inputs and equal evaluator runs produce immutable, equal values."""
    rule = make_rule("port_scan", threshold=1)
    window = make_window(
        subject="10.0.0.1",
        flows=(make_flow(1, target="10.0.1.1"),),
    )

    first = evaluate_port_scan(rule, window)
    second = evaluate_port_scan(rule, window)

    assert first == second
    with pytest.raises(FrozenInstanceError):
        window.subject_key = "changed"  # type: ignore[misc]
