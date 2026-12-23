"""Тесты канонического семипризнакового вектора ML (domain/security/rules/ml_features)."""

import math

import pytest

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionRule,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.ml_features import (
    FEATURE_COUNT,
    FEATURE_NAMES,
    ml_feature_vector,
)
from cybertraffic_analyzer.domain.security.rules.models import (
    CompletedTrafficWindow,
    RuleWindow,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import (
    NetworkPacket,
    TransportProtocol,
)

SESSION = "s-1"
NOW_US = 10_000_000
WINDOW_MS = 5_000


def make_rule(
    rule_id: str,
    *,
    threshold: int,
    window_ms: int = WINDOW_MS,
    enabled: bool = True,
    params: dict[str, int | str] | None = None,
) -> DetectionRule:
    """Build a configured immutable rule for feature tests."""
    return DetectionRule(
        rule_id=rule_id,
        title=f"Title {rule_id}",
        severity=Severity.MEDIUM,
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
    destination_port: int = 443,
    wire_bytes: int = 100,
    dns_name: str | None = None,
) -> NetworkPacket:
    """Build a valid immutable packet fact for feature tests."""
    return NetworkPacket(
        seq=sequence,
        session_id=SESSION,
        captured_at_us=captured_at_us,
        src_addr=source,
        dst_addr=destination,
        protocol=TransportProtocol.UDP if dns_name is not None else TransportProtocol.TCP,
        src_port=40_000 + sequence,
        dst_port=53 if dns_name is not None else destination_port,
        flags=(),
        payload_bytes=0,
        wire_bytes=wire_bytes,
        dns_query_name=dns_name,
    )


def make_icmp_packet(sequence: int, *, destination: str = "10.0.9.9") -> NetworkPacket:
    """Build a portless ICMP packet — its destination must not count as a target."""
    return NetworkPacket(
        seq=sequence,
        session_id=SESSION,
        captured_at_us=NOW_US,
        src_addr="10.0.0.1",
        dst_addr=destination,
        protocol=TransportProtocol.ICMP,
        src_port=None,
        dst_port=None,
        flags=(),
        payload_bytes=0,
        wire_bytes=100,
        dns_query_name=None,
    )


def make_window(
    *,
    subject: str = "10.0.0.1",
    flows: tuple[NetworkFlow, ...] = (),
    packets: tuple[NetworkPacket, ...] = (),
    now_us: int = NOW_US,
    previous_traffic_windows: tuple[CompletedTrafficWindow, ...] = (),
    baseline_rate_bytes_per_s: int | None = None,
) -> RuleWindow:
    """Build an immutable feature-vector snapshot."""
    return RuleWindow(
        session_id=SESSION,
        subject_key=subject,
        now_us=now_us,
        flows=flows,
        packets=packets,
        previous_traffic_windows=previous_traffic_windows,
        baseline_rate_bytes_per_s=baseline_rate_bytes_per_s,
    )


def test_feature_names_are_canonical_and_count_is_seven() -> None:
    """Order is a training/inference contract and must stay pinned."""
    assert FEATURE_NAMES == (
        "n_unique_dst",
        "n_syn_only",
        "n_dns_req",
        "n_dns_uniq",
        "n_new_flows",
        "rate_bytes_per_s",
        "r_baseline",
    )
    assert FEATURE_COUNT == 7


def test_empty_window_returns_seven_finite_zeroes() -> None:
    """An empty window is valid input: seven finite zeros, never NaN."""
    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(packets=()))

    assert len(vector) == FEATURE_COUNT
    assert all(math.isfinite(value) for value in vector)
    assert vector == (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)


def test_unique_dst_counts_distinct_address_port_pairs_and_skips_portless() -> None:
    """Distinct (addr, port) targets count once each; ICMP has no port to count."""
    packets = (
        make_packet(1, destination="10.0.1.1"),
        make_packet(2, destination="10.0.1.1"),
        make_packet(3, destination="10.0.1.2"),
        make_icmp_packet(4, destination="10.0.9.9"),
    )

    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(packets=packets))

    assert vector[0] == 2.0


def test_syn_only_excludes_flows_answered_with_synack() -> None:
    """Only SYN-without-SYN/ACK flows count toward n_syn_only."""
    flows = (
        make_flow(1, target_port=80),
        make_flow(2, target_port=81),
        make_flow(3, target_port=82, synack_seen=True),
    )

    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(flows=flows))

    assert vector[1] == 2.0


def test_dns_requests_count_every_query_and_unique_names_casefold() -> None:
    """n_dns_req counts packets, n_dns_uniq counts case-folded distinct names."""
    packets = (
        make_packet(1, dns_name="A.Example"),
        make_packet(2, dns_name="a.example"),
        make_packet(3, dns_name="B.Example"),
    )

    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(packets=packets))

    assert vector[2] == 3.0
    assert vector[3] == 2.0


def test_new_flows_are_deduplicated_by_flow_id() -> None:
    """Repeated snapshots of the same flow id count once in n_new_flows."""
    flows = (make_flow(1), make_flow(1), make_flow(2))

    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(flows=flows))

    assert vector[4] == 2.0


def test_rate_is_window_bytes_over_rule_window_duration() -> None:
    """600 bytes over a 5000 ms window is exactly 120 bytes per second."""
    packets = tuple(make_packet(index) for index in range(1, 7))

    vector = ml_feature_vector(make_rule("ml_rf", threshold=1), make_window(packets=packets))

    assert vector[5] == pytest.approx(120.0)


def test_explicit_baseline_wins_over_history_and_gives_ratio() -> None:
    """A caller-owned baseline overrides history: 120 / 400 = 0.3."""
    history = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 1_000_000 + 1,
            ended_at_us=(index + 1) * 1_000_000 + 1,
            bytes_total=10_000,
        )
        for index in range(3)
    )
    packets = tuple(make_packet(index) for index in range(1, 7))

    vector = ml_feature_vector(
        make_rule("ml_rf", threshold=1),
        make_window(
            packets=packets,
            previous_traffic_windows=history,
            baseline_rate_bytes_per_s=400,
        ),
    )

    assert vector[6] == pytest.approx(0.3)


def test_baseline_falls_back_to_median_of_last_three_history_windows() -> None:
    """With five history windows only the last three medians: sorted [300,400,1000] → 400."""
    rates = (100, 200, 1_000, 300, 400)
    history = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 1_000_000 + 1,
            ended_at_us=(index + 1) * 1_000_000 + 1,
            bytes_total=rate,
        )
        for index, rate in enumerate(rates)
    )
    packets = tuple(make_packet(index) for index in range(1, 7))

    vector = ml_feature_vector(
        make_rule("ml_rf", threshold=1),
        make_window(packets=packets, previous_traffic_windows=history),
    )

    assert vector[6] == pytest.approx(120.0 / 400.0)


def test_baseline_requires_three_history_windows_otherwise_zero() -> None:
    """Fewer than three completed windows means no baseline, so r_baseline is 0."""
    history = tuple(
        CompletedTrafficWindow(
            started_at_us=index * 1_000_000 + 1,
            ended_at_us=(index + 1) * 1_000_000 + 1,
            bytes_total=400,
        )
        for index in range(2)
    )
    packets = tuple(make_packet(index) for index in range(1, 7))

    vector = ml_feature_vector(
        make_rule("ml_rf", threshold=1),
        make_window(packets=packets, previous_traffic_windows=history),
    )

    assert vector[6] == 0.0


def test_zero_baseline_never_produces_infinity() -> None:
    """An explicit zero baseline degrades to r_baseline 0.0, not Infinity."""
    packets = tuple(make_packet(index) for index in range(1, 7))

    vector = ml_feature_vector(
        make_rule("ml_rf", threshold=1),
        make_window(packets=packets, baseline_rate_bytes_per_s=0),
    )

    assert vector[6] == 0.0
    assert all(math.isfinite(value) for value in vector)


def test_window_bounds_are_inclusive_and_old_facts_are_excluded() -> None:
    """Facts exactly at now-5s count; one microsecond older does not, for flows and packets."""
    boundary_packet = make_packet(1, captured_at_us=NOW_US - WINDOW_MS * 1_000)
    old_packet = make_packet(2, captured_at_us=NOW_US - WINDOW_MS * 1_000 - 1)
    boundary_flow = make_flow(1, target_port=80, captured_at_us=NOW_US - WINDOW_MS * 1_000)
    old_flow = make_flow(2, target_port=81, captured_at_us=NOW_US - WINDOW_MS * 1_000 - 1)

    vector = ml_feature_vector(
        make_rule("ml_rf", threshold=1),
        make_window(flows=(boundary_flow, old_flow), packets=(boundary_packet, old_packet)),
    )

    assert vector[0] == 1.0
    assert vector[1] == 1.0
    assert vector[4] == 1.0
    assert vector[5] == pytest.approx(100.0 * 1_000_000 / (WINDOW_MS * 1_000))
