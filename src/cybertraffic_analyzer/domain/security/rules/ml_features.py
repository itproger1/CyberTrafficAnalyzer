"""Pure seven-feature vector shared by ML training and live inference.

The vector is computed from the same immutable :class:`RuleWindow` the pure
rule evaluators receive, so training and inference cannot drift apart: the
training script feeds real windows through this exact function, and the ML
detector consumes the exact same output at runtime.

The function is pure: no I/O, no clocks, no mutation, and every value is
finite by construction (``R_baseline`` degrades to ``0.0`` when no baseline is
available instead of producing ``NaN`` or ``Infinity``).
"""

from __future__ import annotations

from typing import Final

from cybertraffic_analyzer.domain.security.entities.detection import DetectionRule
from cybertraffic_analyzer.domain.security.rules.common import (
    in_window,
    rate_bytes_per_s,
    unique_flows,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket

FEATURE_NAMES: Final[tuple[str, ...]] = (
    "n_unique_dst",
    "n_syn_only",
    "n_dns_req",
    "n_dns_uniq",
    "n_new_flows",
    "rate_bytes_per_s",
    "r_baseline",
)
"""Fixed feature order; training and inference must agree on it exactly."""

FEATURE_COUNT: Final[int] = 7
"""Length of every vector produced by :func:`ml_feature_vector`."""

_MICROSECONDS_IN_MILLISECOND: Final[int] = 1000
_BASELINE_HISTORY_WINDOWS: Final[int] = 3


def _flows_in_window(rule: DetectionRule, window: RuleWindow) -> tuple[NetworkFlow, ...]:
    """Return deduplicated flows whose first packet lies inside the window."""
    return tuple(
        flow for flow in unique_flows(window.flows) if in_window(flow.first_seen_us, rule, window)
    )


def _packets_in_window(rule: DetectionRule, window: RuleWindow) -> tuple[NetworkPacket, ...]:
    """Return packets whose capture timestamp lies inside the window."""
    return tuple(
        packet for packet in window.packets if in_window(packet.captured_at_us, rule, window)
    )


def _baseline_rate(window: RuleWindow) -> float:
    """Return the baseline bytes-per-second rate or ``0.0`` when unavailable.

    Mirrors Traffic Spike semantics: an explicit caller-owned baseline wins,
    otherwise the median of the last three completed traffic windows is used,
    and no history at all means no baseline.
    """
    if window.baseline_rate_bytes_per_s is not None:
        return float(window.baseline_rate_bytes_per_s)
    history = window.previous_traffic_windows
    if len(history) < _BASELINE_HISTORY_WINDOWS:
        return 0.0
    recent = sorted(item.rate_bytes_per_s for item in history[-_BASELINE_HISTORY_WINDOWS:])
    return float(recent[len(recent) // 2])


def ml_feature_vector(rule: DetectionRule, window: RuleWindow) -> tuple[float, ...]:
    """Compute the fixed seven-feature ML vector for one rule window.

    Features, always in :data:`FEATURE_NAMES` order:

    1. ``n_unique_dst`` — distinct ``(dst_addr, dst_port)`` targets seen in
        the window's packets.
    2. ``n_syn_only`` — new flows with a SYN and no SYN/ACK answer.
    3. ``n_dns_req`` — DNS query packets observed in the window.
    4. ``n_dns_uniq`` — distinct case-folded DNS query names in the window.
    5. ``n_new_flows`` — distinct flows first observed inside the window.
    6. ``rate_bytes_per_s`` — window bytes per second over the rule window.
    7. ``r_baseline`` — current rate divided by the baseline rate; ``0.0``
        when no baseline exists (never ``NaN`` or ``Infinity``).

    Args:
        rule: rule whose ``window_ms`` defines the inclusive window bounds.
        window: immutable snapshot of flows, packets, and traffic history.

    Returns:
        Exactly :data:`FEATURE_COUNT` finite float values in fixed order.
    """
    packets = _packets_in_window(rule, window)
    flows = _flows_in_window(rule, window)
    unique_dst = {
        (packet.dst_addr, packet.dst_port) for packet in packets if packet.dst_port is not None
    }
    syn_only = sum(1 for flow in flows if flow.syn_count > 0 and not flow.synack_seen)
    dns_names = [
        packet.dns_query_name.casefold() for packet in packets if packet.dns_query_name is not None
    ]
    duration_us = rule.config.window_ms * _MICROSECONDS_IN_MILLISECOND
    total_bytes = sum(packet.wire_bytes for packet in packets)
    rate = float(rate_bytes_per_s(total_bytes, duration_us))
    baseline = _baseline_rate(window)
    r_baseline = rate / baseline if baseline > 0.0 else 0.0
    return (
        float(len(unique_dst)),
        float(syn_only),
        float(len(dns_names)),
        float(len(set(dns_names))),
        float(len(flows)),
        rate,
        r_baseline,
    )
