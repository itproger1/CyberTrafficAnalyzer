"""Pure Traffic Spike evaluator with a fixed three-window median baseline."""

from statistics import median

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EvidenceItem,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.common import (
    in_window,
    make_event,
    no_detection,
    parameter_int,
    rate_bytes_per_s,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow


def evaluate_traffic_spike(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Detect three consecutive fixed-window rates above a stable baseline."""
    if not rule.config.enabled:
        return no_detection(rule)

    duration_us = rule.config.window_ms * 1_000
    bytes_total = sum(
        packet.wire_bytes
        for packet in window.packets
        if packet.session_id == window.session_id and in_window(packet.captured_at_us, rule, window)
    )
    if bytes_total == 0:
        return no_detection(rule)

    current_rate = rate_bytes_per_s(bytes_total, duration_us)
    baseline = window.baseline_rate_bytes_per_s
    if baseline is None:
        previous = window.previous_traffic_windows[-3:]
        if len(previous) < 3:
            return no_detection(rule)
        baseline = int(median(item.rate_bytes_per_s for item in previous))
    if baseline <= 0:
        return no_detection(rule)

    factor = parameter_int(rule, "factor", 5)
    minimum_rate = parameter_int(rule, "min_rate", 1_000_000)
    exceeds = current_rate > baseline * factor and current_rate > minimum_rate
    streak = window.traffic_exceeding_windows + 1 if exceeds else 0
    if streak < rule.config.threshold:
        return no_detection(rule)

    duration_exceeding_us = streak * duration_us
    severity = (
        Severity.MEDIUM
        if duration_exceeding_us >= 2 * duration_us * rule.config.threshold
        else rule.severity
    )
    ratio = current_rate / baseline
    evidence = (
        EvidenceItem(label="current_rate_bytes_per_s", value=str(current_rate)),
        EvidenceItem(label="baseline_bytes_per_s", value=str(baseline)),
        EvidenceItem(label="ratio", value=f"{ratio:.3f}"),
        EvidenceItem(label="duration_exceeding_us", value=str(duration_exceeding_us)),
        EvidenceItem(label="consecutive_windows", value=str(streak)),
    )
    return make_event(rule, window, window.session_id, severity, evidence)


evaluate = evaluate_traffic_spike


def build_traffic_spike_evaluator() -> Evaluator:
    """Return the stateless Traffic Spike evaluator function."""
    return evaluate_traffic_spike
