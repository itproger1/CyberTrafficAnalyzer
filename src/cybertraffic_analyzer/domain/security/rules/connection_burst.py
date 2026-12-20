"""Pure Connection Burst evaluator."""

from collections import Counter

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EvidenceItem,
)
from cybertraffic_analyzer.domain.security.rules.common import (
    confidence_evidence,
    in_window,
    make_event,
    no_detection,
    target_for_initiator,
    unique_flows,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow


def evaluate_connection_burst(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Detect threshold-or-more new flows from one initiator."""
    if not rule.config.enabled:
        return no_detection(rule)

    flows = tuple(
        flow
        for flow in unique_flows(window.flows)
        if flow.initiator_addr == window.subject_key
        and in_window(flow.first_seen_us, rule, window)
        and target_for_initiator(flow, window.subject_key) is not None
    )
    if len(flows) < rule.config.threshold:
        return no_detection(rule)

    destinations = Counter(
        target[0]
        for flow in flows
        if (target := target_for_initiator(flow, window.subject_key)) is not None
    )
    protocols = Counter(flow.key.protocol.value for flow in flows)
    top_destinations = sorted(destinations.items(), key=lambda item: (-item[1], item[0]))[:5]
    protocol_breakdown = sorted(protocols.items())
    evidence = (
        EvidenceItem(label="initiator", value=window.subject_key),
        EvidenceItem(label="new_flows", value=str(len(flows))),
        EvidenceItem(
            label="top_destinations",
            value=", ".join(f"{address}({count})" for address, count in top_destinations),
        ),
        EvidenceItem(
            label="protocols",
            value=", ".join(f"{protocol}({count})" for protocol, count in protocol_breakdown),
        ),
        confidence_evidence(flows),
    )
    return make_event(rule, window, window.subject_key, rule.severity, evidence)


evaluate = evaluate_connection_burst


def build_connection_burst_evaluator() -> Evaluator:
    """Return the stateless Connection Burst evaluator function."""
    return evaluate_connection_burst
