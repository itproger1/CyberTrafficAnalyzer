"""Pure SYN Flood indicator evaluator."""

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
    window_bounds,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow


def evaluate_syn_flood(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Detect threshold-or-more incomplete SYN flows to one destination."""
    if not rule.config.enabled:
        return no_detection(rule)

    syn_flows = tuple(
        flow
        for flow in unique_flows(window.flows)
        if flow.syn_count > 0
        and in_window(flow.first_seen_us, rule, window)
        and (target := target_for_initiator(flow, flow.initiator_addr)) is not None
        and target[0] == window.subject_key
    )
    incomplete = tuple(flow for flow in syn_flows if not flow.synack_seen)
    if len(incomplete) < rule.config.threshold:
        return no_detection(rule)

    completed_count = len(syn_flows) - len(incomplete)
    completed_ratio = completed_count / len(syn_flows)
    unique_sources = len({flow.initiator_addr for flow in syn_flows})
    start_us, end_us = window_bounds(rule, window)
    evidence = (
        EvidenceItem(label="destination", value=window.subject_key),
        EvidenceItem(label="incomplete_syn_flows", value=str(len(incomplete))),
        EvidenceItem(label="completed_ratio", value=f"{completed_ratio:.3f}"),
        EvidenceItem(label="unique_sources", value=str(unique_sources)),
        EvidenceItem(label="window_start_us", value=str(start_us)),
        EvidenceItem(label="window_end_us", value=str(end_us)),
        confidence_evidence(syn_flows),
    )
    return make_event(rule, window, window.subject_key, rule.severity, evidence)


evaluate = evaluate_syn_flood


def build_syn_flood_evaluator() -> Evaluator:
    """Return the stateless SYN Flood evaluator function."""
    return evaluate_syn_flood
