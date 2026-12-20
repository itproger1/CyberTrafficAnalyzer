"""Pure Port Scan evaluator."""

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EvidenceItem,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.common import (
    confidence_evidence,
    in_window,
    is_in_subnet,
    make_event,
    no_detection,
    target_for_initiator,
    unique_flows,
    window_bounds,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow


def evaluate_port_scan(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Detect threshold-or-more unique targets from one initiator."""
    if not rule.config.enabled:
        return no_detection(rule)

    flows = unique_flows(window.flows)
    targets = {
        target
        for flow in flows
        if in_window(flow.first_seen_us, rule, window)
        if (target := target_for_initiator(flow, window.subject_key)) is not None
    }
    if len(targets) < rule.config.threshold:
        return no_detection(rule)

    ordered_targets = tuple(sorted(targets))
    ports = {port for _, port in ordered_targets}
    start_us, end_us = window_bounds(rule, window)
    risky_subnet = rule.config.params.get("risky_subnet")
    severity = (
        Severity.HIGH
        if any(is_in_subnet(address, risky_subnet) for address, _ in ordered_targets)
        else rule.severity
    )
    evidence = (
        EvidenceItem(label="initiator", value=window.subject_key),
        EvidenceItem(label="unique_targets", value=str(len(ordered_targets))),
        EvidenceItem(label="unique_ports", value=str(len(ports))),
        EvidenceItem(
            label="target_examples",
            value=", ".join(f"{address}:{port}" for address, port in ordered_targets[:10]),
        ),
        EvidenceItem(label="window_start_us", value=str(start_us)),
        EvidenceItem(label="window_end_us", value=str(end_us)),
        EvidenceItem(label="initiator_confidence", value=confidence_evidence(flows).value),
    )
    return make_event(
        rule,
        window,
        window.subject_key,
        severity,
        evidence,
    )


evaluate = evaluate_port_scan


def build_port_scan_evaluator() -> Evaluator:
    """Return the stateless Port Scan evaluator function."""
    return evaluate_port_scan
