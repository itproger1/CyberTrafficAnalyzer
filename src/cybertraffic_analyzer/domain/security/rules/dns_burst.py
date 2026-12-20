"""Pure DNS Burst evaluator."""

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
    window_bounds,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow


def evaluate_dns_burst(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Detect threshold-or-more DNS queries from one source."""
    if not rule.config.enabled:
        return no_detection(rule)

    names = tuple(
        packet.dns_query_name.casefold()
        for packet in window.packets
        if packet.src_addr == window.subject_key
        and in_window(packet.captured_at_us, rule, window)
        and packet.dns_query_name is not None
    )
    if len(names) < rule.config.threshold:
        return no_detection(rule)

    unique_names = tuple(sorted(set(names)))
    unique_name_threshold = parameter_int(rule, "unique_names", 30)
    severity = Severity.MEDIUM if len(unique_names) >= unique_name_threshold else rule.severity
    start_us, end_us = window_bounds(rule, window)
    evidence = (
        EvidenceItem(label="initiator", value=window.subject_key),
        EvidenceItem(label="dns_queries", value=str(len(names))),
        EvidenceItem(label="unique_names", value=str(len(unique_names))),
        EvidenceItem(label="name_examples", value=", ".join(unique_names[:10])),
        EvidenceItem(label="window_start_us", value=str(start_us)),
        EvidenceItem(label="window_end_us", value=str(end_us)),
    )
    return make_event(rule, window, window.subject_key, severity, evidence)


evaluate = evaluate_dns_burst


def build_dns_burst_evaluator() -> Evaluator:
    """Return the stateless DNS Burst evaluator function."""
    return evaluate_dns_burst
