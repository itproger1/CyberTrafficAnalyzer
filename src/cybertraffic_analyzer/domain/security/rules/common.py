"""Shared pure helpers for the five M11.4 evaluators."""

from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Final

from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EventStatus,
    EvidenceItem,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.security.services.detection_service import build_suppression_key
from cybertraffic_analyzer.domain.traffic.entities.flow import NetworkFlow

_MICROSECONDS_IN_MILLISECOND: Final[int] = 1000
_MICROSECONDS_IN_SECOND: Final[int] = 1_000_000


def no_detection(rule: DetectionRule) -> DetectionResult:
    """Return an immutable non-triggering result for ``rule``."""
    return DetectionResult(
        rule_id=rule.rule_id,
        triggered=False,
        events=(),
        suppressed_count=0,
    )


def parameter_int(rule: DetectionRule, name: str, default: int) -> int:
    """Read a positive integer rule parameter, falling back safely if invalid."""
    raw = rule.config.params.get(name)
    if isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        return raw if raw > 0 else default
    if isinstance(raw, str):
        try:
            parsed = int(raw)
        except ValueError:
            return default
        return parsed if parsed > 0 else default
    return default


def target_for_initiator(flow: NetworkFlow, initiator: str) -> tuple[str, int] | None:
    """Return the endpoint targeted by a flow initiator."""
    if flow.initiator_addr == flow.key.src_addr and initiator == flow.initiator_addr:
        return flow.key.dst_addr, flow.key.dst_port
    if flow.initiator_addr == flow.key.dst_addr and initiator == flow.initiator_addr:
        return flow.key.src_addr, flow.key.src_port
    return None


def unique_flows(flows: tuple[NetworkFlow, ...]) -> tuple[NetworkFlow, ...]:
    """Deduplicate flow snapshots by stable flow ID deterministically."""
    selected: dict[str, NetworkFlow] = {}
    for flow in sorted(flows, key=lambda item: (item.id, item.last_seen_us)):
        selected.setdefault(flow.id, flow)
    return tuple(selected.values())


def confidence_evidence(flows: tuple[NetworkFlow, ...]) -> EvidenceItem:
    """Describe whether the initiator was established by SYN observation."""
    observed = {flow.initiator_by_syn for flow in flows}
    value = "syn" if observed == {True} else "assumed" if observed == {False} else "mixed"
    return EvidenceItem(label="initiator_confidence", value=value)


def window_bounds(rule: DetectionRule, window: RuleWindow) -> tuple[int, int]:
    """Return inclusive packet-time bounds represented by a rule window."""
    return (
        window.now_us - rule.config.window_ms * _MICROSECONDS_IN_MILLISECOND,
        window.now_us,
    )


def in_window(captured_at_us: int, rule: DetectionRule, window: RuleWindow) -> bool:
    """Return whether a packet-time value lies on the inclusive window bounds."""
    start_us, end_us = window_bounds(rule, window)
    return start_us <= captured_at_us <= end_us


def make_event(
    rule: DetectionRule,
    window: RuleWindow,
    subject: str,
    severity: Severity,
    evidence: tuple[EvidenceItem, ...],
) -> DetectionResult:
    """Create one deterministic immutable event result."""
    event_id = f"{window.session_id}:{rule.rule_id}:{subject}:{window.now_us}"
    event = SecurityEvent(
        id=event_id,
        session_id=window.session_id,
        rule_id=rule.rule_id,
        severity=severity,
        title=rule.title,
        detected_at_us=window.now_us,
        evidence=evidence,
        suppression_key=build_suppression_key(rule.rule_id, subject),
        repeat_count=1,
        status=EventStatus.NEW,
    )
    return DetectionResult(
        rule_id=rule.rule_id,
        triggered=True,
        events=(event,),
        suppressed_count=0,
    )


def is_in_subnet(address: str, configured_subnet: object) -> bool:
    """Return whether ``address`` belongs to a valid configured subnet."""
    if not isinstance(configured_subnet, str) or not configured_subnet:
        return False
    try:
        candidate: IPv4Address | IPv6Address = ip_address(address)
        network = ip_network(configured_subnet, strict=False)
    except ValueError:
        return False
    return candidate in network


def rate_bytes_per_s(bytes_total: int, duration_us: int) -> int:
    """Compute a deterministic floor byte rate without floating point."""
    if bytes_total < 0 or duration_us <= 0:
        return 0
    return (bytes_total * _MICROSECONDS_IN_SECOND) // duration_us
