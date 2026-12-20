"""Core state and deterministic batch processing for Detection Engine M11.4.

This module owns bounded packet-time windows, Registry-composed pure evaluators,
suppression and incident orchestration. It deliberately does not create
persistence commands or wire itself into Worker.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TypeAlias

from cybertraffic_analyzer.application.detection.registry import DetectionRuleRegistry
from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionBatch,
    DetectionBatchResult,
    DetectionEmission,
    FlowUpdateFact,
    NewFlowFact,
    PacketFact,
    RuleEvaluation,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    SecurityEvent,
    SecurityIncident,
    max_severity,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow
from cybertraffic_analyzer.domain.security.services.detection_service import (
    bump_repeat,
    escalate_incident,
    should_suppress,
)

DetectionFact: TypeAlias = PacketFact | NewFlowFact | FlowUpdateFact
SubjectKeyOf: TypeAlias = Callable[[DetectionFact], str | None]
EvaluateWindow: TypeAlias = Callable[["DetectionWindow"], DetectionResult]

_MICROSECONDS_IN_MILLISECOND = 1000
_INACTIVE_WINDOW_MULTIPLIER = 10
_ERROR_SUBJECT = "<batch>"


class DetectionEngineError(ValueError):
    """Raised when Engine configuration or packet-time ordering is invalid."""


@dataclass(frozen=True, slots=True)
class EvaluatorSpec:
    """Immutable application boundary for one future rule evaluator."""

    subject_key_of: SubjectKeyOf
    evaluate: EvaluateWindow


@dataclass(frozen=True, slots=True)
class DetectionWindow:
    """Immutable snapshot of one bounded subject window."""

    subject_key: str
    now_us: int
    facts: tuple[DetectionFact, ...]
    packets: tuple[PacketFact, ...]
    new_flows: tuple[NewFlowFact, ...]
    flow_updates: tuple[FlowUpdateFact, ...]

    @property
    def entries(self) -> int:
        """Return the total number of facts retained in this window."""
        return len(self.facts)


@dataclass(frozen=True, slots=True)
class _WindowFact:
    """Internal timestamped value kept in a bounded deque."""

    captured_at_us: int
    fact: DetectionFact


class _SubjectWindow:
    """Mutable bounded storage owned exclusively by one Engine instance."""

    def __init__(self, capacity: int) -> None:
        self._facts: deque[_WindowFact] = deque(maxlen=capacity)
        self._last_seen_us = 0
        self._version = 0

    @property
    def last_seen_us(self) -> int:
        """Return the latest packet-time touching this subject."""
        return self._last_seen_us

    @property
    def entries(self) -> int:
        """Return the current number of facts in this bounded deque."""
        return len(self._facts)

    @property
    def version(self) -> int:
        """Return the version used to invalidate stale expiry-heap entries."""
        return self._version

    def append(self, fact: DetectionFact) -> None:
        """Append one fact and update the subject watermark."""
        captured_at_us = _captured_at_us(fact)
        self._facts.append(_WindowFact(captured_at_us, fact))
        self._last_seen_us = max(self._last_seen_us, captured_at_us)
        self._version += 1

    def evict_before(self, cutoff_us: int) -> None:
        """Evict facts strictly older than the inclusive window boundary."""
        while self._facts and self._facts[0].captured_at_us < cutoff_us:
            self._facts.popleft()

    def snapshot(self, subject_key: str, now_us: int) -> DetectionWindow:
        """Return an immutable typed projection of the deque contents."""
        facts = tuple(entry.fact for entry in self._facts)
        packets: list[PacketFact] = []
        new_flows: list[NewFlowFact] = []
        flow_updates: list[FlowUpdateFact] = []
        for entry in self._facts:
            if isinstance(entry.fact, PacketFact):
                packets.append(entry.fact)
            elif isinstance(entry.fact, NewFlowFact):
                new_flows.append(entry.fact)
            else:
                flow_updates.append(entry.fact)
        return DetectionWindow(
            subject_key=subject_key,
            now_us=now_us,
            facts=facts,
            packets=tuple(packets),
            new_flows=tuple(new_flows),
            flow_updates=tuple(flow_updates),
        )


def _captured_at_us(fact: DetectionFact) -> int:
    """Read the packet-time field shared by all detection facts."""
    return fact.captured_at_us


class DetectionEngine:
    """Deterministic bounded-window core for one capture session."""

    def __init__(
        self,
        session_id: str,
        rules: Sequence[DetectionRule],
        evaluators: Mapping[str, EvaluatorSpec] | None = None,
        *,
        capacity_margin: int = 10,
        domain_evaluators: Mapping[str, Evaluator] | None = None,
    ) -> None:
        """Create isolated mutable state for one session.

        Missing evaluators are allowed during Step 2 because the five rule
        evaluators belong to a later step. Injected evaluators are used only to
        exercise the core boundary and error isolation.
        """
        if not session_id:
            raise DetectionEngineError("Идентификатор сессии Engine не может быть пустым")
        if capacity_margin < 0:
            raise DetectionEngineError("Запас ёмкости окна не может быть отрицательным")
        self._session_id = session_id
        self._rules = tuple(rules)
        self._rule_by_id = self._index_rules(self._rules)
        self._evaluators = dict(evaluators or {})
        unknown_evaluators = set(self._evaluators) - set(self._rule_by_id)
        if unknown_evaluators:
            unknown = ", ".join(sorted(unknown_evaluators))
            raise DetectionEngineError(f"Неизвестные evaluators: {unknown}")
        self._domain_evaluators = dict(domain_evaluators or {})
        unknown_domain_evaluators = set(self._domain_evaluators) - set(self._rule_by_id)
        if unknown_domain_evaluators:
            unknown = ", ".join(sorted(unknown_domain_evaluators))
            raise DetectionEngineError(f"Неизвестные domain evaluators: {unknown}")
        self._capacity_margin = capacity_margin
        self._windows: dict[str, dict[str, _SubjectWindow]] = {
            rule.rule_id: {} for rule in self._rules
        }
        self._expiry_queues: dict[str, deque[tuple[int, int, str]]] = {
            rule.rule_id: deque() for rule in self._rules
        }
        self._watermark_us = 0
        self._batch_errors: dict[str, str] = {}
        self._batch_subjects: dict[str, list[str]] = {rule.rule_id: [] for rule in self._rules}
        self._batch_subject_seen: dict[str, set[str]] = {
            rule.rule_id: set() for rule in self._rules
        }
        self._orchestration_watermark_us = 0
        self._active_events: dict[str, SecurityEvent] = {}
        self._incidents: dict[str, SecurityIncident] = {}

    @classmethod
    def from_registry(
        cls,
        session_id: str,
        registry: DetectionRuleRegistry,
        *,
        capacity_margin: int = 10,
    ) -> DetectionEngine:
        """Compose one Engine instance from an Application rule registry."""
        rules = registry.load()
        evaluators = registry.load_evaluators()
        return cls(
            session_id,
            rules,
            capacity_margin=capacity_margin,
            domain_evaluators=evaluators,
        )

    @staticmethod
    def _index_rules(rules: tuple[DetectionRule, ...]) -> dict[str, DetectionRule]:
        """Index rules and reject duplicate rule identifiers."""
        indexed: dict[str, DetectionRule] = {}
        for rule in rules:
            if rule.rule_id in indexed:
                raise DetectionEngineError(f"Дублирующийся идентификатор правила {rule.rule_id}")
            indexed[rule.rule_id] = rule
        return indexed

    @property
    def session_id(self) -> str:
        """Return the session owner of this Engine state."""
        return self._session_id

    @property
    def watermark_us(self) -> int:
        """Return the greatest processed packet-time."""
        return self._watermark_us

    @property
    def entries_total(self) -> int:
        """Return the number of facts retained across all rule windows."""
        return sum(
            window.entries for windows in self._windows.values() for window in windows.values()
        )

    def subject_keys(self, rule_id: str) -> tuple[str, ...]:
        """Return active subjects in deterministic first-seen order."""
        self._require_rule(rule_id)
        return tuple(self._windows[rule_id])

    def window_entries(self, rule_id: str, subject_key: str) -> int:
        """Return retained entries for one rule and subject."""
        self._require_rule(rule_id)
        window = self._windows[rule_id].get(subject_key)
        return 0 if window is None else window.entries

    @property
    def active_events(self) -> tuple[SecurityEvent, ...]:
        """Return immutable active-event snapshots in deterministic key order."""
        return tuple(self._active_events[key] for key in sorted(self._active_events))

    @property
    def incidents(self) -> tuple[SecurityIncident, ...]:
        """Return immutable incident snapshots in deterministic ID order."""
        return tuple(self._incidents[key] for key in sorted(self._incidents))

    def process(self, batch: DetectionBatch) -> tuple[RuleEvaluation, ...]:
        """Ingest a batch and evaluate available rules deterministically."""
        self._batch_errors = {}
        self._batch_subjects = {rule.rule_id: [] for rule in self._rules}
        self._batch_subject_seen = {rule.rule_id: set() for rule in self._rules}
        facts = self._ordered_facts(batch)
        if facts:
            if any(_captured_at_us(fact) < self._watermark_us for fact in facts):
                raise DetectionEngineError("Время фактов Engine не может идти назад")
            batch_watermark = _captured_at_us(facts[-1])
            self._ingest(facts)
            self._watermark_us = batch_watermark
            self._evict()
        return self._evaluate()

    def process_detection_batch(
        self,
        batch: DetectionBatch,
        rule_windows: Mapping[str, Sequence[RuleWindow]],
    ) -> DetectionBatchResult:
        """Evaluate domain windows and orchestrate events/incidents for a batch.

        ``rule_windows`` is supplied by the future Worker/application adapter;
        keeping it explicit here avoids importing Application DTOs into Domain
        evaluators and does not connect this step to Worker or persistence.
        """
        self.process(batch)
        ordered_windows = self._ordered_rule_windows(rule_windows)
        evaluations: list[RuleEvaluation] = []
        emissions: list[DetectionEmission] = []
        for rule in self._rules:
            if not rule.config.enabled:
                continue
            evaluator = self._domain_evaluators.get(rule.rule_id)
            if evaluator is None:
                continue
            for window in ordered_windows.get(rule.rule_id, ()):
                try:
                    result = evaluator(rule, window)
                    if result.rule_id != rule.rule_id:
                        raise DetectionEngineError(
                            f"Evaluator вернул rule_id {result.rule_id} вместо {rule.rule_id}"
                        )
                except Exception as exc:
                    evaluations.append(
                        RuleEvaluation(
                            rule_id=rule.rule_id,
                            subject_key=window.subject_key,
                            error_message=str(exc) or type(exc).__name__,
                        )
                    )
                    continue
                evaluations.append(
                    RuleEvaluation(
                        rule_id=rule.rule_id,
                        subject_key=window.subject_key,
                        result=result,
                    )
                )
                for event in result.events:
                    try:
                        emissions.append(self._orchestrate_event(rule, event))
                    except Exception as exc:
                        evaluations.append(
                            RuleEvaluation(
                                rule_id=rule.rule_id,
                                subject_key=window.subject_key,
                                error_message=str(exc) or type(exc).__name__,
                            )
                        )
                        break
        return DetectionBatchResult(tuple(evaluations), tuple(emissions))

    def _ordered_rule_windows(
        self,
        rule_windows: Mapping[str, Sequence[RuleWindow]],
    ) -> dict[str, tuple[RuleWindow, ...]]:
        """Validate and deterministically order immutable windows per rule."""
        unknown = set(rule_windows) - set(self._rule_by_id)
        if unknown:
            names = ", ".join(sorted(unknown))
            raise DetectionEngineError(f"Неизвестные rule windows: {names}")
        ordered: dict[str, tuple[RuleWindow, ...]] = {}
        latest = max(self._watermark_us, self._orchestration_watermark_us)
        for rule in self._rules:
            windows = tuple(
                sorted(
                    rule_windows.get(rule.rule_id, ()),
                    key=lambda window: (window.now_us, window.subject_key),
                )
            )
            for window in windows:
                if window.session_id != self._session_id:
                    raise DetectionEngineError("Окно правила принадлежит другой сессии")
                if window.now_us < latest:
                    raise DetectionEngineError("Время orchestration Engine не может идти назад")
                latest = max(latest, window.now_us)
            ordered[rule.rule_id] = windows
        self._orchestration_watermark_us = latest
        return ordered

    def _orchestrate_event(
        self,
        rule: DetectionRule,
        event: SecurityEvent,
    ) -> DetectionEmission:
        """Apply packet-time suppression and update the stable incident snapshot."""
        if event.session_id != self._session_id or event.rule_id != rule.rule_id:
            raise DetectionEngineError("Событие evaluator не соответствует Engine")
        suppression_key = event.suppression_key
        previous = self._active_events.get(suppression_key)
        if previous is not None and should_suppress(
            previous.detected_at_us,
            event.detected_at_us,
            rule.config.cooldown_ms,
        ):
            repeated = bump_repeat(previous, event.evidence)
            repeated = replace(
                repeated,
                severity=max_severity(previous.severity, event.severity),
            )
            incident_id = self._incident_id(repeated)
            incident = self._incidents[incident_id]
            incident_event = replace(repeated, detected_at_us=event.detected_at_us)
            incident = escalate_incident(incident, incident_event)
            self._active_events[suppression_key] = repeated
            self._incidents[incident_id] = incident
            return DetectionEmission(rule.rule_id, repeated, incident, True)

        incident_id = self._incident_id(event)
        current_incident = self._incidents.get(incident_id)
        if current_incident is None:
            incident = SecurityIncident(
                id=incident_id,
                session_id=self._session_id,
                summary=event.title,
                opened_at_us=event.detected_at_us,
                updated_at_us=event.detected_at_us,
                event_count=1,
                max_severity=event.severity,
            )
        else:
            incident = escalate_incident(current_incident, event)
        self._active_events[suppression_key] = event
        self._incidents[incident_id] = incident
        return DetectionEmission(rule.rule_id, event, incident, False)

    def _incident_id(self, event: SecurityEvent) -> str:
        """Build a stable session-scoped incident ID from suppression identity."""
        return f"{self._session_id}:incident:{event.suppression_key}"

    @staticmethod
    def _ordered_facts(batch: DetectionBatch) -> tuple[DetectionFact, ...]:
        """Sort facts by packet-time with stable type/index tie breakers."""
        facts: list[tuple[int, int, int, DetectionFact]] = []
        for index, packet in enumerate(batch.packets):
            facts.append((_captured_at_us(packet), 0, index, packet))
        for index, new_flow in enumerate(batch.new_flows):
            facts.append((_captured_at_us(new_flow), 1, index, new_flow))
        for index, flow_update in enumerate(batch.flow_updates):
            facts.append((_captured_at_us(flow_update), 2, index, flow_update))
        facts.sort(key=lambda item: (item[0], item[1], item[2]))
        return tuple(item[3] for item in facts)

    def _ingest(self, facts: tuple[DetectionFact, ...]) -> None:
        """Route each fact to the subject windows of available evaluators."""
        for fact in facts:
            for rule_id, evaluator in self._evaluators.items():
                if not self._rule_by_id[rule_id].config.enabled:
                    continue
                try:
                    subject_key = evaluator.subject_key_of(fact)
                except Exception as exc:
                    self._record_batch_error(rule_id, str(exc) or type(exc).__name__)
                    continue
                if subject_key is None:
                    continue
                if not subject_key:
                    self._record_batch_error(
                        rule_id,
                        "Evaluator вернул пустой ключ субъекта",
                    )
                    continue
                windows = self._windows[rule_id]
                window = windows.get(subject_key)
                if window is None:
                    capacity = self._capacity(rule_id)
                    window = _SubjectWindow(capacity)
                    windows[subject_key] = window
                window.append(fact)
                self._schedule_expiry(rule_id, subject_key, window)
                subjects = self._batch_subjects[rule_id]
                seen_subjects = self._batch_subject_seen[rule_id]
                if subject_key not in seen_subjects:
                    seen_subjects.add(subject_key)
                    subjects.append(subject_key)

    def _evaluate(self) -> tuple[RuleEvaluation, ...]:
        """Evaluate each available rule and isolate every evaluator failure."""
        evaluations: list[RuleEvaluation] = []
        for rule in self._rules:
            if not rule.config.enabled:
                continue
            evaluator = self._evaluators.get(rule.rule_id)
            if evaluator is None:
                continue
            batch_error = self._batch_errors.get(rule.rule_id)
            if batch_error is not None:
                evaluations.append(
                    RuleEvaluation(
                        rule_id=rule.rule_id,
                        subject_key=_ERROR_SUBJECT,
                        error_message=batch_error,
                    )
                )
            for subject_key in self._batch_subjects[rule.rule_id]:
                window = self._windows[rule.rule_id].get(subject_key)
                if window is None:
                    continue
                snapshot = window.snapshot(
                    subject_key,
                    self._watermark_us,
                )
                try:
                    result = evaluator.evaluate(snapshot)
                    if result.rule_id != rule.rule_id:
                        raise DetectionEngineError(
                            f"Evaluator вернул rule_id {result.rule_id} вместо {rule.rule_id}"
                        )
                except Exception as exc:
                    evaluations.append(
                        RuleEvaluation(
                            rule_id=rule.rule_id,
                            subject_key=subject_key,
                            error_message=str(exc) or type(exc).__name__,
                        )
                    )
                else:
                    evaluations.append(
                        RuleEvaluation(
                            rule_id=rule.rule_id,
                            subject_key=subject_key,
                            result=result,
                        )
                    )
        return tuple(evaluations)

    def _record_batch_error(self, rule_id: str, message: str) -> None:
        """Keep the first subject extraction error observable for its rule."""
        self._batch_errors.setdefault(rule_id, message)

    def _evict(self) -> None:
        """Evict touched old facts and inactive subjects by packet-time."""
        for rule in self._rules:
            cutoff = self._watermark_us - rule.config.window_ms * _MICROSECONDS_IN_MILLISECOND
            inactive_after = (
                rule.config.window_ms * _MICROSECONDS_IN_MILLISECOND * _INACTIVE_WINDOW_MULTIPLIER
            )
            windows = self._windows[rule.rule_id]
            for subject_key in self._batch_subjects[rule.rule_id]:
                window = windows.get(subject_key)
                if window is not None:
                    window.evict_before(cutoff)
            expiry_queue = self._expiry_queues[rule.rule_id]
            while expiry_queue:
                last_seen_us, version, subject_key = expiry_queue[0]
                window = windows.get(subject_key)
                if window is None or window.version != version:
                    expiry_queue.popleft()
                    continue
                if self._watermark_us - last_seen_us <= inactive_after:
                    break
                expiry_queue.popleft()
                del windows[subject_key]
            self._compact_expiry_queue(rule.rule_id)

    def _schedule_expiry(
        self,
        rule_id: str,
        subject_key: str,
        window: _SubjectWindow,
    ) -> None:
        """Schedule one lazy expiry marker for the latest subject version."""
        self._expiry_queues[rule_id].append((window.last_seen_us, window.version, subject_key))

    def _compact_expiry_queue(self, rule_id: str) -> None:
        """Keep lazy expiry markers bounded by the active subject count."""
        windows = self._windows[rule_id]
        expiry_queue = self._expiry_queues[rule_id]
        if len(expiry_queue) <= (2 * len(windows)) + 1:
            return
        current_markers: list[tuple[int, int, str]] = []
        for marker in expiry_queue:
            _, version, subject_key = marker
            window = windows.get(subject_key)
            if window is not None and window.version == version:
                current_markers.append(marker)
        expiry_queue.clear()
        expiry_queue.extend(current_markers)

    def _capacity(self, rule_id: str) -> int:
        """Return the bounded capacity ``threshold + K`` for a rule."""
        return self._rule_by_id[rule_id].config.threshold + self._capacity_margin

    def _require_rule(self, rule_id: str) -> None:
        """Reject queries for unknown rule identifiers."""
        if rule_id not in self._rule_by_id:
            raise DetectionEngineError(f"Неизвестный идентификатор правила {rule_id}")
