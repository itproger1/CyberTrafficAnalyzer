"""Целевые тесты bounded Detection Engine M11.4 Step 2."""

from collections.abc import Callable
from dataclasses import FrozenInstanceError

import pytest

from cybertraffic_analyzer.application.detection.engine import (
    DetectionEngine,
    DetectionEngineError,
    DetectionFact,
    DetectionWindow,
    EvaluatorSpec,
)
from cybertraffic_analyzer.application.dto.detection_dto import (
    DetectionBatch,
    PacketFact,
    RuleEvaluation,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    RuleConfig,
    Severity,
)


def make_config(
    rule_id: str = "r-1",
    *,
    window_ms: int = 100,
    threshold: int = 5,
) -> RuleConfig:
    """Build a valid rule configuration for Engine tests."""
    return RuleConfig(
        rule_id=rule_id,
        enabled=True,
        window_ms=window_ms,
        threshold=threshold,
        cooldown_ms=0,
        params={},
    )


def make_rule(
    rule_id: str = "r-1",
    *,
    window_ms: int = 100,
    threshold: int = 5,
) -> DetectionRule:
    """Build a valid rule for Engine tests."""
    return DetectionRule(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        severity=Severity.MEDIUM,
        config=make_config(rule_id, window_ms=window_ms, threshold=threshold),
    )


def make_packet(captured_at_us: int, src_addr: str = "10.0.0.1") -> PacketFact:
    """Build a minimal immutable packet fact."""
    return PacketFact(
        captured_at_us=captured_at_us,
        src_addr=src_addr,
        dst_addr="10.0.0.2",
        dst_port=80,
        byte_count=64,
        dns_query_name=None,
    )


def make_batch(*packets: PacketFact) -> DetectionBatch:
    """Build a packet-only detection batch."""
    return DetectionBatch(packets=packets, new_flows=(), flow_updates=())


def no_match(rule_id: str) -> DetectionResult:
    """Build a valid non-triggering result."""
    return DetectionResult(
        rule_id=rule_id,
        triggered=False,
        events=(),
        suppressed_count=0,
    )


def source_key(fact: DetectionFact) -> str | None:
    """Use packet source as a deterministic subject key."""
    if isinstance(fact, PacketFact):
        return fact.src_addr
    return None


def source_spec(evaluate: Callable[[DetectionWindow], DetectionResult]) -> EvaluatorSpec:
    """Build a source-subject evaluator specification."""
    return EvaluatorSpec(subject_key_of=source_key, evaluate=evaluate)


def test_packet_time_ordering_and_regression_are_explicit() -> None:
    """Facts are ordered by packet time and later batches cannot regress."""
    observed: list[tuple[int, ...]] = []

    def evaluate(window: DetectionWindow) -> DetectionResult:
        observed.append(tuple(fact.captured_at_us for fact in window.facts))
        return no_match("r-1")

    engine = DetectionEngine("session-1", (make_rule(),), {"r-1": source_spec(evaluate)})
    engine.process(make_batch(make_packet(2_000), make_packet(1_000)))

    assert observed == [(1_000, 2_000)]
    assert engine.watermark_us == 2_000
    with pytest.raises(DetectionEngineError):
        engine.process(make_batch(make_packet(1_500)))


def test_window_boundary_is_inclusive_and_next_microsecond_evicts() -> None:
    """A fact exactly at the window boundary remains available."""
    engine = DetectionEngine(
        "session-1",
        (make_rule(window_ms=10),),
        {"r-1": source_spec(lambda window: no_match("r-1"))},
    )
    engine.process(make_batch(make_packet(1_000)))
    engine.process(make_batch(make_packet(11_000)))
    assert engine.window_entries("r-1", "10.0.0.1") == 2

    engine.process(make_batch(make_packet(11_001)))
    assert engine.window_entries("r-1", "10.0.0.1") == 2


def test_window_memory_is_bounded_by_threshold_plus_margin() -> None:
    """The per-subject deque never exceeds the configured bounded capacity."""
    engine = DetectionEngine(
        "session-1",
        (make_rule(window_ms=1_000, threshold=2),),
        {"r-1": source_spec(lambda window: no_match("r-1"))},
        capacity_margin=1,
    )
    engine.process(make_batch(*(make_packet(index + 1) for index in range(10))))

    assert engine.window_entries("r-1", "10.0.0.1") == 3
    assert engine.entries_total == 3


def test_inactive_subjects_are_removed_by_packet_time() -> None:
    """A subject inactive for the configured retention horizon is removed."""
    engine = DetectionEngine(
        "session-1",
        (make_rule(window_ms=1),),
        {"r-1": source_spec(lambda window: no_match("r-1"))},
    )
    engine.process(make_batch(make_packet(1_000, "10.0.0.1")))
    engine.process(make_batch(make_packet(11_001, "10.0.0.2")))

    assert engine.subject_keys("r-1") == ("10.0.0.2",)


def test_only_subjects_touched_by_current_batch_are_evaluated() -> None:
    """An open subject window is not rescanned on unrelated or empty batches."""
    evaluated_subjects: list[str] = []

    def evaluate(window: DetectionWindow) -> DetectionResult:
        evaluated_subjects.append(window.subject_key)
        return no_match("r-1")

    engine = DetectionEngine("session-1", (make_rule(),), {"r-1": source_spec(evaluate)})
    engine.process(make_batch(make_packet(1_000, "10.0.0.1")))
    engine.process(make_batch(make_packet(2_000, "10.0.0.2")))
    engine.process(DetectionBatch(packets=(), new_flows=(), flow_updates=()))
    engine.process(make_batch(make_packet(3_000, "10.0.0.2")))

    assert evaluated_subjects == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.2",
    ]


def test_equal_input_produces_deterministic_results() -> None:
    """Two isolated Engines produce equal output for equal input."""
    rule = make_rule()
    evaluators = {"r-1": source_spec(lambda window: no_match("r-1"))}
    first = DetectionEngine("session-1", (rule,), evaluators)
    second = DetectionEngine("session-2", (rule,), evaluators)
    batch = make_batch(make_packet(2_000), make_packet(1_000, "10.0.0.3"))

    assert first.process(batch) == second.process(batch)
    assert first.subject_keys("r-1") == second.subject_keys("r-1")
    assert first.entries_total == second.entries_total


def test_evaluator_errors_are_isolated_by_rule() -> None:
    """One failing evaluator does not prevent another rule from running."""
    good_rule = make_rule("good")
    bad_rule = make_rule("bad")

    def fail(_window: DetectionWindow) -> DetectionResult:
        raise RuntimeError("boom")

    engine = DetectionEngine(
        "session-1",
        (good_rule, bad_rule),
        {
            "good": source_spec(lambda window: no_match("good")),
            "bad": source_spec(fail),
        },
    )
    evaluations = engine.process(make_batch(make_packet(1_000)))

    assert len(evaluations) == 2
    assert evaluations[0].rule_id == "good"
    assert evaluations[0].result == no_match("good")
    assert evaluations[1].rule_id == "bad"
    assert evaluations[1].error_message == "boom"


def test_disabled_rule_is_kept_but_not_evaluated() -> None:
    """A disabled configured rule does not receive facts or evaluator calls."""
    disabled = DetectionRule(
        rule_id="r-1",
        title="Rule r-1",
        severity=Severity.MEDIUM,
        config=RuleConfig(
            rule_id="r-1",
            enabled=False,
            window_ms=100,
            threshold=5,
            cooldown_ms=0,
            params={},
        ),
    )
    calls: list[str] = []

    def evaluate(window: DetectionWindow) -> DetectionResult:
        calls.append(window.subject_key)
        return no_match("r-1")

    engine = DetectionEngine("session-1", (disabled,), {"r-1": source_spec(evaluate)})

    assert engine.process(make_batch(make_packet(1_000))) == ()
    assert calls == []
    assert engine.entries_total == 0


def test_session_state_is_isolated_per_engine_instance() -> None:
    """Mutable windows belong to one session and are never shared."""
    rule = make_rule()
    evaluators = {"r-1": source_spec(lambda window: no_match("r-1"))}
    first = DetectionEngine("session-1", (rule,), evaluators)
    second = DetectionEngine("session-2", (rule,), evaluators)

    first.process(make_batch(make_packet(1_000, "10.0.0.1")))
    second.process(make_batch(make_packet(1_000, "10.0.0.2")))

    assert first.session_id != second.session_id
    assert first.subject_keys("r-1") == ("10.0.0.1",)
    assert second.subject_keys("r-1") == ("10.0.0.2",)


def test_rule_evaluation_is_immutable() -> None:
    """Detection output DTO cannot be mutated after construction."""
    evaluation = RuleEvaluation(
        rule_id="r-1",
        subject_key="10.0.0.1",
        error_message="boom",
    )

    with pytest.raises(FrozenInstanceError):
        evaluation.error_message = "changed"  # type: ignore[misc]
