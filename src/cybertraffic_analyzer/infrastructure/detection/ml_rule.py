"""Правило ML_RF: дескриптор реестра и evaluator поверх загруженной модели.

Правило «ML: Random Forest» — обычное правило детектирования с собственной
конфигурацией (окно, подавление, порог ``threshold_percent`` в процентах),
поэтому оркестрация событий (подавление повторов, инциденты, значимость)
достается ему бесплатно, как и пяти правилам-эвристикам.

Evaluator чист по отношению к :class:`RuleWindow`: семизначный вектор признаков
считается той же доменной функцией, что и при обучении, вероятность берётся у
порта :class:`AttackModelPort`, а событие несёт улику ``source`` =
``MACHINE_LEARNING``. Без модели evaluator всегда возвращает «нет срабатывания»
— приложение продолжает работать правилами.
"""

from __future__ import annotations

from typing import Final

from cybertraffic_analyzer.application.detection.registry import RuleDescriptor
from cybertraffic_analyzer.application.ports import AttackModelPort
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EvidenceItem,
    RuleConfig,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.common import (
    make_event,
    no_detection,
    parameter_int,
)
from cybertraffic_analyzer.domain.security.rules.ml_features import (
    FEATURE_NAMES,
    ml_feature_vector,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator, RuleWindow

ML_RF_RULE_ID: Final[str] = "ML_RF"
"""Стабильный идентификатор ML-правила (CONTRACT: rule_id события «ML_RF»)."""

ML_RF_TITLE: Final[str] = "Аномалия трафика (Random Forest)"
"""Человекочитаемое название ML-правила."""

DEFAULT_THRESHOLD_PERCENT: Final[int] = 70
"""Порог вероятности атаки по умолчанию, проценты (0.7 из спецификации)."""

_THRESHOLD_PARAM: Final[str] = "threshold_percent"
_PERCENT_SCALE: Final[float] = 100.0
_ML_SOURCE: Final[str] = "MACHINE_LEARNING"
_WINDOW_MS: Final[int] = 5000
_COOLDOWN_MS: Final[int] = 60_000


def _quiet_evaluator(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
    """Всегда «нет срабатывания» — безопасный запасной evaluator."""
    return no_detection(rule)


def ml_rf_descriptor(
    threshold_percent: int = DEFAULT_THRESHOLD_PERCENT,
    evaluator: Evaluator | None = None,
) -> RuleDescriptor:
    """Возвращает дескриптор правила ML_RF для реестра детектирования.

    Args:
        threshold_percent: порог вероятности атаки в процентах (1..99),
            попадает в ``params`` конфигурации и редактируется как у
            обычных правил.
        evaluator: настоящий evaluator инференса; ``None`` — безопасная
            «тихая» реализация, которая никогда не срабатывает (запасной
            путь сборки без модели).

    Returns:
        Дескриптор для добавления в ``DEFAULT_RULE_DESCRIPTORS``.
    """
    active = evaluator if evaluator is not None else _quiet_evaluator
    config = RuleConfig(
        rule_id=ML_RF_RULE_ID,
        enabled=True,
        window_ms=_WINDOW_MS,
        threshold=1,
        cooldown_ms=_COOLDOWN_MS,
        params={_THRESHOLD_PARAM: int(threshold_percent)},
    )
    return RuleDescriptor(
        rule_id=ML_RF_RULE_ID,
        title=ML_RF_TITLE,
        severity=Severity.MEDIUM,
        default_config=config,
        evaluator_factory=lambda: active,
    )


def _evidence(
    detector: AttackModelPort, features: tuple[float, ...], probability: float
) -> tuple[EvidenceItem, ...]:
    """Собирает улики события ML: источник, модель, вероятность и признаки."""
    items = [
        EvidenceItem(label="source", value=_ML_SOURCE),
        EvidenceItem(label="model", value=detector.model_version),
        EvidenceItem(label="probability", value=f"{probability * _PERCENT_SCALE:.1f}%"),
    ]
    items.extend(
        EvidenceItem(label=name, value=f"{value:.2f}")
        for name, value in zip(FEATURE_NAMES, features, strict=True)
    )
    return tuple(items)


def build_ml_rf_evaluator(
    detector: AttackModelPort | None, threshold_percent: int = DEFAULT_THRESHOLD_PERCENT
) -> Evaluator:
    """Возвращает evaluator ML_RF, оценивающий окно через модель.

    Без модели (``detector is None``) возвращается «тихий» evaluator:
    приложение продолжает детектировать правилами, а отсутствие ML видно по
    отсутствию событий ``ML_RF``, а не по ошибке.

    Args:
        detector: загруженная модель либо ``None`` (модель недоступна).
        threshold_percent: порог вероятности по умолчанию; конфигурация
            правила может переопределить его параметром ``threshold_percent``.

    Returns:
        Чистый evaluator ``(rule, window) -> DetectionResult``.
    """
    if detector is None:
        return _quiet_evaluator

    def evaluate(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
        """Оценивает одно окно: вектор признаков → вероятность → событие."""
        features = ml_feature_vector(rule, window)
        probability = detector.probability(features)
        threshold = parameter_int(rule, _THRESHOLD_PARAM, threshold_percent)
        if probability * _PERCENT_SCALE < float(threshold):
            return no_detection(rule)
        return make_event(
            rule,
            window,
            window.session_id,
            rule.severity,
            _evidence(detector, features, probability),
        )

    return evaluate
