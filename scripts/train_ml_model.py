"""Обучение Random Forest детектора аномалий трафика на документированных данных.

Скрипт выполняет единственную задачу: по-настоящему обучает
``RandomForestClassifier`` на семи признаках реального сетевого трафика,
сохраняет модель и метаданные на диск и печатает фактические метрики качества.

Источник данных и меток:
* канонические PCAP/PCAPNG-образцы ``data/samples`` — истинных боевых меток атак
  в проекте нет, поэтому метки этих сессий псевдо: ``1`` при срабатывании любого
  из пяти правил детектирования на том же окне, иначе ``0``;
* синтетические сценарии Port Scan / SYN Flood / нормальный трафик, явно
  помеченные в провенансе как ``synthetic``.

Модель сохраняется как экспериментальная: метрики измерены на той же разметке,
что и обучение (для псевдометок это частично тавтология), поэтому они не
утверждают боевую точность.
"""

from __future__ import annotations

import os
import sys
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from scapy.utils import PcapNgReader, PcapReader
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
DATASET_ROOT = ROOT / "data" / "samples"
MODEL_PATH = ROOT / "data" / "models" / "rf_attack_model.joblib"

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(ROOT / "src"))

from cybertraffic_analyzer.application.detection.registry import (  # noqa: E402
    DEFAULT_RULE_DESCRIPTORS,
)
from cybertraffic_analyzer.application.dto.detection_dto import DetectionBatch  # noqa: E402
from cybertraffic_analyzer.application.pipeline.aggregation import (  # noqa: E402
    FlowAggregatorState,
)
from cybertraffic_analyzer.domain.network.entities.capture import (  # noqa: E402
    LinkLayer,
    RawFrame,
)
from cybertraffic_analyzer.domain.security.entities.detection import (  # noqa: E402
    DetectionRule,
)
from cybertraffic_analyzer.domain.security.rules.ml_features import (  # noqa: E402
    FEATURE_NAMES,
    ml_feature_vector,
)
from cybertraffic_analyzer.domain.security.rules.models import Evaluator  # noqa: E402
from cybertraffic_analyzer.domain.traffic.entities.packet import (  # noqa: E402
    FLAG_SYN,
    NetworkPacket,
    TransportProtocol,
)
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import (  # noqa: E402
    ScapyPacketDecoder,
)
from cybertraffic_analyzer.infrastructure.detection.ml_detector import (  # noqa: E402
    MLAttackDetector,
    save_attack_model,
)
from cybertraffic_analyzer.infrastructure.detection.ml_rule import (  # noqa: E402
    DEFAULT_THRESHOLD_PERCENT,
    ML_RF_RULE_ID,
    ml_rf_descriptor,
)
from cybertraffic_analyzer.infrastructure.detection.production import (  # noqa: E402
    ProductionDetectionFactory,
)

MODEL_VERSION = "1.1.0-experimental"
"""Версия обучаемого артефакта; суффикс напоминает об отсутствии боевого GT."""

MIN_SAMPLES = 40
"""Минимум примеров для честного обучения — меньше значимо не оценивать."""

TEST_SIZE = 0.2
RANDOM_STATE = 42
_REAL_CHUNK = 200
_SYNTHETIC_CHUNK = 40
_BASE_TIME_US = 1_700_000_000_000_000
"""Опорная метка времени синтетических сценариев, мкс (фиксированная, детерминизм)."""

_LINKTYPE_TO_LAYER: dict[int, LinkLayer] = {
    1: LinkLayer.ETHERNET,
    9: LinkLayer.PPP,
    12: LinkLayer.RAW_IP,
    101: LinkLayer.RAW_IP,
    108: LinkLayer.LOOPBACK,
    113: LinkLayer.LINUX_SLL,
}


@dataclass(frozen=True, slots=True)
class Sample:
    """Один обучающий пример: вектор признаков и честная пометка происхождения."""

    features: tuple[float, ...]
    label: int
    rule_hit: bool
    group: str
    provenance: str


def capture_paths() -> list[Path]:
    """Возвращает канонические файлы захвата, исключая псевдоним в корне датасета."""
    return sorted(
        path
        for path in DATASET_ROOT.rglob("*")
        if path.is_file()
        and path.parent != DATASET_ROOT
        and path.suffix.lower() in {".cap", ".pcap", ".pcapng"}
    )


def _session_id_for(path: Path) -> str:
    """Уникальный идентификатор обучающей сессии для одного файла захвата."""
    relative = str(path.relative_to(DATASET_ROOT)).replace("\\", "_").replace("/", "_")
    return f"train-{relative}"


def _build_composition() -> tuple[
    ProductionDetectionFactory,
    tuple[DetectionRule, ...],
    dict[str, Evaluator],
    DetectionRule,
]:
    """Собирает правила, evaluators и фабрику окон ровно как продакшен-конвейер.

    ML_RF присутствует в наборе ради окон с историей traffic-окон (базис
    ``R_baseline``), но его evaluator «тихий»: признаки считаются напрямую,
    модель на обучении не участвует.
    """
    heuristic_rules = tuple(
        DetectionRule(
            rule_id=descriptor.rule_id,
            title=descriptor.title,
            severity=descriptor.severity,
            config=descriptor.default_config,
        )
        for descriptor in DEFAULT_RULE_DESCRIPTORS
    )
    evaluators = {
        descriptor.rule_id: descriptor.evaluator_factory()
        for descriptor in DEFAULT_RULE_DESCRIPTORS
    }
    ml_descriptor = ml_rf_descriptor()
    ml_rule = DetectionRule(
        rule_id=ml_descriptor.rule_id,
        title=ml_descriptor.title,
        severity=ml_descriptor.severity,
        config=ml_descriptor.default_config,
    )
    evaluators[ML_RF_RULE_ID] = ml_descriptor.evaluator_factory()
    factory = ProductionDetectionFactory([*heuristic_rules, ml_rule], evaluators)
    return factory, heuristic_rules, evaluators, ml_rule


def _flush_batch(
    chunk: Sequence[NetworkPacket],
    agg: FlowAggregatorState,
    factory: ProductionDetectionFactory,
    heuristic_rules: Sequence[DetectionRule],
    evaluators: Mapping[str, Evaluator],
    ml_rule: DetectionRule,
    samples: list[Sample],
    group: str,
    scenario: str | None,
) -> None:
    """Прогоняет батч пакетов через агрегатор и фабрику окон, добавляет пример.

    Метка: для реальных файлов — псевдо по срабатыванию правил на этом же окне
    (``scenario is None``); для синтетических — по построению сценария.
    ``rule_hit`` всегда считается независимо от метки — это честная основа
    сравнения «правила / Random Forest / гибрид».
    """
    agg.sweep(chunk[-1].captured_at_us)
    for packet in chunk:
        agg.apply(packet)
    batch = DetectionBatch(
        packets=(),
        new_flows=(),
        flow_updates=(),
        flows=agg.active_flows,
        decoded_packets=tuple(chunk),
    )
    windows = factory.window_factory(batch)
    hit_rules: list[str] = []
    for rule in heuristic_rules:
        evaluator = evaluators[rule.rule_id]
        for window in windows.get(rule.rule_id, ()):
            if evaluator(rule, window).triggered and rule.rule_id not in hit_rules:
                hit_rules.append(rule.rule_id)
    ml_windows = windows.get(ML_RF_RULE_ID, ())
    if not ml_windows:
        return
    features = ml_feature_vector(ml_rule, ml_windows[0])
    rule_hit = bool(hit_rules)
    if scenario is None:
        label = 1 if rule_hit else 0
        provenance = f"pseudo_label_rule:{','.join(hit_rules)}" if rule_hit else "normal_real"
    else:
        label = 0 if scenario == "normal" else 1
        provenance = f"synthetic:{scenario}"
    samples.append(Sample(features, label, rule_hit, group, provenance))
    agg.take_all_closed()


def _drain(
    group: str,
    packets: Sequence[NetworkPacket],
    factory: ProductionDetectionFactory,
    heuristic_rules: Sequence[DetectionRule],
    evaluators: Mapping[str, Evaluator],
    ml_rule: DetectionRule,
    samples: list[Sample],
    scenario: str | None,
    chunk_size: int,
) -> None:
    """Обрабатывает пакеты одной обучающей сессии батчами фиксированного размера."""
    if not packets:
        return
    agg = FlowAggregatorState(group)
    for start in range(0, len(packets), chunk_size):
        chunk = packets[start : start + chunk_size]
        _flush_batch(
            chunk,
            agg,
            factory,
            heuristic_rules,
            evaluators,
            ml_rule,
            samples,
            group,
            scenario,
        )


def _pcapng_linktype(path: Path) -> int | None:
    """Читает linktype первого интерфейса из IDB-блока PCAPNG.

    ``scapy.utils.PcapNgReader`` не раскрывает ``linktype``, поэтому поле
    берётся напрямую по спецификации PCAPNG: SHB задаёт порядок байт,
    первый IDB (тип ``0x00000001``) содержит linktype первым ``uint16`` тела.
    """
    with path.open("rb") as stream:
        header = stream.read(12)
        if len(header) < 12 or int.from_bytes(header[:4], "little") != 0x0A0D0D0A:
            return None
        order: Literal["little", "big"] = (
            "little" if int.from_bytes(header[8:12], "little") == 0x1A2B3C4D else "big"
        )
        stream.seek(int.from_bytes(header[4:8], order))
        while True:
            block = stream.read(8)
            if len(block) < 8:
                return None
            block_type = int.from_bytes(block[:4], order)
            block_total = int.from_bytes(block[4:8], order)
            if block_total < 12:
                return None
            if block_type == 0x00000001:
                return int.from_bytes(stream.read(2), order)
            stream.seek(block_total - 8, 1)


def _read_real_packets(path: Path, session_id: str) -> tuple[list[NetworkPacket], str | None]:
    """Читает файл захвата и декодует кадры штатным ``ScapyPacketDecoder``."""
    is_pcapng = path.suffix.lower() == ".pcapng"
    reader_type = PcapNgReader if is_pcapng else PcapReader
    packets: list[NetworkPacket] = []
    error: str | None = None
    reader = reader_type(str(path))
    try:
        raw_linktype = _pcapng_linktype(path) if is_pcapng else int(reader.linktype)
        link_layer = _LINKTYPE_TO_LAYER.get(
            raw_linktype if raw_linktype is not None else -1,
            LinkLayer.UNKNOWN,
        )
        decoder = ScapyPacketDecoder(session_id)
        for index, raw_packet in enumerate(reader):
            frame = RawFrame(
                seq=index,
                captured_at_us=int(float(raw_packet.time) * 1_000_000),
                link_layer=link_layer,
                payload=bytes(raw_packet),
                truncated=False,
            )
            decoded = decoder.decode(frame)
            if decoded is not None:
                packets.append(decoded)
    except Exception as error_exc:  # повреждённый захват — строка отчёта, не авария
        error = f"{type(error_exc).__name__}: {error_exc}"
    finally:
        reader.close()
    return packets, error


def _syn_packet(
    seq: int,
    session_id: str,
    at_us: int,
    src_addr: str,
    dst_addr: str,
    src_port: int,
    dst_port: int,
    flags: tuple[str, ...],
    payload_bytes: int,
    wire_bytes: int,
    dns_query_name: str | None = None,
) -> NetworkPacket:
    """Создаёт валидный ``NetworkPacket`` синтетического сценария."""
    return NetworkPacket(
        seq=seq,
        session_id=session_id,
        captured_at_us=at_us,
        src_addr=src_addr,
        dst_addr=dst_addr,
        protocol=TransportProtocol.TCP if flags else TransportProtocol.UDP,
        src_port=src_port,
        dst_port=dst_port,
        flags=flags,
        payload_bytes=payload_bytes,
        wire_bytes=wire_bytes,
        dns_query_name=dns_query_name,
    )


def _port_scan_packets(session_id: str, variant: int) -> list[NetworkPacket]:
    """Синтетический Port Scan: один источник перебирает 120 портов одной цели."""
    return [
        _syn_packet(
            index,
            session_id,
            _BASE_TIME_US + variant * 10_000_000 + index * 35_000,
            "203.0.113.5",
            "198.51.100.10",
            40_000 + index,
            1_024 + variant * 1_000 + index,
            (FLAG_SYN,),
            0,
            54,
        )
        for index in range(120)
    ]


def _syn_flood_packets(session_id: str, variant: int) -> list[NetworkPacket]:
    """Синтетический SYN Flood: 300 SYN от разных источников на один порт 80."""
    return [
        _syn_packet(
            index,
            session_id,
            _BASE_TIME_US + 60_000_000 + variant * 10_000_000 + index * 6_000,
            f"203.0.113.{(index % 200) + 1}",
            "198.51.100.20",
            20_000 + (index * 7) % 40_000,
            80,
            (FLAG_SYN,),
            0,
            54,
        )
        for index in range(300)
    ]


def _normal_packets(session_id: str, variant: int) -> list[NetworkPacket]:
    """Синтетический нормальный трафик: низкочастурный UDP-обмен и редкие DNS."""
    packets: list[NetworkPacket] = []
    for index in range(120):
        at_us = _BASE_TIME_US + 120_000_000 + variant * 10_000_000 + index * 500_000
        if index % 24 == 12:
            packets.append(
                _syn_packet(
                    index,
                    session_id,
                    at_us,
                    "192.168.0.10",
                    "8.8.8.8",
                    40_000 + index % 10,
                    53,
                    (),
                    48,
                    92,
                    dns_query_name=f"host{index}-{variant}.example.com",
                )
            )
            continue
        outbound = index % 2 == 0
        packets.append(
            _syn_packet(
                index,
                session_id,
                at_us,
                "192.168.0.10" if outbound else "93.184.216.34",
                "93.184.216.34" if outbound else "192.168.0.10",
                50_000 + index % 5,
                4434,
                (),
                200,
                242,
            )
        )
    return packets


_SYNTHETIC_BUILDERS: dict[str, tuple[int, Any]] = {
    "port_scan": (6, _port_scan_packets),
    "syn_flood": (4, _syn_flood_packets),
    "normal": (4, _normal_packets),
}
"""Число сессий и построитель пакетов для каждого синтетического сценария."""


def _scores(y_true: Sequence[int], y_pred: Sequence[int]) -> dict[str, float]:
    """Weighted/macro метрики одной схемы предсказания на тестовой выборке."""
    return {
        "precision_weighted": round(
            float(precision_score(y_true, y_pred, average="weighted", zero_division=0)), 4
        ),
        "recall_weighted": round(
            float(recall_score(y_true, y_pred, average="weighted", zero_division=0)), 4
        ),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(
            float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4
        ),
    }


def _abort(reason: str) -> int:
    """Честно сообщает о невозможности обучать и возвращает ненулевой код."""
    print(f"[обучение] ПРЕРВАНО: {reason}", file=sys.stderr)
    print("[обучение] Модель не создана, метрики не выдуманы.", file=sys.stderr)
    return 2


def main() -> int:
    """Обучает RandomForest, измеряет метрики и сохраняет модель с метаданными."""
    factory, heuristic_rules, evaluators, ml_rule = _build_composition()
    samples: list[Sample] = []
    sources: list[dict[str, Any]] = []

    for path in capture_paths():
        session_id = _session_id_for(path)
        packets, error = _read_real_packets(path, session_id)
        before = len(samples)
        _drain(
            session_id,
            packets,
            factory,
            heuristic_rules,
            evaluators,
            ml_rule,
            samples,
            None,
            _REAL_CHUNK,
        )
        sources.append(
            {
                "path": str(path.relative_to(ROOT)),
                "packets": len(packets),
                "samples": len(samples) - before,
                "error": error,
            }
        )
        suffix = f", ошибка: {error}" if error else ""
        print(
            f"[pcap] {path.relative_to(ROOT)}: пакетов {len(packets)}, "
            f"примеров {len(samples) - before}{suffix}",
            flush=True,
        )

    for scenario, (count, builder) in _SYNTHETIC_BUILDERS.items():
        for variant in range(count):
            session_id = f"train-synthetic-{scenario}-{variant}"
            packets = builder(session_id, variant)
            before = len(samples)
            _drain(
                session_id,
                packets,
                factory,
                heuristic_rules,
                evaluators,
                ml_rule,
                samples,
                scenario,
                _SYNTHETIC_CHUNK,
            )
            sources.append(
                {
                    "path": session_id,
                    "packets": len(packets),
                    "samples": len(samples) - before,
                    "error": None,
                }
            )
            print(
                f"[synthetic] {scenario} #{variant}: пакетов {len(packets)}, "
                f"примеров {len(samples) - before}",
                flush=True,
            )

    if len(samples) < MIN_SAMPLES:
        return _abort(f"примеров меньше {MIN_SAMPLES}: собрано {len(samples)}")
    labels = [sample.label for sample in samples]
    if len(set(labels)) < 2:
        return _abort("выборка одноклассовая: нет ни атак, ни нормального трафика")

    x_data: list[tuple[float, ...]] = [sample.features for sample in samples]
    groups = [sample.group for sample in samples]
    train_idx, test_idx = next(
        GroupShuffleSplit(n_splits=1, test_size=TEST_SIZE, random_state=RANDOM_STATE).split(
            x_data, labels, groups
        )
    )
    y_train = [labels[i] for i in train_idx]
    y_test = [labels[i] for i in test_idx]
    if len(set(y_train)) < 2 or len(set(y_test)) < 2:
        return _abort("разделение по сессиям дало одноклассовую обучающую или тестовую выборку")

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=10,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    fit_started = time.perf_counter()
    model.fit([x_data[i] for i in train_idx], y_train)
    training_seconds = time.perf_counter() - fit_started

    x_test = [x_data[i] for i in test_idx]
    infer_started = time.perf_counter()
    proba = model.predict_proba(x_test)
    inference_ms = (time.perf_counter() - infer_started) * 1000.0 / max(1, len(x_test))
    classes = [int(value) for value in model.classes_]
    attack_column = classes.index(1) if 1 in classes else len(classes) - 1
    probabilities = [float(row[attack_column]) for row in proba]
    ml_preds = [1 if probability >= 0.5 else 0 for probability in probabilities]
    rule_preds = [1 if samples[i].rule_hit else 0 for i in test_idx]
    threshold = DEFAULT_THRESHOLD_PERCENT / 100.0
    hybrid_preds = [
        1 if (rule_hit == 1 or probability >= threshold) else 0
        for rule_hit, probability in zip(rule_preds, probabilities, strict=True)
    ]

    cm = confusion_matrix(y_test, ml_preds, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in cm.ravel())
    metrics = {
        "test_samples": len(test_idx),
        "precision_weighted": round(
            float(precision_score(y_test, ml_preds, average="weighted", zero_division=0)), 4
        ),
        "recall_weighted": round(
            float(recall_score(y_test, ml_preds, average="weighted", zero_division=0)), 4
        ),
        "f1_macro": round(float(f1_score(y_test, ml_preds, average="macro", zero_division=0)), 4),
        "f1_weighted": round(
            float(f1_score(y_test, ml_preds, average="weighted", zero_division=0)), 4
        ),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "training_seconds": round(training_seconds, 3),
        "inference_ms_per_sample": round(inference_ms, 4),
    }
    comparison = {
        "rule_based": _scores(y_test, rule_preds),
        "random_forest": _scores(y_test, ml_preds),
        "hybrid": _scores(y_test, hybrid_preds),
    }
    importances = {
        name: round(float(value), 4)
        for name, value in zip(FEATURE_NAMES, model.feature_importances_, strict=True)
    }
    provenance_counts = dict(sorted(Counter(sample.provenance for sample in samples).items()))
    metadata: dict[str, object] = {
        "model_version": MODEL_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "n_features": len(FEATURE_NAMES),
        "experimental": True,
        "algorithm": "RandomForestClassifier",
        "algorithm_params": {
            "n_estimators": 200,
            "max_depth": 10,
            "class_weight": "balanced",
            "random_state": RANDOM_STATE,
            "n_jobs": -1,
        },
        "trained_at": datetime.now(UTC).isoformat(),
        "dataset": {
            "sources": sources,
            "real_sessions": sum(1 for item in sources if not item["path"].startswith("train-")),
            "synthetic_sessions": sum(
                1 for item in sources if item["path"].startswith("train-synthetic")
            ),
            "n_samples": len(samples),
        },
        "label_provenance": {
            "note": (
                "Боевая разметка атак отсутствует. Метки реальных PCAP — псевдо по "
                "срабатываниям пяти правил; синтетические сценарии помечены synthetic."
            ),
            "counts": provenance_counts,
        },
        "split": {
            "method": "GroupShuffleSplit",
            "group_by": "pcap_session",
            "test_size": TEST_SIZE,
            "random_state": RANDOM_STATE,
            "train_samples": len(train_idx),
            "test_samples": len(test_idx),
            "train_groups": len({groups[i] for i in train_idx}),
            "test_groups": len({groups[i] for i in test_idx}),
        },
        "metrics": metrics,
        "comparison": comparison,
        "feature_importances": importances,
    }
    save_attack_model(model, metadata, MODEL_PATH)

    detector = MLAttackDetector.try_load(MODEL_PATH)
    if detector is None:
        print("[модель] сохранённый артефакт не загружается — сборка бракуется", file=sys.stderr)
        return 1

    print()
    print("=== Отчёт обучения Random Forest ===")
    print(
        f"Сессий реальных: {metadata['dataset']['real_sessions']}, синтетических: "  # type: ignore[index]
        f"{metadata['dataset']['synthetic_sessions']}; примеров: {len(samples)}"
    )  # type: ignore[index]
    print(
        f"Разделение: train {len(train_idx)} / test {len(test_idx)} "
        f"(группы: {len({groups[i] for i in train_idx})} / "
        f"{len({groups[i] for i in test_idx})}, random_state={RANDOM_STATE})"
    )
    print(f"Precision (weighted): {metrics['precision_weighted']}")
    print(f"Recall    (weighted): {metrics['recall_weighted']}")
    print(f"F1 macro / weighted : {metrics['f1_macro']} / {metrics['f1_weighted']}")
    print(f"Confusion matrix    : [[TN {tn}, FP {fp}], [FN {fn}, TP {tp}]]")
    print(
        f"Обучение: {metrics['training_seconds']} с; инференс: "
        f"{metrics['inference_ms_per_sample']} мс/пример"
    )
    print("Сравнение на одном тестовом сплите (f1_weighted):")
    for name, scores in comparison.items():
        print(
            f"  {name:<15} precision {scores['precision_weighted']:.4f} "
            f"recall {scores['recall_weighted']:.4f} f1_macro {scores['f1_macro']:.4f} "
            f"f1_weighted {scores['f1_weighted']:.4f}"
        )
    print("Важность признаков:")
    for name, value in sorted(importances.items(), key=lambda item: item[1], reverse=True):
        print(f"  {name:<16} {value:.4f}")
    print("Провенанс меток:")
    for name, value in provenance_counts.items():
        print(f"  {name}: {value}")
    print("Ограничение: метки реальных PCAP псевдо (по правилам), боевой ground truth")
    print("отсутствует — метрики НЕ утверждают боевую точность; модель экспериментальная.")
    print(f"[модель] сохранена: {MODEL_PATH}")
    print(f"[модель] версия: {detector.model_version}; загрузка и совместимость: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
