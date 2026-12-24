r"""Валидация ML-обнаружения на датасете CIC-IDS2017 (CICFlowMeter CSV).

Скрипт отвечает на два независимых вопроса и честно разделяет ответы.

1. Совместимость с продакшен-детектором. Продакшен-модель работает с семью
   признаками (:mod:`...domain.security.rules.ml_features`), которые считаются
   по пакетным окнам сессий. CIC CSV содержит готовые потоковые агрегаты без
   IP-адресов, портов, протоколов, меток времени и DNS-имён, поэтому ни один
   из семи признаков не восстанавливается. Режимы ``rule_based`` / ``ml_only``
   / ``hybrid`` на этом CSV НЕ оцениваются — произвольное сопоставление
   колонок CICFlowMeter признакам запрещено спецификацией и наукой.

2. Отдельный воспроизводимый эксперимент (НЕ продакшен-детектор):
   RandomForest на нативных признаках CICFlowMeter, целевая метка — колонка
   ``Label`` (в признаки не входит). Метрики считаются только фактически
   вычисленные: бинарная BENIGN-vs-атака и поклассовая.

Воспроизводимость: фиксированный seed, удаление точных дубликатов строк до
разбиения, стратифицированное разбиение, явные бюджеты выборки. Ограничение:
в этом варианте CSV нет идентификатора группы (нет 5-кортежа и времени),
поэтому групповое разбиение от утечек невозможно — near-duplicate flows могут
попасть в обе выборки; это зафиксировано в отчёте как ограничение.

Запуск из корня проекта::

    .venv\\Scripts\\python.exe scripts\\validation\\evaluate_cic_ids2017.py
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CSV = ROOT / "data" / "datasets" / "CIC-IDS2017" / "CIC-IDS2017_full.csv"
DEFAULT_OUT = ROOT / "data" / "validation" / "cic_ids2017_evaluation.json"

SEED = 42
"""Единый seed всей цепочки: выборки, разбиения, RandomForest."""

BENIGN = "BENIGN"
N_ESTIMATORS = 200
MIN_SAMPLES_LEAF = 50
TRAIN_CAP_PER_CLASS = 25000
"""Максимум обучающих строк на класс — бюджет памяти и времени."""
TEST_CAP = 200000
"""Максимум тестовых строк (стратифицированно) — бюджет оценки."""
PARSE_CHUNK = 50000

PRODUCTION_COMPATIBILITY: tuple[tuple[str, str], ...] = (
    (
        "n_unique_dst",
        "нужны пакеты с dst_addr/dst_port; в CSV нет ни IP, ни портов назначения",
    ),
    (
        "n_syn_only",
        "нужен SYN/SYN-ACK статус по потоку; в CSV нет флагов TCP",
    ),
    (
        "n_dns_req",
        "нужны DNS-пакеты; в CSV нет ни протокола, ни DNS-запросов",
    ),
    (
        "n_dns_uniq",
        "нужны DNS-имена; в CSV нет ни одного строкового поля кроме метки",
    ),
    (
        "n_new_flows",
        "нужно время первого пакета потока в окне сессии; в CSV нет меток времени",
    ),
    (
        "rate_bytes_per_s",
        "нужны wire_bytes пакетов внутри окна правила; CSV — потоковый агрегат "
        "без окна и без времени",
    ),
    (
        "r_baseline",
        "нужна медиана предыдущих окон трафика сессии; окон и сессий в CSV нет",
    ),
)
"""Почему каждый из семи продакшен-признаков не восстанавливается из CSV."""

VERDICT_PRODUCTION = (
    "Продакшен-детектор (rule_based/ml_only/hybrid) на этом CSV не оценивается: "
    "ни один из семи признаков не восстанавливается без запрещённого произвольного "
    "сопоставления колонок. Загрузка модели и отображение в GUI доказательством "
    "валидации не считаются."
)


def load_dataset(csv_path: Path) -> tuple[np.ndarray, np.ndarray, dict[str, Any]]:
    """Читает CSV одним проходом.

    Точные дубликаты удалены, строки с не-конечными значениями признаков
    отброшены.

    Returns:
        Кортеж ``(X, labels, stats)``: матрица признаков ``float32``, строковые
        метки и фактические счётчики этапов отбора.
    """
    labels: list[str] = []
    chunks: list[np.ndarray] = []
    buf: list[list[str]] = []
    buf_labels: list[str] = []
    seen: set[bytes] = set()
    total_rows = 0
    duplicates = 0
    non_finite = 0

    with csv_path.open("r", encoding="utf-8", newline="", errors="replace") as handle:
        reader = csv.reader(handle)
        header = [name.strip() for name in next(reader)]
        lowered = [name.lower() for name in header]
        label_idx = lowered.index("label")
        feature_idx = [i for i, name in enumerate(header) if i != label_idx]

        def flush() -> None:
            nonlocal non_finite
            matrix = np.array(buf, dtype=np.float32)
            finite = np.isfinite(matrix).all(axis=1)
            chunks.append(matrix[finite])
            labels.extend(lab for lab, ok in zip(buf_labels, finite.tolist(), strict=True) if ok)
            non_finite += len(buf) - int(finite.sum())
            buf.clear()
            buf_labels.clear()

        for record in reader:
            total_rows += 1
            key = hashlib.sha1("\x1f".join(record).encode("utf-8")).digest()
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            buf_labels.append(record[label_idx].strip())
            buf.append([(value if value else "nan") for value in (record[i] for i in feature_idx)])
            if len(buf) >= PARSE_CHUNK:
                flush()
        if buf:
            flush()

    x = np.vstack(chunks)
    stats = {
        "csv_rows": total_rows,
        "exact_duplicates_removed": duplicates,
        "non_finite_rows_removed": non_finite,
        "rows_after_filtering": int(x.shape[0]),
        "features": int(x.shape[1]),
    }
    return x, np.asarray(labels, dtype=object), stats


def _cap_per_class(
    labels: np.ndarray, candidates: np.ndarray, cap: int, rng: np.random.Generator
) -> np.ndarray:
    """Стратифицированно ограничивает выборку ``cap`` строками на класс."""
    keep: list[np.ndarray] = []
    for cls in np.unique(labels[candidates]):
        positions = candidates[labels[candidates] == cls]
        if len(positions) > cap:
            positions = rng.choice(positions, size=cap, replace=False)
        keep.append(positions)
    return np.sort(np.concatenate(keep))


def _binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }


def _per_class_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]
) -> dict[str, dict[str, float]]:
    result: dict[str, dict[str, float]] = {}
    for cls in classes:
        truth = (y_true == cls).astype(int)
        pred = (y_pred == cls).astype(int)
        result[cls] = {
            "precision": float(precision_score(truth, pred, zero_division=0)),
            "recall": float(recall_score(truth, pred, zero_division=0)),
            "f1": float(f1_score(truth, pred, zero_division=0)),
            "support": int(truth.sum()),
        }
    return result


def run_evaluation(csv_path: Path, out_path: Path) -> dict[str, Any]:
    """Выполняет эксперимент и пишет JSON; возвращает полный отчётный словарь."""
    started = time.perf_counter()
    x, labels, stats = load_dataset(csv_path)

    class_counts = {c: int((labels == c).sum()) for c in sorted(set(labels.tolist()))}
    idx = np.arange(len(labels))
    train_idx, test_idx = train_test_split(idx, test_size=0.25, stratify=labels, random_state=SEED)
    rng = np.random.default_rng(SEED)
    train_idx = _cap_per_class(labels, train_idx, TRAIN_CAP_PER_CLASS, rng)
    test_idx = _cap_per_class(labels, test_idx, TEST_CAP, rng)

    y = np.asarray([0 if lab == BENIGN else 1 for lab in labels], dtype=int)
    classes = sorted(set(labels.tolist()))
    y_multi = np.asarray([classes.index(lab) for lab in labels], dtype=int)

    train_started = time.perf_counter()
    model = RandomForestClassifier(
        n_estimators=N_ESTIMATORS,
        min_samples_leaf=MIN_SAMPLES_LEAF,
        class_weight="balanced",
        n_jobs=-1,
        random_state=SEED,
    )
    model.fit(x[train_idx], y_multi[train_idx])
    train_seconds = round(time.perf_counter() - train_started, 1)

    pred_multi = model.predict(x[test_idx])
    y_true_bin = y[test_idx]
    y_pred_bin = (pred_multi != 0).astype(int)
    pred_labels = np.asarray([classes[i] for i in pred_multi], dtype=object)

    report: dict[str, Any] = {
        "dataset": str(csv_path),
        "configuration": {
            "seed": SEED,
            "n_estimators": N_ESTIMATORS,
            "min_samples_leaf": MIN_SAMPLES_LEAF,
            "class_weight": "balanced",
            "test_size": 0.25,
            "train_cap_per_class": TRAIN_CAP_PER_CLASS,
            "test_cap": TEST_CAP,
        },
        "production_compatibility": {
            "features": dict(PRODUCTION_COMPATIBILITY),
            "verdict": VERDICT_PRODUCTION,
            "modes_evaluated": [],
        },
        "experiment": {
            "kind": "отдельный экспериментальный RandomForest на нативных "
            "признаках CICFlowMeter; НЕ продакшен-детектор",
            "label_column": "Label",
            "label_used_as_input": False,
            "loading": stats,
            "class_distribution_after_dedupe": class_counts,
            "train_rows": len(train_idx),
            "test_rows": len(test_idx),
            "train_seconds": train_seconds,
            "binary_benign_vs_attack": _binary_metrics(y_true_bin, y_pred_bin),
            "binary_confusion_matrix": confusion_matrix(y_true_bin, y_pred_bin).tolist(),
            "per_class": _per_class_metrics(labels[test_idx], pred_labels, classes),
            "confusion_matrix_labels": classes,
            "confusion_matrix": confusion_matrix(y_multi[test_idx], pred_multi).tolist(),
        },
        "limitations": [
            "в CSV-варианте нет Src IP/Dst IP/портов/протокола/Timestamp — нет "
            "идентификатора группы, групповое разбиение от утечек невозможно",
            "точные дубликаты удалены до разбиения, но near-duplicate потоки "
            "могут попасть в обе выборки — метрики могут быть оптимистичны",
            "строки с не-конечными (inf) или пустыми Flow Bytes/s и Flow "
            "Packets/s удалены; пустые значения трактованы как NaN",
            "обучение и оценка на стратифицированных выборках с бюджетами, а не на полном датасете",
            "шесть константных колонок (Fwd/Bwd Avg Bytes/Packets/Bulk Rate) "
            "оставлены как есть — RandomForest их игнорирует",
        ],
        "total_seconds": round(time.perf_counter() - started, 1),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print("=== Продакшен-совместимость ===")
    for feature, reason in PRODUCTION_COMPATIBILITY:
        print(f"  {feature:<16} не восстанавливается: {reason}")
    print(f"  ВЕРДИКТ: {VERDICT_PRODUCTION}\n")
    exp = report["experiment"]
    load = exp["loading"]
    print("=== Отдельный эксперимент (не продакшен-детектор) ===")
    print(
        f"  строк CSV {load['csv_rows']:,}; дубликатов удалено "
        f"{load['exact_duplicates_removed']:,}; не-конечных удалено "
        f"{load['non_finite_rows_removed']:,}; после отбора {load['rows_after_filtering']:,}"
    )
    print(
        f"  обучение {exp['train_rows']:,} строк за {exp['train_seconds']} с; тест "
        f"{exp['test_rows']:,} строк"
    )
    binary = exp["binary_benign_vs_attack"]
    print(
        f"  BENIGN-vs-атака: accuracy {binary['accuracy']:.4f}  precision "
        f"{binary['precision']:.4f}  recall {binary['recall']:.4f}  f1 {binary['f1']:.4f}"
    )
    print(f"  матрица ошибок (0=BENIGN, 1=атака): {exp['binary_confusion_matrix']}")
    print("  поклассово (precision / recall / f1 / support):")
    for cls, values in exp["per_class"].items():
        print(
            f"    {cls:<28} {values['precision']:.4f} / {values['recall']:.4f} / "
            f"{values['f1']:.4f} / {values['support']:,}"
        )
    print("  Ограничения:")
    for item in report["limitations"]:
        print(f"    - {item}")
    print(f"\nИтого времени: {report['total_seconds']} с")


def main(argv: list[str] | None = None) -> int:
    """Точка входа: разбор аргументов, запуск, сводка."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if not args.csv.is_file():
        print(f"CSV не найден: {args.csv}", file=sys.stderr)
        return 2
    report = run_evaluation(args.csv, args.out)
    _print_summary(report)
    print(f"Отчёт записан: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
