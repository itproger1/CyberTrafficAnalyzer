r"""Инвентаризация датасета CIC-IDS2017 (CICFlowMeter CSV) без изменения файла.

Скрипт читает CSV потоково один раз и считает фактические показатели: число
строк, столбцы и их типы, пропуски, точные дубликаты, диапазоны числовых
столбцов, распределение классов по обнаруженной колонке метки и провенанс
(размер, время изменения, SHA-256). Никаких меток и значений не придумывает:
всё посчитано по настоящему файлу.

Колонка метки обнаруживается по имени ``Label`` (соглашение CICFlowMeter), а не
угадывается по содержимому. JSON-инвентарь пишется в ``data/validation/``
(вне репозитория), человекочитаемая сводка — в stdout.

Запуск из корня проекта::

    .venv\Scripts\python.exe scripts\validation\inspect_cic_ids2017.py
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CSV = ROOT / "data" / "datasets" / "CIC-IDS2017" / "CIC-IDS2017_full.csv"
DEFAULT_OUT = ROOT / "data" / "validation" / "cic_ids2017_inventory.json"
_MISSING_TOKENS = frozenset({"", "nan", "NaN", "NAN", "inf", "-inf", "Infinity"})
_SHA_CHUNK = 1 << 20


def _classify(value: str) -> str:
    """Возвращает категорию значения: ``int``, ``float``, ``missing`` или ``text``."""
    if value in _MISSING_TOKENS:
        return "missing"
    try:
        int(value)
    except ValueError:
        pass
    else:
        return "int"
    try:
        float(value)
    except ValueError:
        pass
    else:
        return "float"
    return "text"


class _ColumnStats:
    """Накопитель статистики одного столбца за один проход."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.categories: Counter[str] = Counter()
        self.minimum: float | None = None
        self.maximum: float | None = None
        self.distinct_text: set[str] = set()
        self.distinct_overflow = False

    def add(self, value: str) -> None:
        category = _classify(value)
        self.categories[category] += 1
        if category in ("int", "float"):
            number = float(value)
            if self.minimum is None or number < self.minimum:
                self.minimum = number
            if self.maximum is None or number > self.maximum:
                self.maximum = number
        elif category == "text":
            if len(self.distinct_text) < 512:
                self.distinct_text.add(value)
            else:
                self.distinct_overflow = True

    def dtype(self) -> str:
        numeric = self.categories["int"] + self.categories["float"]
        if numeric and not self.categories["text"]:
            return "integer" if not self.categories["float"] else "float"
        if numeric and self.categories["text"]:
            return "mixed"
        return "text"

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "dtype": self.dtype(),
            "missing": self.categories["missing"],
            "blank_or_nan_values": dict(self.categories),
        }
        if self.minimum is not None and self.maximum is not None:
            result["min"] = self.minimum
            result["max"] = self.maximum
        if self.categories["text"]:
            result["distinct_text_values"] = (
                ">512" if self.distinct_overflow else len(self.distinct_text)
            )
            if not self.distinct_overflow and len(self.distinct_text) <= 64:
                result["text_values"] = sorted(self.distinct_text)
        return result


def inspect(csv_path: Path) -> dict[str, Any]:
    """Считает полный инвентарь CSV одним потоковым проходом."""
    stat = csv_path.stat()
    digest = hashlib.sha256()
    with csv_path.open("rb") as raw:
        for chunk in iter(lambda: raw.read(_SHA_CHUNK), b""):
            digest.update(chunk)

    columns: list[_ColumnStats] = []
    header: list[str] = []
    rows = 0
    ragged = 0
    row_hashes: set[bytes] = set()
    duplicate_rows = 0
    label_index: int | None = None
    label_counter: Counter[str] = Counter()

    with csv_path.open("r", encoding="utf-8", newline="", errors="replace") as handle:
        reader = csv.reader(handle)
        header = [name.strip() for name in next(reader)]
        columns = [_ColumnStats(name) for name in header]
        lowered = [name.lower() for name in header]
        if "label" in lowered:
            label_index = lowered.index("label")
        for record in reader:
            rows += 1
            row_hashes_add = hashlib.sha1("\x1f".join(record).encode("utf-8")).digest()
            if row_hashes_add in row_hashes:
                duplicate_rows += 1
            else:
                row_hashes.add(row_hashes_add)
            if len(record) != len(columns):
                ragged += 1
                continue
            for index, value in enumerate(record):
                columns[index].add(value)
            if label_index is not None:
                label_counter[record[label_index].strip()] += 1

    inventory: dict[str, Any] = {
        "provenance": {
            "path": str(csv_path),
            "size_bytes": stat.st_size,
            "modified_utc": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
            "sha256": digest.hexdigest(),
            "format": "CICFlowMeter CSV (CIC-IDS2017)",
        },
        "shape": {
            "data_rows": rows,
            "columns": len(header),
            "ragged_rows": ragged,
            "exact_duplicate_rows": duplicate_rows,
        },
        "label_column": header[label_index] if label_index is not None else None,
        "class_distribution": dict(label_counter.most_common()),
        "columns": [column.as_dict() for column in columns],
    }
    return inventory


def _print_summary(inventory: dict[str, Any]) -> None:
    prov = inventory["provenance"]
    shape = inventory["shape"]
    print(f"Файл: {prov['path']}")
    print(f"SHA-256: {prov['sha256']}")
    print(f"Размер: {prov['size_bytes']:,} байт, изменён: {prov['modified_utc']}")
    print(
        f"Строк данных: {shape['data_rows']:,}; столбцов: {shape['columns']}; "
        f"рваных строк: {shape['ragged_rows']:,}; "
        f"точных дубликатов: {shape['exact_duplicate_rows']:,}"
    )
    print(f"Колонка метки: {inventory['label_column']!r}")
    distribution = inventory["class_distribution"]
    total = sum(distribution.values())
    print(f"Классов: {len(distribution)}; распределение:")
    for name, count in distribution.items():
        share = 100.0 * count / total if total else 0.0
        print(f"  {name:<28} {count:>10,}  {share:6.3f}%")
    print("Столбцы (тип, пропуски, диапазон):")
    for column in inventory["columns"]:
        span = ""
        if "min" in column:
            span = f"  [{column['min']:g}; {column['max']:g}]"
        missing = f"  пропусков {column['missing']:,}" if column["missing"] else ""
        print(f"  {column['name']:<32} {column['dtype']:<8}{missing}{span}")


def main(argv: list[str] | None = None) -> int:
    """Точка входа: разбор аргументов, инвентарь, запись JSON и сводки."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if not args.csv.is_file():
        print(f"CSV не найден: {args.csv}", file=sys.stderr)
        return 2
    inventory = inspect(args.csv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_summary(inventory)
    print(f"\nИнвентарь записан: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
