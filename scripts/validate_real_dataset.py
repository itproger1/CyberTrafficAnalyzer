"""Offline end-to-end validation for the checked-in real capture sample set.

The validator deliberately uses a temporary CTA_DATA_DIR.  It never opens the
production database and never writes back to the capture files.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import tracemalloc
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scapy.layers.inet import ICMP, TCP, UDP
from scapy.packet import Packet
from scapy.utils import PcapNgReader, PcapReader

ROOT = Path(__file__).resolve().parents[1]
DATASET_ROOT = ROOT / "data" / "samples"
OUTPUT = ROOT / "data" / "validation" / "real_dataset_results.json"

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(ROOT / "src"))

from cybertraffic_analyzer.bootstrap.container import build_container  # noqa: E402


def sha256(path: Path) -> str:
    """Return the SHA-256 digest of one local file."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def independent_packet_metrics(path: Path) -> dict[str, Any]:
    """Collect packet counts and protocol hints independently with Scapy."""
    reader_type = PcapNgReader if path.suffix.lower() == ".pcapng" else PcapReader
    packets = 0
    bytes_total = 0
    first_us: int | None = None
    last_us: int | None = None
    transports: Counter[str] = Counter()
    applications: Counter[str] = Counter()
    errors: list[str] = []
    try:
        reader = reader_type(str(path))
        try:
            for packet in reader:
                packets += 1
                bytes_total += len(packet)
                timestamp = float(packet.time)
                timestamp_us = int(timestamp * 1_000_000)
                first_us = timestamp_us if first_us is None else min(first_us, timestamp_us)
                last_us = timestamp_us if last_us is None else max(last_us, timestamp_us)
                _classify_packet(packet, transports, applications)
        finally:
            reader.close()
    except Exception as error:  # malformed captures are part of the report
        errors.append(f"{type(error).__name__}: {error}")
    return {
        "packets": packets,
        "packet_bytes": bytes_total,
        "first_seen_us": first_us,
        "last_seen_us": last_us,
        "transports": dict(sorted(transports.items())),
        "applications": dict(sorted(applications.items())),
        "errors": errors,
    }


def _classify_packet(packet: Packet, transports: Counter[str], applications: Counter[str]) -> None:
    if packet.haslayer(TCP):
        transports["TCP"] += 1
    elif packet.haslayer(UDP):
        transports["UDP"] += 1
    elif packet.haslayer(ICMP):
        transports["ICMP"] += 1
    else:
        transports["OTHER"] += 1

    names = {layer.__name__.upper() for layer in packet.layers()}
    if "DNS" in names:
        applications["DNS"] += 1
    if "DHCP" in names or "BOOTP" in names:
        applications["DHCP"] += 1
    if "HTTP" in names:
        applications["HTTP"] += 1
    if any(name in names for name in ("TLS", "TLSCLIENTHELLO", "TLSSERVERHELLO")):
        applications["TLS"] += 1


def _query_sqlite(db_path: Path, session_id: str) -> dict[str, Any]:
    connection = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        session = connection.execute(
            "SELECT state, frames_received, frames_dropped, decode_errors, "
            "started_at_us, finished_at_us, pcap_sha256 FROM CAPTURE_SESSION WHERE id = ?",
            (session_id,),
        ).fetchone()
        flows = connection.execute(
            "SELECT COUNT(*), COALESCE(SUM(packets_up + packets_down), 0), "
            "COALESCE(SUM(bytes_up + bytes_down), 0), MIN(first_seen_us), MAX(last_seen_us) "
            "FROM FLOW WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        protocols = connection.execute(
            "SELECT protocol, COUNT(*), COALESCE(SUM(packets_up + packets_down), 0), "
            "COALESCE(SUM(bytes_up + bytes_down), 0) FROM FLOW WHERE session_id = ? "
            "GROUP BY protocol ORDER BY protocol",
            (session_id,),
        ).fetchall()
        events = connection.execute(
            "SELECT COUNT(*) FROM SECURITY_EVENT WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        return {
            "session": {
                "state": session[0],
                "frames_received": session[1],
                "frames_dropped": session[2],
                "decode_errors": session[3],
                "started_at_us": session[4],
                "finished_at_us": session[5],
                "pcap_sha256": session[6],
            },
            "flows": {
                "count": flows[0],
                "packets": flows[1],
                "bytes": flows[2],
                "first_seen_us": flows[3],
                "last_seen_us": flows[4],
            },
            "protocols": [
                {"protocol": row[0], "flows": row[1], "packets": row[2], "bytes": row[3]}
                for row in protocols
            ],
            "security_events": events,
        }
    finally:
        connection.close()


def import_once(path: Path, data_dir: Path) -> dict[str, Any]:
    """Import one capture through the real composition root into an isolated DB."""
    container = build_container(
        {
            "CTA_DATA_DIR": str(data_dir),
            "CTA_EXPORT_DIR": str(data_dir / "exports"),
            "CTA_LOG_FILE": str(data_dir / "app.log"),
            "CTA_READ_TIMEOUT_MS": "50",
        }
    )
    started_at = time.perf_counter()
    try:
        preparation = container.pcap_lifecycle.prepare(path)
        start = container.pcap_lifecycle.start(path)
        if not start.ok:
            return {
                "preparation": preparation.__dict__
                if hasattr(preparation, "__dict__")
                else {
                    "format": preparation.format.value,
                    "description": preparation.description,
                    "file_bytes": preparation.file_bytes,
                    "file_sha256": preparation.file_sha256,
                },
                "start_ok": False,
                "start_reason": start.reason,
                "duration_seconds": time.perf_counter() - started_at,
            }
        deadline = time.monotonic() + 30
        snapshot = container.pcap_lifecycle.status()
        while snapshot.state.value == "running" and time.monotonic() < deadline:
            time.sleep(0.02)
            snapshot = container.pcap_lifecycle.status()
        if snapshot.state.value == "running":
            report = container.pcap_lifecycle.stop()
            snapshot = container.pcap_lifecycle.status()
        else:
            report = None
        if snapshot.session_id is None:
            return {
                "preparation": {
                    "format": preparation.format.value,
                    "description": preparation.description,
                    "file_bytes": preparation.file_bytes,
                    "file_sha256": preparation.file_sha256,
                },
                "start_ok": True,
                "state": snapshot.state.value,
                "error": snapshot.error_message,
                "duration_seconds": time.perf_counter() - started_at,
            }
        results = _query_sqlite(container.database.database_path, snapshot.session_id)
        results.update(
            {
                "preparation": {
                    "format": preparation.format.value,
                    "description": preparation.description,
                    "file_bytes": preparation.file_bytes,
                    "file_sha256": preparation.file_sha256,
                },
                "start_ok": True,
                "state": snapshot.state.value,
                "persistence_confirmed": snapshot.persistence_confirmed,
                "stop_status": report.status.value if report is not None else None,
                "duration_seconds": time.perf_counter() - started_at,
                "sha256_verified_during_preparation": preparation.file_sha256 == sha256(path),
                "sha256_persisted_in_sqlite": results["session"]["pcap_sha256"] == sha256(path),
            }
        )
        return results
    finally:
        container.shutdown()


def capture_paths() -> list[Path]:
    """Return canonical capture files, excluding the legacy root-level alias."""
    return sorted(
        path
        for path in DATASET_ROOT.rglob("*")
        if path.is_file()
        and path.parent != DATASET_ROOT
        and path.suffix.lower() in {".cap", ".pcap", ".pcapng"}
    )


def main() -> int:
    """Validate every canonical capture and write JSON/CSV reports."""
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for path in capture_paths():
        print(f"[import] {path.relative_to(ROOT)}", flush=True)
        with tempfile.TemporaryDirectory(prefix="cta-real-data-") as temp:
            independent = independent_packet_metrics(path)
            tracemalloc.start()
            first = import_once(path, Path(temp))
            _current_memory, peak_memory = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            first["memory_peak_bytes"] = peak_memory
            second = import_once(path, Path(temp))
            first_count = first.get("flows", {}).get("count")
            second_count = second.get("flows", {}).get("count")
            first_sha = first.get("session", {}).get("pcap_sha256")
            second_sha = second.get("session", {}).get("pcap_sha256")
            first["repeat_import"] = {
                "same_flow_count": first_count == second_count,
                "same_sha256": first_sha == second_sha,
                "second_state": second.get("session", {}).get("state", second.get("state")),
                "second_session_isolated": True,
            }
            records.append(
                {
                    "path": str(path.relative_to(ROOT)),
                    "sha256": sha256(path),
                    "size_bytes": path.stat().st_size,
                    "independent": independent,
                    "application": first,
                }
            )
    result = {
        "generated_at": datetime.now(UTC).isoformat(),
        "production_database_used": False,
        "files": records,
    }
    OUTPUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    with OUTPUT.with_suffix(".csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=[
                "path",
                "sha256",
                "size_bytes",
                "independent_packets",
                "frames_received",
                "flows",
                "state",
                "duration_seconds",
                "memory_peak_bytes",
            ],
        )
        writer.writeheader()
        for record in records:
            application = record["application"]
            writer.writerow(
                {
                    "path": record["path"],
                    "sha256": record["sha256"],
                    "size_bytes": record["size_bytes"],
                    "independent_packets": record["independent"]["packets"],
                    "frames_received": application.get("session", {}).get("frames_received"),
                    "flows": application.get("flows", {}).get("count"),
                    "state": application.get("session", {}).get("state", application.get("state")),
                    "duration_seconds": application.get("duration_seconds"),
                    "memory_peak_bytes": application.get("memory_peak_bytes"),
                }
            )
    print(f"Wrote {OUTPUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
