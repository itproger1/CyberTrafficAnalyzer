"""Windows executable entry point with a bounded offline packaging smoke test."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

from cybertraffic_analyzer.bootstrap.container import build_container
from cybertraffic_analyzer.main import main as run_application


def _smoke_test(path: Path) -> int:
    """Import one PCAP/PCAPNG through the frozen composition root."""

    def report(message: str) -> None:
        target = os.environ.get("CTA_SMOKE_REPORT", "").strip()
        if target:
            Path(target).write_text(message, encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="cta-packaged-smoke-") as temp:
        root = Path(temp)
        container = build_container(
            {
                "CTA_DATA_DIR": str(root / "data"),
                "CTA_EXPORT_DIR": str(root / "exports"),
                "CTA_LOG_FILE": str(root / "app.log"),
                "CTA_READ_TIMEOUT_MS": "50",
            }
        )
        try:
            preparation = container.pcap_lifecycle.prepare(path)
            started = container.pcap_lifecycle.start(path)
            if not started.ok:
                report(f"start_failed: {started.reason}")
                return 2
            deadline = time.monotonic() + 30
            snapshot = container.pcap_lifecycle.status()
            while snapshot.state.value == "running" and time.monotonic() < deadline:
                time.sleep(0.02)
                snapshot = container.pcap_lifecycle.status()
            if snapshot.state.value == "running":
                container.pcap_lifecycle.stop()
                report("timed_out: pipeline remained running")
                return 3
            if snapshot.session_id is None or not snapshot.persistence_confirmed:
                report(
                    "persistence_failed: "
                    f"state={snapshot.state.value}; error={snapshot.error_message}"
                )
                return 4
            if preparation.file_bytes <= 0 or not preparation.file_sha256:
                report("preparation_failed: missing file metadata")
                return 5
            report(
                "ok: "
                f"state={snapshot.state.value}; packets={snapshot.packets_processed}; "
                f"session={snapshot.session_id}"
            )
            return 0
        finally:
            container.shutdown()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--smoke-test":
        raise SystemExit(_smoke_test(Path(sys.argv[2])))
    raise SystemExit(run_application())
