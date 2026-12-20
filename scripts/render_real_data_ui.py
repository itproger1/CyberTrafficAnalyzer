"""Render the real-data shell pages after one offline PCAPNG import."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtWidgets import QApplication

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybertraffic_analyzer.bootstrap.container import build_container  # noqa: E402
from cybertraffic_analyzer.presentation.app import apply_theme  # noqa: E402
from cybertraffic_analyzer.presentation.shell.shell_window import ShellWindow  # noqa: E402


def wait_for_import(container: object, path: Path) -> None:
    """Import one real capture and require persistence confirmation."""
    lifecycle = container.pcap_lifecycle  # type: ignore[attr-defined]
    prepared = lifecycle.prepare(path)
    started = lifecycle.start(path)
    if not started.ok:
        raise RuntimeError(started.reason)
    deadline = time.monotonic() + 30
    snapshot = lifecycle.status()
    while snapshot.state.value == "running" and time.monotonic() < deadline:
        time.sleep(0.02)
        snapshot = lifecycle.status()
    if snapshot.state.value == "running":
        lifecycle.stop()
    final = lifecycle.status()
    if not final.persistence_confirmed:
        raise RuntimeError(f"Import did not confirm persistence: {final.error_message}")
    if final.preparation is None or final.preparation.file_sha256 != prepared.file_sha256:
        raise RuntimeError("Preparation metadata changed during import")


def main() -> int:
    """Render the selected pages and save their screenshots."""
    output = Path(os.environ.get("CTA_SCREENSHOT_DIR", str(ROOT / "data" / "validation")))
    output.mkdir(parents=True, exist_ok=True)
    input_path = ROOT / "data" / "samples" / "protocols" / "pcapng-example.pcapng"
    page_ids = {
        "00": "overview",
        "03": "connections",
        "02": "pcap-analyzer",
        "04": "protocols",
        "05": "threat-detection",
        "06": "security-center",
        "07": "analytics",
        "08": "algorithm-laboratory",
    }
    with tempfile.TemporaryDirectory(prefix="cta-real-ui-") as temp:
        container = build_container(
            {
                "CTA_DATA_DIR": str(Path(temp) / "data"),
                "CTA_EXPORT_DIR": str(Path(temp) / "exports"),
                "CTA_LOG_FILE": str(Path(temp) / "app.log"),
                "CTA_READ_TIMEOUT_MS": "50",
            }
        )
        try:
            wait_for_import(container, input_path)
            app = QApplication.instance() or QApplication([])
            apply_theme(app)
            window = ShellWindow(container.shell_registry, "CyberTraffic Analyzer", 1440, 900)
            window.show()
            for section_id, slug in page_ids.items():
                window.select_section(section_id)
                for _ in range(8):
                    app.processEvents()
                    time.sleep(0.03)
                target = output / f"cta-real-{slug}-1440x900.png"
                if not window.grab().save(str(target)):
                    raise RuntimeError(f"Could not save {target}")
                print(target)
            window.close()
            app.processEvents()
        finally:
            container.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
