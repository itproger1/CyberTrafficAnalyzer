"""Capture real Shell screenshots for every section at both target sizes."""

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

SECTIONS: tuple[tuple[str, str], ...] = (
    ("00", "00-overview"),
    ("01", "01-live-monitor"),
    ("02", "02-pcap-analyzer"),
    ("03", "03-connections"),
    ("04", "04-protocols"),
    ("05", "05-threat-detection"),
    ("06", "06-security-center"),
    ("07", "07-analytics"),
    ("08", "08-algorithm-laboratory"),
    ("09", "09-settings"),
)
SIZES: tuple[tuple[int, int], ...] = ((1440, 900), (1024, 680))


def import_real_capture(container: object, path: Path) -> None:
    """Import the repository's real PCAPNG sample and require confirmation."""
    lifecycle = container.pcap_lifecycle  # type: ignore[attr-defined]
    prepared = lifecycle.prepare(path)
    started = lifecycle.start(path)
    if not started.ok:
        raise RuntimeError(started.reason or "Не удалось запустить импорт")
    deadline = time.monotonic() + 30
    snapshot = lifecycle.status()
    while snapshot.state.value == "running" and time.monotonic() < deadline:
        time.sleep(0.02)
        snapshot = lifecycle.status()
    if snapshot.state.value == "running":
        lifecycle.stop()
    final = lifecycle.status()
    if not final.persistence_confirmed:
        raise RuntimeError(f"Импорт не подтверждён: {final.error_message}")
    if final.preparation is None or final.preparation.file_sha256 != prepared.file_sha256:
        raise RuntimeError("Метаданные подготовки изменились во время импорта")


def main() -> int:
    """Render all ten real application pages into an organized review folder."""
    output = Path(
        os.environ.get("CTA_SCREENSHOT_DIR", str(ROOT / "data" / "validation" / "ui-review"))
    )
    output.mkdir(parents=True, exist_ok=True)
    sample = ROOT / "data" / "samples" / "protocols" / "pcapng-example.pcapng"

    with tempfile.TemporaryDirectory(prefix="cta-ui-review-") as temp:
        temp_root = Path(temp)
        os.environ["XDG_CONFIG_HOME"] = str(temp_root / "config")
        container = build_container(
            {
                "CTA_DATA_DIR": str(temp_root / "data"),
                "CTA_EXPORT_DIR": str(temp_root / "exports"),
                "CTA_LOG_FILE": str(temp_root / "app.log"),
                "CTA_READ_TIMEOUT_MS": "50",
            }
        )
        try:
            import_real_capture(container, sample)
            app = QApplication.instance() or QApplication([])
            apply_theme(app)
            window = ShellWindow(container.shell_registry, "CyberTraffic Analyzer", 1440, 900)
            window.show()
            for width, height in SIZES:
                window.resize(width, height)
                for section_id, slug in SECTIONS:
                    window.select_section(section_id)
                    for _ in range(8):
                        app.processEvents()
                        time.sleep(0.03)
                    target = output / f"cta-real-{slug}-{width}x{height}.png"
                    if not window.grab().save(str(target)):
                        raise RuntimeError(f"Не удалось сохранить {target}")
                    print(target)
            window.close()
            app.processEvents()
        finally:
            container.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
