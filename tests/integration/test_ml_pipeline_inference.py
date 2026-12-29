"""Интеграция ML-инференса в реальный конвейер захвата (v1.2.0, приоритет 1).

Тест доказывает три факта цепочки «PCAP → декодер → агрегатор → Detection
Engine → событие → GUI-запрос» без подмены фабрик детектирования:

1. инференс обученной модели реально вызывается во время разбора настоящего
   PCAP-файла (инструментирование :class:`MLAttackDetector` пишет журнал);
2. результат предсказания доходит до системы событий — в ``SECURITY_EVENT``
   появляется строка ``ML_RF`` с уликой ``source=MACHINE_LEARNING``;
3. это же событие отдаёт GUI-контроллер через штатный сценарий
   ``query_security_events`` (тот же путь, что страница «Центр угроз»).

Никакого параллельного ML-конвейера здесь нет: ML_RF — обычное правило в
общем движке, и тест проверяет именно его срабатывание в общем потоке Worker.
Общие фикстуры запрещены (conftest), побайтовые PCAP-хелперы автономны.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from cybertraffic_analyzer.application.dto.network_dto import EventQuery
from cybertraffic_analyzer.bootstrap.container import build_container
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import Severity
from cybertraffic_analyzer.infrastructure.capture.pcap_reader import PcapFileSource
from cybertraffic_analyzer.infrastructure.capture.scapy_decoder import ScapyPacketDecoder

_SESSION_ID = "s-ml-inference"
_BASE_US = 1_700_000_000_000_000
_SCAN_PACKETS = 120
_SPACING_US = 35_000
_ATTACKER = "203.0.113.5"
_VICTIM = "198.51.100.10"
_MAC_SRC = "aa:bb:cc:dd:ee:ff"
_MAC_DST = "11:22:33:44:55:66"
_PCAP_US_LE = b"\xd4\xc3\xb2\xa1"
_MODEL_PATH = Path(__file__).resolve().parents[2] / "data" / "models" / "rf_attack_model.joblib"


def _pcap_global(network: int = 1) -> bytes:
    return _PCAP_US_LE + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, network)


def _pcap_record(sec: int, frac: int, payload: bytes) -> bytes:
    return struct.pack("<IIII", sec, frac, len(payload), len(payload)) + payload


def _syn_frame(dport: int, seq: int) -> bytes:
    """Ethernet+IPv4+TCP SYN кадр 54 байта — как в обучающей выборке модели."""
    return bytes(
        Ether(src=_MAC_SRC, dst=_MAC_DST)
        / IP(src=_ATTACKER, dst=_VICTIM)
        / TCP(sport=40000, dport=dport, flags="S", seq=seq)
    )


def _port_scan_pcap(path: Path) -> int:
    """Пишет PCAP сканирования портов; возвращает метку времени последнего кадра."""
    frames = []
    final_us = _BASE_US
    for index in range(_SCAN_PACKETS):
        final_us = _BASE_US + _SPACING_US * index
        sec, frac = divmod(final_us, 1_000_000)
        frames.append(_pcap_record(sec, frac, _syn_frame(1000 + index, 1000 + index)))
    path.write_bytes(_pcap_global() + b"".join(frames))
    return final_us


class _Logger:
    """Захватывает журнал сборки и конвейера без зависимости от консоли."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    def info(self, message: str, /, **fields: object) -> None:
        self.calls.append(("info", message, fields))

    def warning(self, message: str, /, **fields: object) -> None:
        self.calls.append(("warning", message, fields))

    def error(self, message: str, /, **fields: object) -> None:
        self.calls.append(("error", message, fields))


def _session() -> CaptureSession:
    return CaptureSession(
        id=_SESSION_ID,
        kind=CaptureKind.FILE,
        source_ref="scan.pcap",
        state=SessionState.OPEN,
        started_at_us=_BASE_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def test_ml_inference_runs_inside_pipeline_on_real_pcap(tmp_path) -> None:
    """Реальный PCAP + реальный конвейер: инференс выполнен, событие ML_RF сохранено."""
    assert _MODEL_PATH.is_file(), f"артефакт модели не найден: {_MODEL_PATH}"
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_READ_TIMEOUT_MS": "10",
            "CTA_DETECTION_MODE": "hybrid",
            "CTA_ML_MODEL_PATH": str(_MODEL_PATH),
        },
        logger=logger,
    )

    source = PcapFileSource(pcap_path)
    pipeline = container.create_capture_pipeline(
        source, ScapyPacketDecoder(_SESSION_ID), clock=lambda: final_us
    )
    try:
        # В штатном сценарии источник открывает сценарий подготовки захвата
        # (prepare_pcap/start_capture); конвейер читает уже открытый порт.
        assert source.open().link_layer is LinkLayer.ETHERNET
        assert pipeline.start(_session()).ok
        # shutdown() у ещё работающего читателя принудительно отменяет сессию
        # (StopCause.CANCELLED). Ждём естественного исчерпания PCAP: тогда
        # причина — SOURCE_EXHAUSTED и отчёт остановки «completed».
        drain_deadline = time.monotonic() + 15.0
        while pipeline.is_running() and time.monotonic() < drain_deadline:
            time.sleep(0.05)
        report = pipeline.shutdown(timeout_s=5.0)
        assert report.status.value == "completed"

        # 1. Инференс реально выполнялся: инструментирование адаптера записало
        # это в журнал (загрузка модели здесь же, но не является доказательством).
        assert any(
            level == "info" and message == "ML-инференс выполнен впервые"
            for level, message, _ in logger.calls
        ), f"нет записи о первом инференсе: {logger.calls}"

        # 2. Событие ML_RF дошло до хранилища событий с ML-уликой.
        connection = container.database.open_read_only()
        try:
            rows = connection.execute(
                'SELECT "rule_id", "severity", "evidence_json" FROM "SECURITY_EVENT" '
                'WHERE "rule_id" = ?',
                ("ML_RF",),
            ).fetchall()
        finally:
            connection.close()
        assert rows, "в SECURITY_EVENT нет ни одного события правила ML_RF"
        _, severity, evidence_json = rows[0]
        assert severity == Severity.MEDIUM.value
        assert "MACHINE_LEARNING" in evidence_json
        assert "probability" in evidence_json

        # 3. То же событие видно GUI через штатный сценарий запроса событий.
        outcome = container.security_controller.query_security_events(
            EventQuery(session_id=_SESSION_ID, rule_id="ML_RF")
        )
        assert outcome.ok, outcome.error_message
        assert outcome.value
        event = outcome.value[0]
        assert event.rule_id == "ML_RF"
        assert event.severity is Severity.MEDIUM
        labels = {item.label: item.value for item in event.evidence}
        assert labels["source"] == "MACHINE_LEARNING"
        assert float(labels["probability"].rstrip("%")) >= 70.0
    finally:
        result = container.shutdown()
        assert result.resources_closed
