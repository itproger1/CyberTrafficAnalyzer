"""Поведение режимов детектирования на реальном трафике (v1.2.0, приоритет 3).

Тесты доказывают, что ``CTA_DETECTION_MODE`` меняет фактическое поведение
конвейера, а не только состав правил в реестре: на одном и том же настоящем
PCAP-файле сравниваются исходы ``rule_based``, ``ml_only`` и ``hybrid``.

Проверяются четыре требования спецификации:

1. ``rule_based`` — только классические правила: даже при доступной модели ни
   одного события ``ML_RF`` и ни одной улики ``source=MACHINE_LEARNING``;
2. ``ml_only`` — только ML: события ``ML_RF`` есть, пять эвристических правил
   молчат (``_disable_rules_except``);
3. ``hybrid`` — оба источника одновременно и без дублей: уникальные
   идентификаторы событий и по одной строке на пару «правило + ключ
   подавления»;
4. недоступная модель не роняет приложение: ``ml_only`` печатает
   предупреждение и деградирует до правил, ``hybrid`` продолжает работать
   правилами без изменения режима.

Плюс корректность источника и тяжести у событий и детерминированная остановка
контейнера. Общие фикстуры запрещены (conftest), PCAP-хелперы автономны.
"""

from __future__ import annotations

import json
import struct
import time
from pathlib import Path
from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from cybertraffic_analyzer.bootstrap.container import AppContainer, build_container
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
from cybertraffic_analyzer.infrastructure.detection.ml_rule import ML_RF_RULE_ID

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MODEL_PATH = _REPO_ROOT / "data" / "models" / "rf_attack_model.joblib"
_CLASSIC_RULE_IDS = frozenset(
    {"port_scan", "syn_flood", "dns_burst", "connection_burst", "traffic_spike"}
)
_ML_SOURCE = "MACHINE_LEARNING"
_ML_INFERENCE_LOG = "ML-инференс выполнен впервые"
_ML_FALLBACK_LOG = "ML-модель недоступна в режиме ml_only — детектирование продолжается правилами"

_SESSION_ID = "s-detection-modes"
_BASE_US = 1_700_000_000_000_000
_SCAN_PACKETS = 120
_SPACING_US = 35_000
_ATTACKER = "203.0.113.5"
_VICTIM = "198.51.100.10"
_MAC_SRC = "aa:bb:cc:dd:ee:ff"
_MAC_DST = "11:22:33:44:55:66"
_PCAP_US_LE = b"\xd4\xc3\xb2\xa1"
_DRAIN_TIMEOUT_S = 15.0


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

    def has(self, level: str, message: str) -> bool:
        return any(
            entry_level == level and entry == message for entry_level, entry, _ in self.calls
        )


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


def _build(tmp_path: Path, logger: _Logger, mode: str, model_path: Path) -> AppContainer:
    """Собирает контейнер с изолированной базой и заданным режимом детектирования."""
    return build_container(
        {
            "CTA_DATA_DIR": str(tmp_path / "data"),
            "CTA_READ_TIMEOUT_MS": "10",
            "CTA_DETECTION_MODE": mode,
            "CTA_ML_ENABLED": "1",
            "CTA_ML_MODEL_PATH": str(model_path),
        },
        logger=logger,
    )


def _run_capture(container: AppContainer, pcap_path: Path, final_us: int) -> None:
    """Прогоняет настоящий PCAP штатным конвейером до естественного исчерпания."""
    source = PcapFileSource(pcap_path)
    pipeline = container.create_capture_pipeline(
        source, ScapyPacketDecoder(_SESSION_ID), clock=lambda: final_us
    )
    assert source.open().link_layer is LinkLayer.ETHERNET
    assert pipeline.start(_session()).ok
    # Ждём исчерпания источника: принудительная остановка работающего читателя
    # отменила бы сессию и исказила отчёт.
    deadline = time.monotonic() + _DRAIN_TIMEOUT_S
    while pipeline.is_running() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert pipeline.shutdown(timeout_s=5.0).status.value == "completed"


def _events(container: AppContainer) -> list[dict[str, Any]]:
    """Читает все события SECURITY_EVENT как словари (без зависимости от GUI)."""
    connection = container.database.open_read_only()
    try:
        cursor = connection.execute(
            'SELECT "id", "rule_id", "severity", "title", "evidence_json", '
            '"suppression_key", "repeat_count" FROM "SECURITY_EVENT" '
            'ORDER BY "detected_at_us", "rule_id"'
        )
        keys = [column[0] for column in cursor.description]
        return [dict(zip(keys, row, strict=True)) for row in cursor.fetchall()]
    finally:
        connection.close()


def _evidence_labels(row: dict[str, Any]) -> dict[str, str]:
    """Разбирает ``evidence_json`` (массив объектов «label»/«value») в словарь."""
    payload = json.loads(row["evidence_json"])
    return {str(item["label"]): str(item["value"]) for item in payload}


def _rule_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {str(row["rule_id"]) for row in rows}


def test_rule_based_mode_emits_only_classic_events_even_with_available_model(
    tmp_path: Path,
) -> None:
    """rule_based: модель доступна, но не загружается и не даёт ни одного ML-события."""
    assert _MODEL_PATH.is_file(), f"артефакт модели не найден: {_MODEL_PATH}"
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = _build(tmp_path, logger, "rule_based", _MODEL_PATH)
    try:
        declared = {rule.rule_id for rule in container.query_detection_rules.execute()}
        assert declared == set(_CLASSIC_RULE_IDS), f"rule_based объявил иные правила: {declared}"
        _run_capture(container, pcap_path, final_us)

        rows = _events(container)
        assert rows, "на скан-трафике не сработало ни одно классическое правило"
        fired = _rule_ids(rows)
        assert fired <= _CLASSIC_RULE_IDS, f"вне режима правил появилось ML-событие: {fired}"
        assert fired & _CLASSIC_RULE_IDS
        assert ML_RF_RULE_ID not in fired
        assert not any(_ML_SOURCE in str(row["evidence_json"]) for row in rows)
        assert not logger.has("info", _ML_INFERENCE_LOG), "инференс выполнился в rule_based"

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "rule_based"
    finally:
        assert container.shutdown().resources_closed


def test_ml_only_mode_with_model_emits_ml_events_and_silences_classic_rules(
    tmp_path: Path,
) -> None:
    """ml_only + модель: события ML_RF есть, пять эвристических правил не срабатывают."""
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = _build(tmp_path, logger, "ml_only", _MODEL_PATH)
    try:
        _run_capture(container, pcap_path, final_us)

        rows = _events(container)
        fired = _rule_ids(rows)
        assert ML_RF_RULE_ID in fired, f"ml_only не дал событий ML_RF: {fired}"
        assert fired == {ML_RF_RULE_ID}, f"в ml_only сработали классические правила: {fired}"
        assert logger.has("info", _ML_INFERENCE_LOG)

        ml_rows = [row for row in rows if row["rule_id"] == ML_RF_RULE_ID]
        for row in ml_rows:
            assert row["severity"] == Severity.MEDIUM.value
            labels = _evidence_labels(row)
            assert labels["source"] == _ML_SOURCE
            assert float(labels["probability"].rstrip("%")) >= 70.0

        status = container.query_ml_model_status.execute()
        assert status.loaded is True
        assert status.detection_mode == "ml_only"
    finally:
        assert container.shutdown().resources_closed


def test_hybrid_mode_emits_both_sources_without_duplicate_events(tmp_path: Path) -> None:
    """hybrid + модель: классика и ML одновременно, без дублирующихся событий."""
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = _build(tmp_path, logger, "hybrid", _MODEL_PATH)
    try:
        _run_capture(container, pcap_path, final_us)

        rows = _events(container)
        fired = _rule_ids(rows)
        assert ML_RF_RULE_ID in fired, f"hybrid не дал события ML_RF: {fired}"
        assert fired & _CLASSIC_RULE_IDS, f"hybrid не дал классических событий: {fired}"

        # Дублей нет: идентификаторы уникальны и на пару «правило + ключ
        # подавления» приходится ровно одна строка (повторы гасятся в repeat_count).
        ids = [str(row["id"]) for row in rows]
        assert len(set(ids)) == len(ids), "в SECURITY_EVENT есть события с одинаковым id"
        suppression_keys = [(str(row["rule_id"]), str(row["suppression_key"])) for row in rows]
        assert len(set(suppression_keys)) == len(suppression_keys), (
            "одно правило оставило несколько событий с одним ключом подавления"
        )
        assert all(int(row["repeat_count"]) >= 1 for row in rows)

        for row in rows:
            labels = _evidence_labels(row)
            if row["rule_id"] == ML_RF_RULE_ID:
                assert labels["source"] == _ML_SOURCE
                assert row["severity"] == Severity.MEDIUM.value
            else:
                assert labels.get("source") != _ML_SOURCE
                assert Severity(str(row["severity"])) in set(Severity)

        assert logger.has("info", _ML_INFERENCE_LOG)
        status = container.query_ml_model_status.execute()
        assert status.loaded is True
        assert status.detection_mode == "hybrid"
    finally:
        assert container.shutdown().resources_closed


def test_ml_only_without_model_warns_and_falls_back_to_classic_rules(
    tmp_path: Path,
) -> None:
    """ml_only без модели: предупреждение в журнал и детектирование правилами."""
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = _build(tmp_path, logger, "ml_only", tmp_path / "missing.joblib")
    try:
        assert logger.has("warning", _ML_FALLBACK_LOG), (
            f"нет предупреждения о деградации: {logger.calls}"
        )
        _run_capture(container, pcap_path, final_us)

        rows = _events(container)
        fired = _rule_ids(rows)
        assert fired & _CLASSIC_RULE_IDS, f"после деградации правила молчат: {fired}"
        assert ML_RF_RULE_ID not in fired
        assert not any(_ML_SOURCE in str(row["evidence_json"]) for row in rows)
        assert not logger.has("info", _ML_INFERENCE_LOG)

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "rule_based"
    finally:
        assert container.shutdown().resources_closed


def test_hybrid_without_model_keeps_mode_and_detects_by_rules(tmp_path: Path) -> None:
    """hybrid без модели: режим не меняется, приложение продолжает правила."""
    pcap_path = tmp_path / "scan.pcap"
    final_us = _port_scan_pcap(pcap_path)

    logger = _Logger()
    container = _build(tmp_path, logger, "hybrid", tmp_path / "missing.joblib")
    try:
        _run_capture(container, pcap_path, final_us)

        rows = _events(container)
        fired = _rule_ids(rows)
        assert fired & _CLASSIC_RULE_IDS, f"hybrid без модели не детектирует правилами: {fired}"
        assert fired <= _CLASSIC_RULE_IDS
        assert not logger.has("info", _ML_INFERENCE_LOG)
        assert not any(_ML_SOURCE in str(row["evidence_json"]) for row in rows)

        status = container.query_ml_model_status.execute()
        assert status.loaded is False
        assert status.detection_mode == "hybrid"
    finally:
        assert container.shutdown().resources_closed
