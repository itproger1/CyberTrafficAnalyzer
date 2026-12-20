"""Smoke test for Bootstrap → Worker → Detection Engine → Q2 wiring."""

from __future__ import annotations

import threading

from cybertraffic_analyzer.application.detection.engine import DetectionEngine
from cybertraffic_analyzer.application.dto.detection_dto import DetectionBatch
from cybertraffic_analyzer.bootstrap.container import build_container
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SessionState,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    DetectionResult,
    DetectionRule,
    EventStatus,
    EvidenceItem,
    RuleConfig,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.security.rules.models import RuleWindow
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket, TransportProtocol

_SESSION_ID = "bootstrap-detection"
_START_US = 1_700_000_000_000_000


class _Source:
    """One-frame file source for the composition smoke test."""

    def __init__(self) -> None:
        self._read = False
        self.closed = False

    def capabilities(self) -> SourceCapabilities:
        return SourceCapabilities.for_file()

    def open(self) -> SourceMetadata:
        return SourceMetadata(
            SourceKind.FILE,
            "capture.pcap",
            LinkLayer.ETHERNET,
            "smoke",
            "capture.pcap",
            1,
            "a" * 64,
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        del max_frames, timeout_s
        if self._read:
            return BatchRead((), True)
        self._read = True
        return BatchRead(
            (RawFrame(0, _START_US + 1, LinkLayer.ETHERNET, b"frame", False),),
            True,
        )

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics(frames_received=int(self._read))

    def close(self) -> None:
        self.closed = True


class _Decoder:
    """Deterministic TCP decoder for the smoke frame."""

    def decode(self, frame: RawFrame) -> NetworkPacket:
        return NetworkPacket(
            seq=frame.seq,
            session_id=_SESSION_ID,
            captured_at_us=frame.captured_at_us,
            src_addr="10.0.0.1",
            dst_addr="10.0.0.2",
            protocol=TransportProtocol.TCP,
            src_port=40000,
            dst_port=80,
            flags=(),
            payload_bytes=0,
            wire_bytes=64,
            dns_query_name=None,
        )


class _Logger:
    """Capture pipeline diagnostics without depending on console encoding."""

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
        source_ref="capture.pcap",
        state=SessionState.OPEN,
        started_at_us=_START_US,
        finished_at_us=None,
        statistics=CaptureStatistics(),
    )


def _rule() -> DetectionRule:
    return DetectionRule(
        rule_id="port_scan",
        title="Bootstrap smoke rule",
        severity=Severity.HIGH,
        config=RuleConfig(
            rule_id="port_scan",
            enabled=True,
            window_ms=1_000,
            threshold=1,
            cooldown_ms=1_000,
            params={},
        ),
    )


def test_bootstrap_wires_worker_engine_and_q2(tmp_path) -> None:
    """A configured Bootstrap graph persists the Engine emission through Q2."""
    worker_thread_ids: list[int] = []

    def engine_factory(session_id: str) -> DetectionEngine:
        worker_thread_ids.append(threading.get_ident())
        current_rule = _rule()

        def evaluate(rule: DetectionRule, window: RuleWindow) -> DetectionResult:
            event = SecurityEvent(
                id=f"{session_id}:event",
                session_id=session_id,
                rule_id=rule.rule_id,
                severity=rule.severity,
                title=rule.title,
                detected_at_us=window.now_us,
                evidence=(EvidenceItem(label="subject", value=window.subject_key),),
                suppression_key=f"{rule.rule_id}:{window.subject_key}",
                repeat_count=1,
                status=EventStatus.NEW,
            )
            return DetectionResult(rule.rule_id, True, (event,), 0)

        return DetectionEngine(
            session_id,
            (current_rule,),
            domain_evaluators={current_rule.rule_id: evaluate},
        )

    def window_factory(batch: DetectionBatch):
        assert batch.packets
        now_us = batch.packets[-1].captured_at_us
        return {"port_scan": (RuleWindow(_SESSION_ID, "10.0.0.1", now_us),)}

    logger = _Logger()
    container = build_container(
        {"CTA_DATA_DIR": str(tmp_path / "data"), "CTA_READ_TIMEOUT_MS": "10"},
        logger=logger,
        detection_engine_factory=engine_factory,
        detection_window_factory=window_factory,
    )
    with container.persistence_factory.writer_repositories() as repositories:
        repositories.rules.seed_defaults()
        repositories.commit()
    source = _Source()
    pipeline = container.create_capture_pipeline(source, _Decoder(), clock=lambda: _START_US + 10)

    try:
        assert pipeline.start(_session()).ok
        report = pipeline.shutdown(timeout_s=5.0)
        assert report.status.value == "completed"
        assert pipeline._worker is not None
        assert worker_thread_ids == [pipeline._worker._thread.ident]

        connection = container.database.open_read_only()
        try:
            event = connection.execute(
                'SELECT "id", "incident_id", "repeat_count" FROM "SECURITY_EVENT"'
            ).fetchone()
            incident = connection.execute(
                'SELECT "id", "event_count" FROM "SECURITY_INCIDENT"'
            ).fetchone()
        finally:
            connection.close()
        assert event == (_SESSION_ID + ":event", _SESSION_ID + ":incident:port_scan:10.0.0.1", 1)
        assert incident == (
            _SESSION_ID + ":incident:port_scan:10.0.0.1",
            1,
        )
    finally:
        result = container.shutdown()
        assert result.resources_closed
        assert source.closed
