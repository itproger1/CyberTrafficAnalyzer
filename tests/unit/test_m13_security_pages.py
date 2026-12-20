"""Presentation smoke tests for the M13 Threat/Security pages."""

from __future__ import annotations

import os
from typing import cast

import pytest
from PySide6.QtWidgets import QApplication

from cybertraffic_analyzer.application.dto.detection_dto import ModerationGatewayOutcome
from cybertraffic_analyzer.application.dto.network_dto import SessionRecord
from cybertraffic_analyzer.domain.network.entities.capture import CaptureKind, SessionState
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.controllers.network_controller import NetworkController
from cybertraffic_analyzer.presentation.controllers.security_controller import (
    ModerationOutcome,
    SecurityController,
)
from cybertraffic_analyzer.presentation.views.security_center_page import SecurityCenterPage
from cybertraffic_analyzer.presentation.views.threat_detection_page import ThreatDetectionPage

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class _UseCase:
    """Minimal injected use case used by page construction tests."""

    def __init__(self, value: object = ()) -> None:
        self.value = value

    def execute(self, *args: object) -> object:
        return self.value


def _session() -> SessionRecord:
    """Return one valid immutable session selector row."""
    return SessionRecord(
        id="s-1",
        source_kind=CaptureKind.LIVE,
        source_ref="test0",
        state=SessionState.OPEN,
        started_at_us=1,
        finished_at_us=None,
        frames_received=0,
        frames_dropped=0,
        decode_errors=0,
    )


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    """Return one offscreen QApplication for the page tests."""
    return QApplication.instance() or QApplication([])


def _controllers() -> tuple[NetworkController, SecurityController]:
    """Compose controllers from injected fake use cases only."""
    network = NetworkController(
        cast(object, _UseCase((_session(),))),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
    )
    security = SecurityController(
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase()),
        cast(object, _UseCase(ModerationGatewayOutcome.ACCEPTED)),
        cast(object, _UseCase(ModerationGatewayOutcome.ACCEPTED)),
    )
    return network, security


def test_security_pages_construct_with_shared_executor(qapp: QApplication) -> None:
    """Both pages use bounded query infrastructure and expose fixed table models."""
    network, security = _controllers()
    executor = QueryExecutor()
    try:
        threat = ThreatDetectionPage(security, network, executor)
        center = SecurityCenterPage(security, network, executor)
        assert threat.model.columnCount() == 7
        assert center.model.columnCount() == 6
    finally:
        assert executor.shutdown(1.0).status.value == "completed"


def test_unavailable_moderation_enters_read_only_mode(qapp: QApplication) -> None:
    """WRITER_UNAVAILABLE is visible and disables moderation controls."""
    network, security = _controllers()
    executor = QueryExecutor()
    try:
        page = ThreatDetectionPage(security, network, executor)
        page._apply_moderation(  # type: ignore[attr-defined]
            ModerationOutcome(True, "", ModerationGatewayOutcome.WRITER_UNAVAILABLE)
        )
        assert not page._acknowledge.isEnabled()  # type: ignore[attr-defined]
        assert not page._close.isEnabled()  # type: ignore[attr-defined]
    finally:
        executor.shutdown(1.0)
