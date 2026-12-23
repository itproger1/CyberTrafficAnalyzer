"""Stable M12 Application Shell section registry."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from cybertraffic_analyzer.application.use_cases.query_ml_model_status import (
    QueryMlModelStatusUseCase,
)
from cybertraffic_analyzer.presentation.components.query_executor import QueryExecutor
from cybertraffic_analyzer.presentation.controllers.analysis_controller import AnalysisController
from cybertraffic_analyzer.presentation.controllers.analytics_controller import AnalyticsController
from cybertraffic_analyzer.presentation.controllers.capture_controller import CaptureController
from cybertraffic_analyzer.presentation.controllers.diagnostics_controller import (
    DiagnosticsController,
)
from cybertraffic_analyzer.presentation.controllers.live_monitor_controller import (
    LiveMonitorController,
)
from cybertraffic_analyzer.presentation.controllers.network_controller import NetworkController
from cybertraffic_analyzer.presentation.controllers.security_controller import SecurityController

PageFactory = Callable[[QWidget | None], QWidget]


@dataclass(frozen=True, slots=True)
class SectionDescriptor:
    """Immutable description of one Shell route and its page factory."""

    section_id: str
    title: str
    badge: str
    factory: PageFactory

    def __post_init__(self) -> None:
        """Reject malformed descriptors before they enter a registry."""
        if not self.section_id.strip():
            raise ValueError("Идентификатор раздела не может быть пустым")
        if not self.title.strip():
            raise ValueError("Название раздела не может быть пустым")
        if not self.badge.strip():
            raise ValueError("Бейдж раздела не может быть пустым")


class PlaceholderPage(QWidget):
    """Honest M12 placeholder for a page implemented in a later stage."""

    state: Final[str] = "unavailable"

    def __init__(self, title: str, section_id: str, parent: QWidget | None = None) -> None:
        """Create a page that reports its currently unavailable data state."""
        super().__init__(parent)
        self._section_id = section_id
        self._status_message = (
            f"Раздел «{title}» зарегистрирован, но данные пока недоступны "
            "в M12; полноценное представление запланировано для M13."
        )

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(title, self))
        status = QLabel(self._status_message, self)
        status.setWordWrap(True)
        status.setObjectName("MutedText")
        layout.addWidget(status)
        layout.addStretch(1)

    @property
    def section_id(self) -> str:
        """Return the stable route identifier represented by this page."""
        return self._section_id

    @property
    def status_message(self) -> str:
        """Return the truthful no-data status shown to the user."""
        return self._status_message

    def refresh(self) -> None:
        """Keep the placeholder state explicit; no data source is queried."""


class SectionRegistry:
    """Validated, ordered catalog of Shell sections."""

    __slots__ = ("_by_id", "_descriptors")

    def __init__(self, descriptors: Iterable[SectionDescriptor]) -> None:
        """Build a registry and reject duplicate route identifiers."""
        ordered = tuple(descriptors)
        if not ordered:
            raise ValueError("Registry разделов не может быть пустым")
        ids = [descriptor.section_id for descriptor in ordered]
        if len(ids) != len(set(ids)):
            raise ValueError("Registry содержит дублирующие идентификаторы разделов")
        self._descriptors = ordered
        self._by_id = MappingProxyType(
            {descriptor.section_id: descriptor for descriptor in ordered}
        )

    @property
    def descriptors(self) -> tuple[SectionDescriptor, ...]:
        """Return descriptors in stable navigation order."""
        return self._descriptors

    @property
    def section_ids(self) -> tuple[str, ...]:
        """Return all route identifiers in stable navigation order."""
        return tuple(descriptor.section_id for descriptor in self._descriptors)

    def get(self, section_id: str) -> SectionDescriptor:
        """Return a descriptor or raise for an unknown route."""
        try:
            return self._by_id[section_id]
        except KeyError as error:
            raise KeyError(f"Неизвестный идентификатор раздела: {section_id}") from error

    def index(self, section_id: str) -> int:
        """Return the stack index for a known route."""
        self.get(section_id)
        return self.section_ids.index(section_id)

    def create_page(self, section_id: str, parent: QWidget | None = None) -> QWidget:
        """Create one page through the registered factory."""
        descriptor = self.get(section_id)
        return descriptor.factory(parent)


SECTION_SPECS: Final[tuple[tuple[str, str], ...]] = (
    ("00", "Обзор"),
    ("01", "Мониторинг трафика"),
    ("02", "Анализ PCAP"),
    ("03", "Соединения"),
    ("04", "Протоколы"),
    ("05", "Детектирование угроз"),
    ("06", "Центр безопасности"),
    ("07", "Аналитика"),
    ("08", "Лаборатория алгоритмов"),
    ("09", "Настройки и диагностика"),
)
SECTION_IDS: Final[tuple[str, ...]] = tuple(section_id for section_id, _ in SECTION_SPECS)


def _placeholder_factory(title: str, section_id: str) -> PageFactory:
    """Bind one honest placeholder page to a descriptor."""
    return lambda parent: PlaceholderPage(title, section_id, parent)


def build_default_section_registry(
    controller: AnalysisController,
    live_monitor_controller: LiveMonitorController | None = None,
    capture_controller: CaptureController | None = None,
    network_controller: NetworkController | None = None,
    query_executor: QueryExecutor | None = None,
    security_controller: SecurityController | None = None,
    analytics_controller: AnalyticsController | None = None,
    diagnostics_controller: DiagnosticsController | None = None,
    ml_status_query: QueryMlModelStatusUseCase | None = None,
) -> SectionRegistry:
    """Build the stable ten-route registry for the current Presentation root."""
    from cybertraffic_analyzer.presentation.shell.algorithm_laboratory_section import (
        AlgorithmLaboratorySection,
    )
    from cybertraffic_analyzer.presentation.views.analytics_page import AnalyticsPage
    from cybertraffic_analyzer.presentation.views.connections_page import ConnectionsPage
    from cybertraffic_analyzer.presentation.views.live_monitor_page import LiveMonitorPage
    from cybertraffic_analyzer.presentation.views.overview_page import OverviewPage
    from cybertraffic_analyzer.presentation.views.pcap_analyzer_page import PcapAnalyzerPage
    from cybertraffic_analyzer.presentation.views.protocols_page import ProtocolsPage
    from cybertraffic_analyzer.presentation.views.security_center_page import SecurityCenterPage
    from cybertraffic_analyzer.presentation.views.settings_page import SettingsPage
    from cybertraffic_analyzer.presentation.views.threat_detection_page import ThreatDetectionPage

    descriptors_list: list[SectionDescriptor] = []
    for section_id, title in SECTION_SPECS:
        if section_id == "08":
            continue
        factory = _placeholder_factory(title, section_id)
        if section_id == "00" and network_controller is not None and query_executor is not None:
            network = network_controller
            monitor = live_monitor_controller
            executor = query_executor

            def _overview_factory(
                parent: QWidget | None,
                network: NetworkController = network,
                monitor: LiveMonitorController | None = monitor,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return OverviewPage(network, monitor, executor, parent)

            factory = _overview_factory
        elif section_id == "01" and live_monitor_controller is not None:
            live_monitor: LiveMonitorController = live_monitor_controller

            def _live_factory(
                parent: QWidget | None,
                monitor: LiveMonitorController = live_monitor,
            ) -> QWidget:
                return LiveMonitorPage(monitor, parent)

            factory = _live_factory
        elif section_id == "02" and capture_controller is not None:
            analyzer = capture_controller

            def _pcap_factory(
                parent: QWidget | None,
                analyzer: CaptureController = analyzer,
            ) -> QWidget:
                return PcapAnalyzerPage(analyzer, parent)

            factory = _pcap_factory
        elif section_id == "03" and network_controller is not None and query_executor is not None:
            network = network_controller
            executor = query_executor

            def _connections_factory(
                parent: QWidget | None,
                network: NetworkController = network,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return ConnectionsPage(network, executor, parent)

            factory = _connections_factory
        elif section_id == "04" and network_controller is not None and query_executor is not None:
            network = network_controller
            executor = query_executor

            def _protocols_factory(
                parent: QWidget | None,
                network: NetworkController = network,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return ProtocolsPage(network, executor, parent)

            factory = _protocols_factory
        elif (
            section_id == "05"
            and security_controller is not None
            and network_controller is not None
            and query_executor is not None
        ):
            security = security_controller
            network = network_controller
            executor = query_executor

            def _threat_factory(
                parent: QWidget | None,
                security: SecurityController = security,
                network: NetworkController = network,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return ThreatDetectionPage(security, network, executor, parent)

            factory = _threat_factory
        elif (
            section_id == "06"
            and security_controller is not None
            and network_controller is not None
            and query_executor is not None
        ):
            security = security_controller
            network = network_controller
            executor = query_executor

            def _security_factory(
                parent: QWidget | None,
                security: SecurityController = security,
                network: NetworkController = network,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return SecurityCenterPage(security, network, executor, parent)

            factory = _security_factory
        elif section_id == "07" and analytics_controller is not None and query_executor is not None:
            analytics = analytics_controller
            analytics_network = network_controller
            executor = query_executor

            def _analytics_factory(
                parent: QWidget | None,
                analytics: AnalyticsController = analytics,
                network: NetworkController | None = analytics_network,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return AnalyticsPage(analytics, network, executor, parent)

            factory = _analytics_factory
        elif (
            section_id == "09"
            and diagnostics_controller is not None
            and security_controller is not None
            and query_executor is not None
        ):
            diagnostics = diagnostics_controller
            security = security_controller
            executor = query_executor

            def _settings_factory(
                parent: QWidget | None,
                diagnostics: DiagnosticsController = diagnostics,
                security: SecurityController = security,
                executor: QueryExecutor = executor,
            ) -> QWidget:
                return SettingsPage(diagnostics, security, executor, parent)

            factory = _settings_factory
        descriptors_list.append(
            SectionDescriptor(
                section_id=section_id,
                title=title,
                badge=section_id,
                factory=factory,
            )
        )
    descriptors = tuple(descriptors_list)
    laboratory = SectionDescriptor(
        section_id="08",
        title="Лаборатория алгоритмов",
        badge="08",
        factory=lambda parent: AlgorithmLaboratorySection(controller, parent, ml_status_query),
    )
    return SectionRegistry((*descriptors[:8], laboratory, descriptors[8]))
