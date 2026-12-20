"""Юнит-тесты портов персистентности конвейера (M10 Шаг 1, CONTRACT §12).

Проверяются: соответствие сигнатур контракту, пригодность ``runtime_checkable``
(полная реализация проходит ``isinstance``, неполная — нет), сохранение
существующих портов и отсутствие циклов импортов (файл импортирует и DTO,
и порты). Файл автономен: общих фикстур нет (``conftest.py`` запрещён).
"""

import inspect

from cybertraffic_analyzer.application import ports
from cybertraffic_analyzer.application.dto import network_dto
from cybertraffic_analyzer.application.ports import (
    AnalysisLogger,
    DetectionRuleRepositoryPort,
    FlowRepositoryPort,
    PacketDecoderPort,
    PacketSourcePort,
    ResultsExporter,
    SecurityEventRepositoryPort,
    SecurityIncidentRepositoryPort,
    SessionRepositoryPort,
)

# Сигнатуры CONTRACT §12: метод → имена параметров (с self).
FLOW_PORT_SIGNATURES: dict[str, list[str]] = {
    "upsert_flows": ["self", "flows"],
    "flows": ["self", "query"],
    "protocol_totals": ["self", "session_id"],
}
EVENT_PORT_SIGNATURES: dict[str, list[str]] = {
    "add_event": ["self", "event"],
    "add_event_with_incident": ["self", "event", "incident_id"],
    "update_repeat": ["self", "command"],
    "events": ["self", "query"],
    "acknowledge": ["self", "event_id", "comment"],
    "close": ["self", "event_id"],
}
INCIDENT_PORT_SIGNATURES: dict[str, list[str]] = {
    "upsert": ["self", "incident"],
}
RULE_PORT_SIGNATURES: dict[str, list[str]] = {
    "load_all": ["self"],
    "save": ["self", "config"],
}
SESSION_PORT_SIGNATURES: dict[str, list[str]] = {
    "create": ["self", "session"],
    "update_progress": ["self", "session_id", "stats"],
    "finish": ["self", "session", "finished_at_us"],
    "fail": ["self", "session", "finished_at_us", "error_message"],
    "sweep_orphans": ["self", "finished_at_us"],
}


def parameter_names(protocol: type, method: str) -> list[str]:
    """Возвращает имена параметров метода протокола, включая ``self``."""
    fn = getattr(protocol, method)
    return list(inspect.signature(fn).parameters)


class FullFlowRepository:
    """Полная заглушка FlowRepositoryPort для проверки isinstance."""

    def upsert_flows(self, flows: object) -> None:
        return None

    def flows(self, query: object) -> tuple:
        return ()

    def protocol_totals(self, session_id: str) -> tuple:
        return ()


class PartialFlowRepository:
    """Заглушка без ``protocol_totals`` — не должна проходить isinstance."""

    def upsert_flows(self, flows: object) -> None:
        return None

    def flows(self, query: object) -> tuple:
        return ()


class FullEventRepository:
    """Полная заглушка SecurityEventRepositoryPort."""

    def add_event(self, event: object) -> str:
        return "e-1"

    def add_event_with_incident(self, event: object, incident_id: str) -> str:
        return "e-1"

    def update_repeat(self, command: object) -> str:
        return "applied"

    def events(self, query: object) -> tuple:
        return ()

    def acknowledge(self, event_id: str, comment: str) -> None:
        return None

    def close(self, event_id: str) -> None:
        return None


class PartialEventRepository:
    """Заглушка без ``acknowledge``."""

    def add_event(self, event: object) -> str:
        return "e-1"

    def events(self, query: object) -> tuple:
        return ()


class FullIncidentRepository:
    """Полная заглушка SecurityIncidentRepositoryPort M11.4."""

    def upsert(self, incident: object) -> None:
        return None


class FullRuleRepository:
    """Полная заглушка DetectionRuleRepositoryPort."""

    def load_all(self) -> tuple:
        return ()

    def save(self, config: object) -> None:
        return None


class PartialRuleRepository:
    """Заглушка без ``save``."""

    def load_all(self) -> tuple:
        return ()


class FullSessionRepository:
    """Полная заглушка SessionRepositoryPort."""

    def create(self, session: object) -> None:
        return None

    def update_progress(self, session_id: str, stats: object) -> None:
        return None

    def finish(self, session: object, finished_at_us: int) -> None:
        return None

    def fail(self, session: object, finished_at_us: int, error_message: str) -> None:
        return None

    def sweep_orphans(self, finished_at_us: int) -> int:
        return 0


class PartialSessionRepository:
    """Заглушка без ``sweep_orphans``."""

    def create(self, session: object) -> None:
        return None

    def update_progress(self, session_id: str, stats: object) -> None:
        return None

    def finish(self, session: object, finished_at_us: int) -> None:
        return None

    def fail(self, session: object, finished_at_us: int, error_message: str) -> None:
        return None


class TestFlowRepositoryPort:
    """Порт потоков: сигнатуры §12 и runtime_checkable."""

    def test_method_set_matches_contract(self) -> None:
        methods = {name for name in vars(FlowRepositoryPort) if not name.startswith("_")}
        assert methods == set(FLOW_PORT_SIGNATURES)

    def test_signatures_match_contract(self) -> None:
        for method, expected in FLOW_PORT_SIGNATURES.items():
            assert parameter_names(FlowRepositoryPort, method) == expected

    def test_full_implementation_satisfies_port(self) -> None:
        assert isinstance(FullFlowRepository(), FlowRepositoryPort)

    def test_partial_implementation_rejected(self) -> None:
        assert not isinstance(PartialFlowRepository(), FlowRepositoryPort)


class TestSecurityEventRepositoryPort:
    """Порт событий: сигнатуры §12 и runtime_checkable."""

    def test_method_set_matches_contract(self) -> None:
        methods = {name for name in vars(SecurityEventRepositoryPort) if not name.startswith("_")}
        assert methods == set(EVENT_PORT_SIGNATURES)

    def test_signatures_match_contract(self) -> None:
        for method, expected in EVENT_PORT_SIGNATURES.items():
            assert parameter_names(SecurityEventRepositoryPort, method) == expected

    def test_full_implementation_satisfies_port(self) -> None:
        assert isinstance(FullEventRepository(), SecurityEventRepositoryPort)

    def test_partial_implementation_rejected(self) -> None:
        assert not isinstance(PartialEventRepository(), SecurityEventRepositoryPort)


class TestDetectionRuleRepositoryPort:
    """Порт правил: сигнатуры §12 и runtime_checkable."""

    def test_method_set_matches_contract(self) -> None:
        methods = {name for name in vars(DetectionRuleRepositoryPort) if not name.startswith("_")}
        assert methods == set(RULE_PORT_SIGNATURES)

    def test_signatures_match_contract(self) -> None:
        for method, expected in RULE_PORT_SIGNATURES.items():
            assert parameter_names(DetectionRuleRepositoryPort, method) == expected

    def test_full_implementation_satisfies_port(self) -> None:
        assert isinstance(FullRuleRepository(), DetectionRuleRepositoryPort)

    def test_partial_implementation_rejected(self) -> None:
        assert not isinstance(PartialRuleRepository(), DetectionRuleRepositoryPort)


class TestSessionRepositoryPort:
    """Порт сессий: сигнатуры §12 и runtime_checkable."""

    def test_method_set_matches_contract(self) -> None:
        methods = {name for name in vars(SessionRepositoryPort) if not name.startswith("_")}
        assert methods == set(SESSION_PORT_SIGNATURES)

    def test_signatures_match_contract(self) -> None:
        for method, expected in SESSION_PORT_SIGNATURES.items():
            assert parameter_names(SessionRepositoryPort, method) == expected

    def test_full_implementation_satisfies_port(self) -> None:
        assert isinstance(FullSessionRepository(), SessionRepositoryPort)

    def test_partial_implementation_rejected(self) -> None:
        assert not isinstance(PartialSessionRepository(), SessionRepositoryPort)


class TestSecurityIncidentRepositoryPort:
    """Порт инцидентов M11.4: сигнатуры и runtime_checkable."""

    def test_method_set_matches_contract(self) -> None:
        methods = {
            name for name in vars(SecurityIncidentRepositoryPort) if not name.startswith("_")
        }
        assert methods == set(INCIDENT_PORT_SIGNATURES)

    def test_signatures_match_contract(self) -> None:
        for method, expected in INCIDENT_PORT_SIGNATURES.items():
            assert parameter_names(SecurityIncidentRepositoryPort, method) == expected

    def test_full_implementation_satisfies_port(self) -> None:
        assert isinstance(FullIncidentRepository(), SecurityIncidentRepositoryPort)


class TestPortsModuleIntegrity:
    """Целостность модуля портов: существующие порты и отсутствие циклов."""

    def test_existing_ports_still_exported(self) -> None:
        for name in (
            "ResultsExporter",
            "AnalysisLogger",
            "PacketSourcePort",
            "PacketDecoderPort",
        ):
            assert hasattr(ports, name)

    def test_all_ports_are_runtime_checkable_protocols(self) -> None:
        for protocol in (
            ResultsExporter,
            AnalysisLogger,
            PacketSourcePort,
            PacketDecoderPort,
            FlowRepositoryPort,
            SecurityEventRepositoryPort,
            SecurityIncidentRepositoryPort,
            DetectionRuleRepositoryPort,
            SessionRepositoryPort,
        ):
            assert protocol._is_runtime_protocol

    def test_dto_and_ports_import_without_cycles(self) -> None:
        # Оба модуля импортированы на уровне модуля теста: сам факт импорта
        # доказывает отсутствие цикла ports ↔ network_dto.
        assert network_dto.WriteCommand is not None
        assert issubclass(FlowRepositoryPort, object)
