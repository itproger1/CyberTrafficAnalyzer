"""Автономные интеграционные тесты SQLite-репозиториев (постановка Шага 3 §4).

Файл не использует общих фикстур (``conftest.py`` запрещён) и работает с
настоящими временными базами SQLite в ``tmp_path``: CRUD всех четырёх
адаптеров, идемпотентность по AD-4 (план M10 §13.4), транзакции и rollback,
внешние ключи, терминальные состояния сессий (AD-1), корректность
``suppression_key``, чтение только для чтения, отображение ошибок на
``PersistenceError`` (ADR-8) и отсутствие утечек соединений.
"""

import sqlite3
from typing import NamedTuple

import pytest

from cybertraffic_analyzer.application.dto.network_dto import EventQuery, FlowQuery
from cybertraffic_analyzer.application.pipeline.pipeline_errors import PersistenceError
from cybertraffic_analyzer.application.ports import (
    DetectionRuleRepositoryPort,
    FlowRepositoryPort,
    SecurityEventRepositoryPort,
    SessionRepositoryPort,
)
from cybertraffic_analyzer.domain.network.entities.capture import (
    CaptureKind,
    CaptureSession,
    CaptureStatistics,
    SessionState,
)
from cybertraffic_analyzer.domain.security.entities.detection import (
    EventStatus,
    EvidenceItem,
    RuleConfig,
    SecurityEvent,
    Severity,
)
from cybertraffic_analyzer.domain.traffic.entities.flow import FlowKey, FlowState, NetworkFlow
from cybertraffic_analyzer.domain.traffic.entities.packet import TransportProtocol
from cybertraffic_analyzer.infrastructure.persistence.database import Database
from cybertraffic_analyzer.infrastructure.persistence.event_repository import (
    SqliteSecurityEventRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.flow_repository import SqliteFlowRepository
from cybertraffic_analyzer.infrastructure.persistence.rule_repository import (
    SqliteDetectionRuleRepository,
)
from cybertraffic_analyzer.infrastructure.persistence.session_repository import (
    SqliteSessionRepository,
)

STARTED_US = 1_767_225_600_000_000
FINISHED_US = STARTED_US + 60_000_000
SWEEP_US = STARTED_US + 120_000_000


class Store(NamedTuple):
    """Собранная на время теста база с писательским соединением и репозиториями."""

    database: Database
    writer: sqlite3.Connection
    sessions: SqliteSessionRepository
    flows: SqliteFlowRepository
    events: SqliteSecurityEventRepository
    rules: SqliteDetectionRuleRepository


@pytest.fixture
def store(tmp_path):
    """Открывает настоящую базу в tmp_path и собирает все четыре адаптера."""
    database = Database(data_dir=tmp_path)
    database.open()
    writer = database.open_writer()
    try:
        yield Store(
            database=database,
            writer=writer,
            sessions=SqliteSessionRepository(writer, database),
            flows=SqliteFlowRepository(writer, database),
            events=SqliteSecurityEventRepository(writer, database),
            rules=SqliteDetectionRuleRepository(writer, database),
        )
    finally:
        database.close()


def _session(
    session_id="s-1",
    kind=CaptureKind.LIVE,
    source_ref="eth0",
    state=SessionState.OPEN,
    finished_at_us=None,
    stats=None,
):
    return CaptureSession(
        id=session_id,
        kind=kind,
        source_ref=source_ref,
        state=state,
        started_at_us=STARTED_US,
        finished_at_us=finished_at_us,
        statistics=stats if stats is not None else CaptureStatistics(),
    )


def _flow(
    flow_id="f-1",
    session_id="s-1",
    src_addr="10.0.0.1",
    dst_addr="10.0.0.2",
    protocol=TransportProtocol.TCP,
    src_port=1000,
    dst_port=80,
    state=FlowState.OPEN,
    first_seen_us=STARTED_US,
    last_seen_us=STARTED_US,
    packets_up=1,
    packets_down=2,
    bytes_up=100,
    bytes_down=200,
):
    return NetworkFlow(
        id=flow_id,
        session_id=session_id,
        key=FlowKey(
            src_addr=src_addr,
            dst_addr=dst_addr,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
        ),
        state=state,
        first_seen_us=first_seen_us,
        last_seen_us=last_seen_us,
        packets_up=packets_up,
        packets_down=packets_down,
        bytes_up=bytes_up,
        bytes_down=bytes_down,
        syn_count=0,
        synack_seen=False,
        dns_queries=0,
        initiator_addr=src_addr,
        initiator_by_syn=False,
        fin_up=False,
        fin_down=False,
        rst_seen=False,
    )


def _event(
    event_id="e-1",
    session_id="s-1",
    rule_id="r-1",
    severity=Severity.HIGH,
    title="Всплеск трафика",
    detected_at_us=STARTED_US + 1_000,
    evidence=None,
    suppression_key="sk-1",
    repeat_count=1,
    status=EventStatus.NEW,
):
    return SecurityEvent(
        id=event_id,
        session_id=session_id,
        rule_id=rule_id,
        severity=severity,
        title=title,
        detected_at_us=detected_at_us,
        evidence=(
            evidence
            if evidence is not None
            else (EvidenceItem(label="поток", value="10.0.0.1 → 10.0.0.2"),)
        ),
        suppression_key=suppression_key,
        repeat_count=repeat_count,
        status=status,
    )


def _rule(
    rule_id="r-1",
    enabled=True,
    window_ms=1000,
    threshold=5,
    cooldown_ms=0,
    params=None,
):
    return RuleConfig(
        rule_id=rule_id,
        enabled=enabled,
        window_ms=window_ms,
        threshold=threshold,
        cooldown_ms=cooldown_ms,
        params=dict(params or {}),
    )


def _seed_session(store, session_id="s-1"):
    store.sessions.create(_session(session_id))
    store.writer.commit()


def _seed_rule(store, rule_id="r-1"):
    store.rules.save(_rule(rule_id))
    store.writer.commit()


def _count(writer, table, where=""):
    statement = f'SELECT COUNT(*) FROM "{table}"{where}'
    return writer.execute(statement).fetchone()[0]


def _ro_rows(store, table, where="", columns="*", params=()):
    """Читает строки через отдельное соединение только для чтения.

    Писательское соединение ``store.writer`` отдаёт кортежи (``row_factory`` по
    умолчанию не выставлен), поэтому проверки содержимого таблиц идут своим
    read-only соединением с ``sqlite3.Row`` — те же данные, доступ по именам.
    """
    connection = store.database.open_read_only()
    connection.row_factory = sqlite3.Row
    try:
        return list(connection.execute(f'SELECT {columns} FROM "{table}"{where}', params))
    finally:
        connection.close()


def _ro_row(store, table, where, params=()):
    rows = _ro_rows(store, table, where=where, params=params)
    assert len(rows) == 1
    return rows[0]


def _ro_count(store, table):
    connection = store.database.open_read_only()
    try:
        return connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
    finally:
        connection.close()


# --- SessionRepository: CRUD, идемпотентность, терминальные состояния ---


def test_session_create_stores_row(store):
    store.sessions.create(
        _session(stats=CaptureStatistics(frames_received=10, frames_dropped_driver=2))
    )
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row is not None
    assert row["source_kind"] == "live"
    assert row["source_ref"] == "eth0"
    assert row["pcap_path"] == ""
    assert row["pcap_sha256"] == ""
    assert row["started_at_us"] == STARTED_US
    assert row["finished_at_us"] is None
    assert row["state"] == "open"
    assert row["frames_received"] == 10
    assert row["frames_dropped"] == 2
    assert row["decode_errors"] == 0


def test_session_create_file_kind_sets_pcap_path(store):
    store.sessions.create(_session(kind=CaptureKind.FILE, source_ref="capture.pcap"))
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row["pcap_path"] == "capture.pcap"


def test_session_create_repeat_is_noop(store):
    store.sessions.create(_session())
    store.sessions.create(_session(state=SessionState.CLOSING))
    store.writer.commit()
    assert _count(store.writer, "CAPTURE_SESSION") == 1
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row["state"] == "open"


def test_update_progress_applies_absolute_counters(store):
    _seed_session(store)
    store.sessions.update_progress(
        "s-1", CaptureStatistics(frames_received=5, frames_dropped_queue=1, decode_errors=3)
    )
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert (row["frames_received"], row["frames_dropped"], row["decode_errors"]) == (5, 1, 3)
    store.sessions.update_progress("s-1", CaptureStatistics(frames_received=2))
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert (row["frames_received"], row["frames_dropped"], row["decode_errors"]) == (2, 0, 0)


def test_finish_sets_terminal_state_and_repeat_is_noop(store):
    _seed_session(store)
    stats = CaptureStatistics(frames_received=7)
    store.sessions.finish(_session(stats=stats), FINISHED_US)
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row["state"] == "closed"
    assert row["finished_at_us"] == FINISHED_US
    assert row["frames_received"] == 7
    store.sessions.finish(_session(stats=CaptureStatistics(frames_received=99)), FINISHED_US + 1)
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert (row["state"], row["finished_at_us"], row["frames_received"]) == (
        "closed",
        FINISHED_US,
        7,
    )


def test_fail_stores_reason_and_repeat_is_noop(store):
    _seed_session(store)
    store.sessions.fail(_session(stats=CaptureStatistics(frames_received=4)), FINISHED_US, "обрыв")
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row["state"] == "failed"
    assert row["last_error"] == "обрыв"
    assert row["frames_received"] == 4
    store.sessions.fail(_session(), FINISHED_US + 5, "другая причина")
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert (row["state"], row["last_error"], row["finished_at_us"]) == (
        "failed",
        "обрыв",
        FINISHED_US,
    )


def test_terminal_states_are_not_overwritten(store):
    _seed_session(store)
    store.sessions.finish(_session(stats=CaptureStatistics(frames_received=3)), FINISHED_US)
    store.writer.commit()
    store.sessions.update_progress("s-1", CaptureStatistics(frames_received=100))
    store.sessions.fail(_session(stats=CaptureStatistics(frames_received=200)), FINISHED_US, "нет")
    store.writer.commit()
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-1",))
    assert row["state"] == "closed"
    assert row["frames_received"] == 3
    assert row["last_error"] is None


def test_fail_rejects_empty_reason_before_touching_storage(store):
    _seed_session(store)
    with pytest.raises(ValueError, match="не может быть пустой"):
        store.sessions.fail(_session(), FINISHED_US, "")


def test_sweep_orphans_marks_open_sessions_once(store):
    _seed_session(store, "s-1")
    _seed_session(store, "s-2")
    store.sessions.finish(_session(), FINISHED_US)
    store.writer.commit()
    assert store.sessions.sweep_orphans(SWEEP_US) == 1
    row = _ro_row(store, "CAPTURE_SESSION", ' WHERE "id" = ?', ("s-2",))
    assert row["state"] == "failed"
    assert row["finished_at_us"] == SWEEP_US
    assert row["last_error"]
    assert store.sessions.sweep_orphans(SWEEP_US) == 0


# --- FlowRepository: CRUD, идемпотентность upsert, фильтры, итоги ---


def test_flow_upsert_and_read_roundtrip(store):
    _seed_session(store)
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    records = store.flows.flows(FlowQuery(session_id="s-1"))
    assert len(records) == 1
    record = records[0]
    assert record.id == "f-1"
    assert record.session_id == "s-1"
    assert (record.src_addr, record.dst_addr) == ("10.0.0.1", "10.0.0.2")
    assert (record.src_port, record.dst_port) == (1000, 80)
    assert record.protocol is TransportProtocol.TCP
    assert (record.packets_up, record.packets_down) == (1, 2)
    assert (record.bytes_up, record.bytes_down) == (100, 200)
    assert record.state is FlowState.OPEN


def test_flow_upsert_repeat_does_not_double_counters(store):
    _seed_session(store)
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    assert _count(store.writer, "FLOW") == 1
    record = store.flows.flows(FlowQuery(session_id="s-1"))[0]
    assert (record.packets_up, record.packets_down) == (1, 2)


def test_flow_upsert_replaces_with_absolute_values(store):
    _seed_session(store)
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    updated = _flow(packets_up=10, bytes_up=1000, state=FlowState.CLOSED)
    store.flows.upsert_flows((updated,))
    store.writer.commit()
    record = store.flows.flows(FlowQuery(session_id="s-1"))[0]
    assert record.packets_up == 10
    assert record.bytes_up == 1000
    assert record.state is FlowState.CLOSED


def test_flow_upsert_empty_batch_is_noop(store):
    _seed_session(store)
    store.flows.upsert_flows(())
    store.writer.commit()
    assert _count(store.writer, "FLOW") == 0


def test_flows_order_filter_and_limit(store):
    _seed_session(store)
    store.flows.upsert_flows(
        (
            _flow("f-1", last_seen_us=STARTED_US + 10),
            _flow("f-2", last_seen_us=STARTED_US + 30, dst_port=443),
            _flow("f-3", last_seen_us=STARTED_US + 20, dst_port=8080, state=FlowState.CLOSED),
        )
    )
    store.writer.commit()
    all_records = store.flows.flows(FlowQuery(session_id="s-1"))
    assert [record.id for record in all_records] == ["f-2", "f-3", "f-1"]
    closed = store.flows.flows(FlowQuery(session_id="s-1", states=(FlowState.CLOSED,)))
    assert [record.id for record in closed] == ["f-3"]
    limited = store.flows.flows(FlowQuery(session_id="s-1", limit=2))
    assert [record.id for record in limited] == ["f-2", "f-3"]


def test_protocol_totals_sum_and_sort(store):
    _seed_session(store)
    store.flows.upsert_flows(
        (
            _flow("f-1"),
            _flow(
                "f-2",
                src_addr="10.0.0.3",
                dst_addr="10.0.0.4",
                protocol=TransportProtocol.UDP,
                src_port=53,
                dst_port=5353,
                packets_up=3,
                packets_down=0,
                bytes_up=300,
                bytes_down=0,
            ),
            _flow(
                "f-3",
                src_addr="10.0.0.5",
                dst_addr="10.0.0.6",
                protocol=TransportProtocol.ICMP,
                src_port=0,
                dst_port=0,
                packets_up=1,
                packets_down=1,
                bytes_up=64,
                bytes_down=64,
            ),
        )
    )
    store.writer.commit()
    totals = store.flows.protocol_totals("s-1")
    assert [total.protocol for total in totals] == [
        TransportProtocol.ICMP,
        TransportProtocol.TCP,
        TransportProtocol.UDP,
    ]
    by_protocol = {total.protocol: total for total in totals}
    assert by_protocol[TransportProtocol.TCP].packets == 3
    assert by_protocol[TransportProtocol.TCP].bytes == 300
    assert by_protocol[TransportProtocol.UDP].packets == 3
    assert by_protocol[TransportProtocol.ICMP].bytes == 128
    assert store.flows.protocol_totals("нет-такой") == ()


# --- SecurityEventRepository: CRUD, идемпотентность, suppression_key ---


def test_event_add_and_read_roundtrip(store):
    _seed_session(store)
    _seed_rule(store)
    event_id = store.events.add_event(_event())
    store.writer.commit()
    assert event_id == "e-1"
    records = store.events.events(EventQuery(session_id="s-1"))
    assert len(records) == 1
    record = records[0]
    assert record.id == "e-1"
    assert record.session_id == "s-1"
    assert record.rule_id == "r-1"
    assert record.incident_id is None
    assert record.severity is Severity.HIGH
    assert record.title == "Всплеск трафика"
    assert record.evidence == (EvidenceItem(label="поток", value="10.0.0.1 → 10.0.0.2"),)
    assert record.detected_at_us == STARTED_US + 1_000
    assert record.repeat_count == 1
    assert record.suppressed_until_us is None
    assert record.status is EventStatus.NEW
    assert record.ack_comment == ""


def test_event_add_repeat_is_noop(store):
    _seed_session(store)
    _seed_rule(store)
    store.events.add_event(_event())
    store.writer.commit()
    assert store.events.add_event(_event()) == "e-1"
    store.writer.commit()
    assert _count(store.writer, "SECURITY_EVENT") == 1


def test_event_suppression_key_is_stored_verbatim(store):
    _seed_session(store)
    _seed_rule(store)
    first = _event("e-1", suppression_key="r-1|10.0.0.1|ключ-один")
    second = _event(
        "e-2",
        suppression_key="r-1|10.0.0.9|ключ-два",
        evidence=(EvidenceItem(label="адрес", value="10.0.0.9"),),
    )
    store.events.add_event(first)
    store.events.add_event(second)
    store.writer.commit()
    stored = {
        row["id"]: row["suppression_key"]
        for row in _ro_rows(store, "SECURITY_EVENT", columns='"id", "suppression_key"')
    }
    assert stored == {"e-1": first.suppression_key, "e-2": second.suppression_key}


def test_events_order_filter_and_limit(store):
    _seed_session(store)
    _seed_rule(store)
    store.events.add_event(_event("e-1", detected_at_us=STARTED_US + 10))
    store.events.add_event(
        _event("e-2", detected_at_us=STARTED_US + 30, severity=Severity.CRITICAL)
    )
    store.events.add_event(
        _event("e-3", detected_at_us=STARTED_US + 20, status=EventStatus.ACKNOWLEDGED)
    )
    store.writer.commit()
    assert [r.id for r in store.events.events(EventQuery(session_id="s-1"))] == [
        "e-2",
        "e-3",
        "e-1",
    ]
    critical = store.events.events(EventQuery(severities=(Severity.CRITICAL,)))
    assert [r.id for r in critical] == ["e-2"]
    acknowledged = store.events.events(EventQuery(statuses=(EventStatus.ACKNOWLEDGED,)))
    assert [r.id for r in acknowledged] == ["e-3"]
    limited = store.events.events(EventQuery(limit=2))
    assert [r.id for r in limited] == ["e-2", "e-3"]
    assert [r.id for r in store.events.events(EventQuery())] == ["e-2", "e-3", "e-1"]


def test_events_filter_by_session_excludes_others(store):
    _seed_session(store, "s-1")
    _seed_session(store, "s-2")
    _seed_rule(store)
    store.events.add_event(_event("e-1", session_id="s-1"))
    store.events.add_event(_event("e-2", session_id="s-2"))
    store.writer.commit()
    assert [r.id for r in store.events.events(EventQuery(session_id="s-2"))] == ["e-2"]


def test_acknowledge_updates_status_and_rejects_unknown(store):
    _seed_session(store)
    _seed_rule(store)
    store.events.add_event(_event())
    store.writer.commit()
    store.events.acknowledge("e-1", "проверено вручную")
    store.writer.commit()
    record = store.events.events(EventQuery(session_id="s-1"))[0]
    assert record.status is EventStatus.ACKNOWLEDGED
    assert record.ack_comment == "проверено вручную"
    with pytest.raises(PersistenceError, match="не найдено"):
        store.events.acknowledge("нет-такого", "")


# --- DetectionRuleRepository: CRUD, идемпотентность, пустое хранилище ---


def test_rule_save_and_load_roundtrip(store):
    config = _rule(
        "r-1",
        enabled=False,
        window_ms=2000,
        threshold=7,
        cooldown_ms=500,
        params={"порог": 5, "режим": "строгий"},
    )
    store.rules.save(config)
    store.writer.commit()
    loaded = store.rules.load_all()
    assert len(loaded) == 1
    assert loaded[0].rule_id == "r-1"
    assert loaded[0].enabled is False
    assert loaded[0].window_ms == 2000
    assert loaded[0].threshold == 7
    assert loaded[0].cooldown_ms == 500
    assert dict(loaded[0].params) == {"порог": 5, "режим": "строгий"}


def test_rule_save_repeat_replaces_row(store):
    store.rules.save(_rule("r-1", threshold=5))
    store.writer.commit()
    store.rules.save(_rule("r-1", threshold=9))
    store.writer.commit()
    assert _count(store.writer, "DETECTION_RULE") == 1
    assert store.rules.load_all()[0].threshold == 9


def test_load_all_on_empty_storage_returns_empty_tuple(store):
    assert store.rules.load_all() == ()


def test_load_all_sorts_by_rule_id(store):
    store.rules.save(_rule("r-b"))
    store.rules.save(_rule("r-a"))
    store.writer.commit()
    assert [config.rule_id for config in store.rules.load_all()] == ["r-a", "r-b"]


# --- Внешние ключи (PRAGMA foreign_keys включён на каждом соединении) ---


def test_flow_with_unknown_session_raises_persistence_error(store):
    with pytest.raises(PersistenceError):
        store.flows.upsert_flows((_flow(session_id="нет-такой-сессии"),))


def test_event_without_parents_raises_persistence_error(store):
    _seed_rule(store)
    with pytest.raises(PersistenceError):
        store.events.add_event(_event(session_id="нет-такой-сессии"))
    _seed_session(store)
    with pytest.raises(PersistenceError):
        store.events.add_event(_event("e-2", rule_id="нет-такого-правила"))


# --- Транзакции: коммит принадлежит владельцу соединения ---


def test_uncommitted_writes_are_invisible_to_read_only_connections(store):
    _seed_session(store)
    _seed_rule(store)
    store.flows.upsert_flows((_flow(),))
    store.events.add_event(_event())
    assert _ro_count(store, "FLOW") == 0
    assert _ro_count(store, "SECURITY_EVENT") == 0
    store.writer.commit()
    assert _ro_count(store, "FLOW") == 1
    assert _ro_count(store, "SECURITY_EVENT") == 1


def test_rollback_discards_flow_batch(store):
    _seed_session(store)
    store.flows.upsert_flows((_flow(),))
    store.writer.rollback()
    assert store.flows.flows(FlowQuery(session_id="s-1")) == ()
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    assert len(store.flows.flows(FlowQuery(session_id="s-1"))) == 1


# --- Повреждённые строки → PersistenceError, а не сырая ошибка ---


def test_corrupted_evidence_json_raises_persistence_error(store):
    _seed_session(store)
    _seed_rule(store)
    store.events.add_event(_event())
    store.writer.commit()
    store.writer.execute(
        'UPDATE "SECURITY_EVENT" SET "evidence_json" = ? WHERE "id" = ?',
        ("не-json", "e-1"),
    )
    store.writer.commit()
    with pytest.raises(PersistenceError, match="улик"):
        store.events.events(EventQuery())


def test_corrupted_severity_raises_persistence_error(store):
    _seed_session(store)
    _seed_rule(store)
    store.events.add_event(_event())
    store.writer.commit()
    store.writer.execute(
        'UPDATE "SECURITY_EVENT" SET "severity" = ? WHERE "id" = ?',
        ("критическая", "e-1"),
    )
    store.writer.commit()
    with pytest.raises(PersistenceError, match="повреждённое"):
        store.events.events(EventQuery())


def test_corrupted_protocol_raises_persistence_error(store):
    _seed_session(store)
    store.flows.upsert_flows((_flow(),))
    store.writer.commit()
    store.writer.execute('UPDATE "FLOW" SET "protocol" = ? WHERE "id" = ?', ("квант", "f-1"))
    store.writer.commit()
    with pytest.raises(PersistenceError, match="протокола"):
        store.flows.protocol_totals("s-1")


def test_corrupted_rule_params_raises_persistence_error(store):
    store.rules.save(_rule("r-1"))
    store.writer.commit()
    store.writer.execute(
        'UPDATE "DETECTION_RULE" SET "params_json" = ? WHERE "rule_id" = ?',
        ('{"порог": true}', "r-1"),
    )
    store.writer.commit()
    with pytest.raises(PersistenceError, match="параметра"):
        store.rules.load_all()


# --- Ошибки хранилища отображаются на PersistenceError (ADR-8) ---


def test_closed_writer_maps_write_errors_to_persistence_error(store):
    store.writer.close()
    with pytest.raises(PersistenceError):
        store.sessions.create(_session())
    with pytest.raises(PersistenceError):
        store.flows.upsert_flows((_flow(),))
    with pytest.raises(PersistenceError):
        store.rules.save(_rule())


def test_closed_database_maps_reads_to_persistence_error(store):
    store.database.close()
    with pytest.raises(PersistenceError, match="чтения"):
        store.flows.flows(FlowQuery(session_id="s-1"))
    with pytest.raises(PersistenceError, match="чтения"):
        store.events.events(EventQuery())
    with pytest.raises(PersistenceError, match="чтения"):
        store.rules.load_all()


def test_sweep_after_close_maps_to_persistence_error(store):
    store.database.close()
    with pytest.raises(PersistenceError, match="незавершённые сессии"):
        store.sessions.sweep_orphans(SWEEP_US)


# --- Отсутствие утечек соединений и соответствие портам ---


def test_repeated_reads_do_not_leak_connections_and_close_is_idempotent(store):
    _seed_session(store)
    _seed_rule(store)
    store.flows.upsert_flows((_flow(),))
    store.events.add_event(_event())
    store.writer.commit()
    for _ in range(50):
        store.flows.flows(FlowQuery(session_id="s-1"))
        store.flows.protocol_totals("s-1")
        store.events.events(EventQuery())
        store.rules.load_all()
    store.database.close()
    store.database.close()


def test_repositories_satisfy_application_ports(store):
    assert isinstance(store.sessions, SessionRepositoryPort)
    assert isinstance(store.flows, FlowRepositoryPort)
    assert isinstance(store.events, SecurityEventRepositoryPort)
    assert isinstance(store.rules, DetectionRuleRepositoryPort)
