"""Centralized Russian UI vocabulary for the Presentation layer.

The domain and application layers keep stable English enum values and machine
readable identifiers.  This module is the presentation boundary: only labels,
status captions and enum display values are translated here.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

RU: dict[str, str] = {
    "all": "Все",
    "unavailable": "Недоступно",
    "none": "Нет",
    "optional_session_ids": "необязательные ID сессий через запятую",
    "start_us": "начало (мкс)",
    "end_us": "конец (мкс)",
    "bucket_us": "интервал (мкс)",
    "apply": "Применить фильтры",
    "refresh": "Обновить",
    "refresh_hint": "Обновить данные, события и счётчики текущего раздела",
    "load_series": "Загрузить ряд",
    "previous": "Назад",
    "next": "Далее",
    "close": "Закрыть",
    "acknowledge": "Подтвердить",
    "session": "Сессия",
    "sessions": "Сессии",
    "source": "Источник",
    "destination": "Назначение",
    "protocol": "Протокол",
    "state": "Состояние",
    "status": "Статус",
    "severity": "Уровень",
    "rule": "Правило",
    "start": "Начало",
    "end": "Конец",
    "bucket_start": "Начало интервала",
    "bucket_end": "Конец интервала",
    "flows": "Потоки",
    "packets": "Пакеты",
    "bytes": "Байты",
    "events": "События",
    "incidents": "Инциденты",
    "share": "Доля",
    "last_seen": "Последнее событие",
    "first_seen": "Первый пакет",
    "event_id": "ID события",
    "incident_id": "ID инцидента",
    "detected": "Обнаружено",
    "repeat": "Повторы",
    "updated": "Обновлён",
    "title": "Название",
    "enabled": "Включено",
    "window": "Окно",
    "threshold": "Порог",
    "cooldown": "Пауза",
    "parameters": "Параметры",
    "no_sessions": "Сохранённых сессий нет",
    "no_flows": "Соединения не найдены",
    "no_protocols": "Протокольный трафик отсутствует",
    "no_events": "События безопасности отсутствуют",
    "events_ready": "События безопасности готовы",
    "loading_sessions": "Загрузка сессий…",
    "loading_connections": "Загрузка соединений…",
    "loading_protocols": "Загрузка протоколов…",
    "loading_events": "Загрузка событий безопасности…",
    "loading_incidents": "Загрузка инцидентов…",
    "selected_flow_hint": "Выберите поток, чтобы просмотреть сохранённые детали.",
    "selected_event_hint": "Выберите событие, чтобы просмотреть сохранённые улики.",
    "selected_incident_hint": "Выберите инцидент, чтобы просмотреть детали.",
    "unknown_progress": "Прогресс: неизвестен",
    "indeterminate_progress": "Прогресс: неопределённый (количество пакетов не подтверждено)",
    "ready": "Готово",
    "stopped": "Остановлено",
    "analytics_ready": "Аналитика готова",
    "run_analytics": "Запустить аналитику",
    "capture_source": "Источник захвата",
    "persisted_analysis": "Сохранённый анализ",
    "continue_investigation": "Продолжить расследование",
    "open_connections": "Открыть соединения (03)",
    "open_protocols": "Открыть протоколы (04)",
    "open_threats": "Открыть угрозы (05)",
    "protocol_distribution": "Распределение протоколов",
    "protocol_trends": "Динамика протоколов",
    "traffic_buckets": "Потоки и события по интервалам",
    "events_by_severity": "События по уровню",
    "events_by_rule": "События по правилу",
    "incidents_by_severity": "Инциденты по уровню",
    "session_comparison": "Сравнение выбранных сессий",
    "session_protocol_comparison": "Сравнение протоколов выбранных сессий",
    "select_session_range": "Выберите сессию и укажите диапазон",
    "bounded_sql_running": "Выполняется ограниченный SQL-анализ…",
    "no_aggregate_rows": "Фактические агрегаты в выбранном диапазоне отсутствуют",
    "protocol_totals_ready": "Итоги протоколов готовы",
    "loading_protocol_totals": "Загрузка итогов протоколов…",
    "loading_protocol_series": "Загрузка ряда протоколов…",
    "no_buckets": "Интервалы отсутствуют",
    "series_ready": "Ряд готов; пустые интервалы сохранены",
    "security_center_hint": "Обзор подтверждённых инцидентов и действий модерации.",
    "connections_hint": "Исследуйте сохранённые сетевые потоки с ограниченными фильтрами.",
    "pcap_hint": (
        "Импортируйте реальный источник PCAP или PCAPNG, сохраните его происхождение "
        "и изучите сохранённые результаты."
    ),
    "threat_hint": (
        "Просматривайте фактические события безопасности и выполняйте разрешённые "
        "действия модерации."
    ),
    "sort": "Сортировка",
    "compare_sessions": "Сравнить сессии",
    "interval": "Интервал",
    "loading": "Загрузка…",
    "refreshing": "Обновление…",
    "updated_status": "Сводка обновлена",
    "stale_snapshot": "Показан последний подтверждённый снимок",
    "error_loading_summary": "Ошибка загрузки сводки",
    "no_live_projection": "Недоступно: нет проекции активного конвейера",
    "idle_unavailable": "Недоступно / ожидание",
    "stale": "Устарело",
    "active": "Активно",
    "degraded": "Деградация",
    "capture_ready": "Готов к захвату",
    "no_data": "Нет данных",
    "no_protocol_data": "Нет данных о протоколах",
    "protocol_data_hint": (
        "После успешного сохранения захвата здесь появятся фактические объёмы трафика."
    ),
    "activity_unavailable": "Временной ряд пока недоступен",
    "activity_hint": (
        "Источник сводки не предоставляет временные точки. Откройте раздел «Аналитика» "
        "после выбора сессии."
    ),
    "recent_security_events": "Последние события безопасности",
    "no_security_events": "События не обнаружены",
    "no_security_events_hint": (
        "Сейчас нет сохранённых записей безопасности; новые события появятся после "
        "подтверждённого захвата."
    ),
    "system_state": "Состояние системы",
    "no_active_session": "Источник данных: нет активной сессии",
    "active_session": "Источник данных: активная сессия {session}",
    "packets_count": "Пакетов",
    "capture_status": "Состояние захвата",
    "session_id": "ID сессии",
    "processed_packets": "Обработано пакетов",
    "persistence": "Сохранение",
    "flow_result": "Результат потоков",
    "protocol_result": "Результат протоколов",
    "last_error": "Последняя ошибка",
    "throughput": "Пропускная способность",
    "opened_closed_flows": "Открытые / закрытые потоки",
    "queue_depth": "Глубина Q1 / Q2",
    "writer_state": "Состояние записи",
    "interface": "Интерфейс",
    "start_capture": "Запустить захват",
    "stop_capture": "Остановить захват",
    "capture_loading": "Загрузка состояния…",
    "refresh_state": "Обновление состояния…",
    "interface_not_selected": "Интерфейс не выбран",
    "capture_starting": "Запуск захвата…",
    "capture_stopping": "Остановка захвата…",
    "interfaces_unavailable": "Интерфейсы недоступны: {detail}",
    "no_interfaces": "Нет доступных интерфейсов",
    "interface_ready": "Интерфейс готов к выбору",
    "capabilities_unavailable": "Возможности недоступны: {detail}",
    "capabilities": "Возможности",
    "driver_drops": "потери драйвера",
    "pacing": "темп",
    "capture_started": "Захват запущен",
    "capture_start_rejected": "Запуск отклонён",
    "capture_stop_failed": "Остановка не выполнена: {detail}",
    "capture_not_started": "Запуск не выполнен: {detail}",
    "frames_per_second": "кадров/с",
    "pcap_ready": "Готово к выбору файла",
    "file_not_selected": "Файл: не выбран",
    "progress_unknown_indeterminate": "Прогресс: неизвестен / неопределённый",
    "choose_pcap": "Выбрать PCAP/PCAPNG",
    "refresh_data": "Обновить данные",
    "refresh_data_hint": "Перечитать данные текущего раздела",
    "refreshing_data": "Повторное обновление данных…",
    "data_refreshed": "Данные обновлены",
    "start_import": "Запустить импорт",
    "stop_import": "Остановить импорт",
    "import_progress": "Прогресс",
    "import_progress_complete": "Прогресс: 100 % — файл обработан полностью",
    "import_progress_running": (
        "Прогресс: неопределённый — обработано кадров {frames}, размер файла {file_bytes} байт"
    ),
    "import_progress_stopped": (
        "Прогресс: доля файла не подтверждена — обработано кадров {frames}"
    ),
    "import_progress_not_started": "Прогресс: импорт ещё не запущен",
    "file": "Файл",
    "format": "Формат",
    "sha256": "SHA-256",
    "preparing_file": "Подготовка файла…",
    "choose_file_first": "Сначала выберите файл",
    "starting_import": "Запуск импорта…",
    "stopping_import": "Остановка импорта…",
    "updating_import_state": "Обновление состояния…",
    "file_prepared": "Файл подготовлен; импорт не запущен",
    "import_running": "Импорт выполняется",
    "import_rejected": "Импорт отклонён",
    "confirmed": "Подтверждено",
    "not_confirmed": "Не подтверждено",
    "settings_title": "Настройки и диагностика платформы",
    "loading_diagnostics": "Загрузка диагностики…",
    "read_only_settings": (
        "Только чтение: правила обнаружения и параметры захвата здесь не редактируются."
    ),
    "platform": "Платформа",
    "python": "Python",
    "driver": "Драйвер",
    "permissions": "Разрешения",
    "capture_readiness": "Готовность захвата",
    "warnings": "Предупреждения",
    "errors": "Ошибки",
    "version": "Версия",
    "about": "Об авторе",
    "about_hint": "Сведения о приложении и его версии",
    "about_tagline": "Офлайн-платформа анализа сетевого трафика и обнаружения кибератак.",
    "about_detection": (
        "Обнаружение атак: классические правила и модель Random Forest; "
        "режимы rule_based, ml_only и hybrid."
    ),
    "about_offline": (
        "Приложение работает автономно: сеть, серверы и внешние API не используются, "
        "результаты хранятся в локальном каталоге."
    ),
    "about_license": "Лицензия MIT.",
    "network_interfaces": "Сетевые интерфейсы и возможности",
    "capture_defaults": "Параметры захвата по умолчанию",
    "detection_rules": "Правила обнаружения",
    "no_diagnostics": "Диагностика платформы недоступна",
    "diagnostics_unavailable": "Диагностика недоступна",
    "diagnostics_stale": "Диагностика устарела; показан последний подтверждённый снимок",
    "diagnostics_ready": "Диагностика готова",
    "no_rules": "Правила обнаружения недоступны",
    "rule_unavailable": "Правила обнаружения недоступны",
    "yes": "Да",
    "no": "Нет",
    "incident_explorer": "Обзор инцидентов",
    "persisted_incidents": "Сохранённые инциденты",
    "incident_detail": "Детали инцидента",
    "linked_event_status": "Все (статус связанного события)",
    "max_severity": "Максимальный уровень",
    "no_incidents": "Сохранённых инцидентов нет",
    "incidents_ready": "Инциденты готовы",
    "loading_related_events": "Загрузка связанных событий…",
    "no_linked_events": "Для этого инцидента нет сохранённых связанных событий",
    "moderation_hint": "Выберите инцидент. История переходов его статуса недоступна в схеме v2.",
    "acknowledge_related": "Подтвердить связанное событие",
    "close_related": "Закрыть связанное событие",
    "admission_waiting": "Доступно после выбора связанного события",
    "current_event_state": (
        "Показано текущее состояние связанного события; принятие команды не подтверждает запись"
    ),
    "moderation_unavailable": "Модерация недоступна",
    "command_accepted": "Команда принята очередью Q2; сохранение не подтверждено",
    "command_queue_full": "Команда не принята: очередь Q2 заполнена",
    "read_only_after_shutdown": (
        "Только чтение: владелец записи недоступен после остановки конвейера"
    ),
    "shutdown_status": "Завершение работы: {state}. {detail}",
    "q1_maxsize": "Максимальный размер Q1",
    "q2_maxsize": "Максимальный размер Q2",
    "read_batch_frames": "Размер пакета чтения (кадры)",
    "read_timeout_ms": "Тайм-аут чтения (мс)",
    "sweep_interval_ms": "Интервал обхода (мс)",
    "commit_interval_ms": "Интервал фиксации (мс)",
    "commit_batch_rows": "Размер пакета фиксации (строки)",
    "shutdown_timeout_ms": "Тайм-аут остановки (мс)",
    "invalid_analytics_range": "Некорректный диапазон аналитики",
    "no_saved_sessions_all_available": "Сохранённых сессий нет; доступен запрос по всем сессиям",
    "protocol_distribution_sql": "Распределение протоколов (агрегация SQL)",
    "protocol_series_sql": "Последние события потоков (ряд SQL)",
    "select_session_first": "Сначала выберите сессию",
    "invalid_series_range": "Некорректный диапазон ряда",
    "flow_details_loading": "Загрузка деталей потока…",
    "flow_not_found": "Поток не найден в выбранной сессии",
    "offset": "Смещение: {offset}",
    "selected_connection": "Выбранное соединение",
    "session_overview": "Обзор сессии",
    "saved_flows": "Сохранённые потоки",
    "double_click_details": "Дважды щёлкните по строке, чтобы открыть детали.",
    "source_contains": "содержит источник…",
    "destination_contains": "содержит назначение…",
    "algorithm_dashboard": "Обзор",
    "algorithm_array": "Массив",
    "algorithm_matrix": "Матрица",
    "algorithm_string": "Строка",
    "algorithm_history": "История",
    "algorithm_ml": "ML-детектор",
}

ENUM_RU: dict[str, str] = {
    "all": "Все",
    "unknown": "Неизвестно",
    "new": "Новое",
    "acknowledged": "Подтверждено",
    "closed": "Закрыто",
    "info": "Информационный",
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический",
    "open": "Открыт",
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
    "other": "Другой",
    "idle": "Ожидание",
    "preparing": "Подготовка",
    "ready": "Готово",
    "running": "Выполняется",
    "completed": "Завершено",
    "failed": "Ошибка",
    "stopped": "Остановлено",
    "confirmed": "Подтверждено",
    "not confirmed": "Не подтверждено",
    "unavailable": "Недоступно",
    "none": "Нет",
    "available": "Доступно",
    "stale": "Устарело",
    "degraded": "Деградация",
    "up": "В сети",
    "down": "Не в сети",
    "last_seen_desc": "Последняя активность ↓",
    "last_seen_asc": "Последняя активность ↑",
    "first_seen_desc": "Первая активность ↓",
    "first_seen_asc": "Первая активность ↑",
    "packets_desc": "Пакеты ↓",
    "bytes_desc": "Байты ↓",
    "id_asc": "Идентификатор ↑",
    "detected_desc": "Время обнаружения ↓",
    "detected_asc": "Время обнаружения ↑",
    "severity_desc": "Уровень ↓",
    "updated_desc": "Обновление ↓",
    "updated_asc": "Обновление ↑",
    "healthy": "В норме",
    "closing": "Завершение",
    "cancelled": "Отменено",
    "incomplete_timeout": "Не завершено: превышено время ожидания",
    "live": "В реальном времени",
    "file": "Из файла",
    "pcap": "PCAP",
    "pcapng": "PCAPNG",
}

#: Шкала уровней тяжести в порядке возрастания опасности.
SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")

#: Обратный словарь шкалы тяжести: русская подпись -> машинное значение.
#: Выведен из :data:`ENUM_RU`, чтобы подписи не существовали в двух местах.
SEVERITY_RU: dict[str, str] = {ENUM_RU[name]: name for name in SEVERITY_ORDER}


_SEVERITY_MACHINE: frozenset[str] = frozenset(SEVERITY_ORDER)


def severity_machine_value(label: str) -> str | None:
    """Возвращает машинное значение тяжести по подписи из таблицы.

    Args:
        label: Текст ячейки — русская подпись (:func:`display_enum`) либо
            машинное значение, которое часть таблиц показывает без перевода.

    Returns:
        Машинное значение уровня (``info``, ``low``, ...) либо ``None``, если
            подпись уровнем тяжести не является.
    """
    cleaned = label.strip()
    mapped = SEVERITY_RU.get(cleaned)
    if mapped is not None:
        return mapped
    lowered = cleaned.lower()
    return lowered if lowered in _SEVERITY_MACHINE else None


def tr(key: str, **values: Any) -> str:
    """Return a Russian UI string and preserve unknown technical keys safely."""
    return RU.get(key, key).format(**values)


def display_enum(value: object) -> str:
    """Translate an enum/string value without changing its machine value."""
    raw = value.value if isinstance(value, Enum) else str(value)
    return ENUM_RU.get(raw, raw)


def about_text(product_name: str, version: str) -> str:
    """Собирает текст окна «Об авторе» из отображаемого имени и версии.

    Args:
        product_name: отображаемое название продукта.
        version: номер версии из единственного источника времени выполнения.

    Returns:
        Готовый к показу многострочный текст без сторонних вызовов, чтобы его
        содержание проверялось тестом без открытия модального окна.
    """
    return "\n\n".join(
        (
            f"{product_name} {version}",
            tr("about_tagline"),
            tr("about_detection"),
            tr("about_offline"),
            tr("about_license"),
        )
    )
