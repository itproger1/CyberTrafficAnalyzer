# Аудит интерфейса и локализации

Дата аудита: 2026-12-19

## Вывод

В проекте уже есть единый Qt shell, десять маршрутов, базовые UI-компоненты и
pure-string тема в `presentation/styles/theme.py`. Палитра уже соответствует
направлению «графит / сланец / нефрит / золото / циан», а PySide6-код не создаёт
новую архитектурную ветку.

## Найдено

- `presentation/i18n.py` существует, но содержит только часть словаря; несколько
  страниц выводят английские заголовки, кнопки, статусы, заголовки таблиц и
  технические enum-значения напрямую.
- `Overview`, `Live Monitor`, `PCAP Analyzer`, `Connections`, `Protocols`,
  `Threat Detection`, `Security Center`, `Analytics`, `Algorithm Laboratory` и
  `Settings` уже зарегистрированы в shell, но часть страниц требует усиления
  иерархии и явных состояний `недоступно / неизвестно / пусто`.
- Переиспользуемые `Panel`, `PageHeader`, `StatusBadge`, фильтры, таблицы и
  chart-компоненты уже есть; их можно улучшать без изменения domain,
  application, infrastructure и pipeline.
- Найдены прямые английские строки в `security_center_page.py`,
  `settings_page.py`, `pcap_analyzer_page.py`, `overview_page.py`,
  `analytics_page.py`, shell fallback-сообщении и некоторых таблицах.
- Тесты темы и shell покрывают токены, responsive scroll boundary и навигацию,
  но отсутствует автоматическая проверка покрытия русской UI-лексики.

## Ограничения реализации

Изменения ограничиваются Presentation, centralized i18n, theme/component tests
и визуальными артефактами проверки. Backend, domain/application contracts,
database schema, pipeline, detection algorithms и внутренности Algorithm
Laboratory не изменяются.
